# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Stable host identity utilities: computes host fingerprints for DHCP/IP changes and resolves MAC
# addresses from local ARP/neighbor cache.

"""
Identità stabile dei nodi di rete.

Calcola un fingerprint per riconoscere lo stesso host anche quando cambia indirizzo IP
(es. rete DHCP) e fornisce utility per recuperare il MAC address dalla cache ARP/neigh
locale. Il MAC è l'identificatore più affidabile; in sua assenza si usa un fingerprint
euristico basato su hostname e servizi rilevati.
"""

from __future__ import annotations

import hashlib
import logging
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.models import Host
from app.scanner.banner_sanitizer import sanitize_banner
from app.scanner.daemon_fingerprinter import fingerprint_banner

logger = logging.getLogger("nidan.host_identity")

_INVALID_MACS = {
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
    "fe:ff:ff:ff:ff:ff",
}
_HEX_RE = re.compile(r"[^0-9a-f]")


def normalize_mac(value: str | None) -> str | None:
    """Normalizza i formati MAC più comuni in ``aa:bb:cc:dd:ee:ff`` (lowercase)."""
    if not value:
        return None
    hexchars = _HEX_RE.sub("", value.strip().lower())
    if len(hexchars) != 12:
        return None
    mac = ":".join(hexchars[i : i + 2] for i in range(0, 12, 2))
    if mac in _INVALID_MACS:
        return None
    return mac


def read_arp_table() -> dict[str, str]:
    """Legge la cache ARP/neighbor di sistema e restituisce {ip: mac} (best-effort)."""
    table: dict[str, str] = {}

    # Linux
    try:
        with open("/proc/net/arp", encoding="utf-8") as handle:
            lines = handle.readlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 4:
                mac = normalize_mac(parts[3])
                if mac:
                    table[parts[0]] = mac
    except OSError:
        pass
    if table:
        return table

    # macOS / BSD
    try:
        proc = subprocess.run(
            ["arp", "-an"], capture_output=True, text=True, timeout=5, check=False
        )
        for match in re.finditer(r"\(([^)]+)\)\s+at\s+([0-9a-fA-F:.-]{11,17})", proc.stdout):
            mac = normalize_mac(match.group(2))
            if mac:
                table[match.group(1)] = mac
    except (OSError, subprocess.SubprocessError):
        pass
    return table


_HOSTNAME_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="nidan-hostname")


@lru_cache(maxsize=4096)
def _reverse_lookup_cached(ip_address: str) -> str | None:
    try:
        name, _, _ = socket.gethostbyaddr(ip_address)
    except OSError:
        return None
    clean = str(name or "").strip().rstrip(".")
    if not clean or clean == ip_address:
        return None
    return clean[:255]


def resolve_hostname(ip_address: str | None, timeout: float = 0.6) -> str | None:
    """Best-effort reverse DNS resolution with a short timeout."""
    ip = str(ip_address or "").strip()
    if not ip:
        return None
    try:
        future = _HOSTNAME_POOL.submit(_reverse_lookup_cached, ip)
        return future.result(timeout=max(0.1, timeout))
    except Exception:
        return None


def lookup_mac(ip_address: str) -> str | None:
    return read_arp_table().get(ip_address)


def build_port_signatures(observations: list[dict[str, Any]]) -> list[str]:
    """Costruisce firme servizio stabili dalle osservazioni di porta (proto/porta/daemon)."""
    signatures: set[str] = set()
    for obs in observations:
        try:
            port = int(obs.get("port_number") or 0)
        except (TypeError, ValueError):
            continue
        protocol = str(obs.get("protocol") or "")
        if port <= 0 or protocol not in ("tcp", "udp"):
            continue
        fp = fingerprint_banner(sanitize_banner(obs.get("banner")), port, protocol)
        service_name = str(obs.get("service_name") or fp.service_name or "")
        daemon_name = str(obs.get("daemon_name") or fp.daemon_name or "")
        daemon_version = str(obs.get("daemon_version") or fp.daemon_version or "")
        signatures.add(
            "|".join([protocol, str(port), service_name, daemon_name, daemon_version])
        )
    return sorted(signatures)


def compute_host_fingerprint(
    mac_address: str | None,
    hostname: str | None,
    port_signatures: list[str],
) -> str | None:
    normalized = normalize_mac(mac_address)
    if normalized:
        return f"mac:{normalized}"[:80]

    material = "|".join([(hostname or "").strip().lower(), *port_signatures])
    if not material.strip("|"):
        return None
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:60]
    return f"svc:{digest}"[:80]


def _is_strong(fingerprint: str) -> bool:
    return fingerprint.startswith("mac:")


def resolve_host_for_observation(
    db: Session,
    *,
    ip_address: str,
    hostname: str | None,
    mac_address: str | None,
    port_signatures: list[str],
) -> tuple[Host, bool, bool]:
    """Trova/crea l'host, riconoscendolo su un nuovo IP tramite fingerprint.

    Restituisce ``(host, is_new_host, was_up)``.
    """
    normalized_mac = normalize_mac(mac_address)
    if not (hostname or "").strip():
        hostname = resolve_hostname(ip_address)
    fingerprint = compute_host_fingerprint(normalized_mac, hostname, port_signatures)

    host = db.scalar(select(Host).where(Host.ip_address == ip_address))

    # Host non presente su questo IP: prova a riconoscerlo tramite fingerprint (cambio IP).
    if host is None and fingerprint:
        candidates = db.scalars(
            select(Host)
            .where(Host.fingerprint == fingerprint, Host.ip_address != ip_address)
            .order_by(Host.last_seen_at.desc())
        ).all()
        for candidate in candidates:
            same_hostname = bool(
                hostname
                and candidate.hostname
                and candidate.hostname.strip().lower() == hostname.strip().lower()
            )
            if not _is_strong(fingerprint) and not same_hostname:
                continue

            old_ip = candidate.ip_address
            candidate.ip_address = ip_address
            if normalized_mac:
                candidate.mac_address = normalized_mac
            if hostname and not candidate.hostname:
                candidate.hostname = hostname
            candidate.fingerprint = fingerprint
            db.flush()
            logger.info(
                "Host riconosciuto su nuovo IP: %s -> %s (fingerprint=%s)",
                old_ip,
                ip_address,
                fingerprint,
            )
            return candidate, False, candidate.status == "up"

    if host is not None:
        if normalized_mac:
            host.mac_address = normalized_mac
        if hostname and not host.hostname:
            host.hostname = hostname
        if fingerprint:
            host.fingerprint = fingerprint
        return host, False, host.status == "up"

    host = Host(
        ip_address=ip_address,
        hostname=hostname,
        mac_address=normalized_mac,
        fingerprint=fingerprint,
        status="unknown",
    )
    db.add(host)
    db.flush()
    return host, True, False
