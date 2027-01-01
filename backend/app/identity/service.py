# Nidan.ng
# Author: Michele "o-zone@zerozerozone.it" Pinassi
# License: GPL3
#
# DHCP-aware host identity: fingerprints with strong/medium/weak signals, IP history,
# reconciliation with candidate review (never silent ambiguous merges), swaps and merge/reject.

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, insert, literal, or_, select, update
from sqlalchemy.orm import Session, selectinload

from app.core.acl import is_user_admin
from app.models.models import (
    ActionLog,
    ChangeHostLink,
    Host,
    HostAiAssessment,
    HostAssignment,
    HostFingerprint,
    HostIdentityCandidate,
    HostIpHistory,
    HostMacHistory,
    HostMonitor,
    HostNucleiScan,
    HostNote,
    HostScanObservation,
    HostTechnology,
    HostTlsCertificate,
    HostVulnerability,
    MonitorCheck,
    MonitorCheckRollup,
    NetworkChangeEvent,
    NotificationHistory,
    Port,
    PortHistory,
    TopologyEdge,
    host_tags_table,
)
from app.scanner.host_identity import (
    build_port_signatures,
    compute_host_fingerprint,
    normalize_mac,
)

logger = logging.getLogger("nidan.identity")

STRONG_SIGNALS = ("mac", "ssh_sha256", "tls_sha256", "snmp_id")
MEDIUM_SIGNALS = ("fqdn_norm",)
WEAK_SIGNALS = ("port_sig_hash", "mac_randomized")

SIGNAL_WEIGHTS: dict[str, int] = {
    "mac": 100,
    "ssh_sha256": 100,
    "tls_sha256": 95,
    "snmp_id": 90,
    "fqdn_norm": 45,
    "port_sig_hash": 20,
    "mac_randomized": 5,
}
SIGNAL_STRENGTH: dict[str, str] = {
    "mac": "strong",
    "ssh_sha256": "strong",
    "tls_sha256": "strong",
    "snmp_id": "strong",
    "fqdn_norm": "medium",
    "port_sig_hash": "weak",
    "mac_randomized": "weak",
}
CANDIDATE_MATCH_LIMIT = 5
LEGACY_SCAN_LIMIT = 200
FALLBACK_PREFIX_RE = re.compile(r"^(ssh|snmp|tls|mac):(.+)$", re.I)


class IdentityError(Exception):
    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _naive_utc(value: datetime | None = None) -> datetime:
    value = value or _utc_now()
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _clean_token(value: Any, max_len: int = 255) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:max_len]


def normalize_fqdn(value: str | None) -> str | None:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return None
    try:
        ipaddress.ip_address(text)
        return None
    except ValueError:
        pass
    if text.endswith(".local"):
        text = text[:-6].rstrip(".")
    if not text:
        return None
    return text[:255]


def is_mac_randomized(mac: str | None) -> bool:
    normalized = normalize_mac(mac)
    if not normalized:
        return False
    try:
        first_octet = int(normalized[:2], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


def normalize_hash(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    if not text:
        return None
    for prefix in ("sha256:", "sha-256:"):
        if text.startswith(prefix):
            text = text[len(prefix):].strip()
            break
    if not text:
        return None
    return text[:64]


def normalize_snmp_id(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    if not text:
        return None
    return text[:255]


def extract_snmp_id(identity: dict[str, Any] | None) -> str | None:
    if not isinstance(identity, dict):
        return None
    for key in ("snmp_id", "engine_id", "chassis_id", "ent_physical_serial", "serial_number"):
        value = identity.get(key)
        if value is not None and str(value).strip():
            return normalize_snmp_id(value)
    sys_object_id = identity.get("sys_object_id") or identity.get("sysObjectID")
    sys_name = identity.get("sys_name") or identity.get("sysName")
    if sys_object_id and sys_name:
        return normalize_snmp_id(f"{sys_object_id}|{sys_name}")
    return None


def hash_port_signatures(port_signatures: list[str] | None) -> str | None:
    if not port_signatures:
        return None
    clean = sorted({str(item) for item in port_signatures if str(item or "").strip()})
    if not clean:
        return None
    return hashlib.sha256("\n".join(clean).encode("utf-8")).hexdigest()


def compute_fp_hash(values: dict[str, Any]) -> str | None:
    payload = {
        "mac": values.get("mac") or "",
        "rand": bool(values.get("is_mac_randomized")),
        "fqdn": values.get("fqdn_norm") or "",
        "tls": values.get("tls_sha256") or "",
        "ssh": values.get("ssh_sha256") or "",
        "snmp": values.get("snmp_id") or "",
        "ports": values.get("port_sig_hash") or "",
    }
    if not any(payload[key] for key in ("mac", "fqdn", "tls", "ssh", "snmp", "ports")):
        return None
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash_values(raw_value: Any, extra: Any = None) -> list[str]:
    values: list[str] = []
    candidates: list[Any] = []
    if isinstance(raw_value, (list, tuple, set)):
        candidates.extend(raw_value)
    elif raw_value is not None:
        candidates.append(raw_value)
    if isinstance(extra, (list, tuple, set)):
        candidates.extend(extra)
    elif extra is not None:
        candidates.append(extra)
    for item in candidates:
        normalized = normalize_hash(item)
        if normalized and normalized not in values:
            values.append(normalized)
    return values


def build_signals(
    *,
    mac_address: str | None = None,
    hostname: str | None = None,
    fqdn: str | None = None,
    tls_sha256: Any = None,
    tls_sha256s: Any = None,
    ssh_sha256: Any = None,
    snmp_id: Any = None,
    port_signatures: list[str] | None = None,
    port_sig_hash: str | None = None,
) -> dict[str, Any]:
    normalized_mac = normalize_mac(mac_address)
    randomized_mac = is_mac_randomized(normalized_mac) if normalized_mac else False
    tls_values = _hash_values(tls_sha256, tls_sha256s)
    tls_value = tls_values[0] if tls_values else None
    ssh_value = normalize_hash(ssh_sha256)
    snmp_value = normalize_snmp_id(snmp_id)
    fqdn_value = normalize_fqdn(fqdn) or normalize_fqdn(hostname)
    if port_signatures is not None:
        port_hash = hash_port_signatures(port_signatures)
    else:
        port_hash = normalize_hash(port_sig_hash) if port_sig_hash else None
    signals: dict[str, Any] = {
        "mac": normalized_mac,
        "is_mac_randomized": randomized_mac,
        "strong_mac": normalized_mac if normalized_mac and not randomized_mac else None,
        "fqdn_norm": fqdn_value,
        "tls_sha256": tls_value,
        "tls_sha256s": tls_values,
        "ssh_sha256": ssh_value,
        "snmp_id": snmp_value,
        "port_sig_hash": port_hash,
    }
    signals["fp_hash"] = compute_fp_hash(signals)
    return signals


def _signals_from_fingerprint_row(row: HostFingerprint | None) -> dict[str, Any]:
    if row is None:
        return build_signals()
    return build_signals(
        mac_address=row.mac,
        fqdn=row.fqdn_norm,
        tls_sha256=row.tls_sha256,
        ssh_sha256=row.ssh_sha256,
        snmp_id=row.snmp_id,
        port_sig_hash=row.port_sig_hash,
    )


def get_host_tls_serials(db: Session, host_id: int) -> list[str]:
    rows = db.scalars(
        select(HostTlsCertificate.serial_sha256).where(
            HostTlsCertificate.host_id == host_id,
            HostTlsCertificate.serial_sha256.is_not(None),
        )
    ).all()
    values: list[str] = []
    for raw in rows:
        normalized = normalize_hash(raw)
        if normalized and normalized not in values:
            values.append(normalized)
    return sorted(values)


def host_signals_from_db(
    db: Session,
    host: Host,
    *,
    tls_serials: list[str] | None = None,
    ports: list[Port] | None = None,
) -> dict[str, Any]:
    legacy = str(host.fingerprint or "").strip()
    ssh_value = None
    snmp_value = None
    tls_value = None
    mac_value = host.mac_address
    match = FALLBACK_PREFIX_RE.match(legacy)
    if match:
        prefix = match.group(1).lower()
        raw = match.group(2)
        if prefix == "ssh":
            ssh_value = raw
        elif prefix == "snmp":
            snmp_value = raw
        elif prefix == "tls":
            tls_value = raw
        elif prefix == "mac" and not mac_value:
            mac_value = raw
    if tls_serials is None:
        tls_serials = get_host_tls_serials(db, host.id)
    if ports is None:
        ports = db.scalars(select(Port).where(Port.host_id == host.id)).all()
    observations = [
        {
            "port_number": p.port_number,
            "protocol": p.protocol,
            "state": p.state,
            "banner": p.banner_raw,
            "service_name": p.service_name,
            "daemon_name": p.daemon_name,
            "daemon_version": p.daemon_version,
        }
        for p in ports
    ]
    signatures = build_port_signatures(observations)
    return build_signals(
        mac_address=mac_value,
        hostname=host.hostname,
        tls_sha256=tls_value,
        tls_sha256s=tls_serials,
        ssh_sha256=ssh_value,
        snmp_id=snmp_value,
        port_signatures=signatures,
    )


def get_fingerprint_row(db: Session, host_id: int) -> HostFingerprint | None:
    return db.scalar(select(HostFingerprint).where(HostFingerprint.host_id == host_id))


def upsert_host_fingerprint(
    db: Session,
    host: Host,
    signals: dict[str, Any],
    *,
    dry_run: bool = False,
    now: datetime | None = None,
) -> HostFingerprint | None:
    now_naive = _naive_utc(now)
    row = get_fingerprint_row(db, host.id)
    if dry_run:
        return row
    if row is None:
        row = HostFingerprint(host_id=host.id)
        db.add(row)
    incoming_mac = signals.get("mac")
    incoming_random = bool(signals.get("is_mac_randomized"))
    if incoming_mac:
        if not incoming_random:
            row.mac = incoming_mac
            row.is_mac_randomized = False
        elif row.mac is None or bool(row.is_mac_randomized):
            row.mac = incoming_mac
            row.is_mac_randomized = True
    if signals.get("fqdn_norm"):
        row.fqdn_norm = signals.get("fqdn_norm")
    if signals.get("tls_sha256"):
        row.tls_sha256 = signals.get("tls_sha256")
    if signals.get("ssh_sha256"):
        row.ssh_sha256 = signals.get("ssh_sha256")
    if signals.get("snmp_id"):
        row.snmp_id = signals.get("snmp_id")
    if "port_sig_hash" in signals:
        row.port_sig_hash = signals.get("port_sig_hash")
    row.fp_hash = compute_fp_hash(
        {
            "mac": row.mac,
            "is_mac_randomized": bool(row.is_mac_randomized),
            "fqdn_norm": row.fqdn_norm,
            "tls_sha256": row.tls_sha256,
            "ssh_sha256": row.ssh_sha256,
            "snmp_id": row.snmp_id,
            "port_sig_hash": row.port_sig_hash,
        }
    )
    row.updated_at = now_naive
    db.flush()
    sync_host_mac_history(
        db,
        host,
        signals.get("mac") or row.mac or host.mac_address,
        now=now_naive,
        dry_run=dry_run,
    )
    return row


def refresh_host_fingerprint(
    db: Session,
    host: Host,
    *,
    tls_sha256: str | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
) -> HostFingerprint | None:
    signals = host_signals_from_db(db, host)
    if tls_sha256:
        signals = build_signals(
            mac_address=signals.get("mac"),
            fqdn=signals.get("fqdn_norm"),
            tls_sha256=tls_sha256,
            tls_sha256s=signals.get("tls_sha256s"),
            ssh_sha256=signals.get("ssh_sha256"),
            snmp_id=signals.get("snmp_id"),
            port_sig_hash=signals.get("port_sig_hash"),
        )
    return upsert_host_fingerprint(db, host, signals, dry_run=dry_run, now=now)


def normalize_mac_hex(value: Any) -> str | None:
    normalized = normalize_mac(str(value)) if value is not None else None
    if not normalized:
        return None
    return normalized.replace(":", "")


def format_mac_hex(value: str | None) -> str | None:
    normalized = normalize_mac_hex(value)
    if not normalized or len(normalized) != 12:
        return None
    return ":".join(normalized[i : i + 2] for i in range(0, 12, 2))


def _mac_randomized_norm(mac_norm: str | None) -> bool:
    if not mac_norm or len(mac_norm) != 12:
        return False
    try:
        return bool(int(mac_norm[:2], 16) & 0x02)
    except ValueError:
        return False


def record_mac_history(
    db: Session,
    host: Host,
    mac: Any,
    *,
    is_current: bool = True,
    now: datetime | None = None,
    first_seen: datetime | None = None,
    last_seen: datetime | None = None,
    dry_run: bool = False,
) -> HostMacHistory | None:
    mac_norm = normalize_mac_hex(mac)
    if not mac_norm or dry_run:
        return None
    now_naive = _naive_utc(now)
    row = db.scalar(
        select(HostMacHistory).where(
            HostMacHistory.host_id == host.id,
            HostMacHistory.mac_norm == mac_norm,
        )
    )
    mac_display = format_mac_hex(mac_norm)
    randomized = _mac_randomized_norm(mac_norm)
    if row is None:
        row = HostMacHistory(
            host_id=host.id,
            mac=mac_display,
            mac_norm=mac_norm,
            is_randomized=randomized,
            is_current=bool(is_current),
            first_seen=_naive_utc(first_seen) if first_seen else now_naive,
            last_seen=_naive_utc(last_seen) if last_seen else now_naive,
        )
        db.add(row)
    else:
        row.mac = mac_display or row.mac
        row.is_randomized = randomized
        if is_current:
            row.is_current = True
        row.last_seen = max(_naive_utc(row.last_seen), _naive_utc(last_seen or now_naive))
    db.flush()
    return row


def sync_host_mac_history(
    db: Session,
    host: Host,
    mac: Any = None,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
    previous_mac: Any = None,
) -> HostMacHistory | None:
    if dry_run:
        return None
    now_naive = _naive_utc(now)
    new_norm = normalize_mac_hex(mac if mac is not None else host.mac_address)
    prev_norm = normalize_mac_hex(previous_mac)
    if prev_norm and prev_norm != new_norm:
        record_mac_history(
            db,
            host,
            prev_norm,
            is_current=False,
            now=now_naive,
            first_seen=host.first_seen_at,
            last_seen=host.last_seen_at,
        )
    if not new_norm:
        db.flush()
        return None
    rows = db.scalars(select(HostMacHistory).where(HostMacHistory.host_id == host.id)).all()
    for row in rows:
        if row.mac_norm != new_norm and bool(row.is_current):
            row.is_current = False
    current_row = next((row for row in rows if row.mac_norm == new_norm), None)
    if current_row is None:
        current_row = HostMacHistory(
            host_id=host.id,
            mac=format_mac_hex(new_norm),
            mac_norm=new_norm,
            is_randomized=_mac_randomized_norm(new_norm),
            is_current=True,
            first_seen=now_naive,
            last_seen=now_naive,
        )
        db.add(current_row)
    else:
        current_row.mac = format_mac_hex(new_norm) or current_row.mac
        current_row.is_randomized = _mac_randomized_norm(new_norm)
        current_row.is_current = True
        current_row.last_seen = now_naive
    host.mac_norm = new_norm
    db.flush()
    return current_row


def ensure_current_ip_history(
    db: Session,
    host: Host,
    *,
    ip: str | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
    touch: bool = True,
) -> HostIpHistory | None:
    target_ip = str(ip or host.ip_address or "").strip()
    if not target_ip or dry_run:
        return None
    now_naive = _naive_utc(now)
    rows = db.scalars(select(HostIpHistory).where(HostIpHistory.host_id == host.id)).all()
    for row in rows:
        if row.ip != target_ip and bool(row.is_current):
            row.is_current = False
    current = next((row for row in rows if row.ip == target_ip), None)
    if current is None:
        current = HostIpHistory(
            host_id=host.id,
            ip=target_ip,
            first_seen=now_naive,
            last_seen=now_naive,
            is_current=True,
        )
        db.add(current)
    else:
        current.is_current = True
        if touch:
            current.last_seen = now_naive
    db.flush()
    return current


def move_host_to_ip(
    db: Session,
    host: Host,
    new_ip: str,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
) -> tuple[str, str]:
    old_ip = str(host.ip_address or "").strip()
    new_ip = str(new_ip or "").strip()
    if dry_run or old_ip == new_ip:
        return old_ip, new_ip
    now_naive = _naive_utc(now)
    old_first = _naive_utc(host.first_seen_at) if host.first_seen_at else now_naive
    old_last = _naive_utc(host.last_seen_at) if host.last_seen_at else now_naive
    rows = db.scalars(select(HostIpHistory).where(HostIpHistory.host_id == host.id)).all()
    by_ip = {row.ip: row for row in rows}
    for row in rows:
        row.is_current = False
    old_row = by_ip.get(old_ip)
    if old_row is None:
        old_row = HostIpHistory(
            host_id=host.id,
            ip=old_ip,
            first_seen=old_first,
            last_seen=old_last,
            is_current=False,
        )
        db.add(old_row)
    else:
        old_row.is_current = False
        if old_row.last_seen is None or old_last >= _naive_utc(old_row.last_seen):
            old_row.last_seen = old_last
    new_row = by_ip.get(new_ip)
    if new_row is None:
        new_row = HostIpHistory(
            host_id=host.id,
            ip=new_ip,
            first_seen=now_naive,
            last_seen=now_naive,
            is_current=True,
        )
        db.add(new_row)
    else:
        new_row.is_current = True
        new_row.last_seen = max(_naive_utc(new_row.last_seen), now_naive)
    host.ip_address = new_ip
    db.flush()
    return old_ip, new_ip


def record_identity_swap(
    db: Session,
    *,
    host: Host,
    kind: str,
    old_value: str | None,
    new_value: str | None,
    ip_address: str | None = None,
    source: str = "ingest",
    dry_run: bool = False,
    now: datetime | None = None,
) -> ActionLog | None:
    kind = str(kind or "").lower()
    if kind not in ("mac", "cert") or dry_run:
        return None
    now_naive = _naive_utc(now)
    ip = str(ip_address or host.ip_address or "")
    old_clean = str(old_value or "")[:200]
    new_clean = str(new_value or "")[:200]
    log = ActionLog(
        user_id=None,
        username=source or "identity-worker",
        action="host.identity_swap",
        entity_type="host",
        entity_id=str(host.id),
        description=(
            f"Rilevato swap {kind} su {ip}: {old_clean or '—'} -> {new_clean or '—'}"
        )[:500],
        metadata_json={
            "host_id": int(host.id),
            "ip_address": ip,
            "kind": kind,
            "old_value": old_clean,
            "new_value": new_clean,
            "source": source,
            "detected_at": now_naive.isoformat(),
        },
    )
    db.add(log)
    return log


def record_ip_move(
    db: Session,
    *,
    host: Host,
    old_ip: str,
    new_ip: str,
    reasons: dict[str, Any] | None = None,
    source: str = "ingest",
    dry_run: bool = False,
    now: datetime | None = None,
) -> ActionLog | None:
    if dry_run:
        return None
    now_naive = _naive_utc(now)
    log = ActionLog(
        user_id=None,
        username=source or "identity-worker",
        action="host.ip_move",
        entity_type="host",
        entity_id=str(host.id),
        description=f"Nodo #{host.id} spostato da {old_ip} a {new_ip} (match identità forte)",
        metadata_json={
            "host_id": int(host.id),
            "old_ip": old_ip,
            "new_ip": new_ip,
            "score": int((reasons or {}).get("score") or 0),
            "reasons": reasons or {},
            "source": source,
            "moved_at": now_naive.isoformat(),
        },
    )
    db.add(log)
    return log


def _host_mac_is_strong(host: Host) -> str | None:
    normalized = normalize_mac(host.mac_address)
    if normalized and not is_mac_randomized(normalized):
        return normalized
    legacy = str(host.fingerprint or "").strip().lower()
    if legacy.startswith("mac:"):
        candidate = normalize_mac(legacy[4:])
        if candidate and not is_mac_randomized(candidate):
            return candidate
    return None


def _query_signal_hosts(db: Session, signal: str, value: str) -> list[tuple[Host, Any]]:
    found: dict[int, Any] = {}
    if signal == "mac":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(
                HostFingerprint.mac == value,
                HostFingerprint.is_mac_randomized.is_(False),
            )
            .limit(40)
        ).all()
        legacy_hosts = db.scalars(
            select(Host)
            .where(or_(func.lower(Host.mac_address) == value, func.lower(Host.fingerprint) == f"mac:{value}"))
            .limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
        for host in legacy_hosts:
            if is_mac_randomized(host.mac_address) and not str(host.fingerprint or "").lower().startswith("mac:"):
                continue
            found[host.id] = host
    elif signal == "ssh_sha256":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(HostFingerprint.ssh_sha256 == value)
            .limit(40)
        ).all()
        legacy_hosts = db.scalars(
            select(Host).where(func.lower(Host.fingerprint) == f"ssh:{value}").limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
        for host in legacy_hosts:
            found[host.id] = host
    elif signal == "tls_sha256":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(HostFingerprint.tls_sha256 == value)
            .limit(40)
        ).all()
        cert_hosts = db.scalars(
            select(Host)
            .join(HostTlsCertificate, HostTlsCertificate.host_id == Host.id)
            .where(func.lower(HostTlsCertificate.serial_sha256) == value)
            .limit(40)
        ).all()
        legacy_hosts = db.scalars(
            select(Host).where(func.lower(Host.fingerprint) == f"tls:{value}").limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
        for host in cert_hosts:
            found[host.id] = host
        for host in legacy_hosts:
            found[host.id] = host
    elif signal == "snmp_id":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(func.lower(func.coalesce(HostFingerprint.snmp_id, "")) == value)
            .limit(40)
        ).all()
        legacy_hosts = db.scalars(
            select(Host).where(func.lower(Host.fingerprint) == f"snmp:{value}").limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
        for host in legacy_hosts:
            found[host.id] = host
    elif signal == "fqdn_norm":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(HostFingerprint.fqdn_norm == value)
            .limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
        variants = {value, value + ".local", value + "."}
        legacy_hosts = db.scalars(
            select(Host)
            .where(func.lower(Host.hostname).in_(list(variants)))
            .limit(40)
        ).all()
        for host in legacy_hosts:
            if normalize_fqdn(host.hostname) == value:
                found[host.id] = host
    elif signal == "port_sig_hash":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(HostFingerprint.port_sig_hash == value)
            .limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
    elif signal == "mac_randomized":
        fp_ids = db.scalars(
            select(HostFingerprint.host_id)
            .join(Host, Host.id == HostFingerprint.host_id)
            .where(
                HostFingerprint.mac == value,
                HostFingerprint.is_mac_randomized.is_(True),
            )
            .limit(40)
        ).all()
        for host_id in fp_ids:
            host = db.get(Host, host_id)
            if host:
                found[host.id] = host
    return [(host, host.id) for host in found.values()]


def _legacy_hosts_without_fingerprint(
    db: Session,
    *,
    exclude_host_id: int | None = None,
    limit: int = LEGACY_SCAN_LIMIT,
) -> list[Host]:
    stmt = (
        select(Host)
        .outerjoin(HostFingerprint, HostFingerprint.host_id == Host.id)
        .where(HostFingerprint.id.is_(None))
        .options(selectinload(Host.ports))
        .order_by(Host.id.asc())
        .limit(limit)
    )
    if exclude_host_id is not None:
        stmt = stmt.where(Host.id != exclude_host_id)
    return list(db.scalars(stmt).all())


def find_identity_matches(
    db: Session,
    signals: dict[str, Any],
    *,
    exclude_host_id: int | None = None,
    ip_address: str | None = None,
    include_weak: bool = True,
) -> list[dict[str, Any]]:
    matches: dict[int, dict[str, Any]] = {}

    def add(host: Host, signal: str, matched_value: Any) -> None:
        if exclude_host_id is not None and int(host.id) == int(exclude_host_id):
            return
        if ip_address and str(host.ip_address or "") == str(ip_address):
            return
        entry = matches.get(int(host.id))
        if entry is None:
            entry = {
                "host": host,
                "host_id": int(host.id),
                "signals": [],
                "signal_keys": set(),
                "score": 0,
                "strong_types": set(),
                "strength": "weak",
            }
            matches[int(host.id)] = entry
        signal_key = (signal, str(matched_value or ""))
        if signal_key in entry["signal_keys"]:
            return
        entry["signal_keys"].add(signal_key)
        weight = int(SIGNAL_WEIGHTS.get(signal, 0))
        strength = SIGNAL_STRENGTH.get(signal, "weak")
        entry["signals"].append(
            {
                "signal": signal,
                "strength": strength,
                "weight": weight,
                "matched": str(matched_value or "")[:120],
            }
        )
        entry["score"] = min(100, int(entry["score"]) + weight)
        if signal in STRONG_SIGNALS:
            entry["strong_types"].add(signal)
        if strength == "strong":
            entry["strength"] = "strong"
        elif strength == "medium" and entry["strength"] != "strong":
            entry["strength"] = "medium"

    strong_mac = signals.get("strong_mac")
    if strong_mac:
        for host, _ in _query_signal_hosts(db, "mac", str(strong_mac)):
            add(host, "mac", strong_mac)
    if signals.get("ssh_sha256"):
        for host, _ in _query_signal_hosts(db, "ssh_sha256", str(signals["ssh_sha256"])):
            add(host, "ssh_sha256", signals["ssh_sha256"])
    if signals.get("tls_sha256"):
        for host, _ in _query_signal_hosts(db, "tls_sha256", str(signals["tls_sha256"])):
            add(host, "tls_sha256", signals["tls_sha256"])
    if signals.get("snmp_id"):
        for host, _ in _query_signal_hosts(db, "snmp_id", str(signals["snmp_id"])):
            add(host, "snmp_id", signals["snmp_id"])
    if signals.get("fqdn_norm"):
        for host, _ in _query_signal_hosts(db, "fqdn_norm", str(signals["fqdn_norm"])):
            add(host, "fqdn_norm", signals["fqdn_norm"])
    if include_weak:
        if signals.get("mac") and signals.get("is_mac_randomized"):
            for host, _ in _query_signal_hosts(db, "mac_randomized", str(signals["mac"])):
                add(host, "mac_randomized", signals["mac"])
        if signals.get("port_sig_hash"):
            for host, _ in _query_signal_hosts(db, "port_sig_hash", str(signals["port_sig_hash"])):
                add(host, "port_sig_hash", signals["port_sig_hash"])

    if include_weak:
        for legacy_host in _legacy_hosts_without_fingerprint(db, exclude_host_id=exclude_host_id):
            if ip_address and str(legacy_host.ip_address or "") == str(ip_address):
                continue
            legacy_signals = host_signals_from_db(db, legacy_host, ports=list(legacy_host.ports))
            if signals.get("strong_mac") and legacy_signals.get("strong_mac") == signals.get("strong_mac"):
                add(legacy_host, "mac", signals["strong_mac"])
            if signals.get("fqdn_norm") and legacy_signals.get("fqdn_norm") == signals.get("fqdn_norm"):
                add(legacy_host, "fqdn_norm", signals["fqdn_norm"])
            if signals.get("port_sig_hash") and legacy_signals.get("port_sig_hash") == signals.get("port_sig_hash"):
                add(legacy_host, "port_sig_hash", signals["port_sig_hash"])
            if signals.get("ssh_sha256") and legacy_signals.get("ssh_sha256") == signals.get("ssh_sha256"):
                add(legacy_host, "ssh_sha256", signals["ssh_sha256"])
            if signals.get("tls_sha256") and legacy_signals.get("tls_sha256") == signals.get("tls_sha256"):
                add(legacy_host, "tls_sha256", signals["tls_sha256"])
            if signals.get("snmp_id") and legacy_signals.get("snmp_id") == signals.get("snmp_id"):
                add(legacy_host, "snmp_id", signals["snmp_id"])

    results = list(matches.values())
    for item in results:
        item["reasons"] = {
            "score": int(item["score"]),
            "strength": item["strength"],
            "signals": item["signals"],
            "conflicts": [],
        }
    results.sort(
        key=lambda item: (
            -int(item["score"]),
            -len(item["strong_types"]),
            str(item["host"].ip_address or ""),
            int(item["host_id"]),
        )
    )
    return results


def _public_observed_signals(signals: dict[str, Any]) -> dict[str, Any]:
    return {
        "mac": signals.get("mac"),
        "is_mac_randomized": bool(signals.get("is_mac_randomized")),
        "fqdn_norm": signals.get("fqdn_norm"),
        "tls_sha256": signals.get("tls_sha256"),
        "ssh_sha256": signals.get("ssh_sha256"),
        "snmp_id": signals.get("snmp_id"),
        "port_sig_hash": signals.get("port_sig_hash"),
    }


def _candidate_reasons(
    *,
    kind: str,
    source: str,
    ip_address: str,
    signals: dict[str, Any],
    match: dict[str, Any],
    conflicts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    reasons = dict(match.get("reasons") or {})
    reasons.update(
        {
            "kind": kind,
            "source": source,
            "ip_address": ip_address,
            "observed": _public_observed_signals(signals),
            "conflicts": conflicts or [],
        }
    )
    return reasons


def upsert_identity_candidate(
    db: Session,
    *,
    source_host_id: int | None,
    target_host_id: int | None,
    score: int,
    reasons: dict[str, Any] | None,
    dry_run: bool = False,
    now: datetime | None = None,
) -> HostIdentityCandidate | None:
    if source_host_id is None or target_host_id is None:
        return None
    if int(source_host_id) <= 0 or int(target_host_id) <= 0 or int(source_host_id) == int(target_host_id):
        return None
    if dry_run:
        return None
    existing = db.scalar(
        select(HostIdentityCandidate).where(
            HostIdentityCandidate.source_host_id == int(source_host_id),
            HostIdentityCandidate.target_host_id == int(target_host_id),
            HostIdentityCandidate.status == "pending",
        )
    )
    if existing is not None:
        existing.score = max(0, min(100, int(score)))
        existing.reasons_json = reasons
        db.flush()
        return existing
    candidate = HostIdentityCandidate(
        source_host_id=int(source_host_id),
        target_host_id=int(target_host_id),
        score=max(0, min(100, int(score))),
        reasons_json=reasons,
        status="pending",
        created_at=_naive_utc(now),
    )
    db.add(candidate)
    db.flush()
    return candidate


def _move_host_identity(
    db: Session,
    host: Host,
    *,
    signals: dict[str, Any],
    new_ip: str,
    source: str,
    score: int,
    reasons: dict[str, Any],
    dry_run: bool,
    now: datetime | None,
) -> tuple[Host, int]:
    old_ip = str(host.ip_address or "")
    if not dry_run:
        previous_mac = host.mac_address
        new_mac = None
        if signals.get("strong_mac") and (not host.mac_address or is_mac_randomized(host.mac_address)):
            new_mac = signals["strong_mac"]
        elif signals.get("mac") and not host.mac_address:
            new_mac = signals["mac"]
        if normalize_mac_hex(previous_mac) and normalize_mac_hex(new_mac) and normalize_mac_hex(previous_mac) != normalize_mac_hex(new_mac):
            record_mac_history(
                db,
                host,
                previous_mac,
                is_current=False,
                now=now,
                first_seen=host.first_seen_at,
                last_seen=host.last_seen_at,
            )
        move_host_to_ip(db, host, new_ip, now=now, dry_run=False)
        if new_mac:
            host.mac_address = new_mac
        if signals.get("fqdn_norm") and not (host.hostname or "").strip():
            host.hostname = signals.get("fqdn_norm")
        legacy_fp = compute_host_fingerprint(
            signals.get("strong_mac"),
            signals.get("fqdn_norm"),
            [],
        )
        if legacy_fp and not str(host.fingerprint or "").startswith(("ssh:", "snmp:", "tls:")):
            host.fingerprint = legacy_fp
        upsert_host_fingerprint(db, host, signals, dry_run=False, now=now)
        move_log = record_ip_move(
            db,
            host=host,
            old_ip=old_ip,
            new_ip=new_ip,
            reasons=reasons,
            source=source,
            dry_run=False,
            now=now,
        )
        db.flush()
        return host, (1 if move_log is not None else 0)
    return host, 0


def reconcile_observation(
    db: Session,
    *,
    ip_address: str,
    hostname: str | None = None,
    mac_address: str | None = None,
    port_signatures: list[str] | None = None,
    fqdn: str | None = None,
    tls_sha256: Any = None,
    ssh_sha256: Any = None,
    snmp_id: Any = None,
    source: str = "ingest",
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Reconcile an observation with stable host_id rules.

    Strong unique match: update host IP and log move. Medium/weak/ambiguous/conflict:
    create a candidate for Admin review, never silently merge.
    """
    ip = str(ip_address or "").strip()
    if not ip:
        raise IdentityError("Indirizzo IP osservazione non valido")
    now_naive = _naive_utc(now)
    signals = build_signals(
        mac_address=mac_address,
        hostname=hostname,
        fqdn=fqdn,
        tls_sha256=tls_sha256,
        ssh_sha256=ssh_sha256,
        snmp_id=snmp_id,
        port_signatures=port_signatures,
    )
    host_at_ip = db.scalar(select(Host).where(Host.ip_address == ip))
    candidates_planned = 0
    candidates_created = 0
    swaps: list[dict[str, Any]] = []
    move_logged = 0

    if host_at_ip is not None:
        fp_row = get_fingerprint_row(db, host_at_ip.id)
        existing_signals = host_signals_from_db(db, host_at_ip)
        if fp_row is not None:
            existing_signals = build_signals(
                mac_address=fp_row.mac or existing_signals.get("mac"),
                fqdn=fp_row.fqdn_norm or existing_signals.get("fqdn_norm"),
                tls_sha256=fp_row.tls_sha256 or existing_signals.get("tls_sha256"),
                tls_sha256s=existing_signals.get("tls_sha256s"),
                ssh_sha256=fp_row.ssh_sha256 or existing_signals.get("ssh_sha256"),
                snmp_id=fp_row.snmp_id or existing_signals.get("snmp_id"),
                port_sig_hash=fp_row.port_sig_hash,
            )
        existing_strong_mac = _host_mac_is_strong(host_at_ip) or existing_signals.get("strong_mac")
        observed_strong_mac = signals.get("strong_mac")
        conflict_swap = False
        if observed_strong_mac and existing_strong_mac and observed_strong_mac != existing_strong_mac:
            other_hosts = [
                host
                for host, _ in _query_signal_hosts(db, "mac", str(observed_strong_mac))
                if int(host.id) != int(host_at_ip.id)
            ]
            swap_info = {
                "kind": "mac",
                "old_value": existing_strong_mac,
                "new_value": observed_strong_mac,
                "ip_address": ip,
            }
            swaps.append(swap_info)
            record_identity_swap(
                db,
                host=host_at_ip,
                kind="mac",
                old_value=existing_strong_mac,
                new_value=observed_strong_mac,
                ip_address=ip,
                source=source,
                dry_run=dry_run,
                now=now_naive,
            )
            if other_hosts:
                conflict_swap = True
                for other in other_hosts:
                    reasons = {
                        "kind": "same_ip_mac_swap_conflict",
                        "source": source,
                        "ip_address": ip,
                        "score": 100,
                        "observed": _public_observed_signals(signals),
                        "signals": [
                            {
                                "signal": "mac",
                                "strength": "strong",
                                "weight": 100,
                                "matched": observed_strong_mac,
                            }
                        ],
                        "conflicts": [
                            {
                                "type": "same_ip_mac_swap",
                                "existing_host_id": int(host_at_ip.id),
                                "existing_mac": existing_strong_mac,
                                "observed_mac": observed_strong_mac,
                            }
                        ],
                    }
                    candidates_planned += 1
                    cand = upsert_identity_candidate(
                        db,
                        source_host_id=int(other.id),
                        target_host_id=int(host_at_ip.id),
                        score=100,
                        reasons=reasons,
                        dry_run=dry_run,
                        now=now_naive,
                    )
                    if cand is not None:
                        candidates_created += 1
        existing_tls_values = set(existing_signals.get("tls_sha256s") or [])
        if existing_signals.get("tls_sha256"):
            existing_tls_values.add(existing_signals["tls_sha256"])
        if signals.get("tls_sha256") and existing_tls_values and signals["tls_sha256"] not in existing_tls_values:
            swap_info = {
                "kind": "cert",
                "old_value": sorted(existing_tls_values)[0],
                "new_value": signals["tls_sha256"],
                "ip_address": ip,
            }
            swaps.append(swap_info)
            record_identity_swap(
                db,
                host=host_at_ip,
                kind="cert",
                old_value=swap_info["old_value"],
                new_value=signals["tls_sha256"],
                ip_address=ip,
                source=source,
                dry_run=dry_run,
                now=now_naive,
            )
        if not conflict_swap:
            if not dry_run:
                previous_ip_mac = host_at_ip.mac_address
                new_ip_mac = None
                if signals.get("strong_mac"):
                    new_ip_mac = signals["strong_mac"]
                elif signals.get("mac") and (not host_at_ip.mac_address or is_mac_randomized(host_at_ip.mac_address)):
                    new_ip_mac = signals["mac"]
                if (
                    normalize_mac_hex(previous_ip_mac)
                    and normalize_mac_hex(new_ip_mac)
                    and normalize_mac_hex(previous_ip_mac) != normalize_mac_hex(new_ip_mac)
                ):
                    record_mac_history(
                        db,
                        host_at_ip,
                        previous_ip_mac,
                        is_current=False,
                        now=now_naive,
                        first_seen=host_at_ip.first_seen_at,
                        last_seen=host_at_ip.last_seen_at,
                    )
                if new_ip_mac:
                    host_at_ip.mac_address = new_ip_mac
                if signals.get("fqdn_norm") and not (host_at_ip.hostname or "").strip():
                    host_at_ip.hostname = signals["fqdn_norm"]
                upsert_host_fingerprint(db, host_at_ip, signals, dry_run=False, now=now_naive)
                if existing_signals.get("snmp_id") != signals.get("snmp_id") or signals.get("snmp_id"):
                    upsert_host_fingerprint(
                        db,
                        host_at_ip,
                        build_signals(
                            mac_address=host_at_ip.mac_address,
                            fqdn=host_at_ip.hostname,
                            tls_sha256=signals.get("tls_sha256") or existing_signals.get("tls_sha256"),
                            tls_sha256s=list(existing_tls_values | set(signals.get("tls_sha256s") or [])),
                            ssh_sha256=signals.get("ssh_sha256") or existing_signals.get("ssh_sha256"),
                            snmp_id=signals.get("snmp_id") or existing_signals.get("snmp_id"),
                            port_sig_hash=signals.get("port_sig_hash") or existing_signals.get("port_sig_hash"),
                        ),
                        dry_run=False,
                        now=now_naive,
                    )
                ensure_current_ip_history(db, host_at_ip, ip=ip, now=now_naive, dry_run=False)
                db.flush()
        return {
            "host": host_at_ip,
            "is_new_host": False,
            "was_up": host_at_ip.status == "up",
            "action": "swap_conflict" if conflict_swap else ("swap" if swaps else "updated"),
            "candidates_planned": candidates_planned,
            "candidates_created": candidates_created,
            "swap_flags": swaps,
            "move_logged": 0,
        }

    matches = find_identity_matches(db, signals, ip_address=ip, include_weak=True)
    strong_matches = [match for match in matches if match["strong_types"]]
    strong_conflict = len(strong_matches) > 1
    if len(strong_matches) == 1 and not strong_conflict:
        strong_match = strong_matches[0]
        target_host: Host = strong_match["host"]
        old_target_ip = str(target_host.ip_address or "")
        score = int(strong_match["score"])
        reasons = _candidate_reasons(
            kind="strong_match",
            source=source,
            ip_address=ip,
            signals=signals,
            match=strong_match,
        )
        target_host, move_logged = _move_host_identity(
            db,
            target_host,
            signals=signals,
            new_ip=ip,
            source=source,
            score=score,
            reasons=reasons,
            dry_run=dry_run,
            now=now_naive,
        )
        return {
            "host": target_host,
            "is_new_host": False,
            "was_up": target_host.status == "up",
            "action": "moved",
            "candidates_planned": 0,
            "candidates_created": 0,
            "swap_flags": [],
            "move_logged": move_logged,
            "moved_from": old_target_ip,
            "moved_to": ip,
            "matched_host_id": int(strong_match["host_id"]),
        }

    # No unique strong match: create a separate host (never silently merge) and queue candidates.
    conflicts = []
    if strong_conflict:
        conflicts.append(
            {
                "type": "ambiguous_strong_match",
                "host_ids": [int(m["host_id"]) for m in strong_matches],
            }
        )
    host = None
    if not dry_run:
        host = Host(
            ip_address=ip,
            hostname=hostname or signals.get("fqdn_norm"),
            mac_address=signals.get("mac"),
            fingerprint=compute_host_fingerprint(
                signals.get("strong_mac"),
                signals.get("fqdn_norm") or hostname,
                [],
            ),
            status="unknown",
        )
        db.add(host)
        db.flush()
        upsert_host_fingerprint(db, host, signals, dry_run=False, now=now_naive)
        ensure_current_ip_history(db, host, ip=ip, now=now_naive, dry_run=False)
        db.flush()
    for match in matches[:CANDIDATE_MATCH_LIMIT]:
        reasons = _candidate_reasons(
            kind="ambiguous_strong" if strong_conflict else (
                "medium_match" if match["strength"] == "medium" else "weak_match"
            ),
            source=source,
            ip_address=ip,
            signals=signals,
            match=match,
            conflicts=conflicts,
        )
        candidates_planned += 1
        if not dry_run and host is not None:
            cand = upsert_identity_candidate(
                db,
                source_host_id=int(host.id),
                target_host_id=int(match["host_id"]),
                score=int(match["score"]),
                reasons=reasons,
                dry_run=False,
                now=now_naive,
            )
            if cand is not None:
                candidates_created += 1
    return {
        "host": host,
        "is_new_host": True,
        "was_up": False,
        "action": "candidate" if matches else "new",
        "candidates_planned": candidates_planned,
        "candidates_created": candidates_created,
        "swap_flags": [],
        "move_logged": move_logged,
    }


def _parse_reasons(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _candidate_reason_summary(candidate: HostIdentityCandidate) -> str:
    reasons = _parse_reasons(candidate.reasons_json)
    parts = []
    for item in reasons.get("signals") or []:
        if not isinstance(item, dict):
            continue
        signal = str(item.get("signal") or "")
        strength = str(item.get("strength") or "")
        matched = str(item.get("matched") or "")
        if signal:
            parts.append(f"{signal}={matched} ({strength})")
    if reasons.get("conflicts"):
        parts.append("conflict")
    return " · ".join(parts[:4]) or str(reasons.get("kind") or "identity")


def serialize_candidate(db: Session, candidate: HostIdentityCandidate) -> dict[str, Any]:
    def host_summary(host_id: int | None) -> dict[str, Any] | None:
        if host_id is None:
            return None
        host = db.get(Host, int(host_id))
        if host is None:
            return None
        return {
            "id": int(host.id),
            "ip_address": str(host.ip_address or ""),
            "hostname": host.hostname,
            "mac_address": host.mac_address,
            "status": str(host.status or ""),
        }

    return {
        "id": int(candidate.id),
        "source_host_id": candidate.source_host_id,
        "target_host_id": candidate.target_host_id,
        "score": int(candidate.score or 0),
        "reasons": _parse_reasons(candidate.reasons_json),
        "reason_summary": _candidate_reason_summary(candidate),
        "status": str(candidate.status or "pending"),
        "created_at": candidate.created_at,
        "resolved_at": candidate.resolved_at,
        "resolved_by": candidate.resolved_by,
        "source": host_summary(candidate.source_host_id),
        "target": host_summary(candidate.target_host_id),
    }


def list_candidates_for_host(
    db: Session,
    host_id: int,
    *,
    statuses: tuple[str, ...] = ("pending",),
    limit: int = 50,
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(HostIdentityCandidate)
        .where(
            or_(
                HostIdentityCandidate.source_host_id == host_id,
                HostIdentityCandidate.target_host_id == host_id,
            ),
            HostIdentityCandidate.status.in_(list(statuses)),
        )
        .order_by(HostIdentityCandidate.created_at.desc(), HostIdentityCandidate.id.desc())
        .limit(limit)
    ).all()
    return [serialize_candidate(db, row) for row in rows]


def serialize_identity_swaps(db: Session, host_id: int, *, limit: int = 20) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ActionLog)
        .where(
            ActionLog.action == "host.identity_swap",
            ActionLog.entity_type == "host",
            ActionLog.entity_id == str(host_id),
        )
        .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
        .limit(limit)
    ).all()
    items: list[dict[str, Any]] = []
    for row in rows:
        meta = _parse_reasons(row.metadata_json)
        items.append(
            {
                "id": int(row.id),
                "kind": str(meta.get("kind") or ""),
                "old_value": str(meta.get("old_value") or ""),
                "new_value": str(meta.get("new_value") or ""),
                "ip_address": str(meta.get("ip_address") or ""),
                "source": str(meta.get("source") or ""),
                "created_at": row.created_at,
                "description": row.description,
            }
        )
    return items


def get_host_identity_payload(db: Session, host: Host) -> dict[str, Any]:
    fp = get_fingerprint_row(db, host.id)
    history_rows = db.scalars(
        select(HostIpHistory)
        .where(HostIpHistory.host_id == host.id)
        .order_by(HostIpHistory.is_current.desc(), HostIpHistory.last_seen.desc(), HostIpHistory.id.desc())
    ).all()
    history: list[dict[str, Any]] = []
    for row in history_rows:
        history.append(
            {
                "id": int(row.id),
                "ip": str(row.ip or ""),
                "first_seen": row.first_seen,
                "last_seen": row.last_seen,
                "is_current": bool(row.is_current),
            }
        )
    if not history and host.ip_address:
        history.append(
            {
                "id": None,
                "ip": str(host.ip_address),
                "first_seen": host.first_seen_at,
                "last_seen": host.last_seen_at,
                "is_current": True,
            }
        )
    fingerprint_payload = {
        "host_id": int(host.id),
        "mac": fp.mac if fp else host.mac_address,
        "is_mac_randomized": bool(fp.is_mac_randomized) if fp else is_mac_randomized(host.mac_address),
        "fqdn_norm": (fp.fqdn_norm if fp else None) or normalize_fqdn(host.hostname),
        "tls_sha256": fp.tls_sha256 if fp else ((get_host_tls_serials(db, host.id) or [None])[0]),
        "ssh_sha256": fp.ssh_sha256 if fp else None,
        "snmp_id": fp.snmp_id if fp else None,
        "port_sig_hash": fp.port_sig_hash if fp else None,
        "fp_hash": fp.fp_hash if fp else None,
        "updated_at": fp.updated_at if fp else None,
    }
    return {
        "fingerprint": fingerprint_payload,
        "ip_history": history,
        "dhcp_moved": len(history) > 1 or any(not item["is_current"] for item in history),
        "candidates": list_candidates_for_host(db, host.id),
        "swaps": serialize_identity_swaps(db, host.id),
    }


def _merge_host_ip_history(db: Session, source: Host, target: Host, *, now: datetime, prefer_source_ip: bool = False) -> str:
    """Transfer source IP history into target and choose target current IP."""
    source_ip = str(source.ip_address or "").strip()
    target_ip = str(target.ip_address or "").strip()
    source_rows = db.scalars(select(HostIpHistory).where(HostIpHistory.host_id == source.id)).all()
    target_rows = db.scalars(select(HostIpHistory).where(HostIpHistory.host_id == target.id)).all()
    target_by_ip = {row.ip: row for row in target_rows}
    if not target_rows and target_ip and target_ip not in target_by_ip:
        row = HostIpHistory(
            host_id=target.id,
            ip=target_ip,
            first_seen=_naive_utc(target.first_seen_at) if target.first_seen_at else now,
            last_seen=_naive_utc(target.last_seen_at) if target.last_seen_at else now,
            is_current=True,
        )
        db.add(row)
        target_by_ip[target_ip] = row
    source_last = max(
        _naive_utc(source.last_scanned_at or source.last_seen_at or source.first_seen_at or now),
        _naive_utc(source.last_seen_at or source.first_seen_at or now),
    )
    target_last = max(
        _naive_utc(target.last_scanned_at or target.last_seen_at or target.first_seen_at or now),
        _naive_utc(target.last_seen_at or target.first_seen_at or now),
    )
    adopt_source_ip = bool(
        source_ip
        and source_ip != target_ip
        and (prefer_source_ip or source_last > target_last)
    )
    final_ip = source_ip if adopt_source_ip else target_ip
    for row in list(target_by_ip.values()):
        row.is_current = False
    for srow in source_rows:
        existing = target_by_ip.get(srow.ip)
        if existing is None:
            existing = HostIpHistory(
                host_id=target.id,
                ip=srow.ip,
                first_seen=srow.first_seen,
                last_seen=srow.last_seen,
                is_current=False,
            )
            db.add(existing)
            target_by_ip[srow.ip] = existing
        else:
            if _naive_utc(srow.first_seen) < _naive_utc(existing.first_seen):
                existing.first_seen = srow.first_seen
            if _naive_utc(srow.last_seen) > _naive_utc(existing.last_seen):
                existing.last_seen = srow.last_seen
    if source_ip and source_ip not in target_by_ip:
        row = HostIpHistory(
            host_id=target.id,
            ip=source_ip,
            first_seen=_naive_utc(source.first_seen_at) if source.first_seen_at else now,
            last_seen=source_last,
            is_current=False,
        )
        db.add(row)
        target_by_ip[source_ip] = row
    if final_ip and final_ip not in target_by_ip:
        row = HostIpHistory(
            host_id=target.id,
            ip=final_ip,
            first_seen=now,
            last_seen=now,
            is_current=False,
        )
        db.add(row)
        target_by_ip[final_ip] = row
    if final_ip:
        target_by_ip[final_ip].is_current = True
        target_by_ip[final_ip].last_seen = max(_naive_utc(target_by_ip[final_ip].last_seen), now)
    db.execute(delete(HostIpHistory).where(HostIpHistory.host_id == source.id))
    return final_ip


def _merge_fingerprints(db: Session, source: Host, target: Host) -> None:
    src_fp = get_fingerprint_row(db, source.id)
    tgt_fp = get_fingerprint_row(db, target.id)
    src_signals = host_signals_from_db(db, source)
    if src_fp is not None:
        src_signals = build_signals(
            mac_address=src_fp.mac,
            fqdn=src_fp.fqdn_norm,
            tls_sha256=src_fp.tls_sha256,
            tls_sha256s=get_host_tls_serials(db, source.id),
            ssh_sha256=src_fp.ssh_sha256,
            snmp_id=src_fp.snmp_id,
            port_sig_hash=src_fp.port_sig_hash,
        )
    if tgt_fp is None:
        if not src_signals.get("fqdn_norm"):
            src_signals = build_signals(
                mac_address=src_signals.get("mac"),
                fqdn=target.hostname or src_signals.get("fqdn_norm"),
                tls_sha256=src_signals.get("tls_sha256"),
                tls_sha256s=src_signals.get("tls_sha256s"),
                ssh_sha256=src_signals.get("ssh_sha256"),
                snmp_id=src_signals.get("snmp_id"),
                port_sig_hash=src_signals.get("port_sig_hash"),
            )
        upsert_host_fingerprint(db, target, src_signals)
    else:
        merged = build_signals(
            mac_address=tgt_fp.mac or src_signals.get("mac"),
            fqdn=tgt_fp.fqdn_norm or src_signals.get("fqdn_norm"),
            tls_sha256=tgt_fp.tls_sha256 or src_signals.get("tls_sha256"),
            tls_sha256s=[*(src_signals.get("tls_sha256s") or []), *(get_host_tls_serials(db, target.id) or [])],
            ssh_sha256=tgt_fp.ssh_sha256 or src_signals.get("ssh_sha256"),
            snmp_id=tgt_fp.snmp_id or src_signals.get("snmp_id"),
            port_sig_hash=tgt_fp.port_sig_hash or src_signals.get("port_sig_hash"),
        )
        if src_fp.mac and not src_fp.is_mac_randomized and (not tgt_fp.mac or tgt_fp.is_mac_randomized):
            merged = build_signals(
                mac_address=src_fp.mac,
                fqdn=merged.get("fqdn_norm"),
                tls_sha256=merged.get("tls_sha256"),
                tls_sha256s=merged.get("tls_sha256s"),
                ssh_sha256=merged.get("ssh_sha256"),
                snmp_id=merged.get("snmp_id"),
                port_sig_hash=merged.get("port_sig_hash"),
            )
        upsert_host_fingerprint(db, target, merged)
    if src_signals.get("strong_mac") and not _host_mac_is_strong(target):
        target.mac_address = src_signals["strong_mac"]
    if src_signals.get("fqdn_norm") and not (target.hostname or "").strip():
        target.hostname = src_signals["fqdn_norm"]
    if src_fp is not None:
        db.execute(delete(HostFingerprint).where(HostFingerprint.host_id == source.id))


def _merge_host_children(db: Session, source: Host, target: Host, now: datetime) -> None:
    source_id = int(source.id)
    target_id = int(target.id)
    # Ports and references to conflicting port ids.
    source_ports = db.scalars(select(Port).where(Port.host_id == source_id)).all()
    for port in source_ports:
        existing = db.scalar(
            select(Port).where(
                Port.host_id == target_id,
                Port.port_number == port.port_number,
                Port.protocol == port.protocol,
            )
        )
        if existing is not None:
            for table in (PortHistory, HostTechnology, HostVulnerability, NetworkChangeEvent):
                if hasattr(table, "port_id"):
                    db.execute(
                        update(table)
                        .where(table.port_id == port.id)
                        .values(port_id=existing.id)
                    )
            if port.first_seen_at and (existing.first_seen_at is None or port.first_seen_at < existing.first_seen_at):
                existing.first_seen_at = port.first_seen_at
            if port.last_seen_at and (existing.last_seen_at is None or port.last_seen_at > existing.last_seen_at):
                existing.last_seen_at = port.last_seen_at
            db.delete(port)
        else:
            port.host_id = target_id
    db.flush()

    # Host technologies: unique (host_id, technology_id, port_id, detected_version).
    target_tech_keys = {
        (int(row.technology_id), row.port_id, row.detected_version)
        for row in db.scalars(select(HostTechnology).where(HostTechnology.host_id == target_id)).all()
    }
    for row in db.scalars(select(HostTechnology).where(HostTechnology.host_id == source_id)).all():
        key = (int(row.technology_id), row.port_id, row.detected_version)
        if key in target_tech_keys:
            db.delete(row)
        else:
            row.host_id = target_id
            target_tech_keys.add(key)
    db.flush()

    # TLS certificates: unique (host_id, port, sni_host).
    target_tls_keys = {
        (int(row.port), str(row.sni_host or ""))
        for row in db.scalars(select(HostTlsCertificate).where(HostTlsCertificate.host_id == target_id)).all()
    }
    for row in db.scalars(select(HostTlsCertificate).where(HostTlsCertificate.host_id == source_id)).all():
        key = (int(row.port), str(row.sni_host or ""))
        if key in target_tls_keys:
            db.delete(row)
        else:
            row.host_id = target_id
            target_tls_keys.add(key)
    db.flush()

    # Scan observations: unique (scan_job_id, host_id).
    target_obs_jobs = {
        row.scan_job_id
        for row in db.scalars(select(HostScanObservation).where(HostScanObservation.host_id == target_id)).all()
        if row.scan_job_id is not None
    }
    for row in db.scalars(select(HostScanObservation).where(HostScanObservation.host_id == source_id)).all():
        if row.scan_job_id is not None and row.scan_job_id in target_obs_jobs:
            db.delete(row)
        else:
            row.host_id = target_id
            if row.scan_job_id is not None:
                target_obs_jobs.add(row.scan_job_id)
    db.flush()

    # Monitor rollups: unique (host_id, monitor_id, bucket_date).
    target_rollup_keys = {
        (int(row.monitor_id), row.bucket_date)
        for row in db.scalars(select(MonitorCheckRollup).where(MonitorCheckRollup.host_id == target_id)).all()
    }
    for row in db.scalars(select(MonitorCheckRollup).where(MonitorCheckRollup.host_id == source_id)).all():
        key = (int(row.monitor_id), row.bucket_date)
        if key in target_rollup_keys:
            db.delete(row)
        else:
            row.host_id = target_id
            target_rollup_keys.add(key)
    db.flush()

    # MAC history: unique (host_id, mac_norm).
    target_mac_rows = {
        row.mac_norm: row
        for row in db.scalars(select(HostMacHistory).where(HostMacHistory.host_id == target_id)).all()
    }
    for row in db.scalars(select(HostMacHistory).where(HostMacHistory.host_id == source_id)).all():
        existing_mac = target_mac_rows.get(row.mac_norm)
        if existing_mac is None:
            row.host_id = target_id
            target_mac_rows[row.mac_norm] = row
        else:
            if row.first_seen and (existing_mac.first_seen is None or row.first_seen < existing_mac.first_seen):
                existing_mac.first_seen = row.first_seen
            if row.last_seen and (existing_mac.last_seen is None or row.last_seen > existing_mac.last_seen):
                existing_mac.last_seen = row.last_seen
            existing_mac.is_randomized = bool(existing_mac.is_randomized or row.is_randomized)
            if bool(row.is_current):
                existing_mac.is_current = True
            db.delete(row)
    db.flush()

    # Change host links: unique (change_id, host_id).
    target_change_ids = {
        int(value)
        for value in db.scalars(select(ChangeHostLink.change_id).where(ChangeHostLink.host_id == target_id)).all()
    }
    for row in db.scalars(select(ChangeHostLink).where(ChangeHostLink.host_id == source_id)).all():
        if int(row.change_id) in target_change_ids:
            db.delete(row)
        else:
            row.host_id = target_id
            target_change_ids.add(int(row.change_id))
    db.flush()

    # Tags from association table.
    target_tag_ids = {
        int(value)
        for value in db.scalars(select(host_tags_table.c.tag_id).where(host_tags_table.c.host_id == target_id)).all()
    }
    for link in db.execute(
        select(host_tags_table.c.tag_id, host_tags_table.c.assigned_by, host_tags_table.c.assigned_at).where(
            host_tags_table.c.host_id == source_id
        )
    ).all():
        if int(link.tag_id) not in target_tag_ids:
            db.execute(
                insert(host_tags_table).values(
                    host_id=target_id,
                    tag_id=int(link.tag_id),
                    assigned_by=link.assigned_by,
                    assigned_at=link.assigned_at or now,
                )
            )
            target_tag_ids.add(int(link.tag_id))
    db.execute(delete(host_tags_table).where(host_tags_table.c.host_id == source_id))

    # Simple host_id reassignments (no uniqueness conflicts).
    for table in (
        HostNote,
        HostAssignment,
        HostNucleiScan,
        HostAiAssessment,
        HostVulnerability,
        PortHistory,
        HostMonitor,
        MonitorCheck,
        NetworkChangeEvent,
        NotificationHistory,
    ):
        if hasattr(table, "host_id"):
            db.execute(update(table).where(table.host_id == source_id).values(host_id=target_id))
    db.execute(
        update(TopologyEdge)
        .where(TopologyEdge.source_host_id == source_id)
        .values(source_host_id=target_id)
    )
    db.execute(
        update(TopologyEdge)
        .where(TopologyEdge.target_host_id == source_id)
        .values(target_host_id=target_id)
    )
    db.flush()


def merge_identity_candidate(
    db: Session,
    candidate_id: int,
    *,
    user: Any | None = None,
    request_ip: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_naive = _naive_utc(now)
    candidate = db.get(HostIdentityCandidate, int(candidate_id))
    if candidate is None:
        raise IdentityError("Candidato identità non trovato", status_code=404)
    if str(candidate.status or "pending") != "pending":
        raise IdentityError("Candidato identità già risolto", status_code=400)
    if candidate.source_host_id is None or candidate.target_host_id is None:
        raise IdentityError("Candidato identità incompleto", status_code=400)
    source = db.get(Host, int(candidate.source_host_id))
    target = db.get(Host, int(candidate.target_host_id))
    if source is None or target is None:
        raise IdentityError("Nodo sorgente o destinazione non trovato", status_code=404)
    if int(source.id) == int(target.id):
        raise IdentityError("Nodo sorgente e destinazione coincidono", status_code=400)
    source_id = int(source.id)
    target_id = int(target.id)
    source_ip = str(source.ip_address or "")
    target_ip = str(target.ip_address or "")
    cand_reasons = _parse_reasons(candidate.reasons_json)
    cand_kind = str(cand_reasons.get("kind") or "")
    prefer_source_ip = cand_kind != "same_ip_mac_swap_conflict"
    final_ip = _merge_host_ip_history(
        db,
        source,
        target,
        now=now_naive,
        prefer_source_ip=prefer_source_ip,
    )
    _merge_fingerprints(db, source, target)
    _merge_host_children(db, source, target, now=now_naive)

    # Merge basic host timestamps/status and metadata without losing keys.
    if source.first_seen_at and (target.first_seen_at is None or source.first_seen_at < target.first_seen_at):
        target.first_seen_at = source.first_seen_at
    if source.last_seen_at and (target.last_seen_at is None or source.last_seen_at > target.last_seen_at):
        target.last_seen_at = source.last_seen_at
    if source.last_scanned_at and (target.last_scanned_at is None or source.last_scanned_at > target.last_scanned_at):
        target.last_scanned_at = source.last_scanned_at
    if source.status == "up" and target.status != "up":
        target.status = "up"
    if not (target.os_guess or "").strip() and (source.os_guess or "").strip():
        target.os_guess = source.os_guess
    if not (target.device_role or "").strip() and (source.device_role or "").strip():
        target.device_role = source.device_role
    if target.site_id is None and source.site_id is not None:
        target.site_id = source.site_id
    if target.network_id is None and source.network_id is not None:
        target.network_id = source.network_id

    # Other pending candidates involving source are rejected; chosen one is merged.
    other_candidates = db.scalars(
        select(HostIdentityCandidate).where(
            HostIdentityCandidate.status == "pending",
            HostIdentityCandidate.id != candidate.id,
            or_(
                HostIdentityCandidate.source_host_id == source_id,
                HostIdentityCandidate.target_host_id == source_id,
            ),
        )
    ).all()
    for other in other_candidates:
        other.status = "rejected"
        other.resolved_at = now_naive
        other.resolved_by = int(user.id) if user is not None and getattr(user, "id", None) else None
    candidate.status = "merged"
    candidate.resolved_at = now_naive
    candidate.resolved_by = int(user.id) if user is not None and getattr(user, "id", None) else None
    db.add(
        ActionLog(
            user_id=int(user.id) if user is not None and getattr(user, "id", None) else None,
            username=getattr(user, "username", None) if user is not None else None,
            action="host.identity_candidate_merge",
            entity_type="host",
            entity_id=str(target_id),
            description=f"Candidato identità #{candidate.id} unito: nodo #{source_id} -> #{target_id}",
            metadata_json={
                "candidate_id": int(candidate.id),
                "source_host_id": source_id,
                "target_host_id": target_id,
                "source_ip": source_ip,
                "target_ip": target_ip,
                "final_ip": final_ip,
                "score": int(candidate.score or 0),
            },
            ip_address=request_ip,
        )
    )
    db.flush()
    db.execute(delete(Host).where(Host.id == source_id))
    db.flush()
    if final_ip and str(target.ip_address or "") != final_ip:
        target.ip_address = final_ip
        db.flush()
    db.commit()
    db.expire_all()
    refreshed = db.get(HostIdentityCandidate, int(candidate_id))
    return {
        "candidate": serialize_candidate(db, refreshed) if refreshed is not None else None,
        "target_host_id": target_id,
        "source_host_id": source_id,
        "merged": True,
    }


def reject_identity_candidate(
    db: Session,
    candidate_id: int,
    *,
    user: Any | None = None,
    request_ip: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_naive = _naive_utc(now)
    candidate = db.get(HostIdentityCandidate, int(candidate_id))
    if candidate is None:
        raise IdentityError("Candidato identità non trovato", status_code=404)
    if str(candidate.status or "pending") != "pending":
        raise IdentityError("Candidato identità già risolto", status_code=400)
    candidate.status = "rejected"
    candidate.resolved_at = now_naive
    candidate.resolved_by = int(user.id) if user is not None and getattr(user, "id", None) else None
    db.add(
        ActionLog(
            user_id=int(user.id) if user is not None and getattr(user, "id", None) else None,
            username=getattr(user, "username", None) if user is not None else None,
            action="host.identity_candidate_reject",
            entity_type="host",
            entity_id=str(candidate.target_host_id or candidate.source_host_id or ""),
            description=f"Candidato identità #{candidate.id} rifiutato",
            metadata_json={
                "candidate_id": int(candidate.id),
                "source_host_id": candidate.source_host_id,
                "target_host_id": candidate.target_host_id,
                "score": int(candidate.score or 0),
            },
            ip_address=request_ip,
        )
    )
    db.commit()
    db.refresh(candidate)
    return {
        "candidate": serialize_candidate(db, candidate),
        "target_host_id": candidate.target_host_id,
        "source_host_id": candidate.source_host_id,
        "rejected": True,
    }


def list_pending_candidates(db: Session, *, limit: int = 100) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(HostIdentityCandidate)
        .where(HostIdentityCandidate.status == "pending")
        .order_by(HostIdentityCandidate.score.desc(), HostIdentityCandidate.created_at.desc())
        .limit(limit)
    ).all()
    return [serialize_candidate(db, row) for row in rows]


def run_reconcile_worker(
    db: Session,
    *,
    dry_run: bool = False,
    batch_size: int = 500,
    max_batches: int | None = None,
    host_id: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Backfill fingerprints/IP history and detect duplicate identity candidates."""
    now_naive = _naive_utc(now)
    batch_size = max(1, min(5000, int(batch_size or 500)))
    counts = {
        "hosts_scanned": 0,
        "fingerprints_processed": 0,
        "fingerprints_upserted": 0,
        "history_processed": 0,
        "history_upserted": 0,
        "swaps_flagged": 0,
        "duplicates_found": 0,
        "candidates_detected": 0,
        "candidates_created": 0,
    }
    batches = 0
    last_id = 0
    while True:
        if max_batches is not None and batches >= max_batches:
            break
        stmt = (
            select(Host)
            .options(selectinload(Host.ports))
            .where(Host.id > last_id)
            .order_by(Host.id.asc())
            .limit(batch_size)
        )
        if host_id is not None:
            stmt = (
                select(Host)
                .options(selectinload(Host.ports))
                .where(Host.id == int(host_id))
                .limit(1)
            )
        hosts = list(db.scalars(stmt).all())
        if not hosts:
            break
        host_ids = [int(host.id) for host in hosts]
        tls_map: dict[int, list[str]] = {hid: [] for hid in host_ids}
        for row in db.execute(
            select(HostTlsCertificate.host_id, HostTlsCertificate.serial_sha256).where(
                HostTlsCertificate.host_id.in_(host_ids)
            )
        ).all():
            normalized = normalize_hash(row.serial_sha256)
            if normalized and normalized not in tls_map[int(row.host_id)]:
                tls_map[int(row.host_id)].append(normalized)
        for host in hosts:
            counts["hosts_scanned"] += 1
            last_id = int(host.id)
            signals = host_signals_from_db(
                db,
                host,
                tls_serials=sorted(tls_map.get(int(host.id), [])),
                ports=list(host.ports),
            )
            fp = get_fingerprint_row(db, host.id)
            if fp is not None:
                existing_tls = normalize_hash(fp.tls_sha256)
                current_tls = signals.get("tls_sha256")
                if existing_tls and current_tls and existing_tls != current_tls:
                    counts["swaps_flagged"] += 1
                    record_identity_swap(
                        db,
                        host=host,
                        kind="cert",
                        old_value=existing_tls,
                        new_value=current_tls,
                        ip_address=host.ip_address,
                        source="identity_worker",
                        dry_run=dry_run,
                        now=now_naive,
                    )
            counts["fingerprints_processed"] += 1
            if not dry_run:
                upsert_host_fingerprint(db, host, signals, dry_run=False, now=now_naive)
                counts["fingerprints_upserted"] += 1
            counts["history_processed"] += 1
            if not dry_run:
                ensure_current_ip_history(db, host, now=now_naive, dry_run=False)
                counts["history_upserted"] += 1

            matches = find_identity_matches(
                db,
                signals,
                exclude_host_id=int(host.id),
                ip_address=str(host.ip_address or ""),
                include_weak=False,
            )
            if not matches:
                continue
            counts["duplicates_found"] += len(matches)
            for match in matches[:CANDIDATE_MATCH_LIMIT]:
                # Create one direction for existing duplicates (newer id -> older id).
                if int(host.id) <= int(match["host_id"]):
                    continue
                reasons = _candidate_reasons(
                    kind="duplicate_strong" if match["strong_types"] else "duplicate_medium",
                    source="identity_worker",
                    ip_address=str(host.ip_address or ""),
                    signals=signals,
                    match=match,
                )
                counts["candidates_detected"] += 1
                if not dry_run:
                    cand = upsert_identity_candidate(
                        db,
                        source_host_id=int(host.id),
                        target_host_id=int(match["host_id"]),
                        score=int(match["score"]),
                        reasons=reasons,
                        dry_run=False,
                        now=now_naive,
                    )
                    if cand is not None:
                        counts["candidates_created"] += 1
        batches += 1
        if not dry_run:
            db.commit()
        if host_id is not None or len(hosts) < batch_size:
            break
    if not dry_run:
        db.commit()
    return {
        "dry_run": bool(dry_run),
        "batches": batches,
        "counts": counts,
        "checked_at": now_naive.isoformat(),
    }
