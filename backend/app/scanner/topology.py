# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Ingests optional SNMP observations from scan agents: diagnostics, host identity hints and
# anti-flap topology edge resolution (LLDP/CDP/FDB) with placeholders for unknown neighbours.

"""SNMP result ingest and topology edge reconciliation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.models import ActionLog, Host, TopologyEdge
from app.scanner.host_identity import normalize_mac

STALE_EDGE_THRESHOLD = 3


def _parse_observed_at(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        value = raw
    elif isinstance(raw, str) and raw.strip():
        text = raw.strip().replace("Z", "+00:00")
        try:
            value = datetime.fromisoformat(text)
        except ValueError:
            value = datetime.now(timezone.utc)
    else:
        value = datetime.now(timezone.utc)
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _clean_text(value: Any, max_len: int = 255) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:max_len]


def _lookup_host(db: Session, *, hostname: Any = None, mac: Any = None, ip: Any = None) -> Host | None:
    clean_ip = _clean_text(ip, 45)
    if clean_ip:
        host = db.scalar(select(Host).where(Host.ip_address == clean_ip))
        if host:
            return host
    normalized_mac = normalize_mac(_clean_text(mac, 64))
    if normalized_mac:
        host = db.scalar(select(Host).where(func.lower(Host.mac_address) == normalized_mac))
        if host:
            return host
    clean_hostname = _clean_text(hostname, 255)
    if clean_hostname:
        host = db.scalar(select(Host).where(func.lower(Host.hostname) == clean_hostname.lower()))
        if host:
            return host
    return None


def _link_placeholders(db: Session, host: Host) -> int:
    """Collega eventuali archi placeholder al nodo appena identificato."""
    linked = 0
    normalized_mac = normalize_mac(host.mac_address)
    hostname = (host.hostname or "").strip().lower()
    conditions = []
    if normalized_mac:
        conditions.append(func.lower(TopologyEdge.remote_chassis_id) == normalized_mac)
    if hostname:
        conditions.append(func.lower(TopologyEdge.remote_sys_name) == hostname)
    if not conditions:
        return 0
    rows = db.scalars(
        select(TopologyEdge).where(TopologyEdge.target_host_id.is_(None), or_(*conditions))
    ).all()
    for edge in rows:
        if edge.source_host_id == host.id:
            continue
        edge.target_host_id = host.id
        linked += 1
    return linked


def _reconcile_edges(
    db: Session,
    *,
    source_host: Host,
    protocol: str,
    seen: list[dict[str, Any]],
    agent_id: int | None,
    observed_at: datetime,
) -> tuple[int, int]:
    existing = db.scalars(
        select(TopologyEdge).where(
            TopologyEdge.source_host_id == source_host.id,
            TopologyEdge.protocol == protocol,
        )
    ).all()

    def key(edge: TopologyEdge | dict[str, Any]) -> tuple[str, str, str, str, str]:
        if isinstance(edge, dict):
            return (
                str(edge.get("local_if") or ""),
                str(edge.get("remote_sys_name") or "").lower(),
                str(edge.get("remote_chassis_id") or "").lower(),
                str(edge.get("remote_port") or ""),
                str(agent_id or ""),
            )
        return (
            str(edge.local_if or ""),
            str(edge.remote_sys_name or "").lower(),
            str(edge.remote_chassis_id or "").lower(),
            str(edge.remote_port or ""),
            str(edge.agent_id or ""),
        )

    by_key = {key(edge): edge for edge in existing}
    seen_keys: set[tuple[str, str, str, str, str]] = set()
    created = 0
    for item in seen:
        item_key = key(item)
        if item_key in seen_keys:
            continue
        seen_keys.add(item_key)
        edge = by_key.get(item_key)
        if edge is None:
            edge = TopologyEdge(
                source_host_id=source_host.id,
                target_host_id=item.get("target_host_id"),
                protocol=protocol,
                local_if=_clean_text(item.get("local_if"), 120),
                remote_sys_name=_clean_text(item.get("remote_sys_name"), 255),
                remote_chassis_id=_clean_text(item.get("remote_chassis_id"), 120),
                remote_port=_clean_text(item.get("remote_port"), 120),
                agent_id=agent_id,
                stale_count=0,
                first_seen_at=observed_at,
                last_seen_at=observed_at,
            )
            db.add(edge)
            created += 1
        else:
            edge.last_seen_at = max(edge.last_seen_at or observed_at, observed_at) if edge.last_seen_at else observed_at
            edge.stale_count = 0
            if item.get("target_host_id") and not edge.target_host_id:
                edge.target_host_id = item.get("target_host_id")
            if agent_id is not None:
                edge.agent_id = agent_id

    stale_removed = 0
    for edge in existing:
        if key(edge) in seen_keys:
            continue
        edge.stale_count = int(edge.stale_count or 0) + 1
        if edge.stale_count >= STALE_EDGE_THRESHOLD:
            db.delete(edge)
            stale_removed += 1
    return created, stale_removed


def ingest_snmp_result(
    db: Session,
    *,
    host: Host,
    snmp: dict[str, Any] | None,
    agent_id: int | None,
) -> dict[str, Any]:
    if not isinstance(snmp, dict):
        return {"status": "skipped", "edges_created": 0, "edges_stale_removed": 0, "placeholders_linked": 0}

    status_value = str(snmp.get("status") or "").strip().lower()
    error = _clean_text(snmp.get("error"), 300)
    observed_at = _parse_observed_at(snmp.get("observed_at"))
    if status_value != "ok":
        db.add(
            ActionLog(
                user_id=None,
                username=None,
                action="host.snmp_diagnostic",
                entity_type="host",
                entity_id=str(host.id),
                description=f"SNMP diagnostico su {host.ip_address}: {status_value or 'unknown'}",
                metadata_json={
                    "host_id": host.id,
                    "status": status_value or "unknown",
                    "error": error,
                    "profile_name": _clean_text(snmp.get("profile_name"), 150),
                    "observed_at": observed_at.isoformat(),
                },
            )
        )
        return {
            "status": status_value or "unknown",
            "edges_created": 0,
            "edges_stale_removed": 0,
            "placeholders_linked": 0,
        }

    identity = snmp.get("identity") if isinstance(snmp.get("identity"), dict) else {}
    sys_name = _clean_text(identity.get("sys_name"), 255)
    sys_descr = _clean_text(identity.get("sys_descr"), 255)
    if sys_name and not (host.hostname or "").strip():
        host.hostname = sys_name
    if sys_descr and not (host.os_guess or "").strip():
        host.os_guess = sys_descr

    arp_map: dict[str, str] = {}
    arp_entries = snmp.get("arp") if isinstance(snmp.get("arp"), list) else []
    for entry in arp_entries:
        if not isinstance(entry, dict):
            continue
        mac = normalize_mac(_clean_text(entry.get("mac"), 32))
        ip = _clean_text(entry.get("ip"), 45)
        if mac and ip:
            arp_map[mac] = ip

    def resolve_target(item: dict[str, Any]) -> int | None:
        remote_mac = normalize_mac(_clean_text(item.get("remote_chassis_id"), 64))
        remote_ip = arp_map.get(remote_mac) if remote_mac else None
        target = _lookup_host(
            db,
            hostname=item.get("remote_sys_name"),
            mac=remote_mac,
            ip=remote_ip,
        )
        if target and target.id == host.id:
            return None
        return target.id if target else None

    neighbors = snmp.get("neighbors") if isinstance(snmp.get("neighbors"), list) else []
    lldp_seen: list[dict[str, Any]] = []
    cdp_seen: list[dict[str, Any]] = []
    for item in neighbors:
        if not isinstance(item, dict):
            continue
        protocol = str(item.get("protocol") or "").strip().lower()
        if protocol not in ("lldp", "cdp"):
            continue
        normalized = {
            "local_if": _clean_text(item.get("local_if"), 120),
            "remote_sys_name": _clean_text(item.get("remote_sys_name"), 255),
            "remote_chassis_id": _clean_text(item.get("remote_chassis_id"), 120),
            "remote_port": _clean_text(item.get("remote_port"), 120),
        }
        normalized["target_host_id"] = resolve_target(normalized)
        if protocol == "lldp":
            lldp_seen.append(normalized)
        else:
            cdp_seen.append(normalized)

    created_total = 0
    stale_removed_total = 0
    for protocol, seen in (("lldp", lldp_seen), ("cdp", cdp_seen)):
        if seen or protocol in ("lldp", "cdp"):
            created, stale_removed = _reconcile_edges(
                db,
                source_host=host,
                protocol=protocol,
                seen=seen,
                agent_id=agent_id,
                observed_at=observed_at,
            )
            created_total += created
            stale_removed_total += stale_removed

    fdb_seen: list[dict[str, Any]] = []
    fdb_entries = snmp.get("fdb") if isinstance(snmp.get("fdb"), list) else []
    for item in fdb_entries:
        if not isinstance(item, dict):
            continue
        mac = normalize_mac(_clean_text(item.get("mac"), 32))
        if not mac:
            continue
        port_value = _clean_text(item.get("port"), 120)
        target = _lookup_host(db, mac=mac, ip=arp_map.get(mac))
        if target and target.id == host.id:
            target = None
        fdb_seen.append(
            {
                "local_if": port_value,
                "remote_sys_name": None,
                "remote_chassis_id": mac,
                "remote_port": port_value,
                "target_host_id": target.id if target else None,
            }
        )
    created, stale_removed = _reconcile_edges(
        db,
        source_host=host,
        protocol="fdb",
        seen=fdb_seen,
        agent_id=agent_id,
        observed_at=observed_at,
    )
    created_total += created
    stale_removed_total += stale_removed

    linked = _link_placeholders(db, host)
    return {
        "status": "ok",
        "edges_created": created_total,
        "edges_stale_removed": stale_removed_total,
        "placeholders_linked": linked,
    }
