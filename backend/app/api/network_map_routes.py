# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Hierarchical Network Map API: scoped, paginated graph projections for sites, networks/VLANs,
# infrastructure topology and on-demand endpoint clusters, with ACL enforcement.

"""Network Map graph API."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import Integer, and_, case, cast, exists, func, inspect, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased

from app.core.acl import require_acl
from app.core.ack_policy import MASS_ANOMALY_EVENT_TYPES, resolve_ack_policy_for_site
from app.core.database import get_db
from app.scanner.banner_sanitizer import banner_payload, sanitize_label
from app.scanner.fingerprint_diagnostics import analyze_host_ports
from app.core.maintenance import (
    active_windows,
    actionable_suppression_condition,
    maintenance_context,
    maintenance_host_map,
)
from app.models.models import (
    ActionLog,
    Host,
    NetworkChangeEvent,
    Port,
    ScanNetwork,
    Site,
    TopologyEdge,
)

network_map_router = APIRouter(prefix="/api/v1/network-map", tags=["network-map"])

INFRA_ROLES = frozenset({"router", "switch", "firewall", "ap"})
ENDPOINT_ROLES = ("server", "workstation", "iot", "other")
CRITICALITY_ORDER = ("critical", "important", "relevant", "normal", "negligible")
RISK_ORDER = ("critical", "danger", "warning", "normal")
MAX_LIMIT = 500


def _normalize_role(value: str | None) -> str:
    return str(value or "").strip().lower()


def _cluster_role(value: str | None) -> str:
    role = _normalize_role(value)
    if role in ("server", "workstation", "iot"):
        return role
    return "other"


def _worst_criticality(values: list[str]) -> str:
    present = {str(v or "").strip().lower() for v in values}
    for level in CRITICALITY_ORDER:
        if level in present:
            return level
    return "normal"


def _worst_risk(values: list[str]) -> str:
    present = {str(v or "").strip().lower() for v in values}
    for level in RISK_ORDER:
        if level in present:
            return level
    return "normal"


def _health(up: int, down: int, unknown: int, actionable: int = 0, critical: int = 0) -> str:
    if down > 0:
        return "down"
    if actionable > 0 or critical > 0 or unknown > 0:
        return "degraded"
    if up > 0:
        return "up"
    return "unknown"


def _utc_ts(value: datetime | None) -> float:
    if value is None:
        return 0.0
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def _as_utc_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _extensions_available(db: Session) -> bool:
    try:
        inspector = inspect(db.get_bind())
        tables = set(inspector.get_table_names())
        host_cols = {col["name"] for col in inspector.get_columns("hosts")}
        return (
            "sites" in tables
            and "topology_edges" in tables
            and {"site_id", "network_id", "device_role"} <= host_cols
        )
    except Exception:
        return False


def _fallback_graph(
    db: Session,
    *,
    scope_type: str,
    scope_id: int | None,
    limit: int,
    reason: str,
) -> dict[str, Any]:
    """Fallback esplicito su scan_networks + hosts se le estensioni non sono migrate."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    truncated = False
    try:
        networks = db.execute(
            text("SELECT id, name, cidr FROM scan_networks ORDER BY name ASC LIMIT :limit"),
            {"limit": min(limit, 100)},
        ).mappings().all()
        hosts = db.execute(
            text("SELECT id, ip_address, hostname, status, criticality FROM hosts LIMIT :limit"),
            {"limit": min(limit * 5, 2000)},
        ).mappings().all()
    except SQLAlchemyError:
        networks = []
        hosts = []

    parsed_networks: list[tuple[int, str, str, ipaddress._BaseNetwork | None]] = []
    for net in networks:
        try:
            parsed: ipaddress._BaseNetwork | None = ipaddress.ip_network(str(net["cidr"]), strict=False)
        except ValueError:
            parsed = None
        parsed_networks.append((int(net["id"]), str(net["name"]), str(net["cidr"]), parsed))

    active_maintenance = active_windows(db)
    stats: dict[int, dict[str, Any]] = {
        net_id: {"up": 0, "down": 0, "unknown": 0, "critical": 0, "actionable": 0}
        for net_id, _, _, _ in parsed_networks
    }
    for host in hosts:
        try:
            ip = ipaddress.ip_address(str(host["ip_address"]))
        except ValueError:
            continue
        matched = None
        for net_id, _, _, network in parsed_networks:
            if network is not None and ip.version == network.version and ip in network:
                matched = net_id
                break
        if matched is None:
            continue
        bucket = stats[matched]
        status = str(host["status"] or "unknown").lower()
        bucket[status if status in ("up", "down", "unknown") else "unknown"] += 1
        if str(host["criticality"] or "normal").lower() == "critical":
            bucket["critical"] += 1

    for net_id, name, cidr, _ in parsed_networks:
        bucket = stats[net_id]
        nodes.append(
            {
                "id": f"network:{net_id}",
                "kind": "network",
                "network_id": net_id,
                "label": name,
                "cidr": cidr,
                "host_count": bucket["up"] + bucket["down"] + bucket["unknown"],
                "up_count": bucket["up"],
                "down_count": bucket["down"],
                "unknown_count": bucket["unknown"],
                "actionable_unacked": 0,
                "criticality": "critical" if bucket["critical"] else "normal",
                "risk_level": "normal",
                "status": _health(bucket["up"], bucket["down"], bucket["unknown"], critical=bucket["critical"]),
                "snmp_status": "unknown",
                "event_spike": False,
                **_scope_maintenance_flags(active_maintenance, "network", net_id),
            }
        )
    return {
        "scope_type": scope_type,
        "scope_id": scope_id,
        "depth": 1,
        "limit": limit,
        "truncated": truncated,
        "fallback": True,
        "warnings": [reason],
        "breadcrumb": [{"kind": "root", "label": "Network Map", "scope_type": "sites", "scope_id": None}],
        "nodes": nodes,
        "edges": edges,
        "meta": {"ack_policy": {}},
    }


def _latest_diagnostics(db: Session, host_ids: list[int]) -> dict[int, dict[str, Any]]:
    if not host_ids:
        return {}
    rows = db.execute(
        select(ActionLog.entity_id, ActionLog.created_at, ActionLog.metadata_json)
        .where(
            ActionLog.entity_type == "host",
            ActionLog.action == "host.snmp_diagnostic",
            ActionLog.entity_id.in_([str(host_id) for host_id in host_ids]),
        )
        .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
    ).all()
    latest: dict[int, dict[str, Any]] = {}
    for entity_id, created_at, metadata in rows:
        try:
            host_id = int(entity_id)
        except (TypeError, ValueError):
            continue
        if host_id in latest:
            continue
        meta = metadata if isinstance(metadata, dict) else {}
        latest[host_id] = {
            "created_at": created_at,
            "status": str(meta.get("status") or "error"),
            "error": str(meta.get("error") or "")[:200] or None,
        }
    return latest


def _snmp_status_for_hosts(db: Session, host_ids: list[int]) -> dict[int, dict[str, Any]]:
    if not host_ids:
        return {}
    source_rows = db.execute(
        select(TopologyEdge.source_host_id, func.max(TopologyEdge.last_seen_at))
        .where(TopologyEdge.source_host_id.in_(host_ids), TopologyEdge.stale_count == 0)
        .group_by(TopologyEdge.source_host_id)
    ).all()
    latest_edges = {int(host_id): last_seen for host_id, last_seen in source_rows}
    diagnostics = _latest_diagnostics(db, host_ids)
    out: dict[int, dict[str, Any]] = {}
    for host_id in host_ids:
        diag = diagnostics.get(host_id)
        edge_at = latest_edges.get(host_id)
        if diag and (edge_at is None or _utc_ts(diag["created_at"]) >= _utc_ts(edge_at)):
            out[host_id] = {"snmp_status": "error", "snmp_error": diag.get("error")}
        elif edge_at is not None:
            out[host_id] = {"snmp_status": "ok", "snmp_error": None}
        else:
            out[host_id] = {"snmp_status": "unknown", "snmp_error": None}
    return out


def _actionable_by_host(db: Session, host_ids: list[int]) -> dict[int, int]:
    if not host_ids:
        return {}
    suppression = actionable_suppression_condition(db, NetworkChangeEvent)
    if suppression is True:
        return {}
    stmt = (
        select(NetworkChangeEvent.host_id, func.count(NetworkChangeEvent.id))
        .where(
            NetworkChangeEvent.host_id.in_(host_ids),
            NetworkChangeEvent.acknowledged.is_(False),
            NetworkChangeEvent.requires_ack.is_(True),
        )
    )
    if suppression is not None:
        stmt = stmt.where(func.coalesce(suppression, False).is_(False))
    rows = db.execute(stmt.group_by(NetworkChangeEvent.host_id)).all()
    return {int(host_id): int(count_value) for host_id, count_value in rows if host_id is not None}


def _spike_by_host(db: Session, host_ids: list[int], threshold: int) -> set[int]:
    if not host_ids or threshold <= 0:
        return set()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).replace(tzinfo=None)
    rows = db.execute(
        select(NetworkChangeEvent.host_id, func.count(NetworkChangeEvent.id))
        .where(
            NetworkChangeEvent.host_id.in_(host_ids),
            NetworkChangeEvent.event_type.in_(MASS_ANOMALY_EVENT_TYPES),
            NetworkChangeEvent.detected_at >= cutoff,
        )
        .group_by(NetworkChangeEvent.host_id)
    ).all()
    return {int(host_id) for host_id, count_value in rows if host_id is not None and int(count_value) >= threshold}


def _scope_maintenance_flags(active: list[Any], scope_type: str, scope_id: int | None) -> dict[str, Any]:
    matched = [
        window
        for window in active
        if window.scope_type == "global"
        or (window.scope_type == scope_type and scope_id is not None and window.scope_id == scope_id)
    ]
    if not matched:
        return {
            "in_maintenance": False,
            "maintenance_window_id": None,
            "maintenance_window_name": None,
        }
    first = matched[0]
    return {
        "in_maintenance": True,
        "maintenance_window_id": first.id,
        "maintenance_window_name": first.name,
    }


def _serialize_host_node(
    host: Host,
    *,
    actionable: dict[int, int],
    snmp: dict[int, dict[str, Any]],
    spikes: set[int],
    maintenance: dict[int, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    snmp_info = snmp.get(host.id, {"snmp_status": "unknown", "snmp_error": None})
    maint = (maintenance or {}).get(host.id, {})
    windows = maint.get("windows", []) if maint else []
    return {
        "id": f"host:{host.id}",
        "kind": "host",
        "host_id": host.id,
        "label": host.hostname or host.ip_address,
        "ip_address": host.ip_address,
        "hostname": host.hostname,
        "device_role": _normalize_role(host.device_role) or "unknown",
        "site_id": host.site_id,
        "network_id": host.network_id,
        "status": str(host.status or "unknown"),
        "criticality": str(host.criticality or "normal"),
        "risk_level": str(host.risk_level or "normal"),
        "actionable_unacked": int(actionable.get(host.id, 0)),
        "event_spike": host.id in spikes,
        "snmp_status": snmp_info.get("snmp_status", "unknown"),
        "snmp_error": snmp_info.get("snmp_error"),
        "in_maintenance": bool(maint.get("in_maintenance")),
        "maintenance_window_id": windows[0]["id"] if windows else None,
        "maintenance_window_name": windows[0]["name"] if windows else None,
        "maintenance_windows": windows,
    }


def _site_stats(db: Session, group_field: Any, scope_filter: Any | None = None) -> dict[int, dict[str, Any]]:
    """Aggrega host/eventi per site_id o network_id (None -> 0)."""
    stats: dict[int, dict[str, Any]] = {}
    host_stmt = select(group_field, Host.status, Host.criticality, Host.risk_level, func.count(Host.id))
    if scope_filter is not None:
        host_stmt = host_stmt.where(scope_filter)
    rows = db.execute(host_stmt.group_by(group_field, Host.status, Host.criticality, Host.risk_level)).all()
    for group_id, status_value, criticality, risk, count_value in rows:
        key = int(group_id or 0)
        bucket = stats.setdefault(
            key,
            {
                "up": 0,
                "down": 0,
                "unknown": 0,
                "actionable": 0,
                "criticality": [],
                "risk": [],
                "critical": 0,
                "event_spike": False,
                "snmp_error": False,
                "snmp_ok": False,
            },
        )
        status_clean = str(status_value or "unknown").lower()
        count_int = int(count_value or 0)
        if status_clean in ("up", "down", "unknown"):
            bucket[status_clean] += count_int
        else:
            bucket["unknown"] += count_int
        if criticality:
            bucket["criticality"].append(str(criticality))
        if risk:
            bucket["risk"].append(str(risk))
        if str(criticality or "").lower() == "critical":
            bucket["critical"] += count_int

    suppression = actionable_suppression_condition(db, NetworkChangeEvent)
    if suppression is not True:
        event_stmt = (
            select(group_field, func.count(NetworkChangeEvent.id))
            .select_from(Host)
            .join(NetworkChangeEvent, NetworkChangeEvent.host_id == Host.id)
            .where(
                NetworkChangeEvent.acknowledged.is_(False),
                NetworkChangeEvent.requires_ack.is_(True),
            )
        )
        if scope_filter is not None:
            event_stmt = event_stmt.where(scope_filter)
        if suppression is not None:
            event_stmt = event_stmt.where(func.coalesce(suppression, False).is_(False))
        for group_id, count_value in db.execute(event_stmt.group_by(group_field)).all():
            key = int(group_id or 0)
            stats.setdefault(key, _empty_stat_bucket())["actionable"] = int(count_value or 0)

    spike_stmt = (
        select(group_field, func.count(NetworkChangeEvent.id))
        .select_from(Host)
        .join(NetworkChangeEvent, NetworkChangeEvent.host_id == Host.id)
        .where(
            NetworkChangeEvent.detected_at >= (datetime.now(timezone.utc) - timedelta(hours=24)).replace(tzinfo=None),
            NetworkChangeEvent.event_type.in_(MASS_ANOMALY_EVENT_TYPES),
        )
    )
    if scope_filter is not None:
        spike_stmt = spike_stmt.where(scope_filter)
    threshold = 5
    try:
        threshold = max(1, int(resolve_ack_policy_for_site(db).get("bulk_spike_threshold") or 5))
    except Exception:
        threshold = 5
    for group_id, count_value in db.execute(spike_stmt.group_by(group_field)).all():
        key = int(group_id or 0)
        if int(count_value or 0) >= threshold:
            stats.setdefault(key, _empty_stat_bucket())["event_spike"] = True

    try:
        diag_stmt = (
            select(group_field, func.count(func.distinct(Host.id)))
            .select_from(Host)
            .join(ActionLog, cast(ActionLog.entity_id, Integer) == Host.id)
            .where(ActionLog.action == "host.snmp_diagnostic", ActionLog.entity_type == "host")
        )
        if scope_filter is not None:
            diag_stmt = diag_stmt.where(scope_filter)
        for group_id, count_value in db.execute(diag_stmt.group_by(group_field)).all():
            if int(count_value or 0) > 0:
                stats.setdefault(int(group_id or 0), _empty_stat_bucket())["snmp_error"] = True
        topo_stmt = (
            select(group_field, func.count(func.distinct(Host.id)))
            .select_from(Host)
            .join(TopologyEdge, TopologyEdge.source_host_id == Host.id)
            .where(TopologyEdge.stale_count == 0)
        )
        if scope_filter is not None:
            topo_stmt = topo_stmt.where(scope_filter)
        for group_id, count_value in db.execute(topo_stmt.group_by(group_field)).all():
            if int(count_value or 0) > 0:
                stats.setdefault(int(group_id or 0), _empty_stat_bucket())["snmp_ok"] = True
    except SQLAlchemyError:
        pass
    return stats


def _empty_stat_bucket() -> dict[str, Any]:
    return {
        "up": 0,
        "down": 0,
        "unknown": 0,
        "actionable": 0,
        "criticality": [],
        "risk": [],
        "critical": 0,
        "event_spike": False,
        "snmp_error": False,
        "snmp_ok": False,
    }


def _snmp_summary(bucket: dict[str, Any]) -> str:
    if bucket.get("snmp_error"):
        return "error"
    if bucket.get("snmp_ok"):
        return "ok"
    return "unknown"


def _aggregate_edge_rows(
    db: Session,
    *,
    group_attr: str,
    site_scope: int | None = None,
    unassigned_scope: bool = False,
    include_stale: bool,
    include_fdb: bool,
) -> list[dict[str, Any]]:
    src_host = aliased(Host)
    dst_host = aliased(Host)
    src_col = getattr(src_host, group_attr)
    dst_col = getattr(dst_host, group_attr)
    stmt = (
        select(
            src_col.label("src_scope"),
            dst_col.label("dst_scope"),
            TopologyEdge.protocol,
            func.count(TopologyEdge.id).label("edge_count"),
        )
        .select_from(TopologyEdge)
        .join(src_host, TopologyEdge.source_host_id == src_host.id)
        .join(dst_host, TopologyEdge.target_host_id == dst_host.id)
    )
    conditions = []
    if unassigned_scope:
        conditions.append(src_host.site_id.is_(None))
        conditions.append(dst_host.site_id.is_(None))
    elif site_scope is not None:
        conditions.append(src_host.site_id == site_scope)
        conditions.append(dst_host.site_id == site_scope)
    if not include_stale:
        conditions.append(TopologyEdge.stale_count == 0)
    if not include_fdb:
        conditions.append(TopologyEdge.protocol != "fdb")
    if conditions:
        stmt = stmt.where(*conditions)
    return [
        {
            "src": int(row.src_scope or 0),
            "dst": int(row.dst_scope or 0),
            "protocol": str(row.protocol),
            "count": int(row.edge_count or 0),
        }
        for row in db.execute(stmt.group_by(src_col, dst_col, TopologyEdge.protocol)).all()
        if int(row.src_scope or 0) != int(row.dst_scope or 0)
    ]


def _aggregate_edges(
    rows: list[dict[str, Any]],
    *,
    node_prefix: str,
    edge_prefix: str,
    edge_limit: int,
) -> tuple[list[dict[str, Any]], bool]:
    grouped: dict[tuple[int, int], dict[str, Any]] = {}
    for row in rows:
        a, b = sorted((row["src"], row["dst"]))
        key = (a, b)
        entry = grouped.setdefault(key, {"count": 0, "protocols": set()})
        entry["count"] += row["count"]
        entry["protocols"].add(row["protocol"])
    items = sorted(grouped.items(), key=lambda item: (-item[1]["count"], item[0]))
    truncated = len(items) > edge_limit
    edges = []
    for (a, b), data in items[:edge_limit]:
        protocols = sorted(data["protocols"])
        edges.append(
            {
                "id": f"{edge_prefix}:{a}:{b}",
                "source": f"{node_prefix}:{a}",
                "target": f"{node_prefix}:{b}",
                "kind": "aggregate",
                "protocol": protocols[0] if protocols else None,
                "protocols": protocols,
                "count": int(data["count"]),
                "label": f"{data['count']} link",
            }
        )
    return edges, truncated


def _breadcrumb_for_site(site: Site | None, site_id: int | None) -> list[dict[str, Any]]:
    root = {"kind": "root", "label": "Network Map", "scope_type": "sites", "scope_id": None}
    if site_id is None:
        return [root]
    if site_id == 0 or site is None:
        return [root, {"kind": "site", "label": "Unassigned / No Site", "scope_type": "site", "scope_id": 0}]
    return [root, {"kind": "site", "label": site.name, "scope_type": "site", "scope_id": site.id}]


def _breadcrumb_for_network(network: ScanNetwork, site: Site | None) -> list[dict[str, Any]]:
    crumbs = _breadcrumb_for_site(site, network.site_id or (0 if network.site_id is None else network.site_id))
    crumbs.append({"kind": "network", "label": network.name, "scope_type": "network", "scope_id": network.id})
    return crumbs


def _graph_sites(db: Session, *, limit: int, include_stale: bool, include_fdb: bool) -> dict[str, Any]:
    policy = resolve_ack_policy_for_site(db)
    sites = db.scalars(select(Site).order_by(Site.name.asc()).limit(limit + 1)).all()
    truncated = len(sites) > limit
    sites = sites[:limit]
    stats = _site_stats(db, Host.site_id)
    active_maintenance = active_windows(db)
    nodes: list[dict[str, Any]] = []
    site_ids: set[int] = set()
    for site in sites:
        bucket = stats.get(site.id, _empty_stat_bucket())
        site_ids.add(site.id)
        nodes.append(
            {
                "id": f"site:{site.id}",
                "kind": "site",
                "site_id": site.id,
                "label": site.name,
                "code": site.code,
                "parent_site_id": site.parent_site_id,
                "host_count": bucket["up"] + bucket["down"] + bucket["unknown"],
                "up_count": bucket["up"],
                "down_count": bucket["down"],
                "unknown_count": bucket["unknown"],
                "actionable_unacked": bucket["actionable"],
                "criticality": _worst_criticality(bucket["criticality"]),
                "risk_level": _worst_risk(bucket["risk"]),
                "event_spike": bool(bucket["event_spike"]),
                "snmp_status": _snmp_summary(bucket),
                "status": _health(bucket["up"], bucket["down"], bucket["unknown"], bucket["actionable"], bucket["critical"]),
                **_scope_maintenance_flags(active_maintenance, "site", site.id),
            }
        )
    if 0 in stats:
        bucket = stats[0]
        nodes.append(
            {
                "id": "site:0",
                "kind": "site",
                "site_id": 0,
                "label": "Unassigned / No Site",
                "code": None,
                "parent_site_id": None,
                "host_count": bucket["up"] + bucket["down"] + bucket["unknown"],
                "up_count": bucket["up"],
                "down_count": bucket["down"],
                "unknown_count": bucket["unknown"],
                "actionable_unacked": bucket["actionable"],
                "criticality": _worst_criticality(bucket["criticality"]),
                "risk_level": _worst_risk(bucket["risk"]),
                "event_spike": bool(bucket["event_spike"]),
                "snmp_status": _snmp_summary(bucket),
                "status": _health(bucket["up"], bucket["down"], bucket["unknown"], bucket["actionable"], bucket["critical"]),
                **_scope_maintenance_flags(active_maintenance, "site", 0),
            }
        )
        site_ids.add(0)
    edge_rows = _aggregate_edge_rows(
        db,
        group_attr="site_id",
        include_stale=include_stale,
        include_fdb=include_fdb,
    )
    edge_rows = [row for row in edge_rows if row["src"] in site_ids and row["dst"] in site_ids]
    edges, edge_truncated = _aggregate_edges(
        edge_rows,
        node_prefix="site",
        edge_prefix="site-edge",
        edge_limit=min(limit * 4, 1000),
    )
    return {
        "scope_type": "sites",
        "scope_id": None,
        "depth": 0,
        "limit": limit,
        "truncated": truncated or edge_truncated,
        "fallback": False,
        "warnings": [],
        "breadcrumb": [{"kind": "root", "label": "Network Map", "scope_type": "sites", "scope_id": None}],
        "nodes": nodes,
        "edges": edges,
        "meta": {"ack_policy": policy},
    }


def _graph_site(
    db: Session,
    *,
    site_id: int,
    limit: int,
    include_stale: bool,
    include_fdb: bool,
) -> dict[str, Any]:
    site = db.get(Site, site_id) if site_id > 0 else None
    if site_id > 0 and site is None:
        raise LookupError("Sito non trovato")
    scope_filter = Host.site_id.is_(None) if site_id == 0 else Host.site_id == site_id
    policy = resolve_ack_policy_for_site(db, None if site_id == 0 else site_id)
    net_stmt = select(ScanNetwork)
    if site_id == 0:
        net_stmt = net_stmt.where(ScanNetwork.site_id.is_(None))
    else:
        net_stmt = net_stmt.where(ScanNetwork.site_id == site_id)
    networks = db.scalars(net_stmt.order_by(ScanNetwork.name.asc()).limit(limit + 1)).all()
    truncated = len(networks) > limit
    networks = networks[:limit]
    stats = _site_stats(db, Host.network_id)
    active_maintenance = active_windows(db)
    site_flags = _scope_maintenance_flags(active_maintenance, "site", site_id) if site_id else {}
    nodes: list[dict[str, Any]] = []
    network_ids: set[int] = set()
    for network in networks:
        network_ids.add(network.id)
        bucket = stats.get(network.id, _empty_stat_bucket())
        network_flags = _scope_maintenance_flags(active_maintenance, "network", network.id)
        if not network_flags.get("in_maintenance") and site_flags.get("in_maintenance"):
            network_flags = site_flags
        nodes.append(
            {
                "id": f"network:{network.id}",
                "kind": "network",
                "network_id": network.id,
                "site_id": network.site_id,
                "label": network.name,
                "cidr": network.cidr,
                "vlan_id": network.vlan_id,
                "default_criticality": network.default_criticality,
                "host_count": bucket["up"] + bucket["down"] + bucket["unknown"],
                "up_count": bucket["up"],
                "down_count": bucket["down"],
                "unknown_count": bucket["unknown"],
                "actionable_unacked": bucket["actionable"],
                "criticality": _worst_criticality(bucket["criticality"]),
                "risk_level": _worst_risk(bucket["risk"]),
                "event_spike": bool(bucket["event_spike"]),
                "snmp_status": _snmp_summary(bucket),
                "status": _health(bucket["up"], bucket["down"], bucket["unknown"], bucket["actionable"], bucket["critical"]),
                **network_flags,
            }
        )
    edge_rows = _aggregate_edge_rows(
        db,
        group_attr="network_id",
        site_scope=None if site_id == 0 else site_id,
        unassigned_scope=site_id == 0,
        include_stale=include_stale,
        include_fdb=include_fdb,
    )
    edge_rows = [row for row in edge_rows if row["src"] in network_ids and row["dst"] in network_ids]
    edges, edge_truncated = _aggregate_edges(
        edge_rows,
        node_prefix="network",
        edge_prefix="network-edge",
        edge_limit=min(limit * 4, 1000),
    )
    return {
        "scope_type": "site",
        "scope_id": site_id,
        "depth": 1,
        "limit": limit,
        "truncated": truncated or edge_truncated,
        "fallback": False,
        "warnings": [],
        "breadcrumb": _breadcrumb_for_site(site, site_id),
        "nodes": nodes,
        "edges": edges,
        "meta": {"ack_policy": policy},
    }


def _host_nodes_for_ids(
    db: Session,
    host_ids: list[int],
    *,
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    if not host_ids:
        return []
    hosts = {host.id: host for host in db.scalars(select(Host).where(Host.id.in_(host_ids))).all()}
    ordered = [hosts[host_id] for host_id in host_ids if host_id in hosts]
    ids = [host.id for host in ordered]
    actionable = _actionable_by_host(db, ids)
    snmp = _snmp_status_for_hosts(db, ids)
    spikes = _spike_by_host(db, ids, int(policy.get("bulk_spike_threshold") or 0))
    maintenance = maintenance_host_map(db, ids)
    return [
        _serialize_host_node(
            host,
            actionable=actionable,
            snmp=snmp,
            spikes=spikes,
            maintenance=maintenance,
        )
        for host in ordered
    ]


def _graph_network(
    db: Session,
    *,
    network_id: int,
    limit: int,
    include_stale: bool,
    include_fdb: bool,
) -> dict[str, Any]:
    network = db.get(ScanNetwork, network_id)
    if network is None:
        raise LookupError("Rete non trovata")
    site = db.get(Site, network.site_id) if network.site_id else None
    policy = resolve_ack_policy_for_site(db, network.site_id)
    active_maintenance = active_windows(db)
    network_flags = _scope_maintenance_flags(active_maintenance, "network", network.id)
    if not network_flags.get("in_maintenance") and network.site_id:
        site_flags = _scope_maintenance_flags(active_maintenance, "site", int(network.site_id))
        if site_flags.get("in_maintenance"):
            network_flags = site_flags

    infra_role_cond = func.lower(func.coalesce(Host.device_role, "")).in_(sorted(INFRA_ROLES))
    infra_source_cond = Host.id.in_(select(TopologyEdge.source_host_id).where(TopologyEdge.stale_count == 0))
    infra_cond = and_(Host.network_id == network.id, or_(infra_role_cond, infra_source_cond))
    total_infra = int(db.scalar(select(func.count(Host.id)).where(infra_cond)) or 0)
    infra_hosts = db.scalars(
        select(Host).where(infra_cond).order_by(func.coalesce(Host.device_role, ""), Host.ip_address.asc()).limit(limit + 1)
    ).all()
    truncated = len(infra_hosts) > limit or total_infra > limit
    infra_hosts = infra_hosts[:limit]
    infra_ids = [host.id for host in infra_hosts]
    nodes = _host_nodes_for_ids(db, infra_ids, policy=policy)
    node_by_host = {int(node["host_id"]): node for node in nodes if node.get("host_id")}
    display_host_ids = set(infra_ids)

    linked_exists = exists(
        select(TopologyEdge.id).where(
            or_(TopologyEdge.source_host_id == Host.id, TopologyEdge.target_host_id == Host.id)
        )
    )
    non_infra_cond = and_(
        Host.network_id == network.id,
        ~infra_role_cond,
        ~infra_source_cond,
    )
    role_expr = case(
        (func.lower(func.coalesce(Host.device_role, "")) == "server", "server"),
        (func.lower(func.coalesce(Host.device_role, "")) == "workstation", "workstation"),
        (func.lower(func.coalesce(Host.device_role, "")) == "iot", "iot"),
        else_="other",
    )
    linked_flag = case((linked_exists, 1), else_=0)
    cluster_rows = db.execute(
        select(Host.status, Host.criticality, Host.risk_level, role_expr, linked_flag, func.count(Host.id))
        .where(non_infra_cond)
        .group_by(Host.status, Host.criticality, Host.risk_level, role_expr, linked_flag)
    ).all()
    cluster_stats: dict[tuple[str, str], dict[str, Any]] = {}
    for status_value, criticality, risk, role_value, linked_value, count_value in cluster_rows:
        cluster_role = str(role_value) if int(linked_value or 0) == 1 else "unlinked"
        key = ("cluster", cluster_role)
        bucket = cluster_stats.setdefault(key, _empty_stat_bucket())
        status_clean = str(status_value or "unknown").lower()
        count_int = int(count_value or 0)
        if status_clean in ("up", "down", "unknown"):
            bucket[status_clean] += count_int
        else:
            bucket["unknown"] += count_int
        if criticality:
            bucket["criticality"].append(str(criticality))
        if risk:
            bucket["risk"].append(str(risk))
        if str(criticality or "").lower() == "critical":
            bucket["critical"] += count_int

    # Actionable ACK counts per endpoint cluster / unlinked bucket.
    try:
        suppression = actionable_suppression_condition(db, NetworkChangeEvent)
        if suppression is not True:
            actionable_stmt = (
                select(role_expr, linked_flag, func.count(NetworkChangeEvent.id))
                .select_from(Host)
                .join(NetworkChangeEvent, NetworkChangeEvent.host_id == Host.id)
                .where(
                    non_infra_cond,
                    NetworkChangeEvent.acknowledged.is_(False),
                    NetworkChangeEvent.requires_ack.is_(True),
                )
            )
            if suppression is not None:
                actionable_stmt = actionable_stmt.where(func.coalesce(suppression, False).is_(False))
            actionable_rows = db.execute(actionable_stmt.group_by(role_expr, linked_flag)).all()
            for role_value, linked_value, count_value in actionable_rows:
                cluster_role = str(role_value) if int(linked_value or 0) == 1 else "unlinked"
                key = ("cluster", cluster_role)
                cluster_stats.setdefault(key, _empty_stat_bucket())["actionable"] += int(count_value or 0)
    except SQLAlchemyError:
        pass

    for (_, cluster_role), bucket in sorted(cluster_stats.items()):
        total = bucket["up"] + bucket["down"] + bucket["unknown"]
        is_unlinked = cluster_role == "unlinked"
        node_id = f"unlinked:{network.id}" if is_unlinked else f"cluster:network:{network.id}:{cluster_role}"
        nodes.append(
            {
                "id": node_id,
                "kind": "cluster",
                "network_id": network.id,
                "cluster_role": cluster_role,
                "label": "Unlinked / Subnet fallback" if is_unlinked else cluster_role.capitalize(),
                "host_count": total,
                "up_count": bucket["up"],
                "down_count": bucket["down"],
                "unknown_count": bucket["unknown"],
                "actionable_unacked": bucket["actionable"],
                "criticality": _worst_criticality(bucket["criticality"]),
                "risk_level": _worst_risk(bucket["risk"]),
                "event_spike": bool(bucket["event_spike"]),
                "snmp_status": "unknown",
                "status": _health(bucket["up"], bucket["down"], bucket["unknown"], bucket["actionable"], bucket["critical"]),
                **network_flags,
            }
        )

    remaining_infra = max(0, total_infra - len(infra_hosts))
    if remaining_infra > 0:
        nodes.append(
            {
                "id": f"cluster:network:{network.id}:infra",
                "kind": "cluster",
                "network_id": network.id,
                "cluster_role": "infra",
                "label": "Other devices",
                "host_count": remaining_infra,
                "up_count": 0,
                "down_count": 0,
                "unknown_count": remaining_infra,
                "actionable_unacked": 0,
                "criticality": "normal",
                "risk_level": "normal",
                "event_spike": False,
                "snmp_status": "unknown",
                "status": "unknown",
                **network_flags,
            }
        )

    # Topology edges in this network, mapped onto displayed hosts/clusters.
    edge_limit = min(max(limit * 4, 100), 1000)
    src_host = aliased(Host)
    dst_host = aliased(Host)
    edge_stmt = (
        select(TopologyEdge, src_host, dst_host)
        .join(src_host, TopologyEdge.source_host_id == src_host.id)
        .join(dst_host, TopologyEdge.target_host_id == dst_host.id)
        .where(src_host.network_id == network.id, dst_host.network_id == network.id)
    )
    if not include_stale:
        edge_stmt = edge_stmt.where(TopologyEdge.stale_count == 0)
    if not include_fdb:
        edge_stmt = edge_stmt.where(TopologyEdge.protocol != "fdb")
    raw_edges = db.execute(edge_stmt.order_by(TopologyEdge.id.asc()).limit(edge_limit + 1)).all()
    edge_truncated = len(raw_edges) > edge_limit
    raw_edges = raw_edges[:edge_limit]

    def endpoint_node_id(host: Host) -> str:
        if host.id in node_by_host:
            return node_by_host[host.id]["id"]
        role = _normalize_role(host.device_role)
        if role not in INFRA_ROLES and role not in ENDPOINT_ROLES:
            role = "other"
        if role in INFRA_ROLES:
            return f"cluster:network:{network.id}:infra"
        return f"cluster:network:{network.id}:{role}"

    aggregated: dict[tuple[str, str, str], dict[str, Any]] = {}
    direct_edges: list[dict[str, Any]] = []
    for edge, source_host, target_host in raw_edges:
        source_id = endpoint_node_id(source_host)
        target_id = endpoint_node_id(target_host)
        if source_id == target_id:
            continue
        if source_id.startswith("host:") and target_id.startswith("host:"):
            direct_edges.append(
                {
                    "id": f"edge:topology:{edge.id}",
                    "source": source_id,
                    "target": target_id,
                    "kind": "topology",
                    "protocol": str(edge.protocol),
                    "local_if": edge.local_if,
                    "remote_port": edge.remote_port,
                    "remote_sys_name": edge.remote_sys_name,
                    "remote_chassis_id": edge.remote_chassis_id,
                    "stale_count": int(edge.stale_count or 0),
                    "label": str(edge.protocol).upper(),
                }
            )
        else:
            key = (source_id, target_id, str(edge.protocol))
            entry = aggregated.setdefault(
                key,
                {
                    "count": 0,
                    "local_ifs": [],
                    "remote_ports": [],
                    "stale_count": 0,
                },
            )
            entry["count"] += 1
            entry["stale_count"] = max(entry["stale_count"], int(edge.stale_count or 0))
            if edge.local_if and len(entry["local_ifs"]) < 8:
                entry["local_ifs"].append(str(edge.local_if))
            if edge.remote_port and len(entry["remote_ports"]) < 8:
                entry["remote_ports"].append(str(edge.remote_port))
    for (source_id, target_id, protocol), data in aggregated.items():
        direct_edges.append(
            {
                "id": f"edge:aggregate:{source_id}:{target_id}:{protocol}",
                "source": source_id,
                "target": target_id,
                "kind": "aggregate",
                "protocol": protocol,
                "local_if": ", ".join(data["local_ifs"]) if data["local_ifs"] else None,
                "remote_port": ", ".join(data["remote_ports"]) if data["remote_ports"] else None,
                "stale_count": data["stale_count"],
                "count": int(data["count"]),
                "label": f"{protocol.upper()} ×{data['count']}",
            }
        )

    return {
        "scope_type": "network",
        "scope_id": network.id,
        "depth": 2,
        "limit": limit,
        "truncated": truncated or edge_truncated,
        "fallback": False,
        "warnings": (["Infrastructure devices truncated; refine filters or use search."] if truncated else []),
        "breadcrumb": _breadcrumb_for_network(network, site),
        "nodes": nodes,
        "edges": direct_edges,
        "meta": {"ack_policy": policy},
    }


def _graph_cluster(
    db: Session,
    *,
    network_id: int,
    cluster_role: str,
    limit: int,
    include_stale: bool,
    include_fdb: bool,
) -> dict[str, Any]:
    network = db.get(ScanNetwork, network_id)
    if network is None:
        raise LookupError("Rete non trovata")
    site = db.get(Site, network.site_id) if network.site_id else None
    policy = resolve_ack_policy_for_site(db, network.site_id)
    infra_role_cond = func.lower(func.coalesce(Host.device_role, "")).in_(sorted(INFRA_ROLES))
    infra_source_cond = Host.id.in_(select(TopologyEdge.source_host_id).where(TopologyEdge.stale_count == 0))
    infra_cond = and_(Host.network_id == network.id, or_(infra_role_cond, infra_source_cond))

    role_condition: Any
    if cluster_role == "infra":
        condition = infra_cond
        role_condition = None
    elif cluster_role == "unlinked":
        linked_exists = exists(
            select(TopologyEdge.id).where(
                or_(TopologyEdge.source_host_id == Host.id, TopologyEdge.target_host_id == Host.id)
            )
        )
        condition = and_(Host.network_id == network.id, ~infra_role_cond, ~infra_source_cond, ~linked_exists)
        role_condition = None
    else:
        role_condition = func.lower(func.coalesce(Host.device_role, "")) == cluster_role
        if cluster_role == "other":
            role_condition = ~func.lower(func.coalesce(Host.device_role, "")).in_(["server", "workstation", "iot", *sorted(INFRA_ROLES)])
        linked_exists = exists(
            select(TopologyEdge.id).where(
                or_(TopologyEdge.source_host_id == Host.id, TopologyEdge.target_host_id == Host.id)
            )
        )
        condition = and_(
            Host.network_id == network.id,
            ~infra_role_cond,
            ~infra_source_cond,
            role_condition,
            linked_exists,
        )

    host_rows = db.scalars(select(Host).where(condition).order_by(Host.ip_address.asc()).limit(limit + 1)).all()
    truncated = len(host_rows) > limit
    selected_ids = [host.id for host in host_rows[:limit]]
    selected_set = set(selected_ids)
    nodes = _host_nodes_for_ids(db, selected_ids, policy=policy)
    node_ids = {node["id"] for node in nodes}

    edges: list[dict[str, Any]] = []
    if selected_ids:
        edge_limit = min(max(limit * 3, 50), 500)
        incident_stmt = select(TopologyEdge).where(
            or_(TopologyEdge.source_host_id.in_(selected_ids), TopologyEdge.target_host_id.in_(selected_ids))
        )
        if not include_stale:
            incident_stmt = incident_stmt.where(TopologyEdge.stale_count == 0)
        if not include_fdb:
            incident_stmt = incident_stmt.where(TopologyEdge.protocol != "fdb")
        incident_edges = db.scalars(incident_stmt.order_by(TopologyEdge.id.asc()).limit(edge_limit + 1)).all()
        edge_truncated = len(incident_edges) > edge_limit
        incident_edges = incident_edges[:edge_limit]
        neighbor_ids = []
        for edge in incident_edges:
            for hid in (edge.source_host_id, edge.target_host_id):
                if hid and hid not in selected_set and hid not in neighbor_ids:
                    neighbor_ids.append(hid)
        remaining = max(0, limit - len(selected_ids))
        neighbor_ids = neighbor_ids[:remaining]
        if neighbor_ids:
            neighbor_nodes = _host_nodes_for_ids(db, neighbor_ids, policy=policy)
            nodes.extend(neighbor_nodes)
            node_ids.update(node["id"] for node in neighbor_nodes)
        for edge in incident_edges:
            src = f"host:{edge.source_host_id}"
            dst = f"host:{edge.target_host_id}"
            if src not in node_ids or dst not in node_ids:
                continue
            edges.append(
                {
                    "id": f"edge:topology:{edge.id}",
                    "source": src,
                    "target": dst,
                    "kind": "topology",
                    "protocol": str(edge.protocol),
                    "local_if": edge.local_if,
                    "remote_port": edge.remote_port,
                    "remote_sys_name": edge.remote_sys_name,
                    "remote_chassis_id": edge.remote_chassis_id,
                    "stale_count": int(edge.stale_count or 0),
                    "label": str(edge.protocol).upper(),
                }
            )
    else:
        edge_truncated = False

    crumbs = _breadcrumb_for_network(network, site)
    crumbs.append(
        {
            "kind": "cluster",
            "label": "Unlinked / Subnet fallback" if cluster_role == "unlinked" else cluster_role.capitalize(),
            "scope_type": "cluster",
            "scope_id": network.id,
            "cluster_role": cluster_role,
        }
    )
    return {
        "scope_type": "cluster",
        "scope_id": network.id,
        "cluster_role": cluster_role,
        "depth": 3,
        "limit": limit,
        "truncated": truncated or edge_truncated,
        "fallback": False,
        "warnings": (["Endpoint cluster truncated; refine with search/filter."] if truncated else []),
        "breadcrumb": crumbs,
        "nodes": nodes,
        "edges": edges,
        "meta": {"ack_policy": policy},
    }


def _graph_host(
    db: Session,
    *,
    host_id: int,
    depth: int,
    limit: int,
    include_stale: bool,
    include_fdb: bool,
) -> dict[str, Any]:
    center = db.get(Host, host_id)
    if center is None:
        raise LookupError("Host non trovato")
    policy = resolve_ack_policy_for_site(db, center.site_id)
    visited = {center.id}
    frontier = {center.id}
    collected_edges: list[TopologyEdge] = []
    edge_limit = min(max(limit * 4, 100), 800)
    edge_seen: set[int] = set()
    for _ in range(max(1, min(2, depth))):
        if not frontier or len(visited) >= limit:
            break
        stmt = select(TopologyEdge).where(
            or_(TopologyEdge.source_host_id.in_(frontier), TopologyEdge.target_host_id.in_(frontier))
        )
        if not include_stale:
            stmt = stmt.where(TopologyEdge.stale_count == 0)
        if not include_fdb:
            stmt = stmt.where(TopologyEdge.protocol != "fdb")
        rows = db.scalars(stmt.order_by(TopologyEdge.id.asc()).limit(edge_limit + 1)).all()
        next_frontier: set[int] = set()
        for edge in rows:
            if edge.id not in edge_seen:
                edge_seen.add(edge.id)
                collected_edges.append(edge)
            for hid in (edge.source_host_id, edge.target_host_id):
                if hid and hid not in visited and len(visited) < limit:
                    visited.add(hid)
                    next_frontier.add(hid)
        frontier = next_frontier
    ordered_ids = [center.id, *sorted(visited - {center.id})]
    nodes = _host_nodes_for_ids(db, ordered_ids, policy=policy)
    node_ids = {node["id"] for node in nodes}
    edges = []
    for edge in collected_edges:
        src = f"host:{edge.source_host_id}"
        dst = f"host:{edge.target_host_id}"
        if src in node_ids and dst in node_ids:
            edges.append(
                {
                    "id": f"edge:topology:{edge.id}",
                    "source": src,
                    "target": dst,
                    "kind": "topology",
                    "protocol": str(edge.protocol),
                    "local_if": edge.local_if,
                    "remote_port": edge.remote_port,
                    "remote_sys_name": edge.remote_sys_name,
                    "remote_chassis_id": edge.remote_chassis_id,
                    "stale_count": int(edge.stale_count or 0),
                    "label": str(edge.protocol).upper(),
                }
            )
    network = db.get(ScanNetwork, center.network_id) if center.network_id else None
    site = db.get(Site, center.site_id) if center.site_id else None
    crumbs = _breadcrumb_for_site(site, center.site_id)
    if network is not None:
        crumbs.append({"kind": "network", "label": network.name, "scope_type": "network", "scope_id": network.id})
    crumbs.append(
        {
            "kind": "host",
            "label": center.hostname or center.ip_address,
            "scope_type": "host",
            "scope_id": center.id,
        }
    )
    return {
        "scope_type": "host",
        "scope_id": center.id,
        "depth": max(1, min(2, depth)),
        "limit": limit,
        "truncated": len(visited) >= limit,
        "fallback": False,
        "warnings": [],
        "breadcrumb": crumbs,
        "nodes": nodes,
        "edges": edges,
        "meta": {"ack_policy": policy},
    }


@network_map_router.get("/graph", dependencies=[Depends(require_acl("network_map", "read"))])
def network_map_graph(
    scope_type: str = Query(default="sites", pattern="^(sites|site|network|cluster|host)$"),
    scope_id: int | None = Query(default=None, ge=0),
    cluster_role: str | None = Query(default=None, pattern="^(server|workstation|iot|other|unlinked|infra)$"),
    depth: int = Query(default=1, ge=1, le=2),
    include_stale: bool = Query(default=True),
    include_fdb: bool = Query(default=True),
    limit: int = Query(default=150, ge=10, le=MAX_LIMIT),
    db: Session = Depends(get_db),
):
    if not _extensions_available(db):
        return _fallback_graph(
            db,
            scope_type=scope_type,
            scope_id=scope_id,
            limit=limit,
            reason="Estensioni siti/topologia non disponibili: uso fallback scan_networks + hosts.",
        )
    try:
        if scope_type == "sites":
            return _graph_sites(db, limit=limit, include_stale=include_stale, include_fdb=include_fdb)
        if scope_type == "site":
            if scope_id is None:
                raise LookupError("scope_id obbligatorio per scope_type=site")
            return _graph_site(db, site_id=scope_id, limit=limit, include_stale=include_stale, include_fdb=include_fdb)
        if scope_type == "network":
            if scope_id is None:
                raise LookupError("scope_id obbligatorio per scope_type=network")
            return _graph_network(db, network_id=scope_id, limit=limit, include_stale=include_stale, include_fdb=include_fdb)
        if scope_type == "cluster":
            if scope_id is None or not cluster_role:
                raise LookupError("scope_id e cluster_role obbligatori per scope_type=cluster")
            return _graph_cluster(
                db,
                network_id=scope_id,
                cluster_role=cluster_role,
                limit=limit,
                include_stale=include_stale,
                include_fdb=include_fdb,
            )
        if scope_id is None:
            raise LookupError("scope_id obbligatorio per scope_type=host")
        return _graph_host(
            db,
            host_id=scope_id,
            depth=depth,
            limit=limit,
            include_stale=include_stale,
            include_fdb=include_fdb,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SQLAlchemyError:
        return _fallback_graph(
            db,
            scope_type=scope_type,
            scope_id=scope_id,
            limit=limit,
            reason="Schema esteso non disponibile o query fallita: uso fallback scan_networks + hosts.",
        )


@network_map_router.get("/search", dependencies=[Depends(require_acl("network_map", "read"))])
def network_map_search(
    q: str = Query(..., min_length=2, max_length=200),
    limit: int = Query(default=25, ge=1, le=50),
    db: Session = Depends(get_db),
):
    if not _extensions_available(db):
        return {"query": q, "hits": [], "truncated": False, "fallback": True}
    query = q.strip().lower()
    if not query:
        return {"query": q, "hits": [], "truncated": False, "fallback": False}
    like = f"%{query}%"
    hits: list[dict[str, Any]] = []
    try:
        sites = db.scalars(
            select(Site).where(or_(func.lower(Site.name).like(like), func.lower(func.coalesce(Site.code, "")).like(like)))
            .order_by(Site.name.asc()).limit(limit)
        ).all()
        for site in sites:
            hits.append(
                {
                    "kind": "site",
                    "id": site.id,
                    "label": site.name,
                    "detail": site.code or "",
                    "scope_type": "site",
                    "scope_id": site.id,
                    "site_id": site.id,
                    "network_id": None,
                    "host_id": None,
                }
            )
        networks = db.scalars(
            select(ScanNetwork)
            .where(or_(func.lower(ScanNetwork.name).like(like), func.lower(ScanNetwork.cidr).like(like)))
            .order_by(ScanNetwork.name.asc()).limit(limit)
        ).all()
        for network in networks:
            hits.append(
                {
                    "kind": "network",
                    "id": network.id,
                    "label": network.name,
                    "detail": network.cidr,
                    "scope_type": "network",
                    "scope_id": network.id,
                    "site_id": network.site_id,
                    "network_id": network.id,
                    "host_id": None,
                }
            )
        hosts = db.scalars(
            select(Host)
            .where(
                or_(
                    func.lower(Host.ip_address).like(like),
                    func.lower(func.coalesce(Host.hostname, "")).like(like),
                    func.lower(func.coalesce(Host.device_role, "")).like(like),
                )
            )
            .order_by(Host.ip_address.asc()).limit(limit)
        ).all()
        for host in hosts:
            hits.append(
                {
                    "kind": "host",
                    "id": host.id,
                    "label": host.hostname or host.ip_address,
                    "detail": host.ip_address,
                    "scope_type": "network" if host.network_id else "host",
                    "scope_id": host.network_id if host.network_id else host.id,
                    "site_id": host.site_id,
                    "network_id": host.network_id,
                    "host_id": host.id,
                    "device_role": host.device_role,
                }
            )
    except SQLAlchemyError:
        return {"query": q, "hits": [], "truncated": False, "fallback": True}
    truncated = len(hits) > limit
    return {"query": q, "hits": hits[:limit], "truncated": truncated, "fallback": False}


@network_map_router.get("/host/{host_id}", dependencies=[Depends(require_acl("network_map", "read"))])
def network_map_host_detail(host_id: int, db: Session = Depends(get_db)):
    host = db.get(Host, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host non trovato")
    network = db.get(ScanNetwork, host.network_id) if host.network_id else None
    site = db.get(Site, host.site_id) if host.site_id else None
    ports = db.scalars(
        select(Port).where(Port.host_id == host.id, Port.state == "open").order_by(Port.protocol.asc(), Port.port_number.asc()).limit(100)
    ).all()
    incident_edges = db.scalars(
        select(TopologyEdge)
        .where(or_(TopologyEdge.source_host_id == host.id, TopologyEdge.target_host_id == host.id))
        .order_by(TopologyEdge.last_seen_at.desc(), TopologyEdge.id.desc())
        .limit(100)
    ).all()
    interfaces: list[str] = []
    edge_items = []
    other_ids: set[int] = set()
    for edge in incident_edges:
        for value in (edge.local_if, edge.remote_port):
            if value and str(value) not in interfaces:
                interfaces.append(str(value))
        other_id = edge.target_host_id if edge.source_host_id == host.id else edge.source_host_id
        if other_id:
            other_ids.add(other_id)
    other_hosts = {h.id: h for h in db.scalars(select(Host).where(Host.id.in_(list(other_ids)))).all()} if other_ids else {}
    for edge in incident_edges:
        other_id = edge.target_host_id if edge.source_host_id == host.id else edge.source_host_id
        other = other_hosts.get(other_id) if other_id else None
        edge_items.append(
            {
                "id": edge.id,
                "protocol": edge.protocol,
                "direction": "out" if edge.source_host_id == host.id else "in",
                "local_if": edge.local_if,
                "remote_port": edge.remote_port,
                "remote_sys_name": edge.remote_sys_name,
                "remote_chassis_id": edge.remote_chassis_id,
                "stale_count": int(edge.stale_count or 0),
                "last_seen_at": edge.last_seen_at,
                "other_host_id": other.id if other else None,
                "other_ip_address": other.ip_address if other else None,
                "other_hostname": other.hostname if other else None,
            }
        )
    recent_events = db.scalars(
        select(NetworkChangeEvent)
        .where(
            NetworkChangeEvent.host_id == host.id,
            NetworkChangeEvent.acknowledged.is_(False),
        )
        .order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc())
        .limit(20)
    ).all()
    snmp = _snmp_status_for_hosts(db, [host.id]).get(
        host.id, {"snmp_status": "unknown", "snmp_error": None}
    )
    maintenance = maintenance_context(db, host_id=host.id)
    return {
        "id": host.id,
        "ip_address": host.ip_address,
        "hostname": host.hostname,
        "device_role": host.device_role,
        "status": host.status,
        "criticality": host.criticality,
        "risk_level": host.risk_level,
        "site_id": host.site_id,
        "site_name": site.name if site else None,
        "network_id": host.network_id,
        "network_name": network.name if network else None,
        "network_cidr": network.cidr if network else None,
        "snmp_status": snmp.get("snmp_status", "unknown"),
        "snmp_error": snmp.get("snmp_error"),
        "in_maintenance": bool(maintenance["in_maintenance"]),
        "maintenance": maintenance,
        "interfaces": interfaces[:100],
        "ports": [
            {
                "port_number": port.port_number,
                "protocol": port.protocol,
                "state": port.state,
                "service_name": sanitize_label(port.service_name, 120),
                "daemon_name": sanitize_label(port.daemon_name, 120),
                "daemon_version": sanitize_label(port.daemon_version, 100),
                **banner_payload(port.banner_raw),
                "fingerprint_diagnostic": diag,
                "fingerprint_warning": bool(diag.get("has_warning")),
            }
            for port, diag in zip(ports, analyze_host_ports(ports))
        ],
        "edges": edge_items,
        "events": [
            {
                "id": event.id,
                "event_type": event.event_type,
                "severity": event.severity,
                "summary": event.summary,
                "detected_at": event.detected_at,
                "requires_ack": bool(event.requires_ack),
            }
            for event in recent_events
        ],
        "links": {
            "host_detail": f"?page=host_detail&id={host.id}",
            "events": f"?page=events&q={host.ip_address}&only_unacknowledged=1",
        },
    }
