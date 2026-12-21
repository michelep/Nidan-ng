# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Aggregated snapshot builder for Executive Reports (scalable SQL rollups, no raw host/event dumps).

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Integer, case, cast, func, select
from sqlalchemy.orm import Session

from app.core.maintenance import actionable_suppression_condition
from app.core.ack_policy import (
    MASS_ANOMALY_EVENT_TYPES,
    ack_policy_metadata,
    resolve_ack_policy_for_site,
)
from app.models.models import (
    ActionLog,
    ChangeHostLink,
    ChangeRequest,
    Host,
    HostNucleiScan,
    HostVulnerability,
    NetworkChangeEvent,
    NotificationChannel,
    Port,
    ScanAgent,
    ScanNetwork,
    Site,
    TopologyEdge,
    Vulnerability,
    scan_agent_networks_table,
)

REPORT_RANGES: dict[str, int] = {
    "15m": 15 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
    "7d": 7 * 24 * 60 * 60,
    "30d": 30 * 24 * 60 * 60,
}


def report_cutoff(time_range: str, now: datetime | None = None) -> datetime:
    reference = now or datetime.now(timezone.utc)
    seconds = REPORT_RANGES.get(time_range, REPORT_RANGES["24h"])
    return reference - timedelta(seconds=seconds)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.isoformat()


def _scope_meta(db: Session, scope_type: str, scope_id: int | None) -> dict[str, Any]:
    if scope_type == "site" and scope_id is not None:
        site = db.get(Site, scope_id)
        return {
            "type": "site",
            "id": scope_id,
            "label": site.name if site else f"Site #{scope_id}",
            "exists": site is not None,
        }
    if scope_type == "network" and scope_id is not None:
        network = db.get(ScanNetwork, scope_id)
        return {
            "type": "network",
            "id": scope_id,
            "label": network.name if network else f"Network #{scope_id}",
            "cidr": network.cidr if network else None,
            "site_id": network.site_id if network else None,
            "exists": network is not None,
        }
    return {"type": "global", "id": None, "label": "Global", "exists": True}


def _host_conditions(scope_type: str, scope_id: int | None) -> list[Any]:
    if scope_type == "site" and scope_id is not None:
        return [Host.site_id == scope_id]
    if scope_type == "network" and scope_id is not None:
        return [Host.network_id == scope_id]
    return []


def _scope_policy_site_id(db: Session, scope_type: str, scope_id: int | None) -> int | None:
    if scope_type == "site":
        return scope_id
    if scope_type == "network" and scope_id is not None:
        network = db.get(ScanNetwork, scope_id)
        return network.site_id if network else None
    return None


def _scoped_event_select(columns: list[Any], scope_type: str, scope_id: int | None):
    stmt = select(*columns).select_from(NetworkChangeEvent)
    if scope_type != "global":
        stmt = stmt.join(Host, Host.id == NetworkChangeEvent.host_id)
        if scope_type == "site" and scope_id is not None:
            stmt = stmt.where(Host.site_id == scope_id)
        elif scope_type == "network" and scope_id is not None:
            stmt = stmt.where(Host.network_id == scope_id)
    return stmt


def _event_counts(
    db: Session,
    scope_type: str,
    scope_id: int | None,
    cutoff_naive: datetime,
) -> dict[str, int]:
    def count(conditions: list[Any]) -> int:
        stmt = _scoped_event_select([func.count(NetworkChangeEvent.id)], scope_type, scope_id)
        if conditions:
            stmt = stmt.where(*conditions)
        return int(db.scalar(stmt) or 0)

    suppression = actionable_suppression_condition(db, NetworkChangeEvent)
    suppression_clause = (
        [func.coalesce(suppression, False).is_(False)]
        if suppression is not None and suppression is not True
        else []
    )
    total_unacked = count([NetworkChangeEvent.acknowledged.is_(False)])
    actionable = (
        0
        if suppression is True
        else count(
            [
                NetworkChangeEvent.acknowledged.is_(False),
                NetworkChangeEvent.requires_ack.is_(True),
                *suppression_clause,
            ]
        )
    )
    background = max(0, total_unacked - actionable)
    unacked_in_range = count(
        [NetworkChangeEvent.acknowledged.is_(False), NetworkChangeEvent.detected_at >= cutoff_naive]
    )
    actionable_in_range = (
        0
        if suppression is True
        else count(
            [
                NetworkChangeEvent.acknowledged.is_(False),
                NetworkChangeEvent.requires_ack.is_(True),
                NetworkChangeEvent.detected_at >= cutoff_naive,
                *suppression_clause,
            ]
        )
    )
    background_in_range = max(0, unacked_in_range - actionable_in_range)
    events_in_range = count([NetworkChangeEvent.detected_at >= cutoff_naive])
    return {
        "unacknowledged_events": total_unacked,
        "actionable_unacked": actionable,
        "background_unacked": background,
        "unacknowledged_in_range": unacked_in_range,
        "actionable_unacked_in_range": actionable_in_range,
        "background_unacked_in_range": background_in_range,
        "events_in_range": events_in_range,
    }


def _top_degraded_networks(
    db: Session,
    scope_type: str,
    scope_id: int | None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    stmt = (
        select(
            ScanNetwork.id.label("network_id"),
            ScanNetwork.name.label("name"),
            ScanNetwork.cidr.label("cidr"),
            ScanNetwork.vlan_id.label("vlan_id"),
            ScanNetwork.site_id.label("site_id"),
            Site.name.label("site_name"),
            func.count(Host.id).label("host_count"),
            func.sum(case((Host.status == "down", 1), else_=0)).label("down_count"),
            func.sum(case((Host.status == "unknown", 1), else_=0)).label("unknown_count"),
            func.sum(case((Host.criticality == "critical", 1), else_=0)).label("critical_hosts"),
            func.sum(case((Host.risk_level == "critical", 1), else_=0)).label("risk_critical"),
            func.sum(case((Host.risk_level == "danger", 1), else_=0)).label("risk_danger"),
        )
        .select_from(ScanNetwork)
        .outerjoin(Host, Host.network_id == ScanNetwork.id)
        .outerjoin(Site, Site.id == ScanNetwork.site_id)
    )
    if scope_type == "site" and scope_id is not None:
        stmt = stmt.where(ScanNetwork.site_id == scope_id)
    elif scope_type == "network" and scope_id is not None:
        stmt = stmt.where(ScanNetwork.id == scope_id)
    rows = db.execute(
        stmt.group_by(
            ScanNetwork.id,
            ScanNetwork.name,
            ScanNetwork.cidr,
            ScanNetwork.vlan_id,
            ScanNetwork.site_id,
            Site.name,
        )
    ).all()

    actionable_stmt = (
        select(Host.network_id, func.count(NetworkChangeEvent.id))
        .select_from(Host)
        .join(NetworkChangeEvent, NetworkChangeEvent.host_id == Host.id)
        .where(
            NetworkChangeEvent.acknowledged.is_(False),
            NetworkChangeEvent.requires_ack.is_(True),
        )
    )
    if scope_type == "site" and scope_id is not None:
        actionable_stmt = actionable_stmt.where(Host.site_id == scope_id)
    elif scope_type == "network" and scope_id is not None:
        actionable_stmt = actionable_stmt.where(Host.network_id == scope_id)
    suppression = actionable_suppression_condition(db, NetworkChangeEvent)
    if suppression is True:
        actionable_map = {}
    else:
        if suppression is not None:
            actionable_stmt = actionable_stmt.where(func.coalesce(suppression, False).is_(False))
        actionable_map = {
            int(network_id): int(count_value or 0)
            for network_id, count_value in db.execute(
                actionable_stmt.group_by(Host.network_id)
            ).all()
            if network_id is not None
        }

    items: list[dict[str, Any]] = []
    for row in rows:
        host_count = int(row.host_count or 0)
        down_count = int(row.down_count or 0)
        unknown_count = int(row.unknown_count or 0)
        actionable = actionable_map.get(int(row.network_id), 0)
        critical_hosts = int(row.critical_hosts or 0)
        if down_count > 0:
            status = "down"
        elif actionable > 0 or unknown_count > 0 or critical_hosts > 0 or int(row.risk_danger or 0) > 0:
            status = "degraded"
        elif host_count > 0:
            status = "up"
        else:
            status = "unknown"
        items.append(
            {
                "network_id": int(row.network_id),
                "name": str(row.name or f"Network #{row.network_id}"),
                "cidr": row.cidr,
                "vlan_id": row.vlan_id,
                "site_id": row.site_id,
                "site_name": row.site_name,
                "host_count": host_count,
                "down_count": down_count,
                "unknown_count": unknown_count,
                "critical_hosts": critical_hosts,
                "actionable_unacked": actionable,
                "status": status,
            }
        )
    items.sort(
        key=lambda item: (
            -int(item["down_count"]),
            -int(item["actionable_unacked"]),
            -int(item["critical_hosts"]),
            -int(item["host_count"]),
            str(item["name"]).lower(),
        )
    )
    return items[:limit]


def _blast_radius(
    db: Session,
    scope_type: str,
    scope_id: int | None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    conds = _host_conditions(scope_type, scope_id)
    down_hosts = db.scalars(
        select(Host)
        .where(Host.status == "down", *conds)
        .order_by(func.lower(func.coalesce(Host.device_role, "")).asc(), Host.ip_address.asc())
        .limit(limit)
    ).all()
    if not down_hosts:
        return []
    down_ids = [host.id for host in down_hosts]
    edge_rows = db.execute(
        select(
            TopologyEdge.source_host_id,
            TopologyEdge.target_host_id,
            Host.ip_address,
            Host.hostname,
        )
        .join(Host, Host.id == TopologyEdge.target_host_id)
        .where(
            TopologyEdge.source_host_id.in_(down_ids),
            TopologyEdge.target_host_id.is_not(None),
            TopologyEdge.stale_count == 0,
        )
        .limit(300)
    ).all()
    targets_by_source: dict[int, list[dict[str, Any]]] = {}
    for source_id, target_id, ip_address, hostname in edge_rows:
        bucket = targets_by_source.setdefault(int(source_id), [])
        if len(bucket) >= 8:
            continue
        if any(item["host_id"] == int(target_id) for item in bucket):
            continue
        bucket.append(
            {
                "host_id": int(target_id),
                "ip_address": ip_address,
                "hostname": hostname,
            }
        )
    result = []
    for host in down_hosts:
        targets = targets_by_source.get(host.id, [])
        result.append(
            {
                "host_id": host.id,
                "ip_address": host.ip_address,
                "hostname": host.hostname,
                "device_role": host.device_role,
                "criticality": host.criticality,
                "risk_level": host.risk_level,
                "affected_1hop": len(targets),
                "affected_hosts": targets,
            }
        )
    return result


def _change_management(
    db: Session,
    scope_type: str,
    scope_id: int | None,
) -> dict[str, Any]:
    host_subquery = select(Host.id)
    host_conds = _host_conditions(scope_type, scope_id)
    if host_conds:
        host_subquery = host_subquery.where(*host_conds)

    drift_stmt = select(ChangeHostLink.drift_status, func.count(ChangeHostLink.id))
    if scope_type != "global":
        drift_stmt = drift_stmt.where(ChangeHostLink.host_id.in_(host_subquery))
    drift_counts = {str(status or "pending"): int(count_value or 0) for status, count_value in db.execute(drift_stmt.group_by(ChangeHostLink.drift_status)).all()}

    if scope_type == "global":
        status_stmt = select(ChangeRequest.status, func.count(ChangeRequest.id)).group_by(ChangeRequest.status)
    else:
        status_stmt = (
            select(ChangeRequest.status, func.count(func.distinct(ChangeRequest.id)))
            .select_from(ChangeRequest)
            .join(ChangeHostLink, ChangeHostLink.change_id == ChangeRequest.id)
            .where(ChangeHostLink.host_id.in_(host_subquery))
            .group_by(ChangeRequest.status)
        )
    status_counts = {str(status or "draft"): int(count_value or 0) for status, count_value in db.execute(status_stmt).all()}
    open_statuses = ("draft", "pending_approval", "approved", "in_progress")
    return {
        "requests_by_status": status_counts,
        "open_requests": sum(status_counts.get(status, 0) for status in open_statuses),
        "host_links_by_drift_status": drift_counts,
        "unexpected_drift": int(drift_counts.get("unexpected_drift", 0)),
    }


def _agent_coverage(db: Session, scope_type: str, scope_id: int | None) -> dict[str, Any]:
    conds: list[Any] = []
    if scope_type == "site" and scope_id is not None:
        conds.append(
            ScanAgent.id.in_(
                select(scan_agent_networks_table.c.agent_id).where(
                    scan_agent_networks_table.c.network_id.in_(
                        select(ScanNetwork.id).where(ScanNetwork.site_id == scope_id)
                    )
                )
            )
        )
    elif scope_type == "network" and scope_id is not None:
        conds.append(
            ScanAgent.id.in_(
                select(scan_agent_networks_table.c.agent_id).where(
                    scan_agent_networks_table.c.network_id == scope_id
                )
            )
        )
    rows = db.execute(
        select(ScanAgent.status, ScanAgent.is_active, func.count(ScanAgent.id))
        .where(*conds)
        .group_by(ScanAgent.status, ScanAgent.is_active)
    ).all()
    counts = {"active_total": 0, "online": 0, "busy": 0, "offline": 0}
    for status, is_active, count_value in rows:
        count_int = int(count_value or 0)
        if not bool(is_active):
            continue
        counts["active_total"] += count_int
        status_key = str(status or "offline").lower()
        if status_key not in ("online", "busy", "offline"):
            status_key = "offline"
        counts[status_key] += count_int
    active_total = counts["active_total"]
    counts["coverage_percent"] = (
        round(((counts["online"] + counts["busy"]) / active_total) * 100, 1)
        if active_total > 0
        else None
    )
    return counts


def _snmp_diagnostics(
    db: Session,
    scope_type: str,
    scope_id: int | None,
    cutoff_naive: datetime,
) -> dict[str, Any]:
    diag_stmt = (
        select(func.max(ActionLog.id))
        .select_from(ActionLog)
        .where(
            ActionLog.action == "host.snmp_diagnostic",
            ActionLog.entity_type == "host",
            ActionLog.created_at >= cutoff_naive,
        )
    )
    host_conds = _host_conditions(scope_type, scope_id)
    if host_conds:
        diag_stmt = diag_stmt.join(Host, cast(ActionLog.entity_id, Integer) == Host.id).where(*host_conds)
    latest_ids = [int(value) for value in db.scalars(diag_stmt.group_by(ActionLog.entity_id)).all() if value is not None]
    counts = {"auth_failed": 0, "timeout": 0, "unsupported": 0, "other": 0}
    latest_by_host: dict[str, str] = {}
    if latest_ids:
        rows = db.scalars(select(ActionLog).where(ActionLog.id.in_(latest_ids))).all()
        for row in rows:
            meta = row.metadata_json
            if isinstance(meta, str):
                try:
                    meta = json.loads(meta)
                except Exception:
                    meta = {}
            status = str((meta or {}).get("status") or "other").strip().lower()
            if status not in ("auth_failed", "timeout", "unsupported"):
                status = "other"
            counts[status] += 1
            latest_by_host[str(row.entity_id or "")] = status
    return {
        "hosts_with_diagnostics": len(latest_by_host),
        "by_status": counts,
        "total_errors": sum(counts.values()),
        "note": "SNMP auth_failed/timeout/unsupported are diagnostic states and are not counted as host DOWN.",
    }


def build_executive_snapshot(
    db: Session,
    *,
    scope_type: str = "global",
    scope_id: int | None = None,
    time_range: str = "24h",
    language: str = "en",
    now: datetime | None = None,
) -> dict[str, Any]:
    reference = now or datetime.now(timezone.utc)
    cutoff = report_cutoff(time_range, reference)
    cutoff_naive = cutoff.replace(tzinfo=None)
    scope = _scope_meta(db, scope_type, scope_id)
    host_conds = _host_conditions(scope_type, scope_id)
    ack_policy = resolve_ack_policy_for_site(db, _scope_policy_site_id(db, scope_type, scope_id))

    status_rows = db.execute(
        select(Host.status, func.count(Host.id)).where(*host_conds).group_by(Host.status)
    ).all()
    host_status = {"up": 0, "down": 0, "unknown": 0}
    for status_value, count_value in status_rows:
        key = str(status_value or "unknown").lower()
        if key not in host_status:
            key = "unknown"
        host_status[key] += int(count_value or 0)
    total_hosts = sum(host_status.values())

    risk_rows = db.execute(
        select(Host.risk_level, func.count(Host.id)).where(*host_conds).group_by(Host.risk_level)
    ).all()
    risk_counts = {"critical": 0, "danger": 0, "warning": 0, "normal": 0}
    for level, count_value in risk_rows:
        key = str(level or "normal").lower()
        if key in risk_counts:
            risk_counts[key] += int(count_value or 0)

    open_ports = int(
        db.scalar(
            select(func.count(Port.id))
            .join(Host, Host.id == Port.host_id)
            .where(Port.state == "open", *host_conds)
        )
        or 0
    )

    has_nuclei = (
        db.scalar(
            select(HostNucleiScan.id)
            .join(Host, Host.id == HostNucleiScan.host_id)
            .where(*host_conds)
            .limit(1)
        )
        is not None
    )
    has_findings = (
        db.scalar(
            select(HostVulnerability.id)
            .join(Host, Host.id == HostVulnerability.host_id)
            .where(*host_conds)
            .limit(1)
        )
        is not None
    )
    vulnerabilities_scanned = bool(has_nuclei or has_findings)
    last_vuln_scan_raw = db.scalar(
        select(func.max(HostNucleiScan.created_at))
        .join(Host, Host.id == HostNucleiScan.host_id)
        .where(*host_conds)
    )
    if last_vuln_scan_raw is None and has_findings:
        last_vuln_scan_raw = db.scalar(
            select(func.max(HostVulnerability.last_seen_at))
            .join(Host, Host.id == HostVulnerability.host_id)
            .where(*host_conds)
        )

    open_vulns: int | None = None
    critical_vulns: int | None = None
    vuln_by_severity: dict[str, int] | None = None
    if vulnerabilities_scanned:
        vuln_rows = db.execute(
            select(Vulnerability.severity, func.count(HostVulnerability.id))
            .select_from(HostVulnerability)
            .join(Host, Host.id == HostVulnerability.host_id)
            .join(Vulnerability, Vulnerability.id == HostVulnerability.vulnerability_id)
            .where(HostVulnerability.status == "open", *host_conds)
            .group_by(Vulnerability.severity)
        ).all()
        vuln_by_severity = {}
        for severity, count_value in vuln_rows:
            key = str(severity or "none").lower()
            vuln_by_severity[key] = vuln_by_severity.get(key, 0) + int(count_value or 0)
        open_vulns = sum(vuln_by_severity.values())
        critical_vulns = int(vuln_by_severity.get("critical", 0))

    event_counts = _event_counts(db, scope_type, scope_id, cutoff_naive)
    severity_rows = db.execute(
        _scoped_event_select([NetworkChangeEvent.severity, func.count(NetworkChangeEvent.id)], scope_type, scope_id)
        .where(NetworkChangeEvent.acknowledged.is_(False))
        .group_by(NetworkChangeEvent.severity)
    ).all()
    unacked_by_severity: dict[str, int] = {}
    for severity, count_value in severity_rows:
        key = str(severity or "info").lower()
        unacked_by_severity[key] = unacked_by_severity.get(key, 0) + int(count_value or 0)

    top_type_rows = db.execute(
        _scoped_event_select(
            [NetworkChangeEvent.event_type, func.count(NetworkChangeEvent.id)],
            scope_type,
            scope_id,
        )
        .where(NetworkChangeEvent.detected_at >= cutoff_naive)
        .group_by(NetworkChangeEvent.event_type)
        .order_by(func.count(NetworkChangeEvent.id).desc(), NetworkChangeEvent.event_type.asc())
        .limit(10)
    ).all()
    top_types_in_range = [
        {"event_type": str(event_type), "count": int(count_value or 0)}
        for event_type, count_value in top_type_rows
    ]

    mass_rows = db.execute(
        _scoped_event_select(
            [NetworkChangeEvent.event_type, func.count(NetworkChangeEvent.id)],
            scope_type,
            scope_id,
        )
        .where(
            NetworkChangeEvent.detected_at >= cutoff_naive,
            NetworkChangeEvent.event_type.in_(MASS_ANOMALY_EVENT_TYPES),
        )
        .group_by(NetworkChangeEvent.event_type)
    ).all()
    threshold = int(ack_policy.get("bulk_spike_threshold") or 0)
    spikes = [
        {"event_type": str(event_type), "count": int(count_value or 0), "threshold": threshold}
        for event_type, count_value in mass_rows
        if threshold > 0 and int(count_value or 0) >= threshold
    ]

    denominator = max(int(host_status["up"]), 1)
    host_component = (
        risk_counts["critical"] * 10.0
        + risk_counts["danger"] * 6.0
        + risk_counts["warning"] * 3.0
    ) / denominator
    vuln_component = ((critical_vulns or 0) * 10.0) / denominator
    risk_score = round(min(10.0, max(0.0, host_component + vuln_component)), 1)
    availability_percent = (
        round((host_status["up"] / total_hosts) * 100, 1) if total_hosts > 0 else None
    )

    warnings: list[str] = []
    if not vulnerabilities_scanned:
        warnings.append(
            "Vulnerability scans not executed: open vulnerabilities are reported as N/A / Not scanned."
        )
    if not scope.get("exists", True):
        warnings.append("Configured report scope does not exist anymore.")

    snapshot = {
        "generated_at": _iso(reference),
        "language": language,
        "scope": scope,
        "time_range": {
            "key": time_range,
            "start": _iso(cutoff),
            "end": _iso(reference),
        },
        "ack_policy": ack_policy_metadata(ack_policy),
        "kpi": {
            "hosts_total": total_hosts,
            "hosts_up": int(host_status["up"]),
            "hosts_down": int(host_status["down"]),
            "hosts_unknown": int(host_status["unknown"]),
            "availability_percent": availability_percent,
            "critical_hosts": int(risk_counts["critical"]),
            "danger_hosts": int(risk_counts["danger"]),
            "warning_hosts": int(risk_counts["warning"]),
            "normal_hosts": int(risk_counts["normal"]),
            "open_ports": open_ports,
            "vulnerabilities_scanned": vulnerabilities_scanned,
            "vulnerability_scan_status": "scanned" if vulnerabilities_scanned else "not_scanned",
            "open_vulnerabilities": open_vulns,
            "critical_vulnerabilities": critical_vulns,
            "last_vulnerability_scan_at": _iso(last_vuln_scan_raw),
            "risk_score": risk_score,
            "events_in_range": int(event_counts["events_in_range"]),
            "unacknowledged_events": int(event_counts["unacknowledged_events"]),
            "unacknowledged_in_range": int(event_counts["unacknowledged_in_range"]),
            "actionable_unacked": int(event_counts["actionable_unacked"]),
            "actionable_unacked_in_range": int(event_counts["actionable_unacked_in_range"]),
            "background_unacked": int(event_counts["background_unacked"]),
            "background_unacked_in_range": int(event_counts["background_unacked_in_range"]),
        },
        "events": {
            "unacked_by_severity": unacked_by_severity,
            "top_types_in_range": top_types_in_range,
            "spikes": spikes,
        },
        "vulnerabilities": {
            "scanned": vulnerabilities_scanned,
            "scan_status": "scanned" if vulnerabilities_scanned else "not_scanned",
            "open_total": open_vulns,
            "by_severity": vuln_by_severity,
            "critical_open": critical_vulns,
            "last_scan_at": _iso(last_vuln_scan_raw),
        },
        "breakdown": {
            "top_degraded_networks": _top_degraded_networks(db, scope_type, scope_id),
            "blast_radius": _blast_radius(db, scope_type, scope_id),
        },
        "change_management": _change_management(db, scope_type, scope_id),
        "agents": _agent_coverage(db, scope_type, scope_id),
        "snmp": _snmp_diagnostics(db, scope_type, scope_id, cutoff_naive),
        "warnings": warnings,
    }
    return snapshot
