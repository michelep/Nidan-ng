# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Main REST API router for dashboard, events, networks, schedules, scans, hosts, ports, tags,
# notes, vulnerabilities, changes, intel, monitoring, notifications and logs.

"""
Router principale delle API REST di Nidan-ng.

Cosa fa questo codice:
- Espone gli endpoint per dashboard, eventi di rete e presa visione (`ack`).
- Gestisce reti di scansione, pianificazioni (`schedules` e `run-now`), avvio scansioni (`scans`)
  e consultazione dei risultati completi di un job (incluso `agent_name`).
- Gestisce inventario nodi (`hosts`), porte, storico porte, tag, assegnazioni, anagrafica/gruppi,
  riscontri vulnerabilità, change request/drift, cataloghi threat intel (CVE/CWE/tecnologie),
  trigger di sincronizzazione/enrichment e audit log (`ActionLog`).
"""

import json
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, delete, func, or_, select, text, update
from sqlalchemy.orm import Session, selectinload

from app.core.acl import require_acl
from app.core.ack_policy import (
    MASS_ANOMALY_EVENT_TYPES,
    MASS_ANOMALY_THRESHOLD,
    ack_policy_metadata,
    channel_policy_from_model,
    event_requires_ack,
    normalize_channel_policy,
    normalize_criticality,
    normalize_criticality_levels,
    resolve_ack_policy_for_site,
)
from app.core.config import settings
from app.core.crypto import encrypt_secret, has_secret
from app.core.database import get_db
from app.core.events import emit_event
from app.core.maintenance import (
    actionable_suppression_condition,
    active_windows,
    maintenance_context,
    maintenance_host_map,
    serialize_window,
)
from app.core.security import get_current_user
from app.enrichments.loader import run_enrichments_for_host
from app.intel.feed_sync import sync_cve_cwe_once
from app.models.models import (
    AckPolicy,
    ActionLog,
    ChangeHostLink,
    ChangeRequest,
    Contact,
    ContactGroup,
    ContactGroupMember,
    CveAffectedTechnology,
    CveEntry,
    CweEntry,
    Host,
    HostAssignment,
    HostCveMatch,
    HostFingerprint,
    HostMacHistory,
    HostMonitor,
    HostNucleiScan,
    HostScanObservation,
    HostNote,
    HostTechnology,
    HostTlsCertificate,
    HostVulnerability,
    MaintenanceWindow,
    MonitorCheck,
    NetworkChangeEvent,
    NotificationChannel,
    NotificationHistory,
    Port,
    PortHistory,
    ScanAgent,
    ScanJob,
    ScanNetwork,
    ScanSchedule,
    Site,
    SnmpProfile,
    Tag,
    Technology,
    TopologyEdge,
    User,
    UserGroup,
    UserGroupMember,
    Vulnerability,
    WebhookEndpoint,
    host_tags_table,
    scan_agent_networks_table,
)
from app.notifications.sender import send_notification
from app.scanner.banner_sanitizer import banner_payload, sanitize_label
from app.scanner.fingerprint_diagnostics import analyze_host_ports
from app.scanner.host_identity import resolve_hostname
from app.identity.service import get_host_identity_payload
from app.tech.service import normalize_host_technologies
from app.tls.service import serialize_tls_certificate
from app.scanner.job_timeout import expire_stale_scan_jobs
from app.scanner.scheduler_worker import compute_next_run as compute_scan_next_run
from app.scanner.scheduler_worker import is_valid_cron
from app.schemas.schemas import TechnologyTrackUpdate

router = APIRouter(prefix="/api/v1", tags=["nidan"])


# ============================================================================
# Helper Audit Log
# ============================================================================

def log_action(
    db: Session,
    *,
    user: User | None,
    action: str,
    description: str,
    entity_type: str | None = None,
    entity_id: str | int | None = None,
    metadata: dict[str, Any] | None = None,
    request: Request | None = None,
) -> None:
    client_ip = request.client.host if (request and request.client) else None
    db.add(
        ActionLog(
            user_id=user.id if user else None,
            username=user.username if user else None,
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id) if entity_id is not None else None,
            description=description[:500],
            metadata_json=metadata,
            ip_address=client_ip,
        )
    )


def _agent_network_ids(db: Session, agent_id: int) -> list[int]:
    rows = db.scalars(
        select(scan_agent_networks_table.c.network_id)
        .where(scan_agent_networks_table.c.agent_id == agent_id)
        .order_by(scan_agent_networks_table.c.network_id.asc())
    ).all()
    return [int(value) for value in rows]


# ============================================================================
# Schemi Pydantic
# ============================================================================

class NetworkCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    cidr: str = Field(..., min_length=3, max_length=64)
    description: str | None = None
    is_active: bool = True
    site_id: int | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    default_criticality: str = Field(
        default="normal", pattern="^(critical|important|relevant|normal|negligible)$"
    )


class NetworkUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    cidr: str | None = Field(default=None, min_length=3, max_length=64)
    description: str | None = None
    is_active: bool | None = None
    site_id: int | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    default_criticality: str | None = Field(
        default=None, pattern="^(critical|important|relevant|normal|negligible)$"
    )


class SiteCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    code: str | None = Field(default=None, max_length=64)
    parent_site_id: int | None = None
    description: str | None = None


class SnmpProfileCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    version: str = Field(default="v2c", pattern="^(v1|v2c|v3)$")
    security_level: str | None = Field(default=None, max_length=32)
    username: str | None = Field(default=None, max_length=120)
    auth_protocol: str | None = Field(default=None, max_length=32)
    priv_protocol: str | None = Field(default=None, max_length=32)
    community: str | None = Field(default=None, max_length=255)
    auth_password: str | None = Field(default=None, max_length=255)
    priv_password: str | None = Field(default=None, max_length=255)
    port: int = Field(default=161, ge=1, le=65535)
    timeout_seconds: float = Field(default=2.0, ge=0.2, le=30.0)
    retries: int = Field(default=1, ge=0, le=5)
    is_active: bool = True


class SnmpProfileUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    version: str | None = Field(default=None, pattern="^(v1|v2c|v3)$")
    security_level: str | None = Field(default=None, max_length=32)
    username: str | None = Field(default=None, max_length=120)
    auth_protocol: str | None = Field(default=None, max_length=32)
    priv_protocol: str | None = Field(default=None, max_length=32)
    community: str | None = Field(default=None, max_length=255)
    auth_password: str | None = Field(default=None, max_length=255)
    priv_password: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    timeout_seconds: float | None = Field(default=None, ge=0.2, le=30.0)
    retries: int | None = Field(default=None, ge=0, le=5)
    is_active: bool | None = None


class ScheduleCreateIn(BaseModel):
    network_id: int
    name: str = Field(..., min_length=2, max_length=150)
    scan_type: str = Field(default="both", pattern="^(tcp|udp|both)$")
    scan_mode: str = Field(default="standard", pattern="^(quick|standard|deep|banner_only)$")
    tcp_ports_spec: str = Field(default="22,80,443,3306,5432,8080", max_length=512)
    udp_ports_spec: str = Field(default="53,123,161", max_length=512)
    timeout_seconds: float = Field(default=1.0, ge=0.1, le=30.0)
    concurrency: int = Field(default=50, ge=1, le=500)
    schedule_type: str = Field(default="interval", pattern="^(manual|interval|cron)$")
    interval_minutes: int | None = Field(default=60, ge=1, le=10080)
    cron_expr: str | None = Field(default=None, max_length=100)
    is_enabled: bool = True


class ScheduleUpdateIn(BaseModel):
    network_id: int | None = None
    name: str | None = Field(default=None, min_length=2, max_length=150)
    scan_type: str | None = Field(default=None, pattern="^(tcp|udp|both)$")
    scan_mode: str | None = Field(default=None, pattern="^(quick|standard|deep|banner_only)$")
    tcp_ports_spec: str | None = Field(default=None, max_length=512)
    udp_ports_spec: str | None = Field(default=None, max_length=512)
    timeout_seconds: float | None = Field(default=None, ge=0.1, le=30.0)
    concurrency: int | None = Field(default=None, ge=1, le=500)
    schedule_type: str | None = Field(default=None, pattern="^(manual|interval|cron)$")
    interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    cron_expr: str | None = Field(default=None, max_length=100)
    is_enabled: bool | None = None


class ScanCreateIn(BaseModel):
    targets: str = Field(..., min_length=1)
    network_id: int | None = None
    agent_id: int | None = None
    scan_type: str = Field(default="both", pattern="^(tcp|udp|both)$")
    scan_mode: str = Field(default="standard", pattern="^(quick|standard|deep|banner_only)$")
    tcp_ports: str | None = None
    udp_ports: str | None = None
    timeout: float | None = Field(default=None, ge=0.1, le=30.0)


class TagAttachIn(BaseModel):
    tag_name: str = Field(..., min_length=1, max_length=80)
    color: str | None = Field(default=None, max_length=16)
    description: str | None = Field(default=None, max_length=255)


class HostNoteCreateIn(BaseModel):
    note: str = Field(..., min_length=1, max_length=5000)


class AssignmentCreateIn(BaseModel):
    assignment_kind: str = Field(..., pattern="^(user|contact|group)$")
    user_id: int | None = None
    contact_id: int | None = None
    group_id: int | None = None
    responsibility: str = Field(default="assignee", pattern="^(technical|administrative|assignee)$")
    notes: str | None = Field(default=None, max_length=500)


class ContactCreateIn(BaseModel):
    first_name: str = Field(..., min_length=1, max_length=120)
    last_name: str = Field(..., min_length=1, max_length=120)
    tax_code: str = Field(..., min_length=11, max_length=16)
    email: str = Field(..., min_length=4, max_length=255)
    notes: str | None = None
    user_id: int | None = None


class ContactUpdateIn(BaseModel):
    first_name: str | None = Field(default=None, min_length=1, max_length=120)
    last_name: str | None = Field(default=None, min_length=1, max_length=120)
    tax_code: str | None = Field(default=None, min_length=11, max_length=16)
    email: str | None = Field(default=None, min_length=4, max_length=255)
    notes: str | None = None
    is_active: bool | None = None
    group_ids: list[int] | None = None


class GroupCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str | None = None


class GroupMemberAddIn(BaseModel):
    member_type: str = Field(..., pattern="^(user|contact)$")
    user_id: int | None = None
    contact_id: int | None = None
    role_in_group: str = Field(default="member", max_length=80)


class HostVulnerabilityStatusIn(BaseModel):
    status: str = Field(..., pattern="^(open|mitigated|accepted_risk|false_positive|closed)$")
    notes: str | None = None


class ChangeRequestCreateIn(BaseModel):
    code: str = Field(..., min_length=2, max_length=64)
    title: str = Field(..., min_length=2, max_length=255)
    description: str | None = None
    change_type: str = Field(default="normal", pattern="^(standard|normal|emergency)$")
    status: str = Field(
        default="draft",
        pattern="^(draft|pending_approval|approved|in_progress|completed|rolled_back|rejected|cancelled)$",
    )
    planned_start_at: datetime | None = None
    planned_end_at: datetime | None = None


class ChangeHostLinkIn(BaseModel):
    host_id: int
    expected_changes: str | None = None
    notes: str | None = None


class ChangeDriftVerifyIn(BaseModel):
    drift_status: str = Field(..., pattern="^(pending|compliant|unexpected_drift|unverified)$")
    notes: str | None = None


class TechnologyCreateIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    vendor: str | None = Field(default=None, max_length=120)
    category: str = Field(
        default="other",
        pattern="^(os|web_server|database|runtime|network_service|other)$",
    )
    cpe_prefix: str | None = Field(default=None, max_length=255)
    is_tracked: bool = True


# ============================================================================
# Dashboard & Eventi di Rete
# ============================================================================

def _as_utc_aware(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


DASHBOARD_RANGE_SECONDS: dict[str, int] = {
    "15m": 15 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
    "7d": 7 * 24 * 60 * 60,
}


def _dashboard_range_cutoff(time_range: str, now: datetime) -> datetime:
    seconds = DASHBOARD_RANGE_SECONDS.get(time_range, DASHBOARD_RANGE_SECONDS["24h"])
    return (now - timedelta(seconds=seconds)).replace(tzinfo=None)


def _dashboard_mass_anomaly_types(
    db: Session,
    cutoff_naive: datetime,
    threshold: int = MASS_ANOMALY_THRESHOLD,
    site_id: int | None = None,
    network_id: int | None = None,
) -> dict[str, int]:
    if threshold <= 0:
        return {}
    stmt = (
        select(NetworkChangeEvent.event_type, func.count(NetworkChangeEvent.id))
        .select_from(NetworkChangeEvent)
        .where(
            NetworkChangeEvent.detected_at >= cutoff_naive,
            NetworkChangeEvent.event_type.in_(MASS_ANOMALY_EVENT_TYPES),
        )
    )
    if site_id is not None or network_id is not None:
        stmt = stmt.join(Host, Host.id == NetworkChangeEvent.host_id)
        if site_id is not None:
            stmt = stmt.where(Host.site_id == site_id)
        if network_id is not None:
            stmt = stmt.where(or_(NetworkChangeEvent.network_id == network_id, Host.network_id == network_id))
    rows = db.execute(stmt.group_by(NetworkChangeEvent.event_type)).all()
    return {
        str(event_type): int(count_value)
        for event_type, count_value in rows
        if int(count_value) >= threshold
    }


def _dashboard_host_scope(stmt, site_id: int | None = None, network_id: int | None = None):
    if site_id is not None:
        stmt = stmt.where(Host.site_id == site_id)
    if network_id is not None:
        stmt = stmt.where(Host.network_id == network_id)
    return stmt


def _dashboard_event_count(
    db: Session,
    *,
    acknowledged: bool | None = None,
    requires_ack: bool | None = None,
    since: datetime | None = None,
    site_id: int | None = None,
    network_id: int | None = None,
) -> int:
    stmt = select(func.count(NetworkChangeEvent.id)).select_from(NetworkChangeEvent)
    if site_id is not None or network_id is not None:
        stmt = stmt.join(Host, Host.id == NetworkChangeEvent.host_id)
    conditions = []
    if acknowledged is not None:
        conditions.append(NetworkChangeEvent.acknowledged.is_(acknowledged))
    if requires_ack is not None:
        conditions.append(NetworkChangeEvent.requires_ack.is_(requires_ack))
    if requires_ack is True:
        suppression = actionable_suppression_condition(db, NetworkChangeEvent)
        if suppression is True:
            return 0
        if suppression is not None:
            conditions.append(func.coalesce(suppression, False).is_(False))
    if since is not None:
        conditions.append(NetworkChangeEvent.detected_at >= since)
    if site_id is not None:
        conditions.append(Host.site_id == site_id)
    if network_id is not None:
        conditions.append(or_(NetworkChangeEvent.network_id == network_id, Host.network_id == network_id))
    if conditions:
        stmt = stmt.where(*conditions)
    return int(db.scalar(stmt) or 0)


@router.get("/dashboard/summary", dependencies=[Depends(require_acl("dashboard", "read"))])
def dashboard_summary(
    time_range: str = Query(default="24h", alias="range", pattern="^(15m|1h|24h|7d)$"),
    site_id: int | None = Query(default=None, ge=1),
    network_id: int | None = Query(default=None, ge=1),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    cutoff_naive = _dashboard_range_cutoff(time_range, now)
    ack_policy = resolve_ack_policy_for_site(db, site_id)

    host_scope = _dashboard_host_scope(select(Host.status, func.count(Host.id)), site_id, network_id)
    status_rows = db.execute(host_scope.group_by(Host.status)).all()
    host_status = {"up": 0, "down": 0, "unknown": 0}
    for status_value, count_value in status_rows:
        key = str(status_value)
        if key in host_status:
            host_status[key] = int(count_value)
    total_hosts = sum(host_status.values())
    hosts_up = host_status["up"]
    hosts_down = host_status["down"]
    hosts_unknown = host_status["unknown"]

    ports_stmt = select(func.count(Port.id)).join(Host, Host.id == Port.host_id).where(Port.state == "open")
    ports_stmt = _dashboard_host_scope(ports_stmt, site_id, network_id)
    open_ports = db.scalar(ports_stmt) or 0

    vulns_stmt = (
        select(func.count(HostVulnerability.id))
        .join(Host, Host.id == HostVulnerability.host_id)
        .where(HostVulnerability.status == "open")
    )
    vulns_stmt = _dashboard_host_scope(vulns_stmt, site_id, network_id)
    open_vulns = db.scalar(vulns_stmt) or 0

    nuclei_scan_stmt = select(HostNucleiScan.id).join(Host, Host.id == HostNucleiScan.host_id)
    nuclei_scan_stmt = _dashboard_host_scope(nuclei_scan_stmt, site_id, network_id)
    has_nuclei_scan = db.scalar(nuclei_scan_stmt.limit(1)) is not None
    vuln_finding_stmt = select(HostVulnerability.id).join(Host, Host.id == HostVulnerability.host_id)
    vuln_finding_stmt = _dashboard_host_scope(vuln_finding_stmt, site_id, network_id)
    has_vuln_findings = db.scalar(vuln_finding_stmt.limit(1)) is not None
    vulnerabilities_scanned = bool(has_nuclei_scan or has_vuln_findings)
    last_vuln_stmt = select(func.max(HostNucleiScan.created_at)).join(Host, Host.id == HostNucleiScan.host_id)
    last_vuln_scan_raw = db.scalar(_dashboard_host_scope(last_vuln_stmt, site_id, network_id))
    if last_vuln_scan_raw is None and has_vuln_findings:
        last_vuln_finding_stmt = select(func.max(HostVulnerability.last_seen_at)).join(
            Host, Host.id == HostVulnerability.host_id
        )
        last_vuln_scan_raw = db.scalar(_dashboard_host_scope(last_vuln_finding_stmt, site_id, network_id))
    last_vulnerability_scan_at = (
        _as_utc_aware(last_vuln_scan_raw) if last_vuln_scan_raw is not None else None
    )

    total_unacked = _dashboard_event_count(
        db, acknowledged=False, site_id=site_id, network_id=network_id
    )
    actionable_unacked = _dashboard_event_count(
        db, acknowledged=False, requires_ack=True, site_id=site_id, network_id=network_id
    )
    background_unacked = max(0, total_unacked - actionable_unacked)
    total_unacked_in_range = _dashboard_event_count(
        db, acknowledged=False, since=cutoff_naive, site_id=site_id, network_id=network_id
    )
    actionable_unacked_in_range = _dashboard_event_count(
        db,
        acknowledged=False,
        requires_ack=True,
        since=cutoff_naive,
        site_id=site_id,
        network_id=network_id,
    )
    events_in_range = _dashboard_event_count(
        db, since=cutoff_naive, site_id=site_id, network_id=network_id
    )

    agents_stmt = select(func.count(ScanAgent.id)).where(
        ScanAgent.is_active.is_(True), ScanAgent.status == "online"
    )
    if network_id is not None:
        agents_stmt = agents_stmt.where(
            ScanAgent.id.in_(
                select(scan_agent_networks_table.c.agent_id).where(
                    scan_agent_networks_table.c.network_id == network_id
                )
            )
        )
    online_agents = db.scalar(agents_stmt) or 0

    last_host_scan_stmt = select(func.max(Host.last_scanned_at))
    last_host_scan = db.scalar(_dashboard_host_scope(last_host_scan_stmt, site_id, network_id))
    last_job_stmt = select(func.max(ScanJob.finished_at)).where(ScanJob.status == "completed")
    if network_id is not None:
        last_job_stmt = last_job_stmt.where(ScanJob.network_id == network_id)
    last_job_finished = db.scalar(last_job_stmt)
    scan_candidates = [
        _as_utc_aware(value)
        for value in (last_host_scan, last_job_finished)
        if value is not None
    ]
    last_scan_at = max(scan_candidates) if scan_candidates else None

    last_agent_heartbeat_raw = db.scalar(
        select(func.max(ScanAgent.last_heartbeat)).where(ScanAgent.is_active.is_(True))
    )
    last_agent_heartbeat_at = (
        _as_utc_aware(last_agent_heartbeat_raw) if last_agent_heartbeat_raw is not None else None
    )

    risk_stmt = _dashboard_host_scope(select(Host.risk_level, func.count(Host.id)), site_id, network_id)
    risk_rows = db.execute(risk_stmt.group_by(Host.risk_level)).all()
    risk_counts = {"critical": 0, "danger": 0, "warning": 0, "normal": 0}
    for level, count_value in risk_rows:
        risk_counts[str(level)] = int(count_value)

    critical_vuln_stmt = (
        select(func.count(HostVulnerability.id))
        .join(Host, Host.id == HostVulnerability.host_id)
        .join(Vulnerability, Vulnerability.id == HostVulnerability.vulnerability_id)
        .where(
            HostVulnerability.status == "open",
            Vulnerability.severity == "critical",
        )
    )
    critical_vulnerabilities = db.scalar(
        _dashboard_host_scope(critical_vuln_stmt, site_id, network_id)
    ) or 0

    maintenance_items = [serialize_window(window) for window in active_windows(db)]
    denominator = max(int(hosts_up), 1)
    host_component = (
        risk_counts["critical"] * 10.0
        + risk_counts["danger"] * 6.0
        + risk_counts["warning"] * 3.0
    ) / denominator
    vuln_component = (int(critical_vulnerabilities) * 10.0) / denominator
    risk_score = round(min(10.0, max(0.0, host_component + vuln_component)), 1)

    return {
        "range": time_range,
        "site_id": site_id,
        "network_id": network_id,
        "total_hosts": int(total_hosts),
        "hosts_up": int(hosts_up),
        "hosts_down": int(hosts_down),
        "hosts_unknown": int(hosts_unknown),
        "open_ports": int(open_ports),
        "open_vulnerabilities": int(open_vulns),
        "vulnerabilities_scanned": vulnerabilities_scanned,
        "last_vulnerability_scan_at": last_vulnerability_scan_at,
        "unacknowledged_events": int(total_unacked),
        "actionable_unacked_events": int(actionable_unacked),
        "background_unacked_events": int(background_unacked),
        "events_in_range": int(events_in_range),
        "unacknowledged_events_in_range": int(total_unacked_in_range),
        "actionable_unacked_events_in_range": int(actionable_unacked_in_range),
        "ack_policy": ack_policy_metadata(ack_policy),
        "online_agents": int(online_agents),
        "last_scan_at": last_scan_at,
        "last_agent_heartbeat_at": last_agent_heartbeat_at,
        "active_ips": int(hosts_up),
        "critical_hosts": risk_counts["critical"],
        "danger_hosts": risk_counts["danger"],
        "warning_hosts": risk_counts["warning"],
        "critical_vulnerabilities": int(critical_vulnerabilities),
        "risk_score": risk_score,
        "maintenance_active_count": len(maintenance_items),
        "maintenance_windows": maintenance_items,
    }


@router.get("/dashboard/charts", dependencies=[Depends(require_acl("dashboard", "read"))])
def dashboard_charts(
    time_range: str = Query(default="24h", alias="range", pattern="^(15m|1h|24h|7d)$"),
    site_id: int | None = Query(default=None, ge=1),
    network_id: int | None = Query(default=None, ge=1),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    cutoff_naive = _dashboard_range_cutoff(time_range, now)
    ack_policy = resolve_ack_policy_for_site(db, site_id)

    active_stmt = _dashboard_host_scope(select(Host).where(Host.status == "up"), site_id, network_id)
    active_hosts = db.scalars(active_stmt.order_by(Host.ip_address.asc())).all()
    active_maintenance = maintenance_host_map(db, [h.id for h in active_hosts])
    active_ips = []
    for h in active_hosts:
        maint = active_maintenance.get(h.id)
        item = {
            "id": h.id,
            "ip_address": h.ip_address,
            "hostname": h.hostname,
            "criticality": h.criticality,
            "status": h.status,
            "site_id": h.site_id,
            "network_id": h.network_id,
            "device_role": h.device_role,
            "last_seen_at": _as_utc_aware(h.last_seen_at) if h.last_seen_at is not None else None,
            "last_scanned_at": _as_utc_aware(h.last_scanned_at) if h.last_scanned_at is not None else None,
            "in_maintenance": bool(maint),
            "maintenance_windows": maint.get("windows", []) if maint else [],
        }
        active_ips.append(item)

    status_stmt = _dashboard_host_scope(select(Host.status, func.count(Host.id)), site_id, network_id)
    status_rows = db.execute(status_stmt.group_by(Host.status)).all()
    host_status = {"up": 0, "down": 0, "unknown": 0}
    for status_value, count_value in status_rows:
        key = str(status_value)
        if key in host_status:
            host_status[key] = int(count_value)

    needs_attention: list[dict[str, Any]] = []
    seen_host_ids: set[int] = set()
    mass_anomaly_counts = _dashboard_mass_anomaly_types(
        db,
        cutoff_naive,
        threshold=int(ack_policy.get("bulk_spike_threshold") or 0),
        site_id=site_id,
        network_id=network_id,
    )
    down_stmt = select(NetworkChangeEvent).where(
        NetworkChangeEvent.event_type == "host_down",
        NetworkChangeEvent.detected_at >= cutoff_naive,
    )
    if site_id is not None or network_id is not None:
        down_stmt = down_stmt.join(Host, Host.id == NetworkChangeEvent.host_id)
        if site_id is not None:
            down_stmt = down_stmt.where(Host.site_id == site_id)
        if network_id is not None:
            down_stmt = down_stmt.where(or_(NetworkChangeEvent.network_id == network_id, Host.network_id == network_id))
    down_events = db.scalars(
        down_stmt.order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc()).limit(20)
    ).all()
    for event in down_events:
        host = db.get(Host, event.host_id) if event.host_id else db.scalar(
            select(Host).where(Host.ip_address == event.ip_address)
        )
        if host is None or host.id in seen_host_ids or host.status != "down":
            continue
        if site_id is not None and host.site_id != site_id:
            continue
        if network_id is not None and host.network_id != network_id:
            continue
        seen_host_ids.add(host.id)
        needs_attention.append(
            {
                "kind": "down",
                "host_id": host.id,
                "ip_address": host.ip_address,
                "hostname": host.hostname,
                "status": host.status,
                "group": "host_down",
                "detected_at": _as_utc_aware(event.detected_at),
                "summary": event.summary,
            }
        )
        if len(needs_attention) >= 5:
            break

    if len(needs_attention) < 5:
        new_stmt = _dashboard_host_scope(
            select(Host).where(Host.first_seen_at >= cutoff_naive, Host.criticality == "normal"),
            site_id,
            network_id,
        )
        new_hosts = db.scalars(new_stmt.order_by(Host.first_seen_at.desc(), Host.id.desc()).limit(10)).all()
        for host in new_hosts:
            if len(needs_attention) >= 5:
                break
            if host.id in seen_host_ids:
                continue
            seen_host_ids.add(host.id)
            needs_attention.append(
                {
                    "kind": "unclassified",
                    "host_id": host.id,
                    "ip_address": host.ip_address,
                    "hostname": host.hostname,
                    "status": host.status,
                    "group": "new_unclassified",
                    "detected_at": _as_utc_aware(host.first_seen_at) if host.first_seen_at is not None else None,
                    "summary": None,
                }
            )

    for event_type, count_value in mass_anomaly_counts.items():
        if len(needs_attention) >= 5:
            break
        needs_attention.append(
            {
                "kind": "event_spike",
                "host_id": None,
                "ip_address": None,
                "hostname": None,
                "status": None,
                "group": str(event_type),
                "detected_at": None,
                "summary": f"{event_type}: {count_value} eventi nel periodo",
                "event_type": event_type,
                "event_count": int(count_value),
            }
        )

    service_stmt = (
        select(
            func.lower(Port.service_name).label("service_name"),
            func.count(Port.id).label("port_count"),
            func.count(func.distinct(Port.host_id)).label("host_count"),
            func.sum(case((Port.protocol == "tcp", 1), else_=0)).label("tcp_count"),
            func.sum(case((Port.protocol == "udp", 1), else_=0)).label("udp_count"),
        )
        .select_from(Port)
        .where(Port.state == "open", Port.service_name.is_not(None), Port.service_name != "")
    )
    if site_id is not None or network_id is not None:
        service_stmt = service_stmt.join(Host, Host.id == Port.host_id)
        if site_id is not None:
            service_stmt = service_stmt.where(Host.site_id == site_id)
        if network_id is not None:
            service_stmt = service_stmt.where(Host.network_id == network_id)
    service_rows = db.execute(
        service_stmt.group_by(func.lower(Port.service_name))
        .order_by(func.count(Port.id).desc(), func.lower(Port.service_name).asc())
        .limit(10)
    ).all()
    top_services = [
        {
            "service_name": str(row.service_name),
            "port_count": int(row.port_count or 0),
            "host_count": int(row.host_count or 0),
            "tcp_count": int(row.tcp_count or 0),
            "udp_count": int(row.udp_count or 0),
        }
        for row in service_rows
    ]

    return {
        "range": time_range,
        "site_id": site_id,
        "network_id": network_id,
        "host_status": host_status,
        "active_ips": active_ips,
        "active_ips_total": len(active_ips),
        "needs_attention": needs_attention,
        "top_services": top_services,
    }


@router.get("/dashboard/critical-hosts", dependencies=[Depends(require_acl("dashboard", "read"))])
def dashboard_critical_hosts(
    site_id: int | None = Query(default=None, ge=1),
    network_id: int | None = Query(default=None, ge=1),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    today = now.date()
    days = [today - timedelta(days=offset) for offset in range(29, -1, -1)]
    day_to_index = {day: index for index, day in enumerate(days)}
    window_start = datetime(days[0].year, days[0].month, days[0].day, tzinfo=timezone.utc)
    window_start_naive = window_start.replace(tzinfo=None)

    hosts_stmt = _dashboard_host_scope(
        select(Host).where(Host.criticality == "critical"), site_id, network_id
    )
    hosts = db.scalars(hosts_stmt.order_by(Host.ip_address.asc())).all()
    if not hosts:
        return []

    host_ids = [host.id for host in hosts]
    monitor_counts = dict(
        db.execute(
            select(HostMonitor.host_id, func.count(HostMonitor.id))
            .where(HostMonitor.host_id.in_(host_ids))
            .group_by(HostMonitor.host_id)
        ).all()
    )

    checks = db.execute(
        select(MonitorCheck.host_id, MonitorCheck.checked_at, MonitorCheck.ok).where(
            MonitorCheck.host_id.in_(host_ids),
            MonitorCheck.checked_at >= window_start_naive,
        )
    ).all()

    buckets: dict[int, list[list[int]]] = {
        host_id: [[0, 0] for _ in days] for host_id in host_ids
    }
    for host_id, checked_at, ok in checks:
        if checked_at is None:
            continue
        index = day_to_index.get(_as_utc_aware(checked_at).date())
        if index is None:
            continue
        buckets[host_id][index][1] += 1
        if ok:
            buckets[host_id][index][0] += 1

    result = []
    for host in hosts:
        daily = []
        total_ok = 0
        total_checks = 0
        for index, day in enumerate(days):
            ok_count, check_count = buckets[host.id][index]
            total_ok += ok_count
            total_checks += check_count
            if check_count == 0:
                status = "nodata"
                availability = None
            else:
                availability = round((ok_count / check_count) * 100, 1)
                status = "up" if ok_count == check_count else ("down" if ok_count == 0 else "degraded")
            daily.append(
                {
                    "date": day.isoformat(),
                    "availability": availability,
                    "status": status,
                    "checks": check_count,
                }
            )
        result.append(
            {
                "host_id": host.id,
                "ip_address": host.ip_address,
                "hostname": host.hostname,
                "status": host.status,
                "monitor_count": int(monitor_counts.get(host.id, 0)),
                "availability_percent": round((total_ok / total_checks) * 100, 1)
                if total_checks
                else None,
                "checks_total": total_checks,
                "daily": daily,
            }
        )
    return result


def _serialize_network_event(
    event: NetworkChangeEvent,
    host_criticality: str | None = None,
    network_name: str | None = None,
) -> dict[str, Any]:
    return {
        "id": event.id,
        "scan_job_id": event.scan_job_id,
        "network_id": event.network_id,
        "network_name": network_name,
        "host_id": event.host_id,
        "port_id": event.port_id,
        "event_type": event.event_type,
        "severity": str(event.severity or "info"),
        "requires_ack": bool(event.requires_ack),
        "ip_address": event.ip_address,
        "port_number": event.port_number,
        "protocol": event.protocol,
        "summary": event.summary,
        "details_json": event.details_json,
        "host_criticality": normalize_criticality(host_criticality),
        "acknowledged": bool(event.acknowledged),
        "acknowledged_by": event.acknowledged_by,
        "acknowledged_at": event.acknowledged_at,
        "detected_at": event.detected_at,
    }


@router.get("/events", dependencies=[Depends(require_acl("dashboard", "read"))])
def list_events(
    only_unacknowledged: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    stmt = (
        select(NetworkChangeEvent, Host.criticality, ScanNetwork.name)
        .outerjoin(Host, Host.id == NetworkChangeEvent.host_id)
        .outerjoin(
            ScanNetwork,
            ScanNetwork.id == func.coalesce(NetworkChangeEvent.network_id, Host.network_id),
        )
    )
    if only_unacknowledged:
        stmt = stmt.where(NetworkChangeEvent.acknowledged.is_(False))
    rows = db.execute(
        stmt.order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc()).limit(limit)
    ).all()
    return [
        _serialize_network_event(event, host_criticality, network_name)
        for event, host_criticality, network_name in rows
    ]


@router.get("/events/paged", dependencies=[Depends(require_acl("dashboard", "read"))])
def list_events_paged(
    only_unacknowledged: bool = Query(default=False),
    q: str | None = Query(default=None, max_length=200),
    sort: str = Query(default="detected_at"),
    dir: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    filters = []
    if only_unacknowledged:
        filters.append(NetworkChangeEvent.acknowledged.is_(False))

    query_text = (q or "").strip().lower()
    if query_text:
        like = f"%{query_text}%"
        conditions = [
            func.lower(NetworkChangeEvent.event_type).like(like),
            func.lower(NetworkChangeEvent.ip_address).like(like),
            func.lower(NetworkChangeEvent.summary).like(like),
            func.lower(func.coalesce(ScanNetwork.name, "")).like(like),
        ]
        if query_text.isdigit():
            numeric = int(query_text)
            conditions.append(NetworkChangeEvent.id == numeric)
            conditions.append(NetworkChangeEvent.port_number == numeric)
        filters.append(or_(*conditions))

    sort_columns = {
        "id": NetworkChangeEvent.id,
        "detected_at": NetworkChangeEvent.detected_at,
        "event_type": NetworkChangeEvent.event_type,
        "network_name": func.coalesce(ScanNetwork.name, ""),
        "ip_address": NetworkChangeEvent.ip_address,
        "summary": NetworkChangeEvent.summary,
        "acknowledged": NetworkChangeEvent.acknowledged,
    }
    sort_column = sort_columns.get(sort, NetworkChangeEvent.detected_at)
    order_clause = sort_column.asc() if dir == "asc" else sort_column.desc()

    join_host = Host.id == NetworkChangeEvent.host_id
    join_network = ScanNetwork.id == func.coalesce(NetworkChangeEvent.network_id, Host.network_id)
    total = (
        db.scalar(
            select(func.count(NetworkChangeEvent.id))
            .select_from(NetworkChangeEvent)
            .outerjoin(Host, join_host)
            .outerjoin(ScanNetwork, join_network)
            .where(*filters)
        )
        or 0
    )
    rows = db.execute(
        select(NetworkChangeEvent, Host.criticality, ScanNetwork.name)
        .outerjoin(Host, join_host)
        .outerjoin(ScanNetwork, join_network)
        .where(*filters)
        .order_by(order_clause, NetworkChangeEvent.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": [
            _serialize_network_event(event, host_criticality, network_name)
            for event, host_criticality, network_name in rows
        ],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.post("/events/ack-all")
def acknowledge_all_events(
    request: Request,
    current_user: User = Depends(require_acl("dashboard", "write")),
    db: Session = Depends(get_db),
):
    event_ids = db.scalars(
        select(NetworkChangeEvent.id).where(
            NetworkChangeEvent.acknowledged.is_(False),
            NetworkChangeEvent.requires_ack.is_(True),
        )
    ).all()
    count = len(event_ids)
    if count == 0:
        return {"acknowledged": 0, "count": 0}
    now = datetime.now(timezone.utc)
    db.execute(
        update(NetworkChangeEvent)
        .where(NetworkChangeEvent.id.in_(event_ids))
        .values(
            acknowledged=True,
            acknowledged_by=current_user.id,
            acknowledged_at=now,
        )
    )
    log_action(
        db,
        user=current_user,
        action="event.ack_all",
        description=f"Segnati come gestiti {count} eventi in attesa di ACK",
        entity_type="network_event",
        metadata={"count": count},
        request=request,
    )
    db.commit()
    return {"acknowledged": count, "count": count}


@router.post("/events/{event_id}/ack")
def acknowledge_event(
    event_id: int,
    request: Request,
    current_user: User = Depends(require_acl("dashboard", "write")),
    db: Session = Depends(get_db),
):
    event = db.get(NetworkChangeEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Evento non trovato")

    if not event.acknowledged:
        event.acknowledged = True
        event.acknowledged_by = current_user.id
        event.acknowledged_at = datetime.now(timezone.utc)
        log_action(
            db,
            user=current_user,
            action="event.ack",
            description=f"Evento #{event.id} segnato come gestito",
            entity_type="network_event",
            entity_id=event.id,
            metadata={
                "event_type": event.event_type,
                "ip_address": event.ip_address,
                "summary": event.summary[:200],
            },
            request=request,
        )
        db.commit()
        db.refresh(event)

    return {
        "id": event.id,
        "acknowledged": bool(event.acknowledged),
        "acknowledged_at": event.acknowledged_at,
    }


# ============================================================================
# Reti di Scansione
# ============================================================================

@router.get("/networks", dependencies=[Depends(require_acl("networks", "read"))])
def list_networks(
    q: str | None = Query(default=None, max_length=200),
    site_id: int | None = Query(default=None, ge=1),
    limit: int | None = Query(default=None, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = select(ScanNetwork)
    if q is not None and q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(ScanNetwork.name).like(like),
                func.lower(ScanNetwork.cidr).like(like),
            )
        )
    if site_id is not None:
        stmt = stmt.where(ScanNetwork.site_id == site_id)
    stmt = stmt.order_by(ScanNetwork.name.asc(), ScanNetwork.id.asc())
    if limit is not None:
        stmt = stmt.limit(limit).offset(offset)
    rows = db.scalars(stmt).all()
    network_ids = [n.id for n in rows]
    next_runs = {}
    if network_ids:
        next_runs = dict(
            db.execute(
                select(ScanSchedule.network_id, func.min(ScanSchedule.next_run_at))
                .where(
                    ScanSchedule.network_id.in_(network_ids),
                    ScanSchedule.is_enabled.is_(True),
                    ScanSchedule.next_run_at.is_not(None),
                )
                .group_by(ScanSchedule.network_id)
            ).all()
        )
    return [
        {
            "id": n.id,
            "name": n.name,
            "site_id": n.site_id,
            "vlan_id": n.vlan_id,
            "default_criticality": n.default_criticality,
            "cidr": n.cidr,
            "description": n.description,
            "is_active": bool(n.is_active),
            "created_at": n.created_at,
            "next_scan_at": next_runs.get(n.id),
        }
        for n in rows
    ]


@router.post("/networks", status_code=201)
def create_network(
    payload: NetworkCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("networks", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    clean_cidr = payload.cidr.strip()
    if db.scalar(select(ScanNetwork).where(ScanNetwork.name == clean_name)):
        raise HTTPException(status_code=409, detail="Esiste già una rete con questo nome")

    if payload.site_id is not None and db.get(Site, payload.site_id) is None:
        raise HTTPException(status_code=404, detail="Sito non trovato")

    net = ScanNetwork(
        name=clean_name,
        site_id=payload.site_id,
        vlan_id=payload.vlan_id,
        default_criticality=payload.default_criticality,
        cidr=clean_cidr,
        description=payload.description.strip() if payload.description else None,
        is_active=payload.is_active,
        created_by=current_user.id,
    )
    db.add(net)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="network.create",
        description=f"Creata rete '{net.name}' ({net.cidr})",
        entity_type="network",
        entity_id=net.id,
        metadata={"cidr": net.cidr},
        request=request,
    )
    db.commit()
    db.refresh(net)
    return {
        "id": net.id,
        "name": net.name,
        "site_id": net.site_id,
        "vlan_id": net.vlan_id,
        "default_criticality": net.default_criticality,
        "cidr": net.cidr,
        "is_active": bool(net.is_active),
    }


@router.patch("/networks/{network_id}")
def update_network(
    network_id: int,
    payload: NetworkUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("networks", "write")),
    db: Session = Depends(get_db),
):
    net = db.get(ScanNetwork, network_id)
    if net is None:
        raise HTTPException(status_code=404, detail="Rete di scansione non trovata")

    fields_set = payload.model_fields_set
    if "name" in fields_set and payload.name is not None:
        clean_name = payload.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="Nome rete non valido")
        duplicate = db.scalar(
            select(ScanNetwork).where(
                ScanNetwork.name == clean_name,
                ScanNetwork.id != network_id,
            )
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="Esiste già una rete con questo nome")
        net.name = clean_name

    if "cidr" in fields_set and payload.cidr is not None:
        clean_cidr = payload.cidr.strip()
        if not clean_cidr:
            raise HTTPException(status_code=400, detail="CIDR rete non valido")
        net.cidr = clean_cidr

    if "description" in fields_set:
        clean_description = payload.description.strip() if payload.description else ""
        net.description = clean_description if clean_description else None

    if "is_active" in fields_set and payload.is_active is not None:
        net.is_active = payload.is_active

    if "site_id" in fields_set:
        if payload.site_id is None:
            net.site_id = None
        else:
            if db.get(Site, payload.site_id) is None:
                raise HTTPException(status_code=404, detail="Sito non trovato")
            net.site_id = payload.site_id

    if "vlan_id" in fields_set:
        net.vlan_id = payload.vlan_id

    if "default_criticality" in fields_set and payload.default_criticality is not None:
        net.default_criticality = payload.default_criticality

    log_action(
        db,
        user=current_user,
        action="network.update",
        description=f"Aggiornata rete '{net.name}' ({net.cidr})",
        entity_type="network",
        entity_id=net.id,
        metadata={"cidr": net.cidr, "site_id": net.site_id, "is_active": bool(net.is_active)},
        request=request,
    )
    db.commit()
    db.refresh(net)
    return {
        "id": net.id,
        "name": net.name,
        "site_id": net.site_id,
        "vlan_id": net.vlan_id,
        "default_criticality": net.default_criticality,
        "cidr": net.cidr,
        "description": net.description,
        "is_active": bool(net.is_active),
    }


@router.delete("/networks/{network_id}")
def delete_network(
    network_id: int,
    request: Request,
    current_user: User = Depends(require_acl("networks", "write")),
    db: Session = Depends(get_db),
):
    net = db.get(ScanNetwork, network_id)
    if net is None:
        raise HTTPException(status_code=404, detail="Rete di scansione non trovata")

    name = net.name
    cidr = net.cidr
    db.delete(net)
    log_action(
        db,
        user=current_user,
        action="network.delete",
        description=f"Rimossa rete '{name}' ({cidr})",
        entity_type="network",
        entity_id=network_id,
        metadata={"cidr": cidr},
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": network_id, "name": name, "cidr": cidr}


# ============================================================================
# Pianificazioni Scansioni
# ============================================================================

def _normalize_port_spec(raw: str | None, label: str) -> str:
    clean = str(raw or "").strip()
    if not clean:
        return ""
    intervals: list[tuple[int, int]] = []
    invalid: list[str] = []
    for token in re.split(r"[\s,]+", clean):
        if not token:
            continue
        match = re.match(r"^(\d{1,5})(?:-(\d{1,5}))?$", token)
        if not match:
            invalid.append(token)
            continue
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) is not None else start
        if start < 1 or end < 1 or start > 65535 or end > 65535 or start > end:
            invalid.append(token)
            continue
        intervals.append((start, end))
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Porte {label} non valide: {', '.join(invalid)}",
        )
    if not intervals:
        return ""
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for start, end in intervals[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return ",".join(
        str(start) if start == end else f"{start}-{end}"
        for start, end in merged
    )


def _validate_schedule_timing(
    schedule_type: str,
    interval_minutes: int | None,
    cron_expr: str | None,
) -> tuple[int | None, str | None]:
    if schedule_type == "interval":
        if interval_minutes is None or interval_minutes < 1 or interval_minutes > 10080:
            raise HTTPException(
                status_code=400,
                detail="Intervallo pianificazione non valido (1-10080 minuti)",
            )
        return int(interval_minutes), None
    if schedule_type == "cron":
        expression = str(cron_expr or "").strip()
        if not expression:
            raise HTTPException(
                status_code=400,
                detail="Espressione cron obbligatoria per pianificazioni cron",
            )
        if not is_valid_cron(expression):
            raise HTTPException(status_code=400, detail="Espressione cron non valida")
        return None, expression
    return None, None


@router.get("/schedules/preview", dependencies=[Depends(require_acl("schedules", "read"))])
def preview_schedule(
    schedule_type: str = Query(default="interval"),
    interval_minutes: int | None = Query(default=None),
    cron_expr: str | None = Query(default=None, max_length=100),
    is_enabled: bool = Query(default=True),
):
    if schedule_type not in ("manual", "interval", "cron"):
        raise HTTPException(status_code=400, detail="Tipo tempistica non valido")
    normalized_interval, normalized_cron = _validate_schedule_timing(
        schedule_type, interval_minutes, cron_expr
    )
    next_run_at = None
    if is_enabled:
        next_run_at = compute_scan_next_run(
            {
                "id": 0,
                "schedule_type": schedule_type,
                "interval_minutes": normalized_interval,
                "cron_expr": normalized_cron,
            },
            datetime.now(timezone.utc),
        )
    return {
        "schedule_type": schedule_type,
        "interval_minutes": normalized_interval,
        "cron_expr": normalized_cron,
        "next_run_at": next_run_at,
    }


@router.get("/schedules", dependencies=[Depends(require_acl("schedules", "read"))])
def list_schedules(db: Session = Depends(get_db)):
    rows = db.execute(
        text(
            """
            SELECT s.id, s.network_id, n.name AS network_name, n.cidr AS network_cidr,
                   n.site_id AS network_site_id, st.name AS network_site_name,
                   s.name, s.scan_type, s.scan_mode, s.tcp_ports_spec, s.udp_ports_spec,
                   s.timeout_seconds, s.concurrency, s.schedule_type, s.interval_minutes,
                   s.cron_expr, s.is_enabled, s.last_run_at, s.next_run_at
            FROM scan_schedules s
            JOIN scan_networks n ON n.id = s.network_id
            LEFT JOIN sites st ON st.id = n.site_id
            ORDER BY s.id DESC
            """
        )
    ).mappings().all()
    network_ids = sorted({int(row["network_id"]) for row in rows if row.get("network_id")})
    agent_map: dict[int, dict[str, Any]] = {}
    if network_ids:
        agent_rows = db.execute(
            select(
                scan_agent_networks_table.c.network_id,
                ScanAgent.name,
                ScanAgent.zone_label,
                ScanAgent.snmp_profile_id,
            )
            .join(ScanAgent, ScanAgent.id == scan_agent_networks_table.c.agent_id)
            .where(
                ScanAgent.is_active.is_(True),
                scan_agent_networks_table.c.network_id.in_(network_ids),
            )
            .order_by(ScanAgent.name.asc())
        ).all()
        for network_id, name, zone_label, snmp_profile_id in agent_rows:
            bucket = agent_map.setdefault(
                int(network_id),
                {"names": [], "has_snmp_agent": False, "has_active_agent": True},
            )
            label = str(name or "")
            if zone_label:
                label = f"{label} [{zone_label}]"
            if label and label not in bucket["names"]:
                bucket["names"].append(label)
            if snmp_profile_id is not None:
                bucket["has_snmp_agent"] = True
    out = []
    for row in rows:
        item = dict(row)
        bucket = agent_map.get(int(item.get("network_id") or 0), {})
        item["network_agents"] = ", ".join(bucket.get("names", []))
        item["network_has_active_agent"] = bool(bucket.get("has_active_agent"))
        item["network_has_snmp_agent"] = bool(bucket.get("has_snmp_agent"))
        out.append(item)
    return out


@router.post("/schedules", status_code=201)
def create_schedule(
    payload: ScheduleCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("schedules", "write")),
    db: Session = Depends(get_db),
):
    net = db.scalar(select(ScanNetwork).where(ScanNetwork.id == payload.network_id))
    if not net:
        raise HTTPException(status_code=404, detail="Rete di scansione non trovata")

    tcp_ports_spec = _normalize_port_spec(payload.tcp_ports_spec, "TCP")
    udp_ports_spec = _normalize_port_spec(payload.udp_ports_spec, "UDP")
    interval_minutes, cron_expr = _validate_schedule_timing(
        payload.schedule_type, payload.interval_minutes, payload.cron_expr
    )
    next_run = None
    if payload.is_enabled:
        next_run = compute_scan_next_run(
            {
                "id": 0,
                "schedule_type": payload.schedule_type,
                "interval_minutes": interval_minutes,
                "cron_expr": cron_expr,
            },
            datetime.now(timezone.utc),
        )

    sched = ScanSchedule(
        network_id=payload.network_id,
        name=payload.name.strip(),
        scan_type=payload.scan_type,
        scan_mode=payload.scan_mode,
        tcp_ports_spec=tcp_ports_spec,
        udp_ports_spec=udp_ports_spec,
        timeout_seconds=payload.timeout_seconds,
        concurrency=payload.concurrency,
        schedule_type=payload.schedule_type,
        interval_minutes=interval_minutes,
        cron_expr=cron_expr,
        is_enabled=payload.is_enabled,
        next_run_at=next_run,
        created_by=current_user.id,
    )
    db.add(sched)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="schedule.create",
        description=f"Creata pianificazione '{sched.name}' su rete '{net.name}'",
        entity_type="schedule",
        entity_id=sched.id,
        metadata={"network_id": net.id, "scan_mode": sched.scan_mode},
        request=request,
    )
    db.commit()
    db.refresh(sched)
    return {"id": sched.id, "name": sched.name, "network_id": sched.network_id}


def _serialize_scan_schedule(schedule: ScanSchedule) -> dict[str, Any]:
    return {
        "id": schedule.id,
        "network_id": schedule.network_id,
        "name": schedule.name,
        "scan_type": schedule.scan_type,
        "scan_mode": schedule.scan_mode,
        "tcp_ports_spec": schedule.tcp_ports_spec,
        "udp_ports_spec": schedule.udp_ports_spec,
        "timeout_seconds": float(schedule.timeout_seconds) if schedule.timeout_seconds is not None else None,
        "concurrency": schedule.concurrency,
        "schedule_type": schedule.schedule_type,
        "interval_minutes": schedule.interval_minutes,
        "cron_expr": schedule.cron_expr,
        "is_enabled": bool(schedule.is_enabled),
        "last_run_at": schedule.last_run_at,
        "next_run_at": schedule.next_run_at,
    }


@router.patch("/schedules/{schedule_id}")
def update_schedule(
    schedule_id: int,
    payload: ScheduleUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("schedules", "write")),
    db: Session = Depends(get_db),
):
    sched = db.get(ScanSchedule, schedule_id)
    if sched is None:
        raise HTTPException(status_code=404, detail="Pianificazione non trovata")

    fields_set = payload.model_fields_set

    if "network_id" in fields_set and payload.network_id is not None:
        net = db.get(ScanNetwork, payload.network_id)
        if net is None:
            raise HTTPException(status_code=404, detail="Rete di scansione non trovata")
        sched.network_id = payload.network_id

    if "name" in fields_set and payload.name is not None:
        clean_name = payload.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="Nome pianificazione non valido")
        sched.name = clean_name

    if "scan_type" in fields_set and payload.scan_type is not None:
        sched.scan_type = payload.scan_type
    if "scan_mode" in fields_set and payload.scan_mode is not None:
        sched.scan_mode = payload.scan_mode
    if "tcp_ports_spec" in fields_set and payload.tcp_ports_spec is not None:
        sched.tcp_ports_spec = _normalize_port_spec(payload.tcp_ports_spec, "TCP")
    if "udp_ports_spec" in fields_set and payload.udp_ports_spec is not None:
        sched.udp_ports_spec = _normalize_port_spec(payload.udp_ports_spec, "UDP")
    if "timeout_seconds" in fields_set and payload.timeout_seconds is not None:
        sched.timeout_seconds = payload.timeout_seconds
    if "concurrency" in fields_set and payload.concurrency is not None:
        sched.concurrency = payload.concurrency
    timing_fields_changed = any(
        key in fields_set for key in ("schedule_type", "interval_minutes", "cron_expr")
    )
    if timing_fields_changed:
        next_type = (
            payload.schedule_type
            if "schedule_type" in fields_set and payload.schedule_type is not None
            else sched.schedule_type
        )
        next_interval = (
            payload.interval_minutes
            if "interval_minutes" in fields_set
            else sched.interval_minutes
        )
        next_cron = (
            payload.cron_expr
            if "cron_expr" in fields_set
            else sched.cron_expr
        )
        normalized_interval, normalized_cron = _validate_schedule_timing(
            next_type, next_interval, next_cron
        )
        sched.schedule_type = next_type
        sched.interval_minutes = normalized_interval
        sched.cron_expr = normalized_cron
    if "is_enabled" in fields_set and payload.is_enabled is not None:
        sched.is_enabled = payload.is_enabled

    timing_changed = any(
        key in fields_set
        for key in ("schedule_type", "interval_minutes", "cron_expr", "is_enabled")
    )
    if not sched.is_enabled:
        sched.next_run_at = None
    elif timing_changed or sched.next_run_at is None:
        sched.next_run_at = compute_scan_next_run(
            {
                "id": sched.id,
                "schedule_type": sched.schedule_type,
                "interval_minutes": sched.interval_minutes,
                "cron_expr": sched.cron_expr,
            },
            datetime.now(timezone.utc),
        )

    log_action(
        db,
        user=current_user,
        action="schedule.update",
        description=f"Aggiornata pianificazione '{sched.name}'",
        entity_type="schedule",
        entity_id=sched.id,
        metadata={
            "network_id": sched.network_id,
            "is_enabled": bool(sched.is_enabled),
            "fields": sorted(fields_set),
        },
        request=request,
    )
    db.commit()
    db.refresh(sched)
    return _serialize_scan_schedule(sched)


@router.delete("/schedules/{schedule_id}")
def delete_schedule(
    schedule_id: int,
    request: Request,
    current_user: User = Depends(require_acl("schedules", "write")),
    db: Session = Depends(get_db),
):
    sched = db.get(ScanSchedule, schedule_id)
    if sched is None:
        raise HTTPException(status_code=404, detail="Pianificazione non trovata")

    name = sched.name
    db.delete(sched)
    log_action(
        db,
        user=current_user,
        action="schedule.delete",
        description=f"Rimossa pianificazione '{name}' (#{schedule_id})",
        entity_type="schedule",
        entity_id=schedule_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": schedule_id, "name": name}


@router.post("/schedules/{schedule_id}/run-now", status_code=202)
def run_schedule_now(
    schedule_id: int,
    request: Request,
    current_user: User = Depends(require_acl("schedules", "write")),
    db: Session = Depends(get_db),
):
    row = db.execute(
        text(
            """
            SELECT s.id, s.network_id, s.name, s.scan_type, s.scan_mode,
                   s.schedule_type, s.interval_minutes, n.cidr
            FROM scan_schedules s
            JOIN scan_networks n ON n.id = s.network_id
            WHERE s.id = :id
            """
        ),
        {"id": schedule_id},
    ).mappings().first()

    if not row:
        raise HTTPException(status_code=404, detail="Pianificazione non trovata")

    assigned_agent = db.scalar(
        select(ScanAgent)
        .join(scan_agent_networks_table, scan_agent_networks_table.c.agent_id == ScanAgent.id)
        .where(
            scan_agent_networks_table.c.network_id == row["network_id"],
            ScanAgent.is_active.is_(True),
        )
        .order_by(ScanAgent.id.asc())
    )
    if not assigned_agent:
        raise HTTPException(
            status_code=400,
            detail="Nessun agente attivo registrato per il segmento di rete della pianificazione",
        )

    job = ScanJob(
        network_id=row["network_id"],
        schedule_id=row["id"],
        agent_id=assigned_agent.id,
        agent_name=assigned_agent.name,
        requested_by=current_user.id,
        targets=row["cidr"],
        scan_type=row["scan_type"],
        scan_mode=row["scan_mode"],
        status="queued",
    )
    db.add(job)
    db.flush()

    now = datetime.now(timezone.utc)
    next_run_sql = (
        "DATE_ADD(:now, INTERVAL :mins MINUTE)"
        if row["schedule_type"] == "interval" and row["interval_minutes"]
        else "next_run_at"
    )
    db.execute(
        text(
            f"""
            UPDATE scan_schedules
            SET last_run_at = :now,
                next_run_at = {next_run_sql}
            WHERE id = :sched_id
            """
        ),
        {
            "now": now,
            "mins": int(row["interval_minutes"] or 60),
            "sched_id": schedule_id,
        },
    )

    log_action(
        db,
        user=current_user,
        action="schedule.run_now",
        description=f"Avvio immediato pianificazione '{row['name']}' (Job #{job.id})",
        entity_type="schedule",
        entity_id=schedule_id,
        metadata={"job_id": job.id, "network_id": row["network_id"], "agent_id": job.agent_id},
        request=request,
    )
    db.commit()
    db.refresh(job)

    return {
        "job_id": job.id,
        "schedule_id": schedule_id,
        "agent_id": job.agent_id,
        "agent_name": job.agent_name,
        "status": job.status,
    }


# ============================================================================
# Scansioni & Job
# ============================================================================

def _serialize_scan_job(j: ScanJob) -> dict[str, Any]:
    return {
        "id": j.id,
        "network_id": j.network_id,
        "schedule_id": j.schedule_id,
        "agent_id": j.agent_id,
        "agent_name": j.agent_name,
        "targets": j.targets,
        "scan_type": j.scan_type,
        "scan_mode": j.scan_mode,
        "status": j.status,
        "started_at": j.started_at,
        "finished_at": j.finished_at,
        "error_message": j.error_message,
        "created_at": j.created_at,
    }


@router.get("/scans", dependencies=[Depends(require_acl("networks", "read"))])
def list_scans(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    expire_stale_scan_jobs(db)
    jobs = db.scalars(select(ScanJob).order_by(ScanJob.created_at.desc(), ScanJob.id.desc()).limit(limit)).all()
    return [_serialize_scan_job(j) for j in jobs]


@router.get("/scans/paged", dependencies=[Depends(require_acl("networks", "read"))])
def list_scans_paged(
    limit: int = Query(default=15, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    expire_stale_scan_jobs(db)
    total = db.scalar(select(func.count(ScanJob.id))) or 0
    jobs = db.scalars(
        select(ScanJob)
        .order_by(ScanJob.created_at.desc(), ScanJob.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": [_serialize_scan_job(j) for j in jobs],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.get("/scans/{job_id}", dependencies=[Depends(require_acl("networks", "read"))])
def get_scan(job_id: int, db: Session = Depends(get_db)):
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id))
    if not job:
        raise HTTPException(status_code=404, detail="Scansione non trovata")
    return {
        "id": job.id,
        "network_id": job.network_id,
        "schedule_id": job.schedule_id,
        "agent_id": job.agent_id,
        "agent_name": job.agent_name,
        "targets": job.targets,
        "scan_type": job.scan_type,
        "scan_mode": job.scan_mode,
        "status": job.status,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
        "error_message": job.error_message,
        "result_payload": job.result_payload,
        "created_at": job.created_at,
    }


@router.post("/scans", status_code=202)
def create_scan(
    payload: ScanCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("networks", "write")),
    db: Session = Depends(get_db),
):
    resolved_network_id = payload.network_id
    assigned_agent: ScanAgent | None = None

    if payload.agent_id is not None:
        assigned_agent = db.scalar(select(ScanAgent).where(ScanAgent.id == payload.agent_id))
        if not assigned_agent:
            raise HTTPException(status_code=404, detail="Agente non trovato")
        if not assigned_agent.is_active:
            raise HTTPException(status_code=400, detail="Agente non attivo")
        if resolved_network_id is None:
            agent_network_ids = _agent_network_ids(db, assigned_agent.id)
            if len(agent_network_ids) == 1:
                resolved_network_id = agent_network_ids[0]
    elif resolved_network_id is not None:
        assigned_agent = db.scalar(
            select(ScanAgent)
            .join(scan_agent_networks_table, scan_agent_networks_table.c.agent_id == ScanAgent.id)
            .where(
                scan_agent_networks_table.c.network_id == resolved_network_id,
                ScanAgent.is_active.is_(True),
            )
            .order_by(ScanAgent.id.asc())
        )
        if not assigned_agent:
            raise HTTPException(
                status_code=400,
                detail="Nessun agente attivo registrato per questo segmento di rete",
            )
    else:
        raise HTTPException(
            status_code=400,
            detail="Specifica un agente registrato o un segmento di rete con un agente attivo",
        )

    job = ScanJob(
        network_id=resolved_network_id,
        agent_id=assigned_agent.id,
        agent_name=assigned_agent.name,
        requested_by=current_user.id,
        targets=payload.targets.strip(),
        scan_type=payload.scan_type,
        scan_mode=payload.scan_mode,
        status="queued",
    )
    db.add(job)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="scan.create",
        description=f"Avviato scan job #{job.id} su '{job.targets}' ({job.scan_mode})",
        entity_type="scan_job",
        entity_id=job.id,
        metadata={"network_id": resolved_network_id, "agent_id": job.agent_id},
        request=request,
    )
    db.commit()
    db.refresh(job)

    return {
        "job_id": job.id,
        "network_id": job.network_id,
        "agent_id": job.agent_id,
        "agent_name": job.agent_name,
        "status": job.status,
    }


# ============================================================================
# Nodi di Rete (Hosts), Porte, Tag e Assegnazioni
# ============================================================================

def _serialize_host_cve_match(match: HostCveMatch, cve: CveEntry | None = None) -> dict[str, Any]:
    return {
        "id": match.id,
        "host_id": match.host_id,
        "cve_id": match.cve_id,
        "tech_key": match.tech_key,
        "port_id": match.port_id,
        "port": match.port,
        "proto": match.proto,
        "version_norm": match.version_norm,
        "distro_tag": match.distro_tag,
        "match_type": match.match_type,
        "confidence": match.confidence,
        "is_kev": bool(match.is_kev),
        "status": match.status,
        "matched_at": match.matched_at,
        "severity": cve.severity if cve is not None else None,
        "cvss_v3_score": float(cve.cvss_v3_score) if cve is not None and cve.cvss_v3_score is not None else None,
        "kev_due_date": cve.kev_due_date if cve is not None else None,
    }


def _load_host_cve_matches(db: Session, host_id: int) -> tuple[list[dict[str, Any]], dict[int, list[dict[str, Any]]]]:
    rows = db.execute(
        select(HostCveMatch, CveEntry)
        .outerjoin(CveEntry, CveEntry.cve_id == HostCveMatch.cve_id)
        .where(HostCveMatch.host_id == host_id)
        .order_by(HostCveMatch.is_kev.desc(), HostCveMatch.cve_id.asc(), HostCveMatch.id.asc())
    ).all()
    all_items: list[dict[str, Any]] = []
    by_port: dict[int, list[dict[str, Any]]] = {}
    for match, cve in rows:
        item = _serialize_host_cve_match(match, cve)
        all_items.append(item)
        if match.port_id is not None:
            by_port.setdefault(int(match.port_id), []).append(item)
    return all_items, by_port


def _serialize_port_for_api(
    port_obj: Port,
    diagnostic: dict[str, Any] | None = None,
    cve_matches: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    banner = banner_payload(port_obj.banner_raw)
    diag = diagnostic or {"has_warning": False, "severity": None, "codes": []}
    matches = cve_matches or []
    tech_keys = sorted({str(item.get("tech_key")) for item in matches if item.get("tech_key")})
    return {
        "id": port_obj.id,
        "port_number": port_obj.port_number,
        "protocol": port_obj.protocol,
        "state": port_obj.state,
        "service_name": sanitize_label(port_obj.service_name, 120),
        "daemon_name": sanitize_label(port_obj.daemon_name, 120),
        "daemon_version": sanitize_label(port_obj.daemon_version, 100),
        "banner_raw": banner["banner_raw"],
        "banner_kind": banner["banner_kind"],
        "banner_preview": banner["banner_preview"],
        "banner_hex_preview": banner["banner_hex_preview"],
        "banner_binary_size": banner["banner_binary_size"],
        "banner_truncated": banner["banner_truncated"],
        "fingerprint_diagnostic": diag,
        "fingerprint_warning": bool(diag.get("has_warning")),
        "cve_matches": matches,
        "cve_count": len(matches),
        "kev_count": sum(1 for item in matches if item.get("is_kev")),
        "needs_review_count": sum(1 for item in matches if item.get("status") == "needs_review"),
        "unverified_count": sum(1 for item in matches if item.get("status") == "unverified"),
        "cve_tech_keys": tech_keys,
        "primary_tech_key": tech_keys[0] if tech_keys else None,
        "first_seen_at": port_obj.first_seen_at,
        "last_seen_at": port_obj.last_seen_at,
    }


def _serialize_port_history_for_api(ph: PortHistory) -> dict[str, Any]:
    banner = banner_payload(ph.banner_raw)
    return {
        "id": ph.id,
        "port_id": ph.port_id,
        "scan_job_id": ph.scan_job_id,
        "port_number": ph.port_number,
        "protocol": ph.protocol,
        "event_type": ph.event_type,
        "state": ph.state,
        "service_name": sanitize_label(ph.service_name, 120),
        "daemon_name": sanitize_label(ph.daemon_name, 120),
        "daemon_version": sanitize_label(ph.daemon_version, 100),
        "banner_hash": ph.banner_hash,
        "banner_raw": banner["banner_raw"],
        "banner_kind": banner["banner_kind"],
        "banner_preview": banner["banner_preview"],
        "banner_hex_preview": banner["banner_hex_preview"],
        "banner_binary_size": banner["banner_binary_size"],
        "banner_truncated": banner["banner_truncated"],
        "observed_at": ph.observed_at,
    }


_MAC_SEARCH_CHARS_RE = re.compile(r"^[0-9a-fA-F:.\-\s]+$")
_MAC_NON_HEX_RE = re.compile(r"[^0-9a-f]")


def _normalize_mac_hex_value(value: Any) -> str | None:
    if value is None:
        return None
    clean = _MAC_NON_HEX_RE.sub("", str(value).strip().lower())
    if len(clean) != 12:
        return None
    return clean


def _format_mac_norm_hex(value: str | None) -> str | None:
    if not value or len(value) != 12:
        return None
    return ":".join(value[i : i + 2] for i in range(0, 12, 2))


def _mac_norm_is_randomized(value: str | None) -> bool:
    if not value or len(value) != 12:
        return False
    try:
        return bool(int(value[:2], 16) & 0x02)
    except ValueError:
        return False


def _parse_mac_search_input(raw: str | None) -> tuple[str, bool] | None:
    text = str(raw or "").strip()
    if not text or len(text) > 32 or not _MAC_SEARCH_CHARS_RE.match(text):
        return None
    hexnorm = _MAC_NON_HEX_RE.sub("", text.lower())
    if len(hexnorm) < 4 or len(hexnorm) > 12:
        return None
    return hexnorm, len(hexnorm) == 12


def _mac_col_condition(column, hexnorm: str, exact: bool):
    if exact:
        return column == hexnorm
    return column.like(f"{hexnorm}%")


def _normalized_mac_sql(column):
    expr = func.lower(column)
    expr = func.replace(expr, ":", "")
    expr = func.replace(expr, "-", "")
    expr = func.replace(expr, ".", "")
    return expr


def _mac_search_meta(db: Session, raw: str | None) -> dict[int, dict[str, Any]] | None:
    parsed = _parse_mac_search_input(raw)
    if parsed is None:
        return None
    hexnorm, exact = parsed
    records: list[dict[str, Any]] = []

    host_rows = db.execute(
        select(Host.id, Host.mac_norm, Host.mac_address).where(
            or_(
                _mac_col_condition(Host.mac_norm, hexnorm, exact),
                and_(
                    Host.mac_norm.is_(None),
                    _mac_col_condition(_normalized_mac_sql(Host.mac_address), hexnorm, exact),
                ),
            )
        ).limit(500)
    ).all()
    for host_id, mac_norm_col, mac_address in host_rows:
        norm = _normalize_mac_hex_value(mac_norm_col) or _normalize_mac_hex_value(mac_address)
        if not norm:
            continue
        records.append(
            {
                "host_id": int(host_id),
                "mac_norm": norm,
                "mac": _format_mac_norm_hex(norm),
                "is_randomized": _mac_norm_is_randomized(norm),
                "source": "current",
                "is_current": True,
            }
        )

    fp_rows = db.execute(
        select(
            HostFingerprint.host_id,
            HostFingerprint.mac_norm,
            HostFingerprint.mac,
            HostFingerprint.is_mac_randomized,
        ).where(
            or_(
                _mac_col_condition(HostFingerprint.mac_norm, hexnorm, exact),
                and_(
                    HostFingerprint.mac_norm.is_(None),
                    _mac_col_condition(_normalized_mac_sql(HostFingerprint.mac), hexnorm, exact),
                ),
            )
        ).limit(500)
    ).all()
    for host_id, mac_norm_col, mac_col, randomized_col in fp_rows:
        norm = _normalize_mac_hex_value(mac_norm_col) or _normalize_mac_hex_value(mac_col)
        if not norm:
            continue
        records.append(
            {
                "host_id": int(host_id),
                "mac_norm": norm,
                "mac": _format_mac_norm_hex(norm),
                "is_randomized": bool(randomized_col) if randomized_col is not None else _mac_norm_is_randomized(norm),
                "source": "fingerprint",
                "is_current": True,
            }
        )

    hist_rows = db.scalars(
        select(HostMacHistory)
        .where(_mac_col_condition(HostMacHistory.mac_norm, hexnorm, exact))
        .order_by(HostMacHistory.is_current.desc(), HostMacHistory.last_seen.desc())
        .limit(500)
    ).all()
    for row in hist_rows:
        if not row.mac_norm:
            continue
        records.append(
            {
                "host_id": int(row.host_id),
                "mac_norm": row.mac_norm,
                "mac": row.mac or _format_mac_norm_hex(row.mac_norm),
                "is_randomized": bool(row.is_randomized) if row.is_randomized is not None else _mac_norm_is_randomized(row.mac_norm),
                "source": "history",
                "is_current": bool(row.is_current),
            }
        )

    swap_logs = db.scalars(
        select(ActionLog)
        .where(
            ActionLog.action == "host.identity_swap",
            ActionLog.entity_type == "host",
        )
        .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
        .limit(5000)
    ).all()
    for log in swap_logs:
        meta = log.metadata_json if isinstance(log.metadata_json, dict) else {}
        if str(meta.get("kind") or "").lower() != "mac":
            continue
        try:
            host_id = int(str(log.entity_id or ""))
        except (TypeError, ValueError):
            continue
        for value in (meta.get("old_value"), meta.get("new_value")):
            norm = _normalize_mac_hex_value(value)
            if not norm:
                continue
            if exact and norm != hexnorm:
                continue
            if not exact and not norm.startswith(hexnorm):
                continue
            records.append(
                {
                    "host_id": host_id,
                    "mac_norm": norm,
                    "mac": _format_mac_norm_hex(norm),
                    "is_randomized": _mac_norm_is_randomized(norm),
                    "source": "swap",
                    "is_current": False,
                }
            )
    if not records:
        return {}

    host_ids = sorted({int(item["host_id"]) for item in records})
    host_current_rows = db.execute(
        select(Host.id, Host.mac_norm, Host.mac_address).where(Host.id.in_(host_ids))
    ).all()
    current_norm_by_host: dict[int, str | None] = {}
    current_mac_by_host: dict[int, str | None] = {}
    for host_id, mac_norm_col, mac_address in host_current_rows:
        norm = _normalize_mac_hex_value(mac_norm_col) or _normalize_mac_hex_value(mac_address)
        current_norm_by_host[int(host_id)] = norm
        current_mac_by_host[int(host_id)] = _format_mac_norm_hex(norm)
    fp_randomized_by_host: dict[int, bool] = {}
    for fp in db.scalars(select(HostFingerprint).where(HostFingerprint.host_id.in_(host_ids))).all():
        fp_randomized_by_host[int(fp.host_id)] = bool(fp.is_mac_randomized)

    grouped: dict[int, list[dict[str, Any]]] = {}
    for item in records:
        if int(item["host_id"]) not in current_norm_by_host:
            continue
        grouped.setdefault(int(item["host_id"]), []).append(item)
    result: dict[int, dict[str, Any]] = {}
    for host_id, items in grouped.items():
        current_norm = current_norm_by_host.get(host_id)
        # Prefer a match against the current MAC; otherwise pick history/swap (latest priority from query order).
        current_item = next(
            (
                item
                for item in items
                if item["mac_norm"] == current_norm
                or (item["source"] == "current" and current_norm is None)
            ),
            None,
        )
        if current_item is not None:
            chosen = current_item
            historical = False
        else:
            chosen = items[0]
            historical = True
        randomized = bool(chosen.get("is_randomized"))
        if chosen.get("source") in ("current", "fingerprint") and host_id in fp_randomized_by_host:
            randomized = bool(fp_randomized_by_host[host_id])
        result[host_id] = {
            "mac": chosen.get("mac") or current_mac_by_host.get(host_id),
            "mac_norm": chosen.get("mac_norm"),
            "historical": historical,
            "randomized": randomized,
            "source": chosen.get("source"),
            "current_mac": current_mac_by_host.get(host_id),
        }
    return result


def _load_host_mac_maps(
    db: Session,
    host_ids: list[int],
) -> tuple[dict[int, bool], dict[int, list[dict[str, Any]]]]:
    if not host_ids:
        return {}, {}
    randomized: dict[int, bool] = {}
    for fp in db.scalars(select(HostFingerprint).where(HostFingerprint.host_id.in_(host_ids))).all():
        randomized[int(fp.host_id)] = bool(fp.is_mac_randomized)
    history: dict[int, list[dict[str, Any]]] = {}
    rows = db.scalars(
        select(HostMacHistory)
        .where(HostMacHistory.host_id.in_(host_ids))
        .order_by(HostMacHistory.is_current.desc(), HostMacHistory.last_seen.desc(), HostMacHistory.id.desc())
    ).all()
    for row in rows:
        history.setdefault(int(row.host_id), []).append(
            {
                "mac": row.mac or _format_mac_norm_hex(row.mac_norm),
                "mac_norm": row.mac_norm,
                "is_current": bool(row.is_current),
                "is_randomized": bool(row.is_randomized) if row.is_randomized is not None else _mac_norm_is_randomized(row.mac_norm),
                "first_seen": row.first_seen,
                "last_seen": row.last_seen,
            }
        )
    return randomized, history


@router.get("/hosts", dependencies=[Depends(require_acl("hosts", "read"))])
def list_hosts(
    tag: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=255),
    db: Session = Depends(get_db),
):
    stmt = select(Host)
    clean_tag = tag.strip().lower() if tag else ""
    if clean_tag:
        stmt = (
            stmt.join(host_tags_table, host_tags_table.c.host_id == Host.id)
            .join(Tag, Tag.id == host_tags_table.c.tag_id)
            .where(func.lower(Tag.name) == clean_tag)
            .distinct()
        )
    clean_status = status.strip().lower() if status else ""
    if clean_status:
        if clean_status not in ("up", "down", "unknown"):
            raise HTTPException(status_code=400, detail="Stato host non valido")
        stmt = stmt.where(Host.status == clean_status)
    clean_q = (q or "").strip()
    mac_meta = _mac_search_meta(db, clean_q) if clean_q else None
    if clean_q:
        like = f"%{clean_q.lower()}%"
        text_cond = or_(
            func.lower(Host.ip_address).like(like),
            func.lower(func.coalesce(Host.hostname, "")).like(like),
            Host.id.in_(
                select(host_tags_table.c.host_id)
                .join(Tag, Tag.id == host_tags_table.c.tag_id)
                .where(func.lower(Tag.name).like(like))
            ),
        )
        if mac_meta:
            stmt = stmt.where(or_(text_cond, Host.id.in_(list(mac_meta.keys()))))
        else:
            stmt = stmt.where(text_cond)
    hosts = db.scalars(stmt.order_by(Host.ip_address.asc())).all()
    resolved_any = False
    for host_row in hosts:
        if not (host_row.hostname or "").strip():
            resolved = resolve_hostname(host_row.ip_address)
            if resolved:
                host_row.hostname = resolved
                resolved_any = True
    if resolved_any:
        db.commit()
    host_ids = [int(h.id) for h in hosts]
    fp_randomized, mac_history = _load_host_mac_maps(db, host_ids)
    out = []
    for h in hosts:
        open_ports_count = sum(1 for p in h.ports if p.state == "open")
        open_vulns_count = sum(1 for v in h.vulnerabilities if v.status == "open")
        mac_norm = _normalize_mac_hex_value(h.mac_norm) or _normalize_mac_hex_value(h.mac_address)
        mac_randomized = fp_randomized.get(int(h.id), _mac_norm_is_randomized(mac_norm))
        out.append(
            {
                "id": h.id,
                "ip_address": h.ip_address,
                "mac_address": h.mac_address,
                "mac_norm": mac_norm,
                "mac_randomized": bool(mac_randomized),
                "mac_history": mac_history.get(int(h.id), []),
                "mac_match": (mac_meta or {}).get(int(h.id)) if mac_meta is not None else None,
                "fingerprint": h.fingerprint,
                "hostname": h.hostname,
                "os_guess": h.os_guess,
                "status": h.status,
                "criticality": h.criticality,
                "risk_level": h.risk_level,
                "vuln_scan_enabled": bool(h.vuln_scan_enabled),
                "first_seen_at": h.first_seen_at,
                "last_seen_at": h.last_seen_at,
                "last_scanned_at": h.last_scanned_at,
                "open_ports_count": open_ports_count,
                "open_vulnerabilities_count": open_vulns_count,
                "tags": [{"id": t.id, "name": t.name, "color": t.color} for t in h.tags],
            }
        )
    return out


@router.get("/hosts/{host_id}", dependencies=[Depends(require_acl("hosts", "read"))])
def get_host_detail(host_id: int, db: Session = Depends(get_db)):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    history = db.scalars(
        select(PortHistory)
        .where(PortHistory.host_id == host.id)
        .order_by(PortHistory.observed_at.desc(), PortHistory.id.desc())
        .limit(100)
    ).all()

    nuclei_scans = db.scalars(
        select(HostNucleiScan)
        .where(HostNucleiScan.host_id == host.id)
        .order_by(HostNucleiScan.created_at.desc(), HostNucleiScan.id.desc())
        .limit(50)
    ).all()

    notes = db.scalars(
        select(HostNote)
        .where(HostNote.host_id == host.id)
        .order_by(HostNote.created_at.desc(), HostNote.id.desc())
        .limit(100)
    ).all()

    if not (host.hostname or "").strip():
        resolved_hostname = resolve_hostname(host.ip_address)
        if resolved_hostname:
            host.hostname = resolved_hostname
            db.commit()
            db.refresh(host)
    maintenance = maintenance_context(db, host_id=host.id)
    sorted_ports = sorted(host.ports, key=lambda item: (item.protocol, item.port_number))
    site = db.get(Site, host.site_id) if host.site_id else None
    network = db.get(ScanNetwork, host.network_id) if host.network_id else None
    agent_row = None
    if host.network_id is not None:
        agent_row = db.execute(
            select(ScanAgent.id, ScanAgent.name)
            .join(scan_agent_networks_table, scan_agent_networks_table.c.agent_id == ScanAgent.id)
            .where(
                scan_agent_networks_table.c.network_id == host.network_id,
                ScanAgent.is_active.is_(True),
            )
            .order_by(
                case((ScanAgent.status == "online", 0), (ScanAgent.status == "busy", 1), else_=2),
                ScanAgent.id.asc(),
            )
            .limit(1)
        ).first()
    recent_events = db.scalars(
        select(NetworkChangeEvent)
        .where(NetworkChangeEvent.host_id == host.id)
        .order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc())
        .limit(30)
    ).all()
    linked_change_ids = {
        int(value)
        for value in db.scalars(
            select(ChangeHostLink.change_id).where(ChangeHostLink.host_id == host.id)
        ).all()
        if value is not None
    }
    maintenance_scope_conditions: list[Any] = [MaintenanceWindow.scope_type == "global"]
    maintenance_scope_conditions.append(
        (MaintenanceWindow.scope_type == "host") & (MaintenanceWindow.scope_id == host.id)
    )
    if host.network_id is not None:
        maintenance_scope_conditions.append(
            (MaintenanceWindow.scope_type == "network")
            & (MaintenanceWindow.scope_id == host.network_id)
        )
    if host.site_id is not None:
        maintenance_scope_conditions.append(
            (MaintenanceWindow.scope_type == "site")
            & (MaintenanceWindow.scope_id == host.site_id)
        )
    if linked_change_ids:
        maintenance_scope_conditions.append(
            or_(
                MaintenanceWindow.change_request_id.in_(linked_change_ids),
                (MaintenanceWindow.scope_type == "change_request")
                & MaintenanceWindow.scope_id.in_(linked_change_ids),
            )
        )
    maintenance_windows = db.scalars(
        select(MaintenanceWindow)
        .where(or_(*maintenance_scope_conditions))
        .order_by(MaintenanceWindow.starts_at.desc(), MaintenanceWindow.id.desc())
        .limit(20)
    ).all()
    host_cve_ids = {
        str(hv.vulnerability.cve_id)
        for hv in host.vulnerabilities
        if hv.vulnerability is not None and hv.vulnerability.cve_id
    }
    cve_map = {
        cve.cve_id: cve
        for cve in (
            db.scalars(select(CveEntry).where(CveEntry.cve_id.in_(host_cve_ids))).all()
            if host_cve_ids
            else []
        )
    }
    snmp_diag_rows = db.scalars(
        select(ActionLog)
        .where(
            ActionLog.action == "host.snmp_diagnostic",
            ActionLog.entity_type == "host",
            ActionLog.entity_id == str(host.id),
        )
        .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
        .limit(20)
    ).all()
    tls_rows = db.scalars(
        select(HostTlsCertificate)
        .where(HostTlsCertificate.host_id == host.id)
        .order_by(HostTlsCertificate.port.asc(), HostTlsCertificate.sni_host.asc())
    ).all()
    snmp_diagnostics: list[dict[str, Any]] = []
    for diag_row in snmp_diag_rows:
        diag_meta = diag_row.metadata_json
        if isinstance(diag_meta, str):
            try:
                diag_meta = json.loads(diag_meta)
            except Exception:
                diag_meta = {}
        if not isinstance(diag_meta, dict):
            diag_meta = {}
        snmp_diagnostics.append(
            {
                "id": diag_row.id,
                "status": str(diag_meta.get("status") or "unknown"),
                "error": (str(diag_meta.get("error") or "")[:300] or None),
                "profile_name": (str(diag_meta.get("profile_name") or "")[:150] or None),
                "observed_at": diag_meta.get("observed_at"),
                "created_at": diag_row.created_at,
            }
        )
    identity_payload = get_host_identity_payload(db, host)
    host_cve_matches, host_cve_matches_by_port = _load_host_cve_matches(db, host.id)
    open_ports_count = sum(1 for p in sorted_ports if p.state == "open")
    open_filtered_ports_count = sum(1 for p in sorted_ports if p.state == "open_filtered")
    open_vulns_count = sum(1 for hv in host.vulnerabilities if hv.status == "open")
    assignment_user_ids = {int(a.user_id) for a in host.assignments if a.user_id is not None}
    assignment_contact_ids = {int(a.contact_id) for a in host.assignments if a.contact_id is not None}
    assignment_group_ids = {int(a.group_id) for a in host.assignments if a.group_id is not None}
    assignment_users = {
        u.id: u
        for u in (
            db.scalars(select(User).where(User.id.in_(assignment_user_ids))).all()
            if assignment_user_ids
            else []
        )
    }
    assignment_contacts = {
        c.id: c
        for c in (
            db.scalars(select(Contact).where(Contact.id.in_(assignment_contact_ids))).all()
            if assignment_contact_ids
            else []
        )
    }
    assignment_groups = {
        g.id: g
        for g in (
            db.scalars(select(UserGroup).where(UserGroup.id.in_(assignment_group_ids))).all()
            if assignment_group_ids
            else []
        )
    }
    return {
        "id": host.id,
        "ip_address": host.ip_address,
        "mac_address": host.mac_address,
        "fingerprint": host.fingerprint,
        "hostname": host.hostname,
        "os_guess": host.os_guess,
        "status": host.status,
        "criticality": host.criticality,
        "risk_level": host.risk_level,
        "vuln_scan_enabled": bool(host.vuln_scan_enabled),
        "first_seen_at": host.first_seen_at,
        "last_seen_at": host.last_seen_at,
        "last_scanned_at": host.last_scanned_at,
        "site_id": host.site_id,
        "site_name": site.name if site else None,
        "network_id": host.network_id,
        "network_name": network.name if network else None,
        "network_cidr": network.cidr if network else None,
        "agent_id": int(agent_row[0]) if agent_row is not None else None,
        "agent_name": str(agent_row[1]) if agent_row is not None else None,
        "open_ports_count": open_ports_count,
        "open_filtered_ports_count": open_filtered_ports_count,
        "open_vulnerabilities_count": open_vulns_count,
        "in_maintenance": bool(maintenance["in_maintenance"]),
        "maintenance": maintenance,
        "maintenance_windows": [serialize_window(window) for window in maintenance_windows],
        "events": [
            _serialize_network_event(event, host.criticality)
            for event in recent_events
        ],
        "snmp_diagnostics": snmp_diagnostics,
        "tls_certificates": [serialize_tls_certificate(row) for row in tls_rows],
        "identity": identity_payload["fingerprint"],
        "ip_history": identity_payload["ip_history"],
        "dhcp_moved": bool(identity_payload["dhcp_moved"]),
        "identity_candidates": identity_payload["candidates"],
        "identity_swaps": identity_payload["swaps"],
        "ingest": {
            "first_seen_at": host.first_seen_at,
            "last_seen_at": host.last_seen_at,
            "last_scanned_at": host.last_scanned_at,
            "mac_address": host.mac_address,
            "fingerprint": host.fingerprint,
            "os_guess": host.os_guess,
            "device_role": host.device_role,
            "site_id": host.site_id,
            "site_name": site.name if site else None,
            "network_id": host.network_id,
            "network_name": network.name if network else None,
            "network_cidr": network.cidr if network else None,
            "agent_id": int(agent_row[0]) if agent_row is not None else None,
            "agent_name": str(agent_row[1]) if agent_row is not None else None,
        },
        "tags": [{"id": t.id, "name": t.name, "color": t.color} for t in host.tags],
        "notes": [
            {
                "id": n.id,
                "user_id": n.user_id,
                "author_name": n.author_name,
                "note": n.note,
                "created_at": n.created_at,
            }
            for n in notes
        ],
        "ports": [
            _serialize_port_for_api(
                port_item,
                diagnostic,
                host_cve_matches_by_port.get(int(port_item.id), []),
            )
            for port_item, diagnostic in zip(
                sorted_ports,
                analyze_host_ports(sorted_ports),
            )
        ],
        "cve_matches": host_cve_matches,
        "port_history": [
            _serialize_port_history_for_api(ph)
            for ph in history
        ],
        "assignments": [
            {
                "id": a.id,
                "assignment_kind": a.assignment_kind,
                "user_id": a.user_id,
                "user_name": assignment_users[a.user_id].username if a.user_id in assignment_users else None,
                "user_email": assignment_users[a.user_id].email if a.user_id in assignment_users else None,
                "contact_id": a.contact_id,
                "contact_name": (
                    f"{assignment_contacts[a.contact_id].first_name} {assignment_contacts[a.contact_id].last_name}".strip()
                    if a.contact_id in assignment_contacts
                    else None
                ),
                "contact_email": assignment_contacts[a.contact_id].email if a.contact_id in assignment_contacts else None,
                "group_id": a.group_id,
                "group_name": assignment_groups[a.group_id].name if a.group_id in assignment_groups else None,
                "responsibility": a.responsibility,
                "notes": a.notes,
                "assigned_at": a.assigned_at,
            }
            for a in host.assignments
        ],
        "technologies": [
            {
                "id": ht.id,
                "technology_id": ht.technology_id,
                "tech_key": ht.tech_key,
                "name": ht.technology.name if ht.technology else None,
                "vendor": ht.technology.vendor if ht.technology else None,
                "port": ht.port,
                "proto": ht.proto,
                "detected_version": ht.detected_version,
                "version_norm": ht.version_norm,
                "distro_tag": ht.distro_tag,
                "source": ht.source,
                "confidence": ht.confidence,
                "last_seen": ht.last_seen or ht.last_seen_at,
            }
            for ht in host.technologies
        ],
        "vulnerabilities": [
            {
                "id": hv.id,
                "vulnerability_id": hv.vulnerability_id,
                "cve_id": hv.vulnerability.cve_id if hv.vulnerability else None,
                "title": hv.vulnerability.title if hv.vulnerability else None,
                "severity": hv.vulnerability.severity if hv.vulnerability else None,
                "cvss_score": float(hv.vulnerability.cvss_score)
                if hv.vulnerability and hv.vulnerability.cvss_score is not None
                else None,
                "source": hv.source,
                "status": hv.status,
                "evidence": hv.evidence,
                "notes": hv.notes,
                "last_seen_at": hv.last_seen_at,
                "is_kev": bool(cve_map[hv.vulnerability.cve_id].is_kev)
                if hv.vulnerability and hv.vulnerability.cve_id in cve_map
                else False,
                "kev_due_date": cve_map[hv.vulnerability.cve_id].kev_due_date
                if hv.vulnerability and hv.vulnerability.cve_id in cve_map
                else None,
                "kev_ransomware": cve_map[hv.vulnerability.cve_id].kev_ransomware
                if hv.vulnerability and hv.vulnerability.cve_id in cve_map
                else None,
            }
            for hv in host.vulnerabilities
        ],
        "nuclei_scans": [
            {
                "id": scan.id,
                "scan_job_id": scan.scan_job_id,
                "risk_level": scan.risk_level,
                "findings_count": int(scan.findings_count or 0),
                "critical_count": int(scan.critical_count or 0),
                "high_count": int(scan.high_count or 0),
                "medium_count": int(scan.medium_count or 0),
                "low_count": int(scan.low_count or 0),
                "info_count": int(scan.info_count or 0),
                "findings_json": scan.findings_json or [],
                "created_at": scan.created_at,
            }
            for scan in nuclei_scans
        ],
    }


class HostCriticalityIn(BaseModel):
    criticality: str = Field(..., pattern="^(critical|important|relevant|normal|negligible)$")


@router.patch("/hosts/{host_id}/criticality")
def update_host_criticality(
    host_id: int,
    payload: HostCriticalityIn,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    old_value = host.criticality
    if old_value != payload.criticality:
        host.criticality = payload.criticality
        log_action(
            db,
            user=current_user,
            action="host.criticality_update",
            description=f"Rilevanza nodo {host.ip_address}: '{old_value}' -> '{host.criticality}'",
            entity_type="host",
            entity_id=host.id,
            metadata={"old": old_value, "new": host.criticality},
            request=request,
        )
        db.commit()
        db.refresh(host)
    return {"id": host.id, "criticality": host.criticality}


class HostVulnScanIn(BaseModel):
    enabled: bool


@router.patch("/hosts/{host_id}/vuln-scan")
def update_host_vuln_scan(
    host_id: int,
    payload: HostVulnScanIn,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    old_enabled = bool(host.vuln_scan_enabled)
    if old_enabled != payload.enabled:
        host.vuln_scan_enabled = payload.enabled
        log_action(
            db,
            user=current_user,
            action="host.vuln_scan_toggle",
            description=(
                f"Scansione vulnerabilità nuclei {'abilitata' if payload.enabled else 'disabilitata'} "
                f"per l'host {host.ip_address}"
            ),
            entity_type="host",
            entity_id=host.id,
            metadata={"old": old_enabled, "new": bool(payload.enabled)},
            request=request,
        )
        db.commit()
        db.refresh(host)
    return {"id": host.id, "vuln_scan_enabled": bool(host.vuln_scan_enabled)}


@router.get("/hosts/{host_id}/ports", dependencies=[Depends(require_acl("hosts", "read"))])
def list_host_ports(host_id: int, db: Session = Depends(get_db)):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    ports = sorted(host.ports, key=lambda item: (item.protocol, item.port_number))
    diagnostics = analyze_host_ports(ports)
    _all_matches, matches_by_port = _load_host_cve_matches(db, host.id)
    return [
        _serialize_port_for_api(p, diag, matches_by_port.get(int(p.id), []))
        for p, diag in zip(ports, diagnostics)
    ]


@router.get("/hosts/{host_id}/ports/history", dependencies=[Depends(require_acl("hosts", "read"))])
def list_host_port_history(
    host_id: int,
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    rows = db.scalars(
        select(PortHistory)
        .where(PortHistory.host_id == host.id)
        .order_by(PortHistory.observed_at.desc(), PortHistory.id.desc())
        .limit(limit)
    ).all()
    return [_serialize_port_history_for_api(ph) for ph in rows]


@router.get("/hosts/{host_id}/ports/history/paged", dependencies=[Depends(require_acl("hosts", "read"))])
def list_host_port_history_paged(
    host_id: int,
    limit: int = Query(default=10, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    total = db.scalar(
        select(func.count()).select_from(PortHistory).where(PortHistory.host_id == host.id)
    ) or 0
    rows = db.scalars(
        select(PortHistory)
        .where(PortHistory.host_id == host.id)
        .order_by(PortHistory.observed_at.desc(), PortHistory.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": [_serialize_port_history_for_api(ph) for ph in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.get("/hosts/{host_id}/vulnerabilities", dependencies=[Depends(require_acl("hosts", "read"))])
def list_host_vulnerabilities(host_id: int, db: Session = Depends(get_db)):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    rows = db.scalars(
        select(HostVulnerability)
        .where(HostVulnerability.host_id == host.id)
        .order_by(HostVulnerability.last_seen_at.desc(), HostVulnerability.id.desc())
    ).all()
    cve_ids = {
        str(hv.vulnerability.cve_id)
        for hv in rows
        if hv.vulnerability is not None and hv.vulnerability.cve_id
    }
    cve_map = {
        cve.cve_id: cve
        for cve in (
            db.scalars(select(CveEntry).where(CveEntry.cve_id.in_(cve_ids))).all()
            if cve_ids
            else []
        )
    }
    return [
        {
            "id": hv.id,
            "host_id": hv.host_id,
            "port_id": hv.port_id,
            "vulnerability_id": hv.vulnerability_id,
            "cve_id": hv.vulnerability.cve_id if hv.vulnerability else None,
            "title": hv.vulnerability.title if hv.vulnerability else None,
            "description": hv.vulnerability.description if hv.vulnerability else None,
            "severity": hv.vulnerability.severity if hv.vulnerability else None,
            "cvss_score": float(hv.vulnerability.cvss_score)
            if hv.vulnerability and hv.vulnerability.cvss_score is not None
            else None,
            "source": hv.source,
            "status": hv.status,
            "evidence": hv.evidence,
            "notes": hv.notes,
            "first_detected_at": hv.first_detected_at,
            "last_seen_at": hv.last_seen_at,
            "resolved_at": hv.resolved_at,
            "is_kev": bool(cve_map[hv.vulnerability.cve_id].is_kev)
            if hv.vulnerability and hv.vulnerability.cve_id in cve_map
            else False,
            "kev_due_date": cve_map[hv.vulnerability.cve_id].kev_due_date
            if hv.vulnerability and hv.vulnerability.cve_id in cve_map
            else None,
            "kev_ransomware": cve_map[hv.vulnerability.cve_id].kev_ransomware
            if hv.vulnerability and hv.vulnerability.cve_id in cve_map
            else None,
        }
        for hv in rows
    ]


@router.post("/hosts/{host_id}/tags")
def attach_host_tag(
    host_id: int,
    payload: TagAttachIn,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    clean_tag = payload.tag_name.strip().lower()
    tag = db.scalar(select(Tag).where(Tag.name == clean_tag))
    if not tag:
        tag = Tag(
            name=clean_tag,
            color=payload.color.strip() if payload.color else None,
            description=payload.description.strip() if payload.description else None,
        )
        db.add(tag)
        db.flush()

    if tag not in host.tags:
        db.execute(
            host_tags_table.insert().values(
                host_id=host.id,
                tag_id=tag.id,
                assigned_by=current_user.id,
            )
        )
        log_action(
            db,
            user=current_user,
            action="host.tag_attach",
            description=f"Associato tag '{tag.name}' all'host {host.ip_address}",
            entity_type="host",
            entity_id=host.id,
            metadata={"tag": tag.name},
            request=request,
        )
        db.commit()

    return {"host_id": host.id, "tag_id": tag.id, "tag_name": tag.name}


@router.delete("/hosts/{host_id}/tags/{tag_id}")
def detach_host_tag(
    host_id: int,
    tag_id: int,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    db.execute(
        delete(host_tags_table).where(
            host_tags_table.c.host_id == host_id,
            host_tags_table.c.tag_id == tag_id,
        )
    )
    log_action(
        db,
        user=current_user,
        action="host.tag_detach",
        description=f"Rimosso tag #{tag_id} dall'host #{host_id}",
        entity_type="host",
        entity_id=host_id,
        request=request,
    )
    db.commit()
    return {"detached": True, "host_id": host_id, "tag_id": tag_id}


@router.delete("/hosts/{host_id}")
def delete_host(
    host_id: int,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    ip_address = host.ip_address
    hostname = host.hostname

    emit_event(
        db,
        event_type="host_removed",
        ip_address=ip_address,
        host_id=None,
        network_id=None,
        summary=f"Host rimosso dall'inventario: {ip_address}",
        details={"host_id": host_id, "hostname": hostname},
    )
    db.execute(delete(NotificationHistory).where(NotificationHistory.host_id == host_id))
    db.delete(host)
    log_action(
        db,
        user=current_user,
        action="host.delete",
        description=f"Rimosso host {ip_address} (#{host_id})",
        entity_type="host",
        entity_id=host_id,
        metadata={"ip_address": ip_address, "hostname": hostname},
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": host_id, "ip_address": ip_address}


@router.post("/hosts/{host_id}/notes", status_code=201)
def create_host_note(
    host_id: int,
    payload: HostNoteCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    clean_note = payload.note.strip()
    if clean_note == "":
        raise HTTPException(status_code=400, detail="Il testo della nota è obbligatorio")

    note = HostNote(
        host_id=host.id,
        user_id=current_user.id,
        author_name=current_user.username,
        note=clean_note,
    )
    db.add(note)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="host.note_add",
        description=f"Aggiunta nota al nodo {host.ip_address}",
        entity_type="host",
        entity_id=host.id,
        metadata={"note_id": note.id},
        request=request,
    )
    db.commit()
    db.refresh(note)
    return {
        "id": note.id,
        "host_id": host.id,
        "user_id": note.user_id,
        "author_name": note.author_name,
        "note": note.note,
        "created_at": note.created_at,
    }


@router.post("/hosts/{host_id}/assignments", status_code=201)
def create_host_assignment(
    host_id: int,
    payload: AssignmentCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    if payload.assignment_kind == "user" and not payload.user_id:
        raise HTTPException(status_code=400, detail="user_id richiesto per assignment_kind='user'")
    if payload.assignment_kind == "contact" and not payload.contact_id:
        raise HTTPException(status_code=400, detail="contact_id richiesto per assignment_kind='contact'")
    if payload.assignment_kind == "group" and not payload.group_id:
        raise HTTPException(status_code=400, detail="group_id richiesto per assignment_kind='group'")

    assign = HostAssignment(
        host_id=host.id,
        assignment_kind=payload.assignment_kind,
        user_id=payload.user_id,
        contact_id=payload.contact_id,
        group_id=payload.group_id,
        responsibility=payload.responsibility,
        notes=payload.notes.strip() if payload.notes else None,
        assigned_by=current_user.id,
    )
    db.add(assign)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="host.assignment_create",
        description=f"Assegnato {payload.assignment_kind} ({payload.responsibility}) all'host {host.ip_address}",
        entity_type="host",
        entity_id=host.id,
        metadata={"assignment_id": assign.id},
        request=request,
    )
    db.commit()
    db.refresh(assign)
    return {"id": assign.id, "host_id": host.id, "responsibility": assign.responsibility}


# ============================================================================
# Servizi Rilevati (Tag Cloud)
# ============================================================================

@router.get("/services/cloud", dependencies=[Depends(require_acl("hosts", "read"))])
def services_cloud(db: Session = Depends(get_db)):
    rows = db.execute(
        select(
            func.lower(Port.service_name).label("service_name"),
            func.count(func.distinct(Port.host_id)).label("host_count"),
            func.count(Port.id).label("port_count"),
        )
        .where(Port.state == "open", Port.service_name.is_not(None), Port.service_name != "")
        .group_by(func.lower(Port.service_name))
        .order_by(
            func.count(func.distinct(Port.host_id)).desc(),
            func.lower(Port.service_name).asc(),
        )
    ).all()
    return [
        {
            "service_name": str(row.service_name),
            "host_count": int(row.host_count),
            "port_count": int(row.port_count),
        }
        for row in rows
    ]


@router.get("/services/{service_name}/hosts", dependencies=[Depends(require_acl("hosts", "read"))])
def service_hosts(service_name: str, db: Session = Depends(get_db)):
    clean = service_name.strip().lower()
    if not clean:
        raise HTTPException(status_code=400, detail="Nome servizio non valido")

    rows = db.execute(
        select(Port, Host)
        .join(Host, Host.id == Port.host_id)
        .where(Port.state == "open", func.lower(Port.service_name) == clean)
        .order_by(Host.ip_address.asc(), Port.protocol.asc(), Port.port_number.asc())
    ).all()

    hosts_map: dict[int, dict[str, Any]] = {}
    for port, host in rows:
        entry = hosts_map.get(host.id)
        if entry is None:
            entry = {
                "host_id": host.id,
                "ip_address": host.ip_address,
                "hostname": host.hostname,
                "os_guess": host.os_guess,
                "status": host.status,
                "ports": [],
            }
            hosts_map[host.id] = entry
        entry["ports"].append(
            {
                "port_number": port.port_number,
                "protocol": port.protocol,
                "state": port.state,
                "daemon_name": sanitize_label(port.daemon_name, 120),
                "daemon_version": sanitize_label(port.daemon_version, 100),
            }
        )

    return {"service_name": clean, "hosts": list(hosts_map.values())}


@router.get("/services/{service_name}/hosts/paged", dependencies=[Depends(require_acl("hosts", "read"))])
def service_hosts_paged(
    service_name: str,
    limit: int = Query(default=10, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    clean = service_name.strip().lower()
    if not clean:
        raise HTTPException(status_code=400, detail="Nome servizio non valido")

    total = db.scalar(
        select(func.count(func.distinct(Port.host_id))).where(
            Port.state == "open",
            func.lower(Port.service_name) == clean,
        )
    ) or 0
    host_rows = db.execute(
        select(Host.id, Host.ip_address)
        .join(Port, Port.host_id == Host.id)
        .where(Port.state == "open", func.lower(Port.service_name) == clean)
        .group_by(Host.id, Host.ip_address)
        .order_by(Host.ip_address.asc())
        .offset(offset)
        .limit(limit)
    ).all()
    host_ids = [int(row.id) for row in host_rows]
    hosts_by_id = {
        host.id: host
        for host in db.scalars(select(Host).where(Host.id.in_(host_ids))).all()
    } if host_ids else {}

    ports_by_host: dict[int, list[dict[str, Any]]] = {}
    if host_ids:
        port_rows = db.scalars(
            select(Port)
            .where(
                Port.host_id.in_(host_ids),
                Port.state == "open",
                func.lower(Port.service_name) == clean,
            )
            .order_by(Port.protocol.asc(), Port.port_number.asc())
        ).all()
        for port in port_rows:
            ports_by_host.setdefault(port.host_id, []).append(
                {
                    "port_number": port.port_number,
                    "protocol": port.protocol,
                    "state": port.state,
                    "daemon_name": sanitize_label(port.daemon_name, 120),
                    "daemon_version": sanitize_label(port.daemon_version, 100),
                }
            )

    items = []
    for host_id in host_ids:
        host = hosts_by_id.get(host_id)
        if host is None:
            continue
        items.append(
            {
                "host_id": host.id,
                "ip_address": host.ip_address,
                "hostname": host.hostname,
                "os_guess": host.os_guess,
                "status": host.status,
                "ports": ports_by_host.get(host.id, []),
            }
        )

    return {
        "service_name": clean,
        "items": items,
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


# ============================================================================
# Anagrafica & Gruppi
# ============================================================================

@router.get("/contacts", dependencies=[Depends(require_acl("contacts_groups", "read"))])
def list_contacts(db: Session = Depends(get_db)):
    rows = db.scalars(select(Contact).order_by(Contact.last_name.asc(), Contact.first_name.asc())).all()
    memberships = db.scalars(
        select(ContactGroupMember).where(ContactGroupMember.contact_id.is_not(None))
    ).all()
    group_map: dict[int, list[int]] = {}
    for member in memberships:
        group_map.setdefault(int(member.contact_id), []).append(int(member.group_id))
    return [
        {
            "id": c.id,
            "user_id": c.user_id,
            "first_name": c.first_name,
            "last_name": c.last_name,
            "tax_code": c.tax_code,
            "email": c.email,
            "notes": c.notes,
            "is_active": bool(c.is_active),
            "group_ids": sorted(group_map.get(c.id, [])),
        }
        for c in rows
    ]


@router.post("/contacts", status_code=201)
def create_contact(
    payload: ContactCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("contacts_groups", "write")),
    db: Session = Depends(get_db),
):
    clean_tax = payload.tax_code.strip().upper()
    if db.scalar(select(Contact).where(Contact.tax_code == clean_tax)):
        raise HTTPException(status_code=409, detail="Codice fiscale già presente in anagrafica")

    c = Contact(
        first_name=payload.first_name.strip(),
        last_name=payload.last_name.strip(),
        tax_code=clean_tax,
        email=payload.email.strip().lower(),
        notes=payload.notes.strip() if payload.notes else None,
        user_id=payload.user_id,
        is_active=True,
    )
    db.add(c)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="contact.create",
        description=f"Aggiunto referente '{c.first_name} {c.last_name}' ({c.tax_code})",
        entity_type="contact",
        entity_id=c.id,
        request=request,
    )
    db.commit()
    db.refresh(c)
    return {"id": c.id, "first_name": c.first_name, "last_name": c.last_name, "tax_code": c.tax_code}


@router.patch("/contacts/{contact_id}")
def update_contact(
    contact_id: int,
    payload: ContactUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("contacts_groups", "write")),
    db: Session = Depends(get_db),
):
    contact = db.get(Contact, contact_id)
    if contact is None:
        raise HTTPException(status_code=404, detail="Referente non trovato")
    fields = payload.model_fields_set
    if payload.first_name is not None:
        clean_first = payload.first_name.strip()
        if not clean_first:
            raise HTTPException(status_code=400, detail="Nome referente non valido")
        contact.first_name = clean_first
    if payload.last_name is not None:
        clean_last = payload.last_name.strip()
        if not clean_last:
            raise HTTPException(status_code=400, detail="Cognome referente non valido")
        contact.last_name = clean_last
    if payload.tax_code is not None:
        clean_tax = payload.tax_code.strip().upper()
        duplicate = db.scalar(
            select(Contact).where(Contact.tax_code == clean_tax, Contact.id != contact_id)
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="Codice fiscale già presente in anagrafica")
        contact.tax_code = clean_tax
    if payload.email is not None:
        clean_email = payload.email.strip().lower()
        if not clean_email:
            raise HTTPException(status_code=400, detail="Email referente non valida")
        contact.email = clean_email
    if "notes" in fields:
        contact.notes = payload.notes.strip() if payload.notes and payload.notes.strip() else None
    if "is_active" in fields and payload.is_active is not None:
        contact.is_active = bool(payload.is_active)
    group_ids: list[int] | None = None
    if "group_ids" in fields and payload.group_ids is not None:
        group_ids = sorted({int(v) for v in payload.group_ids if int(v) > 0})
        if group_ids:
            found = set(db.scalars(select(ContactGroup.id).where(ContactGroup.id.in_(group_ids))).all())
            missing = set(group_ids) - found
            if missing:
                raise HTTPException(status_code=404, detail=f"Gruppi referenti non trovati: {sorted(missing)}")
        db.execute(
            delete(ContactGroupMember).where(ContactGroupMember.contact_id == contact_id)
        )
        for gid in group_ids:
            db.add(ContactGroupMember(group_id=gid, contact_id=contact_id))
    log_action(
        db,
        user=current_user,
        action="contact.update",
        description=f"Aggiornato referente '{contact.first_name} {contact.last_name}' (#{contact.id})",
        entity_type="contact",
        entity_id=contact.id,
        metadata={"fields": sorted(fields), "group_ids": group_ids},
        request=request,
    )
    db.commit()
    db.refresh(contact)
    current_groups = [
        int(row[0])
        for row in db.execute(
            select(ContactGroupMember.group_id).where(
                ContactGroupMember.contact_id == contact_id
            )
        ).all()
    ]
    return {
        "id": contact.id,
        "user_id": contact.user_id,
        "first_name": contact.first_name,
        "last_name": contact.last_name,
        "tax_code": contact.tax_code,
        "email": contact.email,
        "notes": contact.notes,
        "is_active": bool(contact.is_active),
        "group_ids": sorted(current_groups),
    }


@router.get("/contact-groups", dependencies=[Depends(require_acl("contacts_groups", "read"))])
@router.get("/groups", dependencies=[Depends(require_acl("contacts_groups", "read"))], include_in_schema=False)
def list_groups(db: Session = Depends(get_db)):
    groups = db.scalars(select(ContactGroup).order_by(ContactGroup.name.asc())).all()
    memberships = db.scalars(
        select(ContactGroupMember).order_by(ContactGroupMember.id.asc())
    ).all()
    contact_ids = {int(m.contact_id) for m in memberships}
    contacts_map = {
        c.id: c
        for c in (
            db.scalars(select(Contact).where(Contact.id.in_(contact_ids))).all()
            if contact_ids
            else []
        )
    }
    members_by_group: dict[int, list[dict[str, Any]]] = {}
    for m in memberships:
        contact_row = contacts_map.get(int(m.contact_id))
        display_name = (
            f"{contact_row.first_name} {contact_row.last_name}".strip()
            if contact_row
            else f"Contact #{m.contact_id}"
        )
        members_by_group.setdefault(int(m.group_id), []).append(
            {
                "id": m.id,
                "member_type": "contact",
                "user_id": None,
                "contact_id": m.contact_id,
                "role_in_group": "member",
                "display_name": display_name,
                "email": contact_row.email if contact_row else None,
            }
        )
    return [
        {
            "id": g.id,
            "name": g.name,
            "description": g.description,
            "members_count": len(members_by_group.get(g.id, [])),
            "members": members_by_group.get(g.id, []),
        }
        for g in groups
    ]


@router.post("/contact-groups", status_code=201)
@router.post("/groups", status_code=201, include_in_schema=False)
def create_group(
    payload: GroupCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("contacts_groups", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if db.scalar(select(ContactGroup).where(ContactGroup.name == clean_name)):
        raise HTTPException(status_code=409, detail="Gruppo referenti già esistente")

    g = ContactGroup(
        name=clean_name,
        description=payload.description.strip() if payload.description else None,
    )
    db.add(g)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="contact_group.create",
        description=f"Creato gruppo referenti '{g.name}'",
        entity_type="contact_group",
        entity_id=g.id,
        request=request,
    )
    db.commit()
    db.refresh(g)
    return {"id": g.id, "name": g.name, "description": g.description}


@router.post("/contact-groups/{group_id}/members", status_code=201)
@router.post("/groups/{group_id}/members", status_code=201, include_in_schema=False)
def add_group_member(
    group_id: int,
    payload: GroupMemberAddIn,
    request: Request,
    current_user: User = Depends(require_acl("contacts_groups", "write")),
    db: Session = Depends(get_db),
):
    g = db.scalar(select(ContactGroup).where(ContactGroup.id == group_id))
    if not g:
        raise HTTPException(status_code=404, detail="Gruppo referenti non trovato")
    if payload.member_type != "contact" or not payload.contact_id:
        raise HTTPException(status_code=400, detail="I gruppi referenti accettano solo contact_id")
    contact = db.get(Contact, int(payload.contact_id))
    if contact is None:
        raise HTTPException(status_code=404, detail="Referente non trovato")
    existing = db.scalar(
        select(ContactGroupMember).where(
            ContactGroupMember.group_id == g.id,
            ContactGroupMember.contact_id == contact.id,
        )
    )
    if existing:
        return {"id": existing.id, "group_id": g.id, "contact_id": contact.id}
    member = ContactGroupMember(group_id=g.id, contact_id=contact.id)
    db.add(member)
    db.flush()
    log_action(
        db,
        user=current_user,
        action="contact_group.member_add",
        description=f"Aggiunto referente '{contact.first_name} {contact.last_name}' al gruppo '{g.name}'",
        entity_type="contact_group",
        entity_id=g.id,
        metadata={"member_id": member.id, "contact_id": contact.id},
        request=request,
    )
    db.commit()
    db.refresh(member)
    return {"id": member.id, "group_id": g.id, "contact_id": contact.id}


# ============================================================================
# Vulnerabilità
# ============================================================================

@router.get("/vulnerabilities/findings", dependencies=[Depends(require_acl("vulnerabilities", "read"))])
def list_vulnerability_findings(
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    params: dict[str, Any] = {}
    where_sql = ""
    clean_status = status.strip().lower() if status else ""
    if clean_status:
        if clean_status not in ("open", "mitigated", "accepted_risk", "false_positive", "closed"):
            raise HTTPException(status_code=400, detail="Stato vulnerabilità non valido")
        where_sql = "WHERE hv.status = :status"
        params["status"] = clean_status

    rows = db.execute(
        text(
            f"""
            SELECT hv.id, hv.host_id, h.ip_address, h.hostname, hv.port_id,
                   v.cve_id, v.title, v.severity, v.cvss_score, v.remediation,
                   hv.source, hv.status, hv.evidence, hv.notes, hv.last_seen_at
            FROM host_vulnerabilities hv
            JOIN hosts h ON h.id = hv.host_id
            JOIN vulnerabilities v ON v.id = hv.vulnerability_id
            {where_sql}
            ORDER BY hv.last_seen_at DESC, hv.id DESC
            """
        ),
        params,
    ).mappings().all()
    return [dict(r) for r in rows]


@router.patch("/vulnerabilities/findings/{finding_id}")
def update_vulnerability_finding(
    finding_id: int,
    payload: HostVulnerabilityStatusIn,
    request: Request,
    current_user: User = Depends(require_acl("vulnerabilities", "write")),
    db: Session = Depends(get_db),
):
    hv = db.scalar(select(HostVulnerability).where(HostVulnerability.id == finding_id))
    if not hv:
        raise HTTPException(status_code=404, detail="Riscontro vulnerabilità non trovato")

    hv.status = payload.status
    if payload.notes is not None:
        hv.notes = payload.notes.strip() or None
    hv.updated_by = current_user.id
    if payload.status in ("mitigated", "accepted_risk", "false_positive", "closed"):
        hv.resolved_at = datetime.now(timezone.utc)
    else:
        hv.resolved_at = None

    log_action(
        db,
        user=current_user,
        action="vulnerability.finding_update",
        description=f"Aggiornato stato finding #{finding_id} a '{hv.status}'",
        entity_type="host_vulnerability",
        entity_id=finding_id,
        request=request,
    )
    db.commit()
    return {"id": hv.id, "status": hv.status}


# ============================================================================
# Change Management
# ============================================================================

@router.get("/changes", dependencies=[Depends(require_acl("changes", "read"))])
def list_changes(db: Session = Depends(get_db)):
    changes = db.scalars(select(ChangeRequest).order_by(ChangeRequest.created_at.desc(), ChangeRequest.id.desc())).all()
    out = []
    for c in changes:
        links = []
        for lk in c.host_links:
            h = db.scalar(select(Host).where(Host.id == lk.host_id))
            links.append(
                {
                    "id": lk.id,
                    "host_id": lk.host_id,
                    "ip_address": h.ip_address if h else None,
                    "hostname": h.hostname if h else None,
                    "expected_changes": lk.expected_changes,
                    "drift_status": lk.drift_status,
                    "verified_at": lk.verified_at,
                    "notes": lk.notes,
                }
            )
        out.append(
            {
                "id": c.id,
                "code": c.code,
                "title": c.title,
                "description": c.description,
                "change_type": c.change_type,
                "status": c.status,
                "planned_start_at": c.planned_start_at,
                "planned_end_at": c.planned_end_at,
                "hosts": links,
            }
        )
    return out


@router.post("/changes", status_code=201)
def create_change(
    payload: ChangeRequestCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("changes", "write")),
    db: Session = Depends(get_db),
):
    clean_code = payload.code.strip().upper()
    if db.scalar(select(ChangeRequest).where(ChangeRequest.code == clean_code)):
        raise HTTPException(status_code=409, detail="Codice Change Request già esistente")

    cr = ChangeRequest(
        code=clean_code,
        title=payload.title.strip(),
        description=payload.description.strip() if payload.description else None,
        change_type=payload.change_type,
        status=payload.status,
        planned_start_at=payload.planned_start_at,
        planned_end_at=payload.planned_end_at,
        requested_by_user_id=current_user.id,
    )
    db.add(cr)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="change.create",
        description=f"Creata Change Request {cr.code}: {cr.title}",
        entity_type="change_request",
        entity_id=cr.id,
        request=request,
    )
    db.commit()
    db.refresh(cr)
    return {"id": cr.id, "code": cr.code, "title": cr.title, "status": cr.status}


@router.post("/changes/{change_id}/hosts", status_code=201)
def link_change_host(
    change_id: int,
    payload: ChangeHostLinkIn,
    request: Request,
    current_user: User = Depends(require_acl("changes", "write")),
    db: Session = Depends(get_db),
):
    cr = db.scalar(select(ChangeRequest).where(ChangeRequest.id == change_id))
    if not cr:
        raise HTTPException(status_code=404, detail="Change Request non trovata")
    host = db.scalar(select(Host).where(Host.id == payload.host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    link = db.scalar(
        select(ChangeHostLink).where(ChangeHostLink.change_id == change_id, ChangeHostLink.host_id == payload.host_id)
    )
    if not link:
        link = ChangeHostLink(
            change_id=change_id,
            host_id=payload.host_id,
            expected_changes=payload.expected_changes.strip() if payload.expected_changes else None,
            notes=payload.notes.strip() if payload.notes else None,
            drift_status="pending",
        )
        db.add(link)
    else:
        if payload.expected_changes is not None:
            link.expected_changes = payload.expected_changes.strip() or None
        if payload.notes is not None:
            link.notes = payload.notes.strip() or None

    db.flush()
    log_action(
        db,
        user=current_user,
        action="change.host_link",
        description=f"Collegato host {host.ip_address} a {cr.code}",
        entity_type="change_request",
        entity_id=cr.id,
        metadata={"host_id": host.id},
        request=request,
    )
    db.commit()
    return {"id": link.id, "change_id": change_id, "host_id": payload.host_id, "drift_status": link.drift_status}


@router.post("/changes/{change_id}/hosts/{host_id}/verify")
def verify_change_host_drift(
    change_id: int,
    host_id: int,
    payload: ChangeDriftVerifyIn,
    request: Request,
    current_user: User = Depends(require_acl("changes", "write")),
    db: Session = Depends(get_db),
):
    link = db.scalar(
        select(ChangeHostLink).where(ChangeHostLink.change_id == change_id, ChangeHostLink.host_id == host_id)
    )
    if not link:
        raise HTTPException(status_code=404, detail="Collegamento change-host non trovato")

    link.drift_status = payload.drift_status
    link.verified_at = datetime.now(timezone.utc)
    if payload.notes is not None:
        link.notes = payload.notes.strip() or None

    log_action(
        db,
        user=current_user,
        action="change.host_verify",
        description=f"Verifica drift change #{change_id} su host #{host_id}: {payload.drift_status}",
        entity_type="change_request",
        entity_id=change_id,
        metadata={"host_id": host_id, "drift_status": payload.drift_status},
        request=request,
    )
    db.commit()
    return {"id": link.id, "drift_status": link.drift_status, "verified_at": link.verified_at}


# ============================================================================
# Threat Intel (CVE / CWE / KEV / Technologies) & Sync
# ============================================================================

_CVE_SEVERITIES = ("none", "low", "medium", "high", "critical")
_CVE_SORT_COLUMNS = {
    "cvss_v3": CveEntry.cvss_v3_score,
    "severity": CveEntry.severity,
    "published": CveEntry.published_at,
    "published_at": CveEntry.published_at,
    "modified": CveEntry.modified_at,
    "modified_at": CveEntry.modified_at,
    "updated": CveEntry.updated_at,
    "updated_at": CveEntry.updated_at,
}


def _serialize_cve_entry(
    cve: CveEntry,
    technology_map: dict[int, Technology] | None = None,
) -> dict[str, Any]:
    raw = cve.raw_json if isinstance(cve.raw_json, dict) else {}
    kev_info = raw.get("kev") if isinstance(raw.get("kev"), dict) else {}
    affected_techs = []
    for link in cve.affected_technologies or []:
        tech = (technology_map or {}).get(int(link.technology_id))
        affected_techs.append(
            {
                "technology_id": int(link.technology_id),
                "name": tech.name if tech else f"Technology #{link.technology_id}",
                "vendor": tech.vendor if tech else None,
                "category": tech.category if tech else None,
                "is_vulnerable": bool(link.is_vulnerable),
                "version_start_including": link.version_start_including,
                "version_start_excluding": link.version_start_excluding,
                "version_end_including": link.version_end_including,
                "version_end_excluding": link.version_end_excluding,
            }
        )
    return {
        "id": cve.id,
        "cve_id": cve.cve_id,
        "summary": cve.summary,
        "cvss_v3_score": float(cve.cvss_v3_score) if cve.cvss_v3_score is not None else None,
        "cvss_v4_score": float(cve.cvss_v4_score) if cve.cvss_v4_score is not None else None,
        "severity": cve.severity,
        "published_at": cve.published_at,
        "modified_at": cve.modified_at,
        "updated_at": cve.updated_at,
        "source_feed": cve.source_feed,
        "is_kev": bool(cve.is_kev),
        "kev_due_date": cve.kev_due_date,
        "kev_ransomware": cve.kev_ransomware,
        "kev": {
            "vendor_project": kev_info.get("vendorProject"),
            "product": kev_info.get("product"),
            "vulnerability_name": kev_info.get("vulnerabilityName"),
            "date_added": kev_info.get("dateAdded"),
            "required_action": kev_info.get("requiredAction"),
            "due_date": kev_info.get("dueDate") or (cve.kev_due_date.date().isoformat() if cve.kev_due_date else None),
            "known_ransomware_campaign_use": kev_info.get("knownRansomwareCampaignUse") or cve.kev_ransomware,
        } if cve.is_kev or kev_info else None,
        "cwes": [
            {"cwe_id": w.cwe_id, "name": w.name, "url": w.url}
            for w in sorted(cve.cwes, key=lambda item: item.cwe_id)
        ],
        "affected_technologies": affected_techs,
    }


def _cve_filters(
    db: Session,
    q: str | None,
    severity: str | None,
    kev_only: bool,
    technology_id: int | None,
    cwe: str | None,
    tech_key: str | None = None,
) -> list[Any]:
    filters: list[Any] = []
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        filters.append(
            or_(
                func.lower(CveEntry.cve_id).like(like),
                func.lower(CveEntry.summary).like(like),
                CveEntry.cwes.any(
                    or_(
                        func.lower(CweEntry.cwe_id).like(like),
                        func.lower(CweEntry.name).like(like),
                    )
                ),
            )
        )
    if severity and severity.strip():
        clean_severity = severity.strip().lower()
        if clean_severity not in _CVE_SEVERITIES:
            raise HTTPException(status_code=400, detail="Severità CVE non valida")
        filters.append(CveEntry.severity == clean_severity)
    if kev_only:
        filters.append(CveEntry.is_kev.is_(True))
    if technology_id is not None:
        filters.append(
            CveEntry.affected_technologies.any(
                CveAffectedTechnology.technology_id == technology_id
            )
        )
    if tech_key and tech_key.strip():
        clean_key = tech_key.strip().lower()
        tech_ids = select(Technology.id).where(
            or_(
                func.lower(func.coalesce(Technology.tech_key, "")) == clean_key,
                func.lower(Technology.name) == clean_key,
            )
        )
        filters.append(
            CveEntry.affected_technologies.any(
                CveAffectedTechnology.technology_id.in_(tech_ids)
            )
        )
    if cwe and cwe.strip():
        clean_cwe = cwe.strip().upper()
        filters.append(CveEntry.cwes.any(CweEntry.cwe_id == clean_cwe))
    return filters


@router.get("/intel/cves/paged", dependencies=[Depends(require_acl("intel", "read"))])
def list_cves_paged(
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None, max_length=16),
    kev_only: bool = Query(default=False),
    technology_id: int | None = Query(default=None, ge=1),
    tech_key: str | None = Query(default=None, max_length=120),
    cwe: str | None = Query(default=None, max_length=32),
    sort: str = Query(default="modified_at"),
    dir: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    filters = _cve_filters(db, q, severity, kev_only, technology_id, cwe, tech_key)
    total_stmt = select(func.count(CveEntry.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = int(db.scalar(total_stmt) or 0)

    sort_key = (sort or "modified_at").strip().lower()
    if sort_key not in _CVE_SORT_COLUMNS:
        sort_key = "modified_at"
    descending = dir == "desc"
    if sort_key == "severity":
        severity_rank = case(
            (CveEntry.severity == "critical", 4),
            (CveEntry.severity == "high", 3),
            (CveEntry.severity == "medium", 2),
            (CveEntry.severity == "low", 1),
            else_=0,
        )
        order_expr = severity_rank.desc() if descending else severity_rank.asc()
    else:
        column = _CVE_SORT_COLUMNS[sort_key]
        order_expr = column.desc() if descending else column.asc()

    stmt = (
        select(CveEntry)
        .options(
            selectinload(CveEntry.cwes),
            selectinload(CveEntry.affected_technologies),
        )
    )
    if filters:
        stmt = stmt.where(*filters)
    rows = db.scalars(
        stmt.order_by(order_expr, CveEntry.id.desc()).offset(offset).limit(limit)
    ).unique().all()
    tech_ids = {
        int(link.technology_id)
        for cve in rows
        for link in (cve.affected_technologies or [])
    }
    technology_map = {
        tech.id: tech
        for tech in (
            db.scalars(select(Technology).where(Technology.id.in_(tech_ids))).all()
            if tech_ids
            else []
        )
    }
    return {
        "items": [_serialize_cve_entry(cve, technology_map) for cve in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "sort": sort_key,
        "dir": dir,
        "filters": {
            "q": q or "",
            "severity": severity or "",
            "kev_only": bool(kev_only),
            "technology_id": technology_id,
            "tech_key": tech_key or "",
            "cwe": cwe or "",
        },
    }


@router.get("/intel/cves", dependencies=[Depends(require_acl("intel", "read"))])
def list_cves(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(CveEntry).order_by(CveEntry.modified_at.desc(), CveEntry.id.desc()).limit(limit)
    ).all()
    return [
        {
            "id": c.id,
            "cve_id": c.cve_id,
            "summary": c.summary,
            "cvss_v3_score": float(c.cvss_v3_score) if c.cvss_v3_score is not None else None,
            "cvss_v4_score": float(c.cvss_v4_score) if c.cvss_v4_score is not None else None,
            "severity": c.severity,
            "published_at": c.published_at,
            "source_feed": c.source_feed,
            "modified_at": c.modified_at,
            "is_kev": bool(c.is_kev),
            "kev_due_date": c.kev_due_date,
            "kev_ransomware": c.kev_ransomware,
            "cwes": [w.cwe_id for w in c.cwes],
        }
        for c in rows
    ]


@router.get("/intel/cwes", dependencies=[Depends(require_acl("intel", "read"))])
def list_cwes(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.scalars(select(CweEntry).order_by(CweEntry.cwe_id.asc()).limit(limit)).all()
    return [
        {
            "cwe_id": w.cwe_id,
            "name": w.name,
            "description": w.description,
            "url": w.url,
        }
        for w in rows
    ]


@router.get("/intel/technologies", dependencies=[Depends(require_acl("intel", "read"))])
def list_technologies(db: Session = Depends(get_db)):
    rows = db.scalars(select(Technology).order_by(Technology.name.asc())).all()
    host_counts = dict(
        db.execute(
            select(
                HostTechnology.technology_id,
                func.count(func.distinct(HostTechnology.host_id)),
            ).group_by(HostTechnology.technology_id)
        ).all()
    )
    affected_counts = dict(
        db.execute(
            select(
                CveAffectedTechnology.technology_id,
                func.count(func.distinct(CveAffectedTechnology.cve_id)),
            ).group_by(CveAffectedTechnology.technology_id)
        ).all()
    )
    kev_counts = dict(
        db.execute(
            select(
                CveAffectedTechnology.technology_id,
                func.count(func.distinct(CveAffectedTechnology.cve_id)),
            )
            .join(CveEntry, CveEntry.cve_id == CveAffectedTechnology.cve_id)
            .where(CveEntry.is_kev.is_(True))
            .group_by(CveAffectedTechnology.technology_id)
        ).all()
    )
    return [
        {
            "id": t.id,
            "name": t.name,
            "tech_key": t.tech_key or t.name,
            "vendor": t.vendor,
            "category": t.category,
            "cpe_prefix": t.cpe_prefix,
            "is_tracked": bool(t.is_tracked),
            "hosts_count": int(host_counts.get(t.id, 0)),
            "affected_cves_count": int(affected_counts.get(t.id, 0)),
            "kev_cves_count": int(kev_counts.get(t.id, 0)),
            "has_cve_mapping": int(affected_counts.get(t.id, 0)) > 0,
        }
        for t in rows
    ]


@router.get(
    "/intel/technologies/{tech_id}/hosts",
    dependencies=[Depends(require_acl("intel", "read"))],
)
def list_technology_hosts(tech_id: int, db: Session = Depends(get_db)):
    tech = db.get(Technology, tech_id)
    if tech is None:
        raise HTTPException(status_code=404, detail="Tecnologia non trovata")
    rows = db.execute(
        select(HostTechnology, Host, Port)
        .join(Host, Host.id == HostTechnology.host_id)
        .outerjoin(Port, Port.id == HostTechnology.port_id)
        .where(HostTechnology.technology_id == tech_id)
        .order_by(Host.ip_address.asc(), HostTechnology.id.asc())
    ).all()
    host_map: dict[int, dict[str, Any]] = {}
    for ht, host, port in rows:
        entry = host_map.get(host.id)
        if entry is None:
            entry = {
                "host_id": host.id,
                "ip_address": host.ip_address,
                "hostname": host.hostname,
                "status": host.status,
                "criticality": host.criticality,
                "risk_level": host.risk_level,
                "detected_versions": [],
                "ports": [],
                "sources": [],
                "last_seen_at": ht.last_seen_at,
            }
            host_map[host.id] = entry
        if ht.detected_version and ht.detected_version not in entry["detected_versions"]:
            entry["detected_versions"].append(ht.detected_version)
        if port is not None:
            port_label = f"{str(port.protocol).upper()}/{port.port_number}"
            if port_label not in entry["ports"]:
                entry["ports"].append(port_label)
        if ht.source and ht.source not in entry["sources"]:
            entry["sources"].append(str(ht.source))
        if ht.last_seen_at and (entry["last_seen_at"] is None or ht.last_seen_at > entry["last_seen_at"]):
            entry["last_seen_at"] = ht.last_seen_at
    hosts = list(host_map.values())
    return {
        "technology": {
            "id": tech.id,
            "name": tech.name,
            "tech_key": tech.tech_key or tech.name,
            "vendor": tech.vendor,
            "category": tech.category,
            "cpe_prefix": tech.cpe_prefix,
            "is_tracked": bool(tech.is_tracked),
        },
        "hosts": hosts,
        "total": len(hosts),
    }


@router.patch("/intel/technologies/{tech_id}")
def update_technology(
    tech_id: int,
    payload: TechnologyTrackUpdate,
    request: Request,
    current_user: User = Depends(require_acl("intel", "write")),
    db: Session = Depends(get_db),
):
    tech = db.scalar(select(Technology).where(Technology.id == tech_id))
    if not tech:
        raise HTTPException(status_code=404, detail="Tecnologia non trovata")

    tech.is_tracked = payload.is_tracked
    if payload.category is not None:
        if payload.category not in ("os", "web_server", "database", "runtime", "network_service", "other"):
            raise HTTPException(status_code=400, detail="Categoria non valida")
        tech.category = payload.category
    if payload.cpe_prefix is not None:
        tech.cpe_prefix = payload.cpe_prefix.strip() or None

    log_action(
        db,
        user=current_user,
        action="intel.technology_update",
        description=f"Aggiornata tecnologia '{tech.name}' (tracked={tech.is_tracked})",
        entity_type="technology",
        entity_id=tech.id,
        metadata={"is_tracked": bool(tech.is_tracked), "category": tech.category},
        request=request,
    )
    db.commit()
    db.refresh(tech)
    return {
        "id": tech.id,
        "name": tech.name,
        "vendor": tech.vendor,
        "category": tech.category,
        "cpe_prefix": tech.cpe_prefix,
        "is_tracked": bool(tech.is_tracked),
    }


@router.post("/intel/technologies", status_code=201)
def create_technology(
    payload: TechnologyCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("intel", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip().lower()
    clean_vendor = payload.vendor.strip().lower() if payload.vendor else None

    existing = db.scalar(
        select(Technology).where(Technology.name == clean_name, Technology.vendor == clean_vendor)
    )
    if existing:
        raise HTTPException(status_code=409, detail="Tecnologia già presente nel catalogo")

    tech = Technology(
        name=clean_name,
        vendor=clean_vendor,
        category=payload.category,
        cpe_prefix=payload.cpe_prefix.strip() if payload.cpe_prefix else None,
        is_tracked=payload.is_tracked,
    )
    db.add(tech)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="intel.technology_create",
        description=f"Aggiunta tecnologia '{tech.name}' ({tech.category})",
        entity_type="technology",
        entity_id=tech.id,
        request=request,
    )
    db.commit()
    db.refresh(tech)
    return {"id": tech.id, "name": tech.name, "vendor": tech.vendor, "is_tracked": bool(tech.is_tracked)}


@router.post("/intel/sync")
def trigger_intel_sync(
    request: Request,
    lookback_hours: int | None = Query(default=None, ge=1, le=720),
    current_user: User = Depends(require_acl("intel", "write")),
    db: Session = Depends(get_db),
):
    stats = sync_cve_cwe_once(
        db,
        lookback_hours=lookback_hours,
        force_lookback=(lookback_hours is not None),
    )
    log_action(
        db,
        user=current_user,
        action="intel.sync",
        description=f"Sincronizzazione feed CVE/CWE/KEV ({stats.get('sync_mode')}): {stats.get('cves_processed', 0)} CVE",
        entity_type="intel",
        metadata=stats,
        request=request,
    )
    db.commit()
    return stats


# ============================================================================
# Audit & Action Logs
# ============================================================================

def _serialize_action_log(r: ActionLog) -> dict[str, Any]:
    return {
        "id": r.id,
        "user_id": r.user_id,
        "username": r.username,
        "action": r.action,
        "entity_type": r.entity_type,
        "entity_id": r.entity_id,
        "description": r.description,
        "metadata_json": r.metadata_json,
        "ip_address": r.ip_address,
        "created_at": r.created_at,
    }


def _action_log_filters(
    action: str | None,
    username: str | None,
    entity_type: str | None,
) -> list[Any]:
    filters: list[Any] = []
    if action:
        filters.append(ActionLog.action == action.strip())
    if username:
        filters.append(ActionLog.username == username.strip())
    if entity_type:
        filters.append(ActionLog.entity_type == entity_type.strip())
    return filters


@router.get("/logs", dependencies=[Depends(require_acl("logs", "read"))])
def list_action_logs(
    action: str | None = Query(default=None),
    username: str | None = Query(default=None),
    entity_type: str | None = Query(default=None),
    limit: int = Query(default=250, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    filters = _action_log_filters(action, username, entity_type)
    stmt = select(ActionLog)
    if filters:
        stmt = stmt.where(*filters)
    rows = db.scalars(
        stmt.order_by(ActionLog.created_at.desc(), ActionLog.id.desc()).limit(limit)
    ).all()
    return [_serialize_action_log(r) for r in rows]


@router.get("/logs/paged", dependencies=[Depends(require_acl("logs", "read"))])
def list_action_logs_paged(
    action: str | None = Query(default=None),
    username: str | None = Query(default=None),
    entity_type: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    filters = _action_log_filters(action, username, entity_type)
    total_stmt = select(func.count(ActionLog.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = int(db.scalar(total_stmt) or 0)
    stmt = select(ActionLog)
    if filters:
        stmt = stmt.where(*filters)
    rows = db.scalars(
        stmt.order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "items": [_serialize_action_log(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/me/permissions")
def my_permissions(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from app.core.acl import ACL_FEATURES, get_effective_permissions, get_user_group_names, is_user_admin

    return {
        "user_id": current_user.id,
        "username": current_user.username,
        "is_admin": is_user_admin(db, current_user),
        "language": current_user.language,
        "groups": get_user_group_names(db, current_user.id),
        "features": ACL_FEATURES,
        "permissions": get_effective_permissions(db, current_user),
    }


@router.post("/hosts/{host_id}/enrich")
def trigger_host_enrichment(
    host_id: int,
    request: Request,
    current_user: User = Depends(require_acl("hosts", "write")),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")
    normalize_host_technologies(db, host.id)
    run_enrichments_for_host(db, host.id)
    log_action(
        db,
        user=current_user,
        action="host.enrich",
        description=f"Ricalcolo enrichment e vulnerabilità per host {host.ip_address}",
        entity_type="host",
        entity_id=host.id,
        request=request,
    )
    db.commit()
    return {"host_id": host.id, "enriched": True}


# ============================================================================
# Monitoring Attivo
# ============================================================================

class MonitorCreateIn(BaseModel):
    host_id: int
    name: str | None = Field(default=None, max_length=150)
    monitor_type: str = Field(..., pattern="^(ping|tcp|http)$")
    port: int | None = Field(default=None, ge=1, le=65535)
    path: str | None = Field(default=None, max_length=512)
    use_tls: bool = False
    check_interval_seconds: int = Field(default=60, ge=5, le=86400)
    timeout_seconds: float = Field(default=5.0, ge=0.5, le=60.0)
    failure_threshold: int = Field(default=3, ge=1, le=100)
    action_type: str = Field(default="none", pattern="^(none|webhook|notification)$")
    action_webhook_id: int | None = None
    action_notification_id: int | None = None
    agent_id: int | None = None
    is_enabled: bool = True


class MonitorUpdateIn(BaseModel):
    name: str | None = Field(default=None, max_length=150)
    monitor_type: str | None = Field(default=None, pattern="^(ping|tcp|http)$")
    port: int | None = Field(default=None, ge=1, le=65535)
    path: str | None = Field(default=None, max_length=512)
    use_tls: bool | None = None
    is_enabled: bool | None = None
    check_interval_seconds: int | None = Field(default=None, ge=5, le=86400)
    timeout_seconds: float | None = Field(default=None, ge=0.5, le=60.0)
    failure_threshold: int | None = Field(default=None, ge=1, le=100)
    action_type: str | None = Field(default=None, pattern="^(none|webhook|notification)$")
    action_webhook_id: int | None = None
    action_notification_id: int | None = None
    agent_id: int | None = None


def _validate_monitor_refs(
    db: Session,
    *,
    monitor_type: str,
    port: int | None,
    action_type: str,
    webhook_id: int | None,
    notification_id: int | None,
) -> None:
    if monitor_type == "tcp" and not port:
        raise HTTPException(status_code=400, detail="La porta è obbligatoria per un monitor TCP")
    if action_type == "webhook":
        if not webhook_id:
            raise HTTPException(status_code=400, detail="Selezionare un webhook per l'azione")
        if db.get(WebhookEndpoint, webhook_id) is None:
            raise HTTPException(status_code=404, detail="Webhook selezionato non trovato")
    elif action_type == "notification":
        if not notification_id:
            raise HTTPException(status_code=400, detail="Selezionare un canale di notifica per l'azione")
        if db.get(NotificationChannel, notification_id) is None:
            raise HTTPException(status_code=404, detail="Canale di notifica selezionato non trovato")


def _serialize_monitor(
    monitor: HostMonitor,
    host: Host | None = None,
    agent: ScanAgent | None = None,
    webhook: WebhookEndpoint | None = None,
    notification: NotificationChannel | None = None,
) -> dict[str, Any]:
    return {
        "id": monitor.id,
        "host_id": monitor.host_id,
        "ip_address": host.ip_address if host else None,
        "hostname": host.hostname if host else None,
        "name": monitor.name,
        "monitor_type": monitor.monitor_type,
        "port": monitor.port,
        "path": monitor.path,
        "use_tls": bool(monitor.use_tls),
        "is_enabled": bool(monitor.is_enabled),
        "check_interval_seconds": int(monitor.check_interval_seconds or 60),
        "timeout_seconds": float(monitor.timeout_seconds or 5.0),
        "failure_threshold": int(monitor.failure_threshold or 1),
        "action_type": monitor.action_type,
        "action_webhook_id": monitor.action_webhook_id,
        "action_webhook_name": webhook.name if webhook else None,
        "action_notification_id": monitor.action_notification_id,
        "action_notification_name": notification.name if notification else None,
        "agent_id": monitor.agent_id,
        "agent_name": agent.name if agent else None,
        "last_status": monitor.last_status or "unknown",
        "consecutive_failures": int(monitor.consecutive_failures or 0),
        "consecutive_successes": int(monitor.consecutive_successes or 0),
        "last_checked_at": monitor.last_checked_at,
        "last_success_at": monitor.last_success_at,
        "last_failure_at": monitor.last_failure_at,
        "last_error": monitor.last_error,
        "next_check_at": monitor.next_check_at,
    }


_HOST_UPTIME_WINDOWS: dict[str, dict[str, int]] = {
    "24h": {"seconds": 24 * 60 * 60, "bucket_seconds": 15 * 60, "bucket_count": 96},
    "48h": {"seconds": 48 * 60 * 60, "bucket_seconds": 30 * 60, "bucket_count": 96},
}


def _to_utc_naive(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _parse_uptime_iso(value: str | None) -> datetime | None:
    raw = (value or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return _to_utc_naive(parsed)


def _host_uptime_maintenance_windows(
    db: Session,
    host: Host,
    range_start: datetime,
    range_end: datetime,
) -> list[MaintenanceWindow]:
    linked_change_ids = {
        int(value)
        for value in db.scalars(
            select(ChangeHostLink.change_id).where(ChangeHostLink.host_id == host.id)
        ).all()
        if value is not None
    }
    conditions: list[Any] = [
        MaintenanceWindow.scope_type == "global",
        (MaintenanceWindow.scope_type == "host") & (MaintenanceWindow.scope_id == host.id),
    ]
    if host.network_id is not None:
        conditions.append(
            (MaintenanceWindow.scope_type == "network")
            & (MaintenanceWindow.scope_id == host.network_id)
        )
    if host.site_id is not None:
        conditions.append(
            (MaintenanceWindow.scope_type == "site")
            & (MaintenanceWindow.scope_id == host.site_id)
        )
    if linked_change_ids:
        conditions.append(
            or_(
                MaintenanceWindow.change_request_id.in_(linked_change_ids),
                (MaintenanceWindow.scope_type == "change_request")
                & MaintenanceWindow.scope_id.in_(linked_change_ids),
            )
        )
    return list(
        db.scalars(
            select(MaintenanceWindow)
            .where(
                MaintenanceWindow.is_active.is_(True),
                MaintenanceWindow.status.notin_(("cancelled",)),
                MaintenanceWindow.starts_at < range_end,
                MaintenanceWindow.ends_at > range_start,
                or_(*conditions),
            )
            .order_by(MaintenanceWindow.starts_at.asc(), MaintenanceWindow.id.asc())
        ).all()
    )


def _serialize_snmp_diag_meta(row: ActionLog) -> tuple[str, str | None]:
    meta = row.metadata_json
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except Exception:
            meta = {}
    if not isinstance(meta, dict):
        meta = {}
    status = str(meta.get("status") or "unknown").strip().lower() or "unknown"
    error = str(meta.get("error") or "").strip()[:200] or None
    return status, error




def _collect_host_scan_observations(
    db: Session,
    host: Host,
    range_start: datetime,
    range_end: datetime,
    limit: int = 200,
) -> tuple[str, list[dict[str, Any]]]:
    rows = db.scalars(
        select(HostScanObservation)
        .where(
            HostScanObservation.host_id == host.id,
            HostScanObservation.observed_at >= range_start,
            HostScanObservation.observed_at < range_end,
        )
        .order_by(HostScanObservation.observed_at.asc(), HostScanObservation.id.asc())
        .limit(limit)
    ).all()
    if rows:
        return "scan_observations", [
            {
                "observed_at": _to_utc_naive(row.observed_at),
                "is_up": bool(row.is_up),
                "open_ports_count": int(row.open_ports_count or 0),
                "scan_job_id": row.scan_job_id,
                "reason_code": None if bool(row.is_up) else "scan_no_open_ports",
                "origin": "scan_observation",
            }
            for row in rows
        ]

    # Legacy fallback for scans performed before host_scan_observations existed:
    # reconstruct state changes from network events plus the latest scan timestamp.
    event_rows = db.scalars(
        select(NetworkChangeEvent)
        .where(
            NetworkChangeEvent.host_id == host.id,
            NetworkChangeEvent.detected_at >= range_start,
            NetworkChangeEvent.detected_at < range_end,
            NetworkChangeEvent.event_type.in_(("host_discovered", "host_up", "host_down")),
        )
        .order_by(NetworkChangeEvent.detected_at.asc(), NetworkChangeEvent.id.asc())
        .limit(limit)
    ).all()
    observations: list[dict[str, Any]] = []
    for event in event_rows:
        event_time = _to_utc_naive(event.detected_at)
        if event_time is None:
            continue
        is_up = str(event.event_type) in ("host_discovered", "host_up")
        observations.append(
            {
                "observed_at": event_time,
                "is_up": is_up,
                "open_ports_count": 0,
                "scan_job_id": event.scan_job_id,
                "reason_code": None if is_up else "scan_unreachable",
                "origin": "scan_event",
            }
        )
    last_scan = _to_utc_naive(host.last_scanned_at)
    if last_scan is not None and range_start <= last_scan < range_end:
        already = any(abs((item["observed_at"] - last_scan).total_seconds()) < 1 for item in observations)
        if not already:
            is_up = str(host.status or "unknown") == "up"
            observations.append(
                {
                    "observed_at": last_scan,
                    "is_up": is_up,
                    "open_ports_count": sum(
                        1 for port in host.ports if str(port.state) == "open"
                    ),
                    "scan_job_id": None,
                    "reason_code": None if is_up else "scan_unreachable",
                    "origin": "last_scan",
                }
            )
    observations.sort(key=lambda item: item["observed_at"])
    if observations:
        source_type = "scan_events" if event_rows else "last_scan"
        return source_type, observations[:limit]
    return "none", []


@router.get("/hosts/{host_id}/uptime", dependencies=[Depends(require_acl("hosts", "read"))])
def get_host_uptime(
    host_id: int,
    window: str = Query(default="24h", pattern="^(24h|48h)$"),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")

    cfg = _HOST_UPTIME_WINDOWS[window]
    bucket_seconds = int(cfg["bucket_seconds"])
    bucket_count = int(cfg["bucket_count"])
    now_utc = datetime.now(timezone.utc)
    range_end = now_utc.replace(tzinfo=None, microsecond=0)
    range_start = range_end - timedelta(seconds=bucket_seconds * bucket_count)

    buckets: list[dict[str, Any]] = []
    for index in range(bucket_count):
        bucket_start = range_start + timedelta(seconds=index * bucket_seconds)
        bucket_end = bucket_start + timedelta(seconds=bucket_seconds)
        buckets.append(
            {
                "index": index,
                "start": bucket_start.isoformat(),
                "end": bucket_end.isoformat(),
                "status": "no_data",
                "check_count": 0,
                "ok_count": 0,
                "fail_count": 0,
                "ok_percent": None,
                "latency_avg_ms": None,
                "reason": None,
                "maintenance": False,
                "maintenance_windows": [],
                "snmp_statuses": [],
                "_latencies": [],
                "_reason_counts": {},
            }
        )

    check_rows = db.execute(
        select(
            MonitorCheck.checked_at,
            MonitorCheck.ok,
            MonitorCheck.latency_ms,
            MonitorCheck.detail,
            MonitorCheck.monitor_id,
        )
        .where(
            MonitorCheck.host_id == host.id,
            MonitorCheck.checked_at >= range_start,
            MonitorCheck.checked_at < range_end,
        )
        .order_by(MonitorCheck.checked_at.asc(), MonitorCheck.id.asc())
    ).all()

    all_latencies: list[int] = []
    uptime_source = "monitor" if check_rows else "none"
    scan_source = "none"
    scan_observations: list[dict[str, Any]] = []

    if check_rows:
        for checked_at, ok, latency_ms, detail, _monitor_id in check_rows:
            checked_naive = _to_utc_naive(checked_at)
            if checked_naive is None:
                continue
            index = int((checked_naive - range_start).total_seconds() // bucket_seconds)
            if index < 0 or index >= bucket_count:
                continue
            bucket = buckets[index]
            bucket["check_count"] += 1
            if ok:
                bucket["ok_count"] += 1
            else:
                bucket["fail_count"] += 1
                clean_detail = sanitize_label(str(detail or ""), 140).strip()
                if clean_detail:
                    reason_counts = bucket["_reason_counts"]
                    reason_counts[clean_detail] = int(reason_counts.get(clean_detail, 0)) + 1
            if latency_ms is not None:
                try:
                    latency_value = int(latency_ms)
                except (TypeError, ValueError):
                    latency_value = None
                if latency_value is not None and latency_value >= 0:
                    bucket["_latencies"].append(latency_value)
                    all_latencies.append(latency_value)
    else:
        scan_source, scan_observations = _collect_host_scan_observations(
            db, host, range_start, range_end
        )
        if scan_observations:
            uptime_source = "scan"
            for observation in scan_observations:
                observed_at = _to_utc_naive(observation.get("observed_at"))
                if observed_at is None:
                    continue
                index = int((observed_at - range_start).total_seconds() // bucket_seconds)
                if index < 0 or index >= bucket_count:
                    continue
                bucket = buckets[index]
                bucket["check_count"] += 1
                if bool(observation.get("is_up")):
                    bucket["ok_count"] += 1
                else:
                    bucket["fail_count"] += 1
                    reason_code = str(observation.get("reason_code") or "scan_unreachable")
                    reason_counts = bucket["_reason_counts"]
                    reason_counts[reason_code] = int(reason_counts.get(reason_code, 0)) + 1

    snmp_rows = db.scalars(
        select(ActionLog)
        .where(
            ActionLog.action == "host.snmp_diagnostic",
            ActionLog.entity_type == "host",
            ActionLog.entity_id == str(host.id),
            ActionLog.created_at >= range_start,
            ActionLog.created_at < range_end,
        )
        .order_by(ActionLog.created_at.asc(), ActionLog.id.asc())
    ).all()
    for diag in snmp_rows:
        checked_naive = _to_utc_naive(diag.created_at)
        if checked_naive is None:
            continue
        index = int((checked_naive - range_start).total_seconds() // bucket_seconds)
        if index < 0 or index >= bucket_count:
            continue
        snmp_status, _snmp_error = _serialize_snmp_diag_meta(diag)
        statuses = buckets[index]["snmp_statuses"]
        if snmp_status not in statuses:
            statuses.append(snmp_status)

    maintenance_windows = _host_uptime_maintenance_windows(db, host, range_start, range_end)
    maintenance_names: list[str] = []
    for window_row in maintenance_windows:
        window_name = sanitize_label(str(window_row.name or f"#{window_row.id}"), 120)
        if window_name and window_name not in maintenance_names:
            maintenance_names.append(window_name)
        win_start = _to_utc_naive(window_row.starts_at)
        win_end = _to_utc_naive(window_row.ends_at)
        if win_start is None or win_end is None:
            continue
        for bucket in buckets:
            bucket_start = datetime.fromisoformat(str(bucket["start"]))
            bucket_end = datetime.fromisoformat(str(bucket["end"]))
            if win_start < bucket_end and win_end > bucket_start:
                bucket["maintenance"] = True
                if window_name and window_name not in bucket["maintenance_windows"]:
                    bucket["maintenance_windows"].append(window_name)

    total_ok = 0
    total_fail = 0
    checks_total = 0
    covered_buckets = 0
    maintenance_buckets = 0
    for bucket in buckets:
        ok_count = int(bucket["ok_count"])
        fail_count = int(bucket["fail_count"])
        check_count = int(bucket["check_count"])
        total_ok += ok_count
        total_fail += fail_count
        checks_total += check_count
        if check_count > 0:
            covered_buckets += 1
            bucket["ok_percent"] = round((ok_count / check_count) * 100, 1)
            if fail_count == 0:
                bucket["status"] = "up"
            elif ok_count == 0:
                bucket["status"] = "down"
            else:
                bucket["status"] = "degraded"
        else:
            bucket["status"] = "no_data"
        if bucket["maintenance"]:
            maintenance_buckets += 1

        latency_list = bucket.pop("_latencies", [])
        if latency_list:
            bucket["latency_avg_ms"] = round(sum(latency_list) / len(latency_list), 1)
        reason_counts = bucket.pop("_reason_counts", {})
        if reason_counts:
            bucket["reason"] = max(reason_counts.items(), key=lambda item: (item[1], item[0]))[0]

    total_checks_evaluated = total_ok + total_fail
    uptime_percent = round((total_ok / total_checks_evaluated) * 100, 1) if total_checks_evaluated else None
    coverage_percent = round((covered_buckets / bucket_count) * 100, 1) if bucket_count else 0.0

    flap_count = 0
    last_change_at: datetime | None = None
    last_status: str | None = None
    previous_status: str | None = None
    for bucket in buckets:
        status = str(bucket["status"])
        if status == "no_data":
            continue
        if last_status is None:
            last_status = status
            previous_status = status
            continue
        if status != previous_status:
            flap_count += 1
            last_change_at = datetime.fromisoformat(str(bucket["start"]))
            previous_status = status
        last_status = status

    latency_avg_ms = round(sum(all_latencies) / len(all_latencies), 1) if all_latencies else None
    latency_p95_ms = None
    if all_latencies:
        sorted_latencies = sorted(all_latencies)
        p95_index = max(0, math.ceil(0.95 * len(sorted_latencies)) - 1)
        latency_p95_ms = sorted_latencies[p95_index]

    return {
        "host_id": host.id,
        "window": window,
        "source": uptime_source,
        "source_detail": scan_source if uptime_source == "scan" else ("monitor_checks" if uptime_source == "monitor" else "none"),
        "scan_observations_total": len(scan_observations),
        "generated_at": now_utc.isoformat(),
        "range_start": range_start.isoformat(),
        "range_end": range_end.isoformat(),
        "bucket_seconds": bucket_seconds,
        "bucket_count": bucket_count,
        "uptime_percent": uptime_percent,
        "coverage_percent": coverage_percent,
        "covered_buckets": covered_buckets,
        "total_buckets": bucket_count,
        "checks_total": checks_total,
        "flap_count": flap_count,
        "last_change_at": last_change_at.isoformat() if last_change_at is not None else None,
        "last_status": last_status,
        "latency_avg_ms": latency_avg_ms,
        "latency_p95_ms": latency_p95_ms,
        "latency_samples": len(all_latencies),
        "maintenance_windows": maintenance_names,
        "maintenance_buckets": maintenance_buckets,
        "buckets": buckets,
    }


@router.get("/hosts/{host_id}/uptime/detail", dependencies=[Depends(require_acl("hosts", "read"))])
def get_host_uptime_detail(
    host_id: int,
    from_ts: str = Query(alias="from"),
    to_ts: str = Query(alias="to"),
    limit: int = Query(default=200, ge=1, le=500),
    db: Session = Depends(get_db),
):
    host = db.scalar(select(Host).where(Host.id == host_id))
    if not host:
        raise HTTPException(status_code=404, detail="Host non trovato")
    range_start = _parse_uptime_iso(from_ts)
    range_end = _parse_uptime_iso(to_ts)
    if range_start is None or range_end is None:
        raise HTTPException(status_code=400, detail="Intervallo temporale non valido")
    if range_end <= range_start:
        raise HTTPException(status_code=400, detail="La fine dell'intervallo deve essere successiva all'inizio")
    if (range_end - range_start) > timedelta(days=7):
        raise HTTPException(status_code=400, detail="Intervallo temporale troppo ampio (massimo 7 giorni)")

    check_rows = db.execute(
        select(MonitorCheck, HostMonitor)
        .join(HostMonitor, HostMonitor.id == MonitorCheck.monitor_id)
        .where(
            MonitorCheck.host_id == host.id,
            MonitorCheck.checked_at >= range_start,
            MonitorCheck.checked_at < range_end,
        )
        .order_by(MonitorCheck.checked_at.desc(), MonitorCheck.id.desc())
        .limit(limit + 1)
    ).all()
    truncated = len(check_rows) > limit
    if truncated:
        check_rows = check_rows[:limit]

    event_rows = db.scalars(
        select(NetworkChangeEvent)
        .where(
            NetworkChangeEvent.host_id == host.id,
            NetworkChangeEvent.detected_at >= range_start,
            NetworkChangeEvent.detected_at < range_end,
        )
        .order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc())
        .limit(100)
    ).all()
    scan_source = "none"
    scan_observations: list[dict[str, Any]] = []
    if not check_rows:
        scan_source, scan_observations = _collect_host_scan_observations(
            db, host, range_start, range_end
        )
    maintenance_windows = _host_uptime_maintenance_windows(db, host, range_start, range_end)
    return {
        "host_id": host.id,
        "from": range_start.isoformat(),
        "to": range_end.isoformat(),
        "source": "monitor" if check_rows else ("scan" if scan_observations else "none"),
        "source_detail": scan_source if not check_rows else "monitor_checks",
        "checks_truncated": truncated,
        "checks": [
            {
                "id": check.id,
                "checked_at": _to_utc_naive(check.checked_at),
                "ok": bool(check.ok),
                "latency_ms": int(check.latency_ms) if check.latency_ms is not None else None,
                "detail": sanitize_label(str(check.detail or ""), 300).strip() or None,
                "monitor_id": check.monitor_id,
                "monitor_name": monitor.name,
                "monitor_type": monitor.monitor_type,
                "monitor_port": monitor.port,
                "monitor_path": monitor.path,
                "monitor_use_tls": bool(monitor.use_tls),
            }
            for check, monitor in check_rows
        ],
        "scan_observations": [
            {
                "observed_at": _to_utc_naive(item.get("observed_at")),
                "is_up": bool(item.get("is_up")),
                "open_ports_count": int(item.get("open_ports_count") or 0),
                "scan_job_id": item.get("scan_job_id"),
                "reason_code": item.get("reason_code"),
                "origin": item.get("origin"),
            }
            for item in scan_observations
        ],
        "events": [
            {
                "id": event.id,
                "event_type": event.event_type,
                "severity": str(event.severity or "info"),
                "requires_ack": bool(event.requires_ack),
                "acknowledged": bool(event.acknowledged),
                "summary": event.summary,
                "detected_at": _to_utc_naive(event.detected_at),
            }
            for event in event_rows
        ],
        "maintenance_windows": [
            {
                "id": window_row.id,
                "name": sanitize_label(str(window_row.name or f"#{window_row.id}"), 120),
                "starts_at": _to_utc_naive(window_row.starts_at),
                "ends_at": _to_utc_naive(window_row.ends_at),
            }
            for window_row in maintenance_windows
        ],
    }


@router.get("/monitoring", dependencies=[Depends(require_acl("monitoring", "read"))])
def list_monitors(db: Session = Depends(get_db)):
    rows = db.execute(
        select(HostMonitor, Host, ScanAgent, WebhookEndpoint, NotificationChannel)
        .join(Host, Host.id == HostMonitor.host_id)
        .outerjoin(ScanAgent, ScanAgent.id == HostMonitor.agent_id)
        .outerjoin(WebhookEndpoint, WebhookEndpoint.id == HostMonitor.action_webhook_id)
        .outerjoin(NotificationChannel, NotificationChannel.id == HostMonitor.action_notification_id)
        .order_by(HostMonitor.id.desc())
    ).all()
    return [
        _serialize_monitor(monitor, host, agent, webhook, notification)
        for monitor, host, agent, webhook, notification in rows
    ]


@router.post("/monitoring", status_code=201)
def create_monitor(
    payload: MonitorCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("monitoring", "write")),
    db: Session = Depends(get_db),
):
    host = db.get(Host, payload.host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host non trovato")

    agent = None
    if payload.agent_id is not None:
        agent = db.get(ScanAgent, payload.agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agente non trovato")

    _validate_monitor_refs(
        db,
        monitor_type=payload.monitor_type,
        port=payload.port,
        action_type=payload.action_type,
        webhook_id=payload.action_webhook_id,
        notification_id=payload.action_notification_id,
    )

    clean_path = payload.path.strip() if payload.path else None
    if payload.monitor_type == "http" and not clean_path:
        clean_path = "/"

    monitor = HostMonitor(
        host_id=payload.host_id,
        name=payload.name.strip() if payload.name else None,
        monitor_type=payload.monitor_type,
        port=payload.port,
        path=clean_path,
        use_tls=payload.use_tls,
        is_enabled=payload.is_enabled,
        check_interval_seconds=payload.check_interval_seconds,
        timeout_seconds=payload.timeout_seconds,
        failure_threshold=payload.failure_threshold,
        action_type=payload.action_type,
        action_webhook_id=payload.action_webhook_id if payload.action_type == "webhook" else None,
        action_notification_id=payload.action_notification_id if payload.action_type == "notification" else None,
        agent_id=payload.agent_id,
        last_status="unknown",
        next_check_at=datetime.now(timezone.utc).replace(tzinfo=None),
        created_by=current_user.id,
    )
    db.add(monitor)
    db.flush()

    log_action(
        db,
        user=current_user,
        action="monitor.create",
        description=f"Creato monitor {payload.monitor_type} su {host.ip_address} (#{monitor.id})",
        entity_type="host_monitor",
        entity_id=monitor.id,
        metadata={
            "host_id": host.id,
            "monitor_type": payload.monitor_type,
            "port": payload.port,
            "failure_threshold": payload.failure_threshold,
            "action_type": payload.action_type,
        },
        request=request,
    )
    db.commit()
    db.refresh(monitor)

    webhook = db.get(WebhookEndpoint, monitor.action_webhook_id) if monitor.action_webhook_id else None
    notification = (
        db.get(NotificationChannel, monitor.action_notification_id)
        if monitor.action_notification_id
        else None
    )
    return _serialize_monitor(monitor, host, agent, webhook, notification)


@router.patch("/monitoring/{monitor_id}")
def update_monitor(
    monitor_id: int,
    payload: MonitorUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("monitoring", "write")),
    db: Session = Depends(get_db),
):
    monitor = db.get(HostMonitor, monitor_id)
    if monitor is None:
        raise HTTPException(status_code=404, detail="Monitor non trovato")

    fields = payload.model_fields_set
    if "name" in fields:
        monitor.name = payload.name.strip() if payload.name else None
    if "monitor_type" in fields and payload.monitor_type is not None:
        monitor.monitor_type = payload.monitor_type
    if "port" in fields:
        monitor.port = payload.port
    if "path" in fields:
        monitor.path = payload.path.strip() if payload.path else None
    if "use_tls" in fields and payload.use_tls is not None:
        monitor.use_tls = payload.use_tls
    if "is_enabled" in fields and payload.is_enabled is not None:
        monitor.is_enabled = payload.is_enabled
    if "check_interval_seconds" in fields and payload.check_interval_seconds is not None:
        monitor.check_interval_seconds = payload.check_interval_seconds
    if "timeout_seconds" in fields and payload.timeout_seconds is not None:
        monitor.timeout_seconds = payload.timeout_seconds
    if "failure_threshold" in fields and payload.failure_threshold is not None:
        monitor.failure_threshold = payload.failure_threshold
    if "action_type" in fields and payload.action_type is not None:
        monitor.action_type = payload.action_type
    if "action_webhook_id" in fields:
        monitor.action_webhook_id = payload.action_webhook_id
    if "action_notification_id" in fields:
        monitor.action_notification_id = payload.action_notification_id
    lease_reset = False
    if "agent_id" in fields:
        if payload.agent_id is None:
            monitor.agent_id = None
        else:
            if db.get(ScanAgent, payload.agent_id) is None:
                raise HTTPException(status_code=404, detail="Agente non trovato")
            monitor.agent_id = payload.agent_id
        lease_reset = True
    if "is_enabled" in fields and payload.is_enabled is not None:
        if payload.is_enabled:
            lease_reset = True
    if lease_reset:
        monitor.locked_by = None
        monitor.locked_until = None
        monitor.lease_token = None
        monitor.next_check_at = datetime.now(timezone.utc).replace(tzinfo=None)

    _validate_monitor_refs(
        db,
        monitor_type=monitor.monitor_type,
        port=monitor.port,
        action_type=monitor.action_type,
        webhook_id=monitor.action_webhook_id,
        notification_id=monitor.action_notification_id,
    )

    log_action(
        db,
        user=current_user,
        action="monitor.update",
        description=f"Aggiornato monitor #{monitor.id}",
        entity_type="host_monitor",
        entity_id=monitor.id,
        metadata={"is_enabled": bool(monitor.is_enabled), "failure_threshold": monitor.failure_threshold},
        request=request,
    )
    db.commit()
    db.refresh(monitor)

    host = db.get(Host, monitor.host_id)
    agent = db.get(ScanAgent, monitor.agent_id) if monitor.agent_id else None
    webhook = db.get(WebhookEndpoint, monitor.action_webhook_id) if monitor.action_webhook_id else None
    notification = (
        db.get(NotificationChannel, monitor.action_notification_id)
        if monitor.action_notification_id
        else None
    )
    return _serialize_monitor(monitor, host, agent, webhook, notification)


@router.delete("/monitoring/{monitor_id}")
def delete_monitor(
    monitor_id: int,
    request: Request,
    current_user: User = Depends(require_acl("monitoring", "write")),
    db: Session = Depends(get_db),
):
    monitor = db.get(HostMonitor, monitor_id)
    if monitor is None:
        raise HTTPException(status_code=404, detail="Monitor non trovato")
    db.delete(monitor)
    log_action(
        db,
        user=current_user,
        action="monitor.delete",
        description=f"Rimosso monitor #{monitor_id}",
        entity_type="host_monitor",
        entity_id=monitor_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": monitor_id}


# ============================================================================
# Siti, Profili SNMP e Policy ACK
# ============================================================================

def _serialize_site(site: Site) -> dict[str, Any]:
    return {
        "id": site.id,
        "name": site.name,
        "code": site.code,
        "parent_site_id": site.parent_site_id,
        "description": site.description,
        "created_at": site.created_at,
    }


@router.get("/sites", dependencies=[Depends(require_acl("dashboard", "read"))])
def list_sites(db: Session = Depends(get_db)):
    rows = db.scalars(select(Site).order_by(Site.name.asc())).all()
    return [_serialize_site(site) for site in rows]


@router.post("/sites", status_code=201)
def create_site(
    payload: SiteCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("dashboard", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if db.scalar(select(Site).where(Site.name == clean_name)):
        raise HTTPException(status_code=409, detail="Esiste già un sito con questo nome")
    if payload.parent_site_id is not None and db.get(Site, payload.parent_site_id) is None:
        raise HTTPException(status_code=404, detail="Sito padre non trovato")
    site = Site(
        name=clean_name,
        code=payload.code.strip() if payload.code else None,
        parent_site_id=payload.parent_site_id,
        description=payload.description.strip() if payload.description else None,
    )
    db.add(site)
    db.flush()
    log_action(
        db,
        user=current_user,
        action="site.create",
        description=f"Creato sito '{site.name}'",
        entity_type="site",
        entity_id=site.id,
        request=request,
    )
    db.commit()
    db.refresh(site)
    return _serialize_site(site)


def _serialize_snmp_profile(profile: SnmpProfile) -> dict[str, Any]:
    return {
        "id": profile.id,
        "name": profile.name,
        "version": profile.version,
        "security_level": profile.security_level,
        "username": profile.username,
        "auth_protocol": profile.auth_protocol,
        "priv_protocol": profile.priv_protocol,
        "port": int(profile.port or 161),
        "timeout_seconds": float(profile.timeout_seconds or 2.0),
        "retries": int(profile.retries or 1),
        "is_active": bool(profile.is_active),
        "has_community": has_secret(profile.community_encrypted),
        "has_auth_password": has_secret(profile.auth_password_encrypted),
        "has_priv_password": has_secret(profile.priv_password_encrypted),
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
    }


@router.get("/snmp-profiles", dependencies=[Depends(require_acl("agents", "read"))])
def list_snmp_profiles(db: Session = Depends(get_db)):
    rows = db.scalars(select(SnmpProfile).order_by(SnmpProfile.name.asc())).all()
    return [_serialize_snmp_profile(profile) for profile in rows]


@router.post("/snmp-profiles", status_code=201)
def create_snmp_profile(
    payload: SnmpProfileCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if db.scalar(select(SnmpProfile).where(SnmpProfile.name == clean_name)):
        raise HTTPException(status_code=409, detail="Esiste già un profilo SNMP con questo nome")
    profile = SnmpProfile(
        name=clean_name,
        version=payload.version,
        security_level=payload.security_level.strip() if payload.security_level else None,
        username=payload.username.strip() if payload.username else None,
        auth_protocol=payload.auth_protocol.strip().upper() if payload.auth_protocol else None,
        priv_protocol=payload.priv_protocol.strip().upper() if payload.priv_protocol else None,
        community_encrypted=encrypt_secret(payload.community),
        auth_password_encrypted=encrypt_secret(payload.auth_password),
        priv_password_encrypted=encrypt_secret(payload.priv_password),
        port=payload.port,
        timeout_seconds=payload.timeout_seconds,
        retries=payload.retries,
        is_active=payload.is_active,
        created_by=current_user.id,
    )
    db.add(profile)
    db.flush()
    log_action(
        db,
        user=current_user,
        action="snmp_profile.create",
        description=f"Creato profilo SNMP '{profile.name}' ({profile.version})",
        entity_type="snmp_profile",
        entity_id=profile.id,
        metadata={"name": profile.name, "version": profile.version},
        request=request,
    )
    db.commit()
    db.refresh(profile)
    return _serialize_snmp_profile(profile)


@router.patch("/snmp-profiles/{profile_id}")
def update_snmp_profile(
    profile_id: int,
    payload: SnmpProfileUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    profile = db.get(SnmpProfile, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Profilo SNMP non trovato")
    fields = payload.model_fields_set
    if payload.name is not None:
        clean_name = payload.name.strip()
        conflict = db.scalar(
            select(SnmpProfile).where(SnmpProfile.name == clean_name, SnmpProfile.id != profile_id)
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Nome profilo SNMP già in uso")
        profile.name = clean_name
    for field in ("version", "security_level", "username", "auth_protocol", "priv_protocol", "port", "timeout_seconds", "retries", "is_active"):
        if field in fields and getattr(payload, field) is not None:
            setattr(profile, field, getattr(payload, field))
    for field, column in (
        ("community", "community_encrypted"),
        ("auth_password", "auth_password_encrypted"),
        ("priv_password", "priv_password_encrypted"),
    ):
        if field in fields:
            value = getattr(payload, field)
            if value:
                setattr(profile, column, encrypt_secret(value))
            elif value == "":
                setattr(profile, column, None)
    log_action(
        db,
        user=current_user,
        action="snmp_profile.update",
        description=f"Aggiornato profilo SNMP '{profile.name}' ({profile.version})",
        entity_type="snmp_profile",
        entity_id=profile.id,
        request=request,
    )
    db.commit()
    db.refresh(profile)
    return _serialize_snmp_profile(profile)


@router.delete("/snmp-profiles/{profile_id}")
def delete_snmp_profile(
    profile_id: int,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    profile = db.get(SnmpProfile, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Profilo SNMP non trovato")
    name = profile.name
    db.delete(profile)
    log_action(
        db,
        user=current_user,
        action="snmp_profile.delete",
        description=f"Rimosso profilo SNMP '{name}'",
        entity_type="snmp_profile",
        entity_id=profile_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": profile_id, "name": name}


@router.get("/ack-policy", dependencies=[Depends(require_acl("dashboard", "read"))])
def get_ack_policy(site_id: int | None = Query(default=None, ge=1), db: Session = Depends(get_db)):
    policy = resolve_ack_policy_for_site(db, site_id)
    return {
        "site_id": site_id,
        "ack_criticalities": policy["ack_criticalities"],
        "override_high_severity": bool(policy["override_high_severity"]),
        "bulk_spike_threshold": int(policy["bulk_spike_threshold"]),
        "metadata": ack_policy_metadata(policy),
    }


@router.get("/topology/edges", dependencies=[Depends(require_acl("hosts", "read"))])
def list_topology_edges(
    source_host_id: int | None = Query(default=None, ge=1),
    protocol: str | None = Query(default=None, pattern="^(lldp|cdp|manual|fdb)$"),
    db: Session = Depends(get_db),
):
    stmt = select(TopologyEdge)
    if source_host_id is not None:
        stmt = stmt.where(TopologyEdge.source_host_id == source_host_id)
    if protocol is not None:
        stmt = stmt.where(TopologyEdge.protocol == protocol)
    rows = db.scalars(stmt.order_by(TopologyEdge.last_seen_at.desc(), TopologyEdge.id.desc()).limit(1000)).all()
    return [
        {
            "id": edge.id,
            "source_host_id": edge.source_host_id,
            "target_host_id": edge.target_host_id,
            "protocol": edge.protocol,
            "local_if": edge.local_if,
            "remote_sys_name": edge.remote_sys_name,
            "remote_chassis_id": edge.remote_chassis_id,
            "remote_port": edge.remote_port,
            "agent_id": edge.agent_id,
            "stale_count": int(edge.stale_count or 0),
            "first_seen_at": edge.first_seen_at,
            "last_seen_at": edge.last_seen_at,
        }
        for edge in rows
    ]


# ============================================================================
# Canali di Notifica
# ============================================================================

class NotificationChannelCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    channel_type: str = Field(..., pattern="^(mail|telegram|webhook)$")
    is_active: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    allowed_criticalities: list[str] | None = None
    min_severity: str | None = Field(default=None, pattern="^(info|low|medium|high|critical)$")
    include_high_sev_override: bool | None = None
    delivery_mode: str | None = Field(default=None, pattern="^(realtime|digest_15m|digest_1h)$")


class NotificationChannelUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    is_active: bool | None = None
    config: dict[str, Any] | None = None
    allowed_criticalities: list[str] | None = None
    min_severity: str | None = Field(default=None, pattern="^(info|low|medium|high|critical)$")
    include_high_sev_override: bool | None = None
    delivery_mode: str | None = Field(default=None, pattern="^(realtime|digest_15m|digest_1h)$")


def _resolve_channel_policy_payload(
    payload: NotificationChannelCreateIn | NotificationChannelUpdateIn,
    current_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw: dict[str, Any] = {}
    if current_policy:
        raw.update(
            {
                "allowed_criticalities": current_policy.get("allowed_criticalities"),
                "min_severity": current_policy.get("min_severity"),
                "include_high_sev_override": current_policy.get("include_high_sev_override"),
                "override_mass_anomaly": current_policy.get("override_mass_anomaly", False),
                "delivery_mode": current_policy.get("delivery_mode"),
            }
        )
    cfg = dict(payload.config or {})
    for source_key, target_key in (
        ("criticality_levels", "allowed_criticalities"),
        ("allowed_criticalities", "allowed_criticalities"),
        ("allowed_criticalities_json", "allowed_criticalities"),
        ("min_severity", "min_severity"),
        ("include_high_sev_override", "include_high_sev_override"),
        ("override_high_severity", "override_high_severity"),
        ("override_mass_anomaly", "override_mass_anomaly"),
        ("delivery_mode", "delivery_mode"),
    ):
        if source_key in cfg:
            raw[target_key] = cfg[source_key]
    if payload.allowed_criticalities is not None:
        raw["allowed_criticalities"] = payload.allowed_criticalities
    if payload.min_severity is not None:
        raw["min_severity"] = payload.min_severity
    if payload.include_high_sev_override is not None:
        raw["include_high_sev_override"] = payload.include_high_sev_override
    if payload.delivery_mode is not None:
        raw["delivery_mode"] = payload.delivery_mode

    if "allowed_criticalities" in raw:
        try:
            normalize_criticality_levels(raw.get("allowed_criticalities"), fallback_to_default=False)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail="Seleziona almeno un livello di criticità valido",
            ) from exc
    return normalize_channel_policy(raw)


_NOTIFICATION_SECRET_KEYS = ("smtp_password", "bot_token", "secret")


def _normalize_notification_config(
    channel_type: str,
    incoming: dict[str, Any] | None,
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config = dict(existing or {})
    for key, value in (incoming or {}).items():
        if key in _NOTIFICATION_SECRET_KEYS:
            if value not in (None, ""):
                config[key] = str(value)
            continue
        if key == "to_addresses":
            if isinstance(value, str):
                config[key] = [item.strip() for item in value.split(",") if item.strip()]
            elif isinstance(value, list):
                config[key] = [str(item).strip() for item in value if str(item).strip()]
            continue
        config[key] = value

    if channel_type == "mail":
        config["smtp_host"] = str(config.get("smtp_host") or "").strip()
        config["from_address"] = str(config.get("from_address") or "").strip()
        try:
            config["smtp_port"] = int(config.get("smtp_port") or 587)
        except (TypeError, ValueError):
            config["smtp_port"] = 587
        encryption = str(config.get("encryption") or "starttls").strip().lower()
        if encryption not in ("none", "starttls", "ssl"):
            encryption = "starttls"
        config["encryption"] = encryption
        if not config["smtp_host"]:
            raise HTTPException(status_code=400, detail="smtp_host obbligatorio per un canale mail")
        if not config["from_address"]:
            raise HTTPException(status_code=400, detail="from_address obbligatorio per un canale mail")
        if not config.get("to_addresses"):
            raise HTTPException(status_code=400, detail="to_addresses obbligatorio per un canale mail")
    elif channel_type == "telegram":
        config["bot_token"] = str(config.get("bot_token") or "").strip()
        config["chat_id"] = str(config.get("chat_id") or "").strip()
        if not config["bot_token"] or not config["chat_id"]:
            raise HTTPException(status_code=400, detail="bot_token e chat_id obbligatori per un canale Telegram")
    elif channel_type == "webhook":
        url = str(config.get("url") or "").strip()
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise HTTPException(status_code=400, detail="URL webhook non valida (http/https)")
        config["url"] = url
    try:
        policy = normalize_channel_policy(config)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Seleziona almeno un livello di criticità valido",
        ) from exc
    config["criticality_levels"] = policy["criticality_levels"]
    config["override_high_severity"] = policy["override_high_severity"]
    config["override_mass_anomaly"] = policy["override_mass_anomaly"]
    return config


def _serialize_notification_channel(channel: NotificationChannel) -> dict[str, Any]:
    config = dict(channel.config or {})
    policy = channel_policy_from_model(channel)
    safe_config = {key: value for key, value in config.items() if key not in _NOTIFICATION_SECRET_KEYS}
    safe_config["criticality_levels"] = policy["allowed_criticalities"]
    safe_config["override_high_severity"] = policy["include_high_sev_override"]
    safe_config["override_mass_anomaly"] = policy["override_mass_anomaly"]
    safe_config["min_severity"] = policy["min_severity"]
    safe_config["delivery_mode"] = policy["delivery_mode"]
    return {
        "id": channel.id,
        "name": channel.name,
        "channel_type": channel.channel_type,
        "is_active": bool(channel.is_active),
        "config": safe_config,
        "allowed_criticalities": policy["allowed_criticalities"],
        "criticality_levels": policy["allowed_criticalities"],
        "min_severity": policy["min_severity"],
        "include_high_sev_override": policy["include_high_sev_override"],
        "override_high_severity": policy["include_high_sev_override"],
        "override_mass_anomaly": policy["override_mass_anomaly"],
        "delivery_mode": policy["delivery_mode"],
        "has_password": bool(config.get("smtp_password")),
        "has_token": bool(config.get("bot_token")),
        "has_secret": bool(config.get("secret")),
        "last_status": channel.last_status,
        "last_triggered_at": channel.last_triggered_at,
        "last_error": channel.last_error,
        "created_at": channel.created_at,
    }


@router.get("/notifications/channels", dependencies=[Depends(require_acl("notifications", "read"))])
def list_notification_channels(db: Session = Depends(get_db)):
    channels = db.scalars(
        select(NotificationChannel).order_by(NotificationChannel.name.asc())
    ).all()
    return [_serialize_notification_channel(channel) for channel in channels]


@router.post("/notifications/channels", status_code=201)
def create_notification_channel(
    payload: NotificationChannelCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("notifications", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if db.scalar(select(NotificationChannel).where(NotificationChannel.name == clean_name)):
        raise HTTPException(status_code=409, detail="Esiste già un canale con questo nome")

    config = _normalize_notification_config(payload.channel_type, payload.config)
    policy = _resolve_channel_policy_payload(payload)
    config["criticality_levels"] = policy["allowed_criticalities"]
    config["override_high_severity"] = policy["include_high_sev_override"]
    config["override_mass_anomaly"] = policy["override_mass_anomaly"]
    config["min_severity"] = policy["min_severity"]
    config["delivery_mode"] = policy["delivery_mode"]
    channel = NotificationChannel(
        name=clean_name,
        channel_type=payload.channel_type,
        config=config,
        allowed_criticalities_json=policy["allowed_criticalities"],
        min_severity=policy["min_severity"],
        include_high_sev_override=policy["include_high_sev_override"],
        delivery_mode=policy["delivery_mode"],
        is_active=payload.is_active,
        created_by=current_user.id,
    )
    db.add(channel)
    db.flush()
    log_action(
        db,
        user=current_user,
        action="notification.channel_create",
        description=f"Creato canale di notifica '{channel.name}' ({channel.channel_type})",
        entity_type="notification_channel",
        entity_id=channel.id,
        request=request,
    )
    db.commit()
    db.refresh(channel)
    return _serialize_notification_channel(channel)


@router.patch("/notifications/channels/{channel_id}")
def update_notification_channel(
    channel_id: int,
    payload: NotificationChannelUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("notifications", "write")),
    db: Session = Depends(get_db),
):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Canale di notifica non trovato")

    fields = payload.model_fields_set
    if "name" in fields and payload.name is not None:
        clean_name = payload.name.strip()
        conflict = db.scalar(
            select(NotificationChannel).where(
                NotificationChannel.name == clean_name, NotificationChannel.id != channel_id
            )
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Nome canale già in uso")
        channel.name = clean_name
    if "is_active" in fields and payload.is_active is not None:
        channel.is_active = payload.is_active
    current_policy = channel_policy_from_model(channel)
    policy = _resolve_channel_policy_payload(payload, current_policy)
    if "config" in fields:
        channel.config = _normalize_notification_config(
            channel.channel_type, payload.config, channel.config or {}
        )
    config = dict(channel.config or {})
    config["criticality_levels"] = policy["allowed_criticalities"]
    config["override_high_severity"] = policy["include_high_sev_override"]
    config["override_mass_anomaly"] = policy["override_mass_anomaly"]
    config["min_severity"] = policy["min_severity"]
    config["delivery_mode"] = policy["delivery_mode"]
    channel.config = config
    channel.allowed_criticalities_json = policy["allowed_criticalities"]
    channel.min_severity = policy["min_severity"]
    channel.include_high_sev_override = policy["include_high_sev_override"]
    channel.delivery_mode = policy["delivery_mode"]

    log_action(
        db,
        user=current_user,
        action="notification.channel_update",
        description=f"Aggiornato canale di notifica '{channel.name}'",
        entity_type="notification_channel",
        entity_id=channel.id,
        request=request,
    )
    db.commit()
    db.refresh(channel)
    return _serialize_notification_channel(channel)


@router.delete("/notifications/channels/{channel_id}")
def delete_notification_channel(
    channel_id: int,
    request: Request,
    current_user: User = Depends(require_acl("notifications", "write")),
    db: Session = Depends(get_db),
):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Canale di notifica non trovato")
    channel_name = channel.name
    db.delete(channel)
    log_action(
        db,
        user=current_user,
        action="notification.channel_delete",
        description=f"Rimosso canale di notifica '{channel_name}' (#{channel_id})",
        entity_type="notification_channel",
        entity_id=channel_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": channel_id, "name": channel_name}


@router.post("/notifications/channels/{channel_id}/test")
def test_notification_channel(
    channel_id: int,
    request: Request,
    current_user: User = Depends(require_acl("notifications", "write")),
    db: Session = Depends(get_db),
):
    channel = db.get(NotificationChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Canale di notifica non trovato")

    result = send_notification(
        db,
        channel,
        "[Nidan-ng] Notifica di test",
        "Questa è una notifica di test inviata da Nidan-ng.",
        payload={"test": True, "requested_by": current_user.username},
    )
    log_action(
        db,
        user=current_user,
        action="notification.channel_test",
        description=f"Test canale di notifica '{channel.name}': {'OK' if result.get('ok') else 'FALLITO'}",
        entity_type="notification_channel",
        entity_id=channel.id,
        metadata={"success": bool(result.get("ok")), "error": result.get("error")},
        request=request,
    )
    db.commit()
    return {"ok": bool(result.get("ok")), "error": result.get("error")}


@router.get("/notifications/history", dependencies=[Depends(require_acl("notifications", "read"))])
def list_notification_history(
    limit: int = Query(default=100, ge=1, le=500),
    monitor_only: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    stmt = (
        select(NotificationHistory, Host)
        .outerjoin(Host, Host.id == NotificationHistory.host_id)
        .order_by(NotificationHistory.created_at.desc(), NotificationHistory.id.desc())
        .limit(limit)
    )
    if monitor_only:
        stmt = stmt.where(NotificationHistory.monitor_id.is_not(None))
    rows = db.execute(stmt).all()
    return [
        {
            "id": item.id,
            "channel_id": item.channel_id,
            "channel_name": item.channel_name,
            "channel_type": item.channel_type,
            "monitor_id": item.monitor_id,
            "host_id": item.host_id,
            "ip_address": host.ip_address if host else None,
            "hostname": host.hostname if host else None,
            "subject": item.subject,
            "message": item.message,
            "payload_json": item.payload_json,
            "success": bool(item.success),
            "error": item.error,
            "created_at": item.created_at,
        }
        for item, host in rows
    ]


# ============================================================================
# Informazioni applicazione
# ============================================================================

@router.get("/about", dependencies=[Depends(get_current_user)])
def about_info():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "author": settings.APP_AUTHOR,
        "website": settings.APP_WEBSITE,
        "license": settings.APP_LICENSE,
    }
