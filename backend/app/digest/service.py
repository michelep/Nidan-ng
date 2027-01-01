# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Preferenze Daily Digest, raccolta eventi significativi filtrata da ACL/fuso orario,
# invio email e registrazione idempotente delle consegne giornaliere.

from __future__ import annotations

import re
from datetime import date, datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.acl import has_acl_access
from app.core.config import settings
from app.core.maintenance import maintenance_host_map, serialize_window
from app.digest.render import render_digest_email
from app.llm.context_builder import redact_text
from app.models.models import (
    ActionLog,
    Contact,
    CveEntry,
    Host,
    HostAssignment,
    HostTlsCertificate,
    HostVulnerability,
    MaintenanceWindow,
    NetworkChangeEvent,
    User,
    UserDigestDelivery,
    UserDigestPreference,
    UserGroupMember,
    Vulnerability,
)
from app.notifications.mailer import (
    MailerError,
    get_smtp_settings,
    sanitize_mail_error,
    send_email_smtp,
    validate_smtp_settings,
)
from app.tls.config import tls_excluded_host_ids, tls_excluded_ports
from app.tls.service import TLS_ALERT_STATUSES, TLS_STATUS_SEVERITY
from app.updates.service import get_admin_update_notice, mark_update_notified

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VALID_SCOPES = ("all", "critical", "assigned")
VALID_SEVERITIES = tuple(SEVERITY_ORDER.keys())
VALID_CHANNELS = ("email",)
TEST_ACTION_SENT = "digest.test_sent"
TEST_ACTION_FAILED = "digest.test_failed"


class DigestError(Exception):
    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_naive_utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.isoformat()
    return str(value)


def _resolve_timezone(name: str | None) -> ZoneInfo:
    raw = str(name or "UTC").strip() or "UTC"
    try:
        return ZoneInfo(raw)
    except Exception:
        return ZoneInfo("UTC")


def validate_timezone(name: str) -> bool:
    raw = str(name or "").strip()
    if not raw or len(raw) > 64:
        return False
    try:
        ZoneInfo(raw)
        return True
    except Exception:
        return False


def _serialize_preferences(pref: UserDigestPreference) -> dict[str, Any]:
    return {
        "id": pref.id,
        "user_id": pref.user_id,
        "enabled": bool(pref.enabled),
        "delivery_time": str(pref.delivery_time or "08:00"),
        "timezone": str(pref.timezone or "UTC"),
        "channel": str(pref.channel or "email"),
        "min_severity": str(pref.min_severity or "medium"),
        "only_actionable_unacked": bool(pref.only_actionable_unacked),
        "include_kev": bool(pref.include_kev),
        "include_maintenance": bool(pref.include_maintenance),
        "scope_mode": str(pref.scope_mode or "all"),
        "skip_if_empty": bool(pref.skip_if_empty),
        "created_at": pref.created_at,
        "updated_at": pref.updated_at,
    }


def serialize_delivery(row: UserDigestDelivery | None) -> dict[str, Any] | None:
    if row is None:
        return None
    summary = row.summary_json if isinstance(row.summary_json, dict) else {}
    return {
        "id": row.id,
        "user_id": row.user_id,
        "digest_date": row.digest_date,
        "status": row.status,
        "summary": summary,
        "error_message": row.error_message,
        "sent_at": row.sent_at,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def get_or_create_preference(db: Session, user: User) -> tuple[UserDigestPreference, bool]:
    pref = db.scalar(select(UserDigestPreference).where(UserDigestPreference.user_id == user.id))
    if pref is not None:
        return pref, False
    pref = UserDigestPreference(
        user_id=user.id,
        enabled=False,
        delivery_time="08:00",
        timezone="UTC",
        channel="email",
        min_severity="medium",
        only_actionable_unacked=False,
        include_kev=True,
        include_maintenance=True,
        scope_mode="all",
        skip_if_empty=True,
    )
    db.add(pref)
    db.flush()
    return pref, True


def smtp_status() -> dict[str, Any]:
    smtp = get_smtp_settings()
    errors = validate_smtp_settings(smtp)
    return {"configured": len(errors) == 0, "errors": errors}


def get_last_test_result(db: Session, user_id: int) -> dict[str, Any] | None:
    log_row = db.scalar(
        select(ActionLog)
        .where(
            ActionLog.user_id == user_id,
            ActionLog.action.in_((TEST_ACTION_SENT, TEST_ACTION_FAILED)),
        )
        .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
        .limit(1)
    )
    if log_row is None:
        return None
    meta = log_row.metadata_json if isinstance(log_row.metadata_json, dict) else {}
    return {
        "status": "sent" if log_row.action == TEST_ACTION_SENT else "failed",
        "created_at": log_row.created_at,
        "error": str(meta.get("error") or "") or None,
        "summary": {
            key: meta.get(key)
            for key in ("events_total", "actionable_unacked", "critical_events", "kev_total", "maintenance_total")
            if key in meta
        },
    }


def get_digest_settings_payload(db: Session, user: User) -> dict[str, Any]:
    pref, created = get_or_create_preference(db, user)
    if created:
        db.commit()
        db.refresh(pref)
    last_delivery = db.scalar(
        select(UserDigestDelivery)
        .where(UserDigestDelivery.user_id == user.id)
        .order_by(UserDigestDelivery.created_at.desc(), UserDigestDelivery.id.desc())
        .limit(1)
    )
    return {
        "preferences": _serialize_preferences(pref),
        "smtp": smtp_status(),
        "last_delivery": serialize_delivery(last_delivery),
        "last_test": get_last_test_result(db, user.id),
        "supported_timezones_hint": "UTC, Europe/Rome, Europe/London, America/New_York",
    }


def update_preference(db: Session, user: User, values: dict[str, Any]) -> UserDigestPreference:
    pref, _created = get_or_create_preference(db, user)
    if "enabled" in values and values["enabled"] is not None:
        pref.enabled = bool(values["enabled"])
    if "delivery_time" in values and values["delivery_time"] is not None:
        raw = str(values["delivery_time"]).strip()
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", raw):
            raise DigestError("Orario di consegna non valido (formato HH:MM)")
        pref.delivery_time = raw
    if "timezone" in values and values["timezone"] is not None:
        raw = str(values["timezone"]).strip() or "UTC"
        if not validate_timezone(raw):
            raise DigestError("Fuso orario non valido")
        pref.timezone = raw
    if "channel" in values and values["channel"] is not None:
        raw = str(values["channel"]).strip().lower()
        if raw not in VALID_CHANNELS:
            raise DigestError("Canale digest non supportato")
        pref.channel = raw
    if "min_severity" in values and values["min_severity"] is not None:
        raw = str(values["min_severity"]).strip().lower()
        if raw not in VALID_SEVERITIES:
            raise DigestError("Severità minima non valida")
        pref.min_severity = raw
    for flag in (
        "only_actionable_unacked",
        "include_kev",
        "include_maintenance",
        "skip_if_empty",
    ):
        if flag in values and values[flag] is not None:
            setattr(pref, flag, bool(values[flag]))
    if "scope_mode" in values and values["scope_mode"] is not None:
        raw = str(values["scope_mode"]).strip().lower()
        if raw not in VALID_SCOPES:
            raise DigestError("Perimetro digest non valido")
        pref.scope_mode = raw
    pref.updated_at = utc_now().replace(tzinfo=None)
    pref_meta = {
        key: value
        for key, value in _serialize_preferences(pref).items()
        if key not in ("created_at", "updated_at")
    }
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action="digest.preferences_update",
            entity_type="user_digest",
            entity_id=str(user.id),
            description=f"Preferenze Daily Digest aggiornate per utente '{user.username}'",
            metadata_json=pref_meta,
        )
    )
    db.commit()
    db.refresh(pref)
    return pref


def _has_feature(db: Session, user: User, feature: str) -> bool:
    try:
        return bool(has_acl_access(db, user, feature, "read"))
    except Exception:
        return False


def _assigned_host_ids(db: Session, user: User) -> set[int]:
    host_ids: set[int] = set()
    host_ids.update(
        int(value)
        for value in db.scalars(
            select(HostAssignment.host_id).where(HostAssignment.user_id == user.id)
        ).all()
        if value is not None
    )
    contact_ids = {
        int(value)
        for value in db.scalars(select(Contact.id).where(Contact.user_id == user.id)).all()
        if value is not None
    }
    if contact_ids:
        host_ids.update(
            int(value)
            for value in db.scalars(
                select(HostAssignment.host_id).where(HostAssignment.contact_id.in_(contact_ids))
            ).all()
            if value is not None
        )
    group_ids = {
        int(value)
        for value in db.scalars(
            select(UserGroupMember.group_id).where(
                UserGroupMember.user_id == user.id,
                UserGroupMember.member_type == "user",
            )
        ).all()
        if value is not None
    }
    if group_ids:
        host_ids.update(
            int(value)
            for value in db.scalars(
                select(HostAssignment.host_id).where(HostAssignment.group_id.in_(group_ids))
            ).all()
            if value is not None
        )
    return host_ids


def _scope_host_ids(db: Session, user: User, scope_mode: str) -> set[int] | None:
    if scope_mode == "all":
        return None
    if scope_mode == "assigned":
        return _assigned_host_ids(db, user)
    if scope_mode == "critical":
        return {
            int(value)
            for value in db.scalars(
                select(Host.id).where(Host.criticality.in_(("critical", "important")))
            ).all()
            if value is not None
        }
    return None


def collect_digest_data(
    db: Session,
    user: User,
    pref: UserDigestPreference,
    *,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    now = now_utc or utc_now()
    tz = _resolve_timezone(pref.timezone)
    local_now = now.astimezone(tz)
    digest_date = local_now.date()
    window_end = now.astimezone(timezone.utc).replace(tzinfo=None)
    window_start = window_end - timedelta(hours=24)
    min_rank = SEVERITY_ORDER.get(str(pref.min_severity or "medium").lower(), 2)
    allowed_severities = [sev for sev, rank in SEVERITY_ORDER.items() if rank >= min_rank]
    scope_ids = _scope_host_ids(db, user, str(pref.scope_mode or "all"))

    events: list[dict[str, Any]] = []
    counts = {
        "events_total": 0,
        "actionable_unacked": 0,
        "critical_events": 0,
        "hosts_affected": 0,
        "kev_total": 0,
        "maintenance_total": 0,
        "tls_alerts": 0,
        "identity_swaps": 0,
        "update_notice": 0,
    }

    if _has_feature(db, user, "dashboard") and allowed_severities:
        base_filters = [
            NetworkChangeEvent.detected_at >= window_start,
            NetworkChangeEvent.detected_at <= window_end,
            NetworkChangeEvent.severity.in_(allowed_severities),
        ]
        if pref.only_actionable_unacked:
            base_filters.extend(
                [
                    NetworkChangeEvent.requires_ack.is_(True),
                    NetworkChangeEvent.acknowledged.is_(False),
                ]
            )
        if scope_ids is not None:
            if not scope_ids:
                base_filters.append(NetworkChangeEvent.id == -1)
            else:
                base_filters.append(NetworkChangeEvent.host_id.in_(scope_ids))

        counts["events_total"] = int(
            db.scalar(select(func.count(NetworkChangeEvent.id)).where(*base_filters)) or 0
        )
        counts["actionable_unacked"] = int(
            db.scalar(
                select(func.count(NetworkChangeEvent.id)).where(
                    *base_filters,
                    NetworkChangeEvent.requires_ack.is_(True),
                    NetworkChangeEvent.acknowledged.is_(False),
                )
            )
            or 0
        )
        counts["critical_events"] = int(
            db.scalar(
                select(func.count(NetworkChangeEvent.id)).where(
                    *base_filters, NetworkChangeEvent.severity == "critical"
                )
            )
            or 0
        )
        counts["hosts_affected"] = int(
            db.scalar(
                select(func.count(func.distinct(NetworkChangeEvent.host_id))).where(
                    *base_filters, NetworkChangeEvent.host_id.is_not(None)
                )
            )
            or 0
        )
        event_rows = db.scalars(
            select(NetworkChangeEvent)
            .where(*base_filters)
            .order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc())
            .limit(25)
        ).all()
        host_ids = {int(row.host_id) for row in event_rows if row.host_id is not None}
        hosts_map = {
            host.id: host
            for host in (
                db.scalars(select(Host).where(Host.id.in_(host_ids))).all() if host_ids else []
            )
        }
        for event in event_rows:
            host = hosts_map.get(int(event.host_id)) if event.host_id is not None else None
            events.append(
                {
                    "id": event.id,
                    "detected_at": _iso(event.detected_at),
                    "event_type": str(event.event_type),
                    "severity": str(event.severity or "info"),
                    "requires_ack": bool(event.requires_ack),
                    "acknowledged": bool(event.acknowledged),
                    "ip_address": str(event.ip_address or ""),
                    "hostname": redact_text(host.hostname or "", 120) if host and host.hostname else None,
                    "port_number": event.port_number,
                    "protocol": event.protocol,
                    "summary": redact_text(event.summary or "", 320),
                }
            )

    kev_items: list[dict[str, Any]] = []
    if pref.include_kev and _has_feature(db, user, "vulnerabilities"):
        kev_filters = [
            CveEntry.is_kev.is_(True),
            HostVulnerability.status == "open",
        ]
        if scope_ids is not None:
            if not scope_ids:
                kev_filters.append(Host.id == -1)
            else:
                kev_filters.append(Host.id.in_(scope_ids))
        counts["kev_total"] = int(
            db.scalar(
                select(func.count(func.distinct(CveEntry.cve_id)))
                .select_from(HostVulnerability)
                .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
                .join(CveEntry, Vulnerability.cve_id == CveEntry.cve_id)
                .join(Host, Host.id == HostVulnerability.host_id)
                .where(*kev_filters)
            )
            or 0
        )
        rows = db.execute(
            select(HostVulnerability, Vulnerability, CveEntry, Host)
            .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
            .join(CveEntry, Vulnerability.cve_id == CveEntry.cve_id)
            .join(Host, Host.id == HostVulnerability.host_id)
            .where(*kev_filters)
            .order_by(Vulnerability.cvss_score.desc(), HostVulnerability.last_seen_at.desc())
            .limit(10)
        ).all()
        for _hv, vuln, cve, host in rows:
            kev_items.append(
                {
                    "cve_id": str(cve.cve_id),
                    "title": redact_text(vuln.title or "", 240),
                    "severity": str(vuln.severity or "none"),
                    "cvss": float(vuln.cvss_score) if vuln.cvss_score is not None else None,
                    "host": str(host.ip_address or ""),
                    "hostname": redact_text(host.hostname or "", 120) if host.hostname else None,
                    "due_date": _iso(cve.kev_due_date),
                    "ransomware": redact_text(cve.kev_ransomware or "", 60)
                    if cve.kev_ransomware
                    else None,
                }
            )

    maintenance_items: list[dict[str, Any]] = []
    if pref.include_maintenance and _has_feature(db, user, "maintenance"):
        now_naive = now.astimezone(timezone.utc).replace(tzinfo=None)
        upcoming_cutoff = now_naive + timedelta(hours=24)
        windows = db.scalars(
            select(MaintenanceWindow)
            .where(
                MaintenanceWindow.is_active.is_(True),
                MaintenanceWindow.status.notin_(("cancelled", "expired")),
                MaintenanceWindow.ends_at > now_naive,
                MaintenanceWindow.starts_at <= upcoming_cutoff,
            )
            .order_by(MaintenanceWindow.starts_at.asc(), MaintenanceWindow.id.asc())
            .limit(10)
        ).all()
        for window in windows:
            serialized = serialize_window(window)
            maintenance_items.append(
                {
                    "id": window.id,
                    "name": redact_text(window.name or "", 140),
                    "scope_type": str(window.scope_type or "global"),
                    "scope_id": window.scope_id,
                    "starts_at": _iso(serialized.get("starts_at")),
                    "ends_at": _iso(serialized.get("ends_at")),
                    "status": str(serialized.get("status") or window.status or ""),
                }
            )
        counts["maintenance_total"] = len(maintenance_items)

    tls_items: list[dict[str, Any]] = []
    if _has_feature(db, user, "hosts"):
        tls_filters = [HostTlsCertificate.status.in_(TLS_ALERT_STATUSES)]
        if scope_ids is not None:
            if not scope_ids:
                tls_filters.append(Host.id == -1)
            else:
                tls_filters.append(Host.id.in_(scope_ids))
        tls_rows = db.execute(
            select(HostTlsCertificate, Host)
            .join(Host, Host.id == HostTlsCertificate.host_id)
            .where(*tls_filters)
            .limit(200)
        ).all()
        excluded_hosts = tls_excluded_host_ids()
        excluded_ports = tls_excluded_ports()
        candidate_host_ids = {int(host.id) for _row, host in tls_rows}
        maintenance_map = maintenance_host_map(db, sorted(candidate_host_ids)) if candidate_host_ids else {}
        min_rank_tls = SEVERITY_ORDER.get(str(pref.min_severity or "medium").lower(), 2)
        priority = {"expired": 0, "critical": 1, "error": 2, "warning": 3, "ok": 4}
        matched_tls: list[dict[str, Any]] = []
        for row, host in tls_rows:
            status_value = str(row.status or "error")
            if status_value not in TLS_ALERT_STATUSES:
                continue
            severity_value = TLS_STATUS_SEVERITY.get(status_value, "high")
            if SEVERITY_ORDER.get(severity_value, 0) < min_rank_tls:
                continue
            if int(host.id) in excluded_hosts or int(row.port) in excluded_ports:
                continue
            maint = maintenance_map.get(int(host.id))
            if isinstance(maint, dict) and bool(maint.get("in_maintenance")) and bool(maint.get("suppress_notifications")):
                continue
            matched_tls.append(
                {
                    "host_id": int(host.id),
                    "ip_address": str(host.ip_address or ""),
                    "hostname": redact_text(host.hostname or "", 120) if host.hostname else None,
                    "port": int(row.port),
                    "sni_host": redact_text(row.sni_host or "", 160),
                    "status": status_value,
                    "days_remaining": row.days_remaining,
                    "not_after": _iso(row.not_after),
                    "subject_cn": redact_text(row.subject_cn or "", 160) or None,
                    "issuer_cn": redact_text(row.issuer_cn or "", 160) or None,
                    "is_self_signed": bool(row.is_self_signed),
                    "is_chain_valid": bool(row.is_chain_valid),
                    "is_hostname_match": bool(row.is_hostname_match),
                    "last_error": redact_text(row.last_error or "", 180) or None,
                }
            )
        matched_tls.sort(
            key=lambda item: (
                priority.get(str(item.get("status") or "error"), 9),
                item["days_remaining"] if item.get("days_remaining") is not None else 999999,
                str(item.get("ip_address") or ""),
                int(item.get("port") or 0),
            )
        )
        counts["tls_alerts"] = len(matched_tls)
        tls_items = matched_tls[:10]

    identity_swap_items: list[dict[str, Any]] = []
    if _has_feature(db, user, "hosts"):
        swap_filters = [
            ActionLog.action == "host.identity_swap",
            ActionLog.entity_type == "host",
            ActionLog.created_at >= window_start,
            ActionLog.created_at <= window_end,
        ]
        if scope_ids is not None:
            if not scope_ids:
                swap_filters.append(ActionLog.entity_id == "-1")
            else:
                swap_filters.append(ActionLog.entity_id.in_([str(value) for value in scope_ids]))
        counts["identity_swaps"] = int(
            db.scalar(select(func.count(ActionLog.id)).where(*swap_filters)) or 0
        )
        swap_rows = db.scalars(
            select(ActionLog)
            .where(*swap_filters)
            .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
            .limit(10)
        ).all()
        swap_host_ids = set()
        for row in swap_rows:
            try:
                swap_host_ids.add(int(row.entity_id or 0))
            except (TypeError, ValueError):
                continue
        swap_hosts = {
            host.id: host
            for host in (
                db.scalars(select(Host).where(Host.id.in_(list(swap_host_ids)))).all()
                if swap_host_ids
                else []
            )
        }
        for row in swap_rows:
            meta = row.metadata_json if isinstance(row.metadata_json, dict) else {}
            try:
                host_id = int(row.entity_id or 0)
            except (TypeError, ValueError):
                host_id = None
            host = swap_hosts.get(host_id) if host_id is not None else None
            identity_swap_items.append(
                {
                    "id": int(row.id),
                    "detected_at": _iso(row.created_at),
                    "host_id": host_id,
                    "ip_address": str(meta.get("ip_address") or (host.ip_address if host else "") or ""),
                    "hostname": redact_text(host.hostname or "", 120) if host and host.hostname else None,
                    "kind": str(meta.get("kind") or "unknown"),
                    "old_value": re.sub(
                        r"[^A-Za-z0-9:._\-]", "", str(meta.get("old_value") or "")
                    )[:80],
                    "new_value": re.sub(
                        r"[^A-Za-z0-9:._\-]", "", str(meta.get("new_value") or "")
                    )[:80],
                    "source": str(meta.get("source") or ""),
                }
            )

    update_notice: dict[str, Any] | None = None
    if _has_feature(db, user, "updates"):
        notice = get_admin_update_notice(db, user)
        if notice:
            update_notice = notice
            counts["update_notice"] = 1

    return {
        "user_id": user.id,
        "username": user.username,
        "language": "it" if str(user.language or "en").startswith("it") else "en",
        "timezone": str(pref.timezone or "UTC"),
        "date": digest_date.isoformat(),
        "window_start": _iso(window_start),
        "window_end": _iso(window_end),
        "generated_at": _iso(now.astimezone(timezone.utc).replace(tzinfo=None)),
        "counts": counts,
        "events": events,
        "kev": kev_items,
        "maintenance": maintenance_items,
        "tls": tls_items,
        "identity_swaps": identity_swap_items,
        "update_notice": update_notice,
        "optout_url": (
            f"{str(settings.APP_PUBLIC_URL).rstrip('/')}/?page=preferences"
            if str(getattr(settings, "APP_PUBLIC_URL", "") or "").strip().startswith(("http://", "https://"))
            else None
        ),
        "empty": (
            int(counts["events_total"]) == 0
            and int(counts["kev_total"]) == 0
            and int(counts["maintenance_total"]) == 0
            and int(counts["tls_alerts"]) == 0
            and int(counts["identity_swaps"]) == 0
            and update_notice is None
        ),
    }


def _record_test_log(
    db: Session,
    user: User,
    *,
    success: bool,
    summary: dict[str, Any],
    error: str | None = None,
) -> None:
    counts = summary.get("counts") if isinstance(summary.get("counts"), dict) else {}
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=TEST_ACTION_SENT if success else TEST_ACTION_FAILED,
            entity_type="user_digest",
            entity_id=str(user.id),
            description=(
                f"Daily Digest di test inviato a '{user.email}'"
                if success
                else f"Invio Daily Digest di test fallito: {sanitize_mail_error(error or '')}"
            ),
            metadata_json={
                "events_total": int(counts.get("events_total") or 0),
                "actionable_unacked": int(counts.get("actionable_unacked") or 0),
                "critical_events": int(counts.get("critical_events") or 0),
                "kev_total": int(counts.get("kev_total") or 0),
                "maintenance_total": int(counts.get("maintenance_total") or 0),
                "tls_alerts": int(counts.get("tls_alerts") or 0),
                "identity_swaps": int(counts.get("identity_swaps") or 0),
                "update_notice": int(counts.get("update_notice") or 0),
                "error": sanitize_mail_error(error) if error else None,
            },
        )
    )


def send_test_digest(db: Session, user: User, *, now_utc: datetime | None = None) -> dict[str, Any]:
    now = now_utc or utc_now()
    rate_limit = max(30, int(getattr(settings, "DIGEST_TEST_RATE_LIMIT_SECONDS", 300) or 300))
    since = now.astimezone(timezone.utc).replace(tzinfo=None) - timedelta(seconds=rate_limit)
    recent = db.scalar(
        select(ActionLog.id)
        .where(
            ActionLog.user_id == user.id,
            ActionLog.action.in_((TEST_ACTION_SENT, TEST_ACTION_FAILED)),
            ActionLog.created_at >= since,
        )
        .limit(1)
    )
    if recent is not None:
        raise DigestError("Invio test digest già richiesto di recente: riprovare più tardi", status_code=429)

    smtp = get_smtp_settings()
    errors = validate_smtp_settings(smtp)
    if errors:
        raise DigestError("Configurazione SMTP non valida: " + ", ".join(errors), status_code=503)
    if not user.email:
        raise DigestError("Email utente mancante", status_code=400)

    pref, _created = get_or_create_preference(db, user)
    digest = collect_digest_data(db, user, pref, now_utc=now)
    rendered = render_digest_email(digest, language=digest["language"], is_test=True)
    try:
        send_email_smtp(
            [user.email],
            rendered["subject"],
            rendered["text"],
            rendered["html"],
            inline_images=rendered.get("inline_images") or None,
            smtp=smtp,
        )
    except MailerError as exc:
        error_text = sanitize_mail_error(exc)
        _record_test_log(db, user, success=False, summary=digest, error=error_text)
        db.commit()
        raise DigestError(f"Invio test digest fallito: {error_text}", status_code=502) from exc
    _record_test_log(db, user, success=True, summary=digest)
    db.commit()
    return {
        "sent": True,
        "subject": rendered["subject"],
        "counts": digest["counts"],
    }


def _update_delivery_row(
    db: Session,
    *,
    user_id: int,
    digest_date: date,
    status: str,
    summary: dict[str, Any],
    error_message: str | None,
    now_naive: datetime,
) -> UserDigestDelivery:
    row = db.scalar(
        select(UserDigestDelivery).where(
            UserDigestDelivery.user_id == user_id,
            UserDigestDelivery.digest_date == digest_date,
        )
    )
    if row is None:
        row = UserDigestDelivery(
            user_id=user_id,
            digest_date=digest_date,
            status=status,
            summary_json=summary,
            error_message=error_message,
            sent_at=now_naive if status == "sent" else None,
        )
        db.add(row)
    else:
        row.status = status
        row.summary_json = summary
        row.error_message = error_message
        row.sent_at = now_naive if status == "sent" else row.sent_at
        row.updated_at = now_naive
    db.flush()
    return row


def _delivery_summary_payload(digest: dict[str, Any]) -> dict[str, Any]:
    return {
        "counts": digest.get("counts") or {},
        "language": digest.get("language"),
        "date": digest.get("date"),
        "window_start": digest.get("window_start"),
        "window_end": digest.get("window_end"),
    }


def get_due_digest_recipients(
    db: Session,
    *,
    now_utc: datetime | None = None,
    user_id: int | None = None,
) -> list[dict[str, Any]]:
    now = now_utc or utc_now()
    stmt = (
        select(UserDigestPreference, User)
        .join(User, User.id == UserDigestPreference.user_id)
        .where(UserDigestPreference.enabled.is_(True), User.is_active.is_(True))
    )
    if user_id is not None:
        stmt = stmt.where(User.id == user_id)
    stmt = stmt.order_by(User.id.asc())
    rows = db.execute(stmt).all()
    due: list[dict[str, Any]] = []
    for pref, user in rows:
        tz = _resolve_timezone(pref.timezone)
        local_now = now.astimezone(tz)
        local_date = local_now.date()
        delivery_time = str(pref.delivery_time or "08:00")
        if local_now.strftime("%H:%M") < delivery_time:
            continue
        existing = db.scalar(
            select(UserDigestDelivery).where(
                UserDigestDelivery.user_id == user.id,
                UserDigestDelivery.digest_date == local_date,
            )
        )
        if existing is not None and existing.status in ("sent", "skipped"):
            continue
        due.append(
            {
                "preference": pref,
                "user": user,
                "local_date": local_date,
                "local_time": local_now.strftime("%H:%M"),
            }
        )
    return due


def process_user_digest(
    db: Session,
    pref: UserDigestPreference,
    user: User,
    local_date: date,
    *,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    now = now_utc or utc_now()
    now_naive = now.astimezone(timezone.utc).replace(tzinfo=None)
    digest = collect_digest_data(db, user, pref, now_utc=now)
    summary_payload = _delivery_summary_payload(digest)
    if digest["empty"] and bool(pref.skip_if_empty):
        _update_delivery_row(
            db,
            user_id=user.id,
            digest_date=local_date,
            status="skipped",
            summary=summary_payload,
            error_message=None,
            now_naive=now_naive,
        )
        db.add(
            ActionLog(
                user_id=user.id,
                username=user.username,
                action="digest.skipped",
                entity_type="user_digest",
                entity_id=str(user.id),
                description=f"Daily Digest saltato per assenza di eventi significativi ({local_date.isoformat()})",
                metadata_json={"digest_date": local_date.isoformat(), **summary_payload},
            )
        )
        db.commit()
        return {"status": "skipped", "digest_date": local_date.isoformat(), "counts": digest["counts"]}

    smtp = get_smtp_settings()
    errors = validate_smtp_settings(smtp)
    if errors:
        error_text = "Configurazione SMTP non valida: " + ", ".join(errors)
        _update_delivery_row(
            db,
            user_id=user.id,
            digest_date=local_date,
            status="failed",
            summary=summary_payload,
            error_message=error_text,
            now_naive=now_naive,
        )
        db.add(
            ActionLog(
                user_id=user.id,
                username=user.username,
                action="digest.failed",
                entity_type="user_digest",
                entity_id=str(user.id),
                description=f"Daily Digest fallito ({local_date.isoformat()}): {error_text}",
                metadata_json={"digest_date": local_date.isoformat(), **summary_payload, "error": error_text},
            )
        )
        db.commit()
        return {"status": "failed", "digest_date": local_date.isoformat(), "error": error_text}

    rendered = render_digest_email(digest, language=digest["language"], is_test=False)
    try:
        if not user.email:
            raise MailerError("Email utente mancante")
        send_email_smtp(
            [user.email],
            rendered["subject"],
            rendered["text"],
            rendered["html"],
            inline_images=rendered.get("inline_images") or None,
            smtp=smtp,
        )
    except Exception as exc:
        error_text = sanitize_mail_error(exc)
        _update_delivery_row(
            db,
            user_id=user.id,
            digest_date=local_date,
            status="failed",
            summary=summary_payload,
            error_message=error_text,
            now_naive=now_naive,
        )
        db.add(
            ActionLog(
                user_id=user.id,
                username=user.username,
                action="digest.failed",
                entity_type="user_digest",
                entity_id=str(user.id),
                description=f"Daily Digest fallito ({local_date.isoformat()}): {error_text}",
                metadata_json={"digest_date": local_date.isoformat(), **summary_payload, "error": error_text},
            )
        )
        db.commit()
        return {"status": "failed", "digest_date": local_date.isoformat(), "error": error_text}

    _update_delivery_row(
        db,
        user_id=user.id,
        digest_date=local_date,
        status="sent",
        summary=summary_payload,
        error_message=None,
        now_naive=now_naive,
    )
    notice = digest.get("update_notice")
    if isinstance(notice, dict) and notice.get("latest_version"):
        mark_update_notified(db, str(notice.get("latest_version")))
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action="digest.sent",
            entity_type="user_digest",
            entity_id=str(user.id),
            description=f"Daily Digest inviato a '{user.email}' ({local_date.isoformat()})",
            metadata_json={"digest_date": local_date.isoformat(), **summary_payload},
        )
    )
    db.commit()
    return {"status": "sent", "digest_date": local_date.isoformat(), "counts": digest["counts"]}
