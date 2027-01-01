# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Processes monitoring check results, updates monitor state and counters, and triggers configured
# webhook or notification actions.

"""
Elaborazione dei risultati dei controlli di monitoring attivo.

Aggiorna lo stato del monitor, conteggia fallimenti/successi consecutivi e, al
raggiungimento della soglia di fallimento, esegue l'azione configurata
(webhook oppure notifica via canale mail/telegram/webhook).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.ack_policy import (
    MASS_ANOMALY_THRESHOLD,
    channel_accepts_notification,
    channel_policy_from_model,
    normalize_criticality,
)

from app.core.events import send_webhook_to_endpoint
from app.core.maintenance import maintenance_context
from app.notifications.dispatcher import enqueue_monitor_notification_action
from app.models.models import (
    ActionLog,
    Host,
    HostMonitor,
    MonitorCheck,
    NotificationChannel,
    WebhookEndpoint,
)
from app.notifications.sender import send_notification


def _log_action(
    db: Session,
    *,
    action: str,
    monitor: HostMonitor,
    description: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=None,
            username=None,
            action=action,
            entity_type="host_monitor",
            entity_id=str(monitor.id),
            description=description[:500],
            metadata_json=metadata,
        )
    )


def _is_mass_anomaly(db: Session) -> bool:
    down_hosts = db.scalar(select(func.count(Host.id)).where(Host.status == "down")) or 0
    return int(down_hosts) >= MASS_ANOMALY_THRESHOLD


def _trigger_monitor_action(db: Session, monitor: HostMonitor, detail: str) -> None:
    host = db.get(Host, monitor.host_id)
    ip_address = host.ip_address if host else "?"
    hostname = host.hostname if host else None
    subject = f"[Nidan-ng] Monitor fallito: {ip_address}"
    body = (
        f"Il monitor #{monitor.id} ({monitor.monitor_type}) su {ip_address}"
        f"{' (' + hostname + ')' if hostname else ''} ha fallito "
        f"{monitor.consecutive_failures} volte consecutive (soglia {monitor.failure_threshold}).\n"
        f"Errore: {detail}"
    )
    action_result: dict[str, Any] = {"action_type": monitor.action_type}

    maintenance = maintenance_context(db, host_id=monitor.host_id, monitor_id=monitor.id)

    if monitor.action_type == "webhook":
        webhook = (
            db.get(WebhookEndpoint, monitor.action_webhook_id)
            if monitor.action_webhook_id
            else None
        )
        if webhook and webhook.is_active:
            if maintenance["in_maintenance"] and maintenance["suppress_notifications"]:
                action_result["webhook"] = webhook.name
                action_result["ok"] = True
                action_result["skipped"] = True
                action_result["reason"] = "maintenance"
                action_result["suppressed_maintenance"] = True
                action_result["maintenance_window_ids"] = maintenance["window_ids"]
                _log_action(
                    db,
                    action="monitor.webhook_suppressed_maintenance",
                    monitor=monitor,
                    description=(
                        f"Webhook '{webhook.name}' soppresso da finestra di manutenzione "
                        f"per monitor #{monitor.id} su {ip_address}"
                    ),
                    metadata={
                        "monitor_id": monitor.id,
                        "host_id": monitor.host_id,
                        "webhook_id": webhook.id,
                        "webhook_name": webhook.name,
                        "suppressed_maintenance": True,
                        "window_ids": maintenance["window_ids"],
                    },
                )
            else:
                try:
                    queued = send_webhook_to_endpoint(
                        webhook,
                        "monitor_failed",
                        subject,
                        details={
                            "monitor_id": monitor.id,
                            "host_id": monitor.host_id,
                            "ip_address": ip_address,
                            "hostname": hostname,
                            "monitor_type": monitor.monitor_type,
                            "port": monitor.port,
                            "path": monitor.path,
                            "consecutive_failures": monitor.consecutive_failures,
                            "failure_threshold": monitor.failure_threshold,
                            "error": detail,
                            "maintenance": {
                                "in_maintenance": bool(maintenance["in_maintenance"]),
                                "window_ids": maintenance["window_ids"],
                            },
                        },
                    )
                    action_result["webhook"] = webhook.name
                    action_result["ok"] = bool(queued)
                    if not queued:
                        action_result["error"] = "webhook_queue_full"
                except Exception as exc:
                    action_result["ok"] = False
                    action_result["error"] = str(exc)[:300]
        else:
            action_result["ok"] = False
            action_result["error"] = "Webhook non trovato o non attivo"
    elif monitor.action_type == "notification":
        channel = (
            db.get(NotificationChannel, monitor.action_notification_id)
            if monitor.action_notification_id
            else None
        )
        if channel and channel.is_active:
            policy = channel_policy_from_model(channel)
            host_criticality = normalize_criticality(host.criticality if host else None)
            high_severity = bool(host and str(host.risk_level or "").lower() in ("critical", "danger"))
            mass_anomaly = _is_mass_anomaly(db)
            monitor_severity = "high"
            if not channel_accepts_notification(
                policy,
                host_criticality,
                high_severity=high_severity,
                mass_anomaly=mass_anomaly,
                severity=monitor_severity,
            ):
                action_result["notification"] = channel.name
                action_result["ok"] = True
                action_result["skipped"] = True
                action_result["reason"] = "criticality_policy"
                action_result["host_criticality"] = host_criticality
                _log_action(
                    db,
                    action="monitor.notification_skipped",
                    monitor=monitor,
                    description=(
                        f"Notifica non inviata: canale '{channel.name}' non abilitato per criticità "
                        f"'{host_criticality}' del monitor #{monitor.id} su {ip_address}"
                    ),
                    metadata={
                        "monitor_id": monitor.id,
                        "channel_id": channel.id,
                        "channel_name": channel.name,
                        "host_criticality": host_criticality,
                        "high_severity": high_severity,
                        "mass_anomaly": mass_anomaly,
                        "policy": {
                            "allowed_criticalities": policy["allowed_criticalities"],
                            "min_severity": policy["min_severity"],
                            "include_high_sev_override": policy["include_high_sev_override"],
                            "delivery_mode": policy["delivery_mode"],
                        },
                    },
                )
            else:
                delivery_mode = policy["delivery_mode"]
                delivery_fallback = delivery_mode != "realtime"
                result = send_notification(
                    db,
                    channel,
                    subject,
                    body,
                    payload={
                        "monitor_id": monitor.id,
                        "host_id": monitor.host_id,
                        "ip_address": ip_address,
                        "hostname": hostname,
                        "monitor_type": monitor.monitor_type,
                        "port": monitor.port,
                        "path": monitor.path,
                        "consecutive_failures": monitor.consecutive_failures,
                        "failure_threshold": monitor.failure_threshold,
                        "error": detail,
                        "host_criticality": host_criticality,
                        "severity": monitor_severity,
                        "delivery_mode": delivery_mode,
                        "delivery_mode_effective": "realtime" if delivery_fallback else delivery_mode,
                    },
                    monitor_id=monitor.id,
                    host_id=monitor.host_id,
                    ip_address=ip_address,
                    emit_event_log=True,
                )
                action_result["notification"] = channel.name
                if result.get("suppressed_maintenance"):
                    action_result["ok"] = True
                    action_result["skipped"] = True
                    action_result["reason"] = "maintenance"
                    action_result["suppressed_maintenance"] = True
                    action_result["maintenance_window_ids"] = result.get("window_ids", [])
                else:
                    action_result["ok"] = bool(result.get("ok"))
                    action_result["error"] = result.get("error")
                action_result["delivery_mode_requested"] = delivery_mode
                if delivery_fallback:
                    action_result["delivery_mode_fallback"] = "realtime"
        else:
            action_result["ok"] = False
            action_result["error"] = "Canale di notifica non trovato o non attivo"

    _log_action(
        db,
        action="monitor.action_triggered",
        monitor=monitor,
        description=f"Azione '{monitor.action_type}' eseguita per monitor #{monitor.id} su {ip_address}",
        metadata=action_result,
    )


def process_monitor_result(db: Session, monitor: HostMonitor, result: dict[str, Any]) -> None:
    ok = bool(result.get("ok"))
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    detail = str(result.get("detail") or "")[:500]
    latency_ms = result.get("latency_ms")
    previous_status = monitor.last_status or "unknown"

    monitor.last_checked_at = now

    db.add(
        MonitorCheck(
            monitor_id=monitor.id,
            host_id=monitor.host_id,
            checked_at=now,
            ok=ok,
            latency_ms=int(latency_ms) if latency_ms is not None else None,
            detail=detail or None,
        )
    )

    if ok:
        monitor.last_status = "up"
        monitor.last_success_at = now
        monitor.consecutive_successes = (monitor.consecutive_successes or 0) + 1
        monitor.consecutive_failures = 0
        monitor.last_error = None
        if previous_status == "down":
            _log_action(
                db,
                action="monitor.recovered",
                monitor=monitor,
                description=f"Monitor #{monitor.id} tornato UP",
                metadata={
                    "monitor_id": monitor.id,
                    "host_id": monitor.host_id,
                    "monitor_type": monitor.monitor_type,
                    "latency_ms": latency_ms,
                },
            )
        return

    monitor.last_status = "down"
    monitor.last_failure_at = now
    monitor.consecutive_failures = (monitor.consecutive_failures or 0) + 1
    monitor.consecutive_successes = 0
    monitor.last_error = detail

    if previous_status != "down":
        _log_action(
            db,
            action="monitor.down",
            monitor=monitor,
            description=f"Monitor #{monitor.id} ({monitor.monitor_type}) fallito: {detail}",
            metadata={
                "monitor_id": monitor.id,
                "host_id": monitor.host_id,
                "monitor_type": monitor.monitor_type,
                "error": detail,
                "latency_ms": latency_ms,
            },
        )

    threshold = max(1, int(monitor.failure_threshold or 1))
    if monitor.consecutive_failures == threshold and monitor.action_type in ("webhook", "notification"):
        if monitor.action_type == "notification":
            if not enqueue_monitor_notification_action(monitor.id, detail):
                _log_action(
                    db,
                    action="monitor.action_queue_full",
                    monitor=monitor,
                    description=(
                        f"Coda notifiche piena: azione monitor #{monitor.id} rifiutata "
                        f"(backpressure)"
                    ),
                    metadata={"monitor_id": monitor.id, "queue": "notification"},
                )
        else:
            _trigger_monitor_action(db, monitor, detail)
