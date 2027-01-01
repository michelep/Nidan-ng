# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Network change event engine: persists events, writes audit logs and dispatches signed webhook
# notifications asynchronously.

"""
Motore centrale degli eventi di Nidan-ng.

Ogni rilevamento (nuovo host, nuovo servizio, nuova vulnerabilità, host rimosso, ...)
viene registrato in `network_change_events`, scritto nell'audit log e notificato agli
endpoint webhook attivi sottoscritti al tipo di evento.

Le consegne webhook avvengono in un pool di thread separato: non bloccano la scansione
e ogni tentativo viene a sua volta registrato in `action_logs`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.bounded_dispatcher import BoundedDispatcher
from app.core.config import settings
from app.core.database import SessionLocal
from app.core.ack_policy import (
    MASS_ANOMALY_EVENT_TYPES,
    derive_event_severity,
    event_requires_ack,
    resolve_ack_policy_for_site,
)
from app.core.maintenance import maintenance_context
from app.models.models import ActionLog, Host, NetworkChangeEvent, WebhookEndpoint

logger = logging.getLogger("nidan.events")

EVENT_TYPES: dict[str, str] = {
    "host_discovered": "Nuovo host rilevato",
    "host_up": "Host tornato attivo",
    "host_down": "Host non raggiungibile / down",
    "host_removed": "Host rimosso dall'inventario",
    "service_discovered": "Nuovo servizio rilevato",
    "service_closed": "Servizio chiuso",
    "service_changed": "Servizio modificato",
    "vulnerability_discovered": "Nuova vulnerabilità rilevata",
    "monitor_notification": "Notifica di monitoring",
    "nuclei_scan": "Scansione vulnerabilità nuclei",
}

def _run_webhook_job(job: dict[str, Any]) -> None:
    _deliver_webhook(
        int(job.get("webhook_id") or 0),
        str(job.get("url") or ""),
        job.get("secret"),
        job.get("payload") if isinstance(job.get("payload"), dict) else {},
    )


_WEBHOOK_DISPATCHER = BoundedDispatcher(
    "webhook",
    _run_webhook_job,
    maxsize=max(1, int(getattr(settings, "WEBHOOK_QUEUE_MAXSIZE", 500) or 500)),
    workers=max(1, int(getattr(settings, "WEBHOOK_WORKERS", 4) or 4)),
)


def _build_payload(event: NetworkChangeEvent) -> dict[str, Any]:
    return {
        "event_id": event.id,
        "event": event.event_type,
        "event_label": EVENT_TYPES.get(event.event_type, event.event_type),
        "severity": event.severity,
        "requires_ack": bool(event.requires_ack),
        "summary": event.summary,
        "ip_address": event.ip_address,
        "host_id": event.host_id,
        "network_id": event.network_id,
        "port_id": event.port_id,
        "port_number": event.port_number,
        "protocol": event.protocol,
        "scan_job_id": event.scan_job_id,
        "details": event.details_json or {},
        "detected_at": event.detected_at.isoformat() if event.detected_at else None,
    }


def _log_delivery(
    *,
    webhook_id: int,
    payload: dict[str, Any],
    url: str,
    success: bool,
    status_code: int | None,
    error: str | None,
) -> None:
    db: Session = SessionLocal()
    try:
        event_label = EVENT_TYPES.get(str(payload.get("event")), str(payload.get("event")))
        db.add(
            ActionLog(
                user_id=None,
                username=None,
                action="webhook.delivery" if success else "webhook.delivery_failed",
                entity_type="webhook",
                entity_id=str(webhook_id),
                description=(
                    f"Webhook #{webhook_id} notificato per evento '{event_label}'"
                    if success
                    else f"Webhook #{webhook_id} fallito per evento '{event_label}'"
                )[:500],
                metadata_json={
                    "webhook_id": webhook_id,
                    "url": url,
                    "event": payload.get("event"),
                    "event_id": payload.get("event_id"),
                    "delivery_id": payload.get("delivery_id"),
                    "http_status": status_code,
                    "success": success,
                    "error": error,
                },
            )
        )
        hook = db.get(WebhookEndpoint, webhook_id)
        if hook is not None:
            hook.last_status = "success" if success else (f"http_{status_code}" if status_code else "error")
            hook.last_triggered_at = datetime.now(timezone.utc)
            hook.last_error = None if success else error
        db.commit()
    except Exception:  # pragma: no cover - logging non deve interrompere la scansione
        db.rollback()
        logger.exception("Impossibile registrare la consegna del webhook #%s", webhook_id)
    finally:
        db.close()


def _deliver_webhook(webhook_id: int, url: str, secret: str | None, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, default=str, separators=(",", ":"))
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Nidan-ng-Webhook/1.0",
        "X-Nidan-Event": str(payload.get("event")),
        "X-Nidan-Delivery": str(payload.get("delivery_id")),
    }
    if secret:
        signature = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["X-Nidan-Signature-256"] = f"sha256={signature}"

    timeout = max(0.5, float(getattr(settings, "WEBHOOK_TIMEOUT_SECONDS", 5.0) or 5.0))
    max_retries = max(0, min(5, int(getattr(settings, "WEBHOOK_MAX_RETRIES", 1) or 0)))
    backoff = max(0.0, min(30.0, float(getattr(settings, "WEBHOOK_RETRY_BACKOFF_SECONDS", 1.0) or 0.0)))
    status_code: int | None = None
    error: str | None = None
    success = False
    attempts = max_retries + 1
    for attempt in range(1, attempts + 1):
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, content=body, headers=headers)
            status_code = resp.status_code
            success = 200 <= status_code < 300
            if success:
                error = None
                break
            error = f"HTTP {status_code}: {resp.text[:300]}"
        except Exception as exc:
            status_code = None
            error = str(exc)[:300]
        logger.warning(
            "Consegna webhook #%s a %s fallita (tentativo %s/%s): %s",
            webhook_id,
            url,
            attempt,
            attempts,
            error,
        )
        if attempt < attempts and backoff > 0:
            time.sleep(backoff)

    _log_delivery(
        webhook_id=webhook_id,
        payload=payload,
        url=url,
        success=success,
        status_code=status_code,
        error=error,
    )


def _dispatch_webhooks(db: Session, payload: dict[str, Any]) -> None:
    try:
        hooks = db.scalars(select(WebhookEndpoint).where(WebhookEndpoint.is_active.is_(True))).all()
    except Exception:
        # La registrazione degli eventi non deve mai fallire per problemi ai webhook
        # (es. migrazione non ancora applicata).
        logger.exception("Impossibile caricare i webhook: evento registrato senza notifiche.")
        return

    if not hooks:
        return

    event_type = str(payload.get("event"))
    for hook in hooks:
        subscribed = hook.event_types or []
        if subscribed and event_type not in subscribed and "*" not in subscribed:
            continue
        job_payload = dict(payload)
        job_payload["delivery_id"] = uuid.uuid4().hex
        queued = _WEBHOOK_DISPATCHER.submit(
            {
                "webhook_id": hook.id,
                "url": hook.url,
                "secret": hook.secret,
                "payload": job_payload,
            }
        )
        if not queued:
            logger.warning(
                "Webhook #%s rifiutato per coda piena (event=%s delivery=%s)",
                hook.id,
                event_type,
                job_payload.get("delivery_id"),
            )


def emit_event(
    db: Session,
    *,
    event_type: str,
    ip_address: str,
    summary: str,
    host_id: int | None = None,
    network_id: int | None = None,
    port_id: int | None = None,
    scan_job_id: int | None = None,
    port_number: int | None = None,
    protocol: str | None = None,
    details: dict[str, Any] | None = None,
    severity: str | None = None,
    requires_ack: bool | None = None,
) -> NetworkChangeEvent:
    """Registra un evento, calcola policy ACK/severità e notifica i webhook sottoscritti."""
    if event_type not in EVENT_TYPES:
        logger.warning("Tipo evento non riconosciuto: %s", event_type)

    now = datetime.now(timezone.utc)
    host = db.get(Host, host_id) if host_id else None
    if network_id is None and host is not None and host.network_id is not None:
        network_id = host.network_id
    maintenance = maintenance_context(
        db,
        host_id=host_id,
        network_id=network_id,
        at=now,
    )
    suppress_ack = bool(maintenance["in_maintenance"] and maintenance["suppress_ack_actionable"])
    event_details = dict(details or {})
    if maintenance["in_maintenance"]:
        event_details["maintenance"] = {
            "in_maintenance": True,
            "window_ids": maintenance["window_ids"],
            "window_names": [str(window.get("name") or "") for window in maintenance["windows"]],
            "suppress_notifications": bool(maintenance["suppress_notifications"]),
            "suppress_ack_actionable": bool(maintenance["suppress_ack_actionable"]),
        }
    ack_policy = resolve_ack_policy_for_site(db, host.site_id if host else None)
    event_severity = derive_event_severity(event_type, event_details) if severity is None else severity
    mass_anomaly = False
    cutoff_naive = (now - timedelta(minutes=15)).replace(tzinfo=None)
    if (
        not suppress_ack
        and event_type in MASS_ANOMALY_EVENT_TYPES
        and int(ack_policy.get("bulk_spike_threshold") or 0) > 0
    ):
        try:
            recent_count = db.scalar(
                select(func.count(NetworkChangeEvent.id)).where(
                    NetworkChangeEvent.event_type == event_type,
                    NetworkChangeEvent.detected_at >= cutoff_naive,
                )
            ) or 0
            if int(recent_count) + 1 >= int(ack_policy["bulk_spike_threshold"]):
                mass_anomaly = True
                db.execute(
                    update(NetworkChangeEvent)
                    .where(
                        NetworkChangeEvent.event_type == event_type,
                        NetworkChangeEvent.detected_at >= cutoff_naive,
                        NetworkChangeEvent.requires_ack.is_(False),
                    )
                    .values(requires_ack=True)
                )
        except Exception:
            mass_anomaly = False

    if suppress_ack:
        computed_requires_ack = False
    else:
        computed_requires_ack = (
            bool(requires_ack)
            if requires_ack is not None
            else event_requires_ack(
                event_type,
                event_details,
                host.criticality if host else None,
                mass_anomaly=mass_anomaly,
                policy=ack_policy,
                severity=event_severity,
            )
        )

    event = NetworkChangeEvent(
        scan_job_id=scan_job_id,
        network_id=network_id,
        host_id=host_id,
        port_id=port_id,
        event_type=event_type,
        severity=event_severity,
        requires_ack=computed_requires_ack,
        ip_address=ip_address,
        port_number=port_number,
        protocol=protocol,
        summary=summary[:255],
        details_json=event_details,
        acknowledged=False,
        detected_at=now,
    )
    db.add(event)
    db.flush()

    payload = _build_payload(event)
    db.add(
        ActionLog(
            user_id=None,
            username=None,
            action=f"event.{event_type}",
            entity_type="network_event",
            entity_id=str(event.id),
            description=summary[:500],
            metadata_json=payload,
        )
    )

    if maintenance["in_maintenance"] and maintenance["suppress_notifications"]:
        db.add(
            ActionLog(
                user_id=None,
                username=None,
                action="webhook.suppressed_maintenance",
                entity_type="network_event",
                entity_id=str(event.id),
                description=(
                    f"Invio webhook soppresso da finestra di manutenzione per evento #{event.id} "
                    f"({event_type})"
                )[:500],
                metadata_json={
                    "suppressed_maintenance": True,
                    "window_ids": maintenance["window_ids"],
                    "event": event_type,
                    "event_id": event.id,
                    "summary": summary[:200],
                },
            )
        )
    else:
        _dispatch_webhooks(db, payload)
    return event


def send_webhook_to_endpoint(
    webhook: WebhookEndpoint,
    event_type: str,
    summary: str,
    details: dict[str, Any] | None = None,
) -> bool:
    """Invia un payload a uno specifico endpoint webhook (es. azione di un monitor)."""
    payload = {
        "event_id": None,
        "event": event_type,
        "event_label": EVENT_TYPES.get(event_type, event_type),
        "summary": summary,
        "ip_address": None,
        "host_id": None,
        "network_id": None,
        "port_id": None,
        "port_number": None,
        "protocol": None,
        "scan_job_id": None,
        "details": details or {},
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "delivery_id": uuid.uuid4().hex,
    }
    queued = _WEBHOOK_DISPATCHER.submit(
        {
            "webhook_id": webhook.id,
            "url": webhook.url,
            "secret": webhook.secret,
            "payload": payload,
        }
    )
    if not queued:
        logger.warning(
            "Webhook azione monitor #%s rifiutato per coda piena (event=%s)",
            webhook.id,
            event_type,
        )
    return queued


def flush_webhook_queue(timeout: float | None = None) -> bool:
    return _WEBHOOK_DISPATCHER.flush(timeout=timeout)


def pending_webhooks() -> int:
    return _WEBHOOK_DISPATCHER.pending()
