# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Sends notifications through email, Telegram and webhook channels, updating channel state and
# audit logs.

"""
Invio notifiche tramite canali configurabili: email (SMTP), Telegram, webhook.

Le funzioni aggiornano lo stato del canale e aggiungono una riga di audit log;
il commit è responsabilità del chiamante.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.events import emit_event
from app.core.maintenance import maintenance_context
from app.models.models import ActionLog, NotificationChannel, NotificationHistory


def _send_mail(config: dict[str, Any], subject: str, body: str) -> tuple[bool, str | None]:
    smtp_host = str(config.get("smtp_host") or "").strip()
    try:
        smtp_port = int(config.get("smtp_port") or 587)
    except (TypeError, ValueError):
        smtp_port = 587

    recipients = config.get("to_addresses") or []
    if isinstance(recipients, str):
        recipients = [item.strip() for item in recipients.split(",") if item.strip()]
    recipients = [str(item).strip() for item in recipients if str(item).strip()]
    from_address = str(config.get("from_address") or config.get("smtp_user") or "").strip()

    if not smtp_host or not from_address or not recipients:
        return False, "Configurazione mail incompleta (smtp_host, from_address, to_addresses)"

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = from_address
    message["To"] = ", ".join(recipients)
    message.set_content(body)

    encryption = str(config.get("encryption") or "starttls").strip().lower()
    try:
        if encryption == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10)
        else:
            server = smtplib.SMTP(smtp_host, smtp_port, timeout=10)
            if encryption == "starttls":
                server.starttls()
        with server:
            username = str(config.get("smtp_user") or "").strip()
            password = str(config.get("smtp_password") or "")
            if username:
                server.login(username, password)
            server.send_message(message)
        return True, None
    except Exception as exc:
        return False, str(exc)[:500]


def _send_telegram(config: dict[str, Any], text: str) -> tuple[bool, str | None]:
    bot_token = str(config.get("bot_token") or "").strip()
    chat_id = str(config.get("chat_id") or "").strip()
    if not bot_token or not chat_id:
        return False, "Configurazione Telegram incompleta (bot_token, chat_id)"

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                url,
                json={
                    "chat_id": chat_id,
                    "text": text[:4000],
                    "disable_web_page_preview": True,
                },
            )
        if 200 <= response.status_code < 300:
            return True, None
        return False, f"HTTP {response.status_code}: {response.text[:300]}"
    except Exception as exc:
        return False, str(exc)[:500]


def _send_webhook(
    config: dict[str, Any],
    subject: str,
    body: str,
    payload: dict[str, Any] | None,
) -> tuple[bool, str | None]:
    url = str(config.get("url") or "").strip()
    secret = str(config.get("secret") or "").strip()
    if not url:
        return False, "URL webhook mancante"

    data = {
        "event": "notification",
        "subject": subject,
        "message": body,
        "payload": payload or {},
    }
    raw = json.dumps(data, default=str, separators=(",", ":"))
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Nidan-ng-Notification/1.0",
    }
    if secret:
        signature = hmac.new(secret.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["X-Nidan-Signature-256"] = f"sha256={signature}"

    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.post(url, content=raw, headers=headers)
        if 200 <= response.status_code < 300:
            return True, None
        return False, f"HTTP {response.status_code}: {response.text[:300]}"
    except Exception as exc:
        return False, str(exc)[:500]


def send_notification(
    db: Session,
    channel: NotificationChannel,
    subject: str,
    body: str,
    payload: dict[str, Any] | None = None,
    *,
    monitor_id: int | None = None,
    host_id: int | None = None,
    ip_address: str | None = None,
    emit_event_log: bool = False,
) -> dict[str, Any]:
    config = channel.config or {}
    channel_type = str(channel.channel_type or "").lower()

    maintenance = (
        maintenance_context(db, host_id=host_id, monitor_id=monitor_id)
        if (host_id is not None or monitor_id is not None)
        else {"in_maintenance": False, "suppress_notifications": False, "window_ids": [], "windows": []}
    )
    if maintenance["in_maintenance"] and maintenance["suppress_notifications"]:
        suppressed_payload = dict(payload or {})
        suppressed_payload["suppressed_maintenance"] = True
        suppressed_payload["maintenance_window_ids"] = maintenance["window_ids"]
        suppressed_payload["maintenance_windows"] = [
            {"id": window.get("id"), "name": window.get("name")}
            for window in maintenance["windows"]
        ]
        db.add(
            ActionLog(
                user_id=None,
                username=None,
                action="notification.suppressed_maintenance",
                entity_type="notification_channel",
                entity_id=str(channel.id),
                description=(
                    f"Notifica soppressa da finestra di manutenzione per canale '{channel.name}' "
                    f"({channel_type})"
                )[:500],
                metadata_json={
                    "channel_id": channel.id,
                    "channel_type": channel_type,
                    "name": channel.name,
                    "subject": subject[:200],
                    "suppressed_maintenance": True,
                    "window_ids": maintenance["window_ids"],
                    "host_id": host_id,
                    "monitor_id": monitor_id,
                },
            )
        )
        db.add(
            NotificationHistory(
                channel_id=channel.id,
                channel_name=channel.name,
                channel_type=channel_type,
                monitor_id=monitor_id,
                host_id=host_id,
                subject=subject[:255],
                message=body,
                payload_json=suppressed_payload,
                success=False,
                error="suppressed_maintenance",
            )
        )
        return {
            "ok": True,
            "suppressed": True,
            "suppressed_maintenance": True,
            "error": "suppressed_maintenance",
            "window_ids": maintenance["window_ids"],
        }

    if channel_type == "mail":
        ok, error = _send_mail(config, subject, body)
    elif channel_type == "telegram":
        ok, error = _send_telegram(config, f"{subject}\n\n{body}")
    elif channel_type == "webhook":
        ok, error = _send_webhook(config, subject, body, payload)
    else:
        ok, error = False, f"Tipo canale non supportato: {channel_type}"

    channel.last_status = "success" if ok else "error"
    channel.last_triggered_at = datetime.now(timezone.utc)
    channel.last_error = None if ok else error

    db.add(
        ActionLog(
            user_id=None,
            username=None,
            action="notification.send" if ok else "notification.send_failed",
            entity_type="notification_channel",
            entity_id=str(channel.id),
            description=(
                f"Notifica inviata tramite canale '{channel.name}' ({channel_type})"
                if ok
                else f"Invio notifica fallito per canale '{channel.name}' ({channel_type})"
            )[:500],
            metadata_json={
                "channel_id": channel.id,
                "channel_type": channel_type,
                "name": channel.name,
                "subject": subject[:200],
                "success": ok,
                "error": error,
            },
        )
    )

    db.add(
        NotificationHistory(
            channel_id=channel.id,
            channel_name=channel.name,
            channel_type=channel_type,
            monitor_id=monitor_id,
            host_id=host_id,
            subject=subject[:255],
            message=body,
            payload_json=payload or {},
            success=ok,
            error=error,
        )
    )

    if emit_event_log and ip_address:
        emit_event(
            db,
            event_type="monitor_notification",
            ip_address=ip_address,
            host_id=host_id,
            summary=(
                f"Notifica monitoring '{channel.name}' ({channel_type}) "
                f"{'inviata' if ok else 'fallita'}"
            ),
            details={
                "channel_id": channel.id,
                "channel_name": channel.name,
                "channel_type": channel_type,
                "monitor_id": monitor_id,
                "subject": subject[:200],
                "success": ok,
                "error": error,
            },
        )

    return {"ok": ok, "error": error}
