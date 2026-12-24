# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Mailer SMTP autenticato con TLS/STARTTLS, messaggi multipart con immagini inline CID e
# sanitizzazione degli errori priva di credenziali.

from __future__ import annotations

import re
import smtplib
import ssl
from dataclasses import dataclass
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from pathlib import Path
from typing import Any

from app.core.config import settings

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class MailerError(Exception):
    pass


@dataclass
class SmtpSettings:
    host: str
    port: int
    encryption: str
    auth: bool
    username: str
    password: str
    from_address: str
    from_name: str
    timeout: float
    verify_tls: bool
    logo_path: str = ""


def normalize_smtp_encryption(value: Any) -> str:
    raw = str(value or "tls").strip().lower()
    if raw in ("tls", "starttls"):
        return "tls"
    if raw in ("ssl", "smtps"):
        return "ssl"
    if raw in ("none", "plain", "insecure"):
        return "none"
    return raw


def sanitize_mail_error(message: Any) -> str:
    value = str(message or "")
    value = re.sub(r"://[^/\s@]+@", "://***@", value)
    value = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|authorization|api[_-]?key)\b\s*[=:]\s*[^\s,;]+",
        r"\1=***",
        value,
    )
    value = re.sub(r"\s+", " ", value).strip()
    return value[:300] or "Errore SMTP sconosciuto"


def get_smtp_settings() -> SmtpSettings:
    try:
        port = int(settings.SMTP_PORT or 587)
    except (TypeError, ValueError):
        port = 587
    try:
        timeout = float(settings.SMTP_TIMEOUT or 10.0)
    except (TypeError, ValueError):
        timeout = 10.0
    logo_path = str(getattr(settings, "SMTP_LOGO_PATH", "") or "").strip()
    if not logo_path:
        repo_root = Path(__file__).resolve().parents[3]
        candidate = repo_root / "frontend" / "public" / "assets" / "logo.png"
        logo_path = str(candidate) if candidate.exists() else ""
    return SmtpSettings(
        host=str(settings.SMTP_HOST or "").strip(),
        port=port,
        encryption=normalize_smtp_encryption(settings.SMTP_ENCRYPTION),
        auth=bool(settings.SMTP_AUTH),
        username=str(settings.SMTP_USERNAME or "").strip(),
        password=str(settings.SMTP_PASSWORD or ""),
        from_address=str(settings.SMTP_FROM_ADDRESS or "").strip(),
        from_name=str(settings.SMTP_FROM_NAME or "Nidan-ng").strip(),
        timeout=timeout,
        verify_tls=bool(settings.SMTP_VERIFY_TLS),
        logo_path=logo_path,
    )


def validate_smtp_settings(smtp: SmtpSettings) -> list[str]:
    errors: list[str] = []
    if not smtp.host:
        errors.append("SMTP_HOST")
    if smtp.port < 1 or smtp.port > 65535:
        errors.append("SMTP_PORT")
    if smtp.encryption not in ("tls", "ssl", "none"):
        errors.append("SMTP_ENCRYPTION")
    if smtp.timeout <= 0:
        errors.append("SMTP_TIMEOUT")
    if smtp.auth:
        if not smtp.username:
            errors.append("SMTP_USERNAME")
        if not smtp.password:
            errors.append("SMTP_PASSWORD")
    if not smtp.from_address or not EMAIL_RE.match(smtp.from_address):
        errors.append("SMTP_FROM_ADDRESS")
    return errors


def smtp_settings_from_channel_config(config: dict[str, Any]) -> SmtpSettings:
    global_smtp = get_smtp_settings()
    host = str(config.get("smtp_host") or global_smtp.host or "").strip()
    try:
        port = int(config.get("smtp_port") or global_smtp.port or 587)
    except (TypeError, ValueError):
        port = global_smtp.port
    encryption = normalize_smtp_encryption(
        config.get("encryption") or config.get("smtp_encryption") or global_smtp.encryption
    )
    username = str(config.get("smtp_user") or config.get("smtp_username") or global_smtp.username or "").strip()
    password = str(config.get("smtp_password") or global_smtp.password or "")
    auth_raw = config.get("smtp_auth")
    if auth_raw is None:
        auth = bool(username) if config.get("smtp_host") else global_smtp.auth
    else:
        auth = bool(auth_raw)
    from_address = str(
        config.get("from_address") or config.get("smtp_from_address") or global_smtp.from_address or ""
    ).strip()
    from_name = str(config.get("from_name") or global_smtp.from_name or "Nidan-ng").strip()
    try:
        timeout = float(config.get("timeout") or global_smtp.timeout or 10.0)
    except (TypeError, ValueError):
        timeout = global_smtp.timeout
    verify_raw = config.get("verify_tls")
    verify_tls = global_smtp.verify_tls if verify_raw is None else bool(verify_raw)
    return SmtpSettings(
        host=host,
        port=port,
        encryption=encryption,
        auth=auth,
        username=username,
        password=password,
        from_address=from_address,
        from_name=from_name,
        timeout=max(1.0, timeout),
        verify_tls=verify_tls,
        logo_path=global_smtp.logo_path,
    )


def build_email_message(
    *,
    recipients: list[str],
    subject: str,
    text_body: str,
    html_body: str | None = None,
    inline_images: dict[str, tuple[bytes, str, str]] | None = None,
    smtp: SmtpSettings | None = None,
) -> MIMEMultipart:
    smtp = smtp or get_smtp_settings()
    if not recipients:
        raise MailerError("Nessun destinatario configurato")
    if not smtp.from_address:
        raise MailerError("Mittente SMTP non configurato")

    if html_body:
        alternative = MIMEMultipart("alternative")
        alternative.attach(MIMEText(text_body or "", "plain", "utf-8"))
        alternative.attach(MIMEText(html_body, "html", "utf-8"))
        if inline_images:
            root = MIMEMultipart("related")
            root.attach(alternative)
            for cid, image_entry in inline_images.items():
                try:
                    data, subtype, filename = image_entry
                except Exception:
                    continue
                image = MIMEImage(bytes(data), _subtype=str(subtype or "png"))
                image.add_header("Content-ID", f"<{cid}>")
                image.add_header("Content-Disposition", "inline", filename=str(filename or "image"))
                root.attach(image)
            root["Subject"] = subject
            root["From"] = formataddr((smtp.from_name, smtp.from_address)) if smtp.from_name else smtp.from_address
            root["To"] = ", ".join(recipients)
            return root
        alternative["Subject"] = subject
        alternative["From"] = formataddr((smtp.from_name, smtp.from_address)) if smtp.from_name else smtp.from_address
        alternative["To"] = ", ".join(recipients)
        return alternative

    message = MIMEMultipart()
    message.attach(MIMEText(text_body or "", "plain", "utf-8"))
    message["Subject"] = subject
    message["From"] = formataddr((smtp.from_name, smtp.from_address)) if smtp.from_name else smtp.from_address
    message["To"] = ", ".join(recipients)
    return message


def send_email_smtp(
    recipients: list[str] | str,
    subject: str,
    text_body: str,
    html_body: str | None = None,
    *,
    inline_images: dict[str, tuple[bytes, str, str]] | None = None,
    smtp: SmtpSettings | None = None,
) -> None:
    if isinstance(recipients, str):
        recipient_list = [item.strip() for item in recipients.split(",") if item.strip()]
    else:
        recipient_list = [str(item).strip() for item in recipients if str(item).strip()]
    smtp = smtp or get_smtp_settings()
    errors = validate_smtp_settings(smtp)
    if not recipient_list:
        errors.append("recipients")
    if errors:
        raise MailerError("Configurazione SMTP non valida: " + ", ".join(errors))

    message = build_email_message(
        recipients=recipient_list,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        inline_images=inline_images,
        smtp=smtp,
    )

    context: ssl.SSLContext | None = None
    if smtp.encryption in ("tls", "ssl"):
        context = ssl.create_default_context()
        if not smtp.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

    try:
        if smtp.encryption == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(
                smtp.host, smtp.port, timeout=smtp.timeout, context=context
            )
        else:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=smtp.timeout)
        with server:
            server.ehlo()
            if smtp.encryption == "tls":
                server.starttls(context=context)
                server.ehlo()
            if smtp.auth:
                server.login(smtp.username, smtp.password)
            server.send_message(message)
    except Exception as exc:
        raise MailerError(sanitize_mail_error(exc)) from exc
