# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Renderer email multipart HTML/plain per Daily Digest: table-based, dark header,
# logo inline CID, sanitizzazione HTML rigorosa e footer opt-out.

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from app.core.config import settings
from app.notifications.mailer import get_smtp_settings

LOGO_CID = "nidan-logo@nidan-ng"

STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "subject": "Nidan-ng Daily Digest",
        "test_badge": "TEST DIGEST",
        "title": "Daily Security Digest",
        "subtitle": "Significant events in the selected window",
        "kpi_events": "Significant events",
        "kpi_actionable": "Actionable unacked",
        "kpi_critical": "Critical events",
        "kpi_hosts": "Affected hosts",
        "kpi_kev": "KEV exposures",
        "kpi_maintenance": "Maintenance windows",
        "events_title": "Significant events",
        "kev_title": "KEV exposures",
        "maintenance_title": "Maintenance windows",
        "tls_title": "TLS certificate alerts",
        "update_title": "Nidan-ng update available",
        "update_body": "A new Nidan-ng version is available: {current} → {latest}.",
        "update_link": "Open release on GitHub",
        "identity_swaps_title": "Host identity swaps (MAC / certificate)",
        "col_signal": "Signal",
        "col_previous": "Previous",
        "col_current": "Current",
        "col_endpoint": "Endpoint",
        "col_days": "Days left",
        "col_expires": "Expires",
        "col_issuer": "Issuer",
        "col_time": "Time",
        "col_severity": "Severity",
        "col_event": "Event",
        "col_host": "Host",
        "col_summary": "Summary",
        "col_ack": "ACK",
        "col_status": "Status",
        "col_cve": "CVE",
        "col_cvss": "CVSS",
        "col_due": "Due",
        "col_window": "Window",
        "col_scope": "Scope",
        "ack_needed": "Actionable",
        "ack_done": "Acknowledged",
        "empty": "No significant events or alerts in the selected window.",
        "empty_test": "Test digest generated: no significant events in the selected window.",
        "footer_optout": "You receive this email because Daily Digest is enabled in your Nidan-ng preferences.",
        "footer_manage": "Manage or disable Daily Digest in Preferences → Daily Digest.",
        "footer_link": "Open Daily Digest preferences",
        "generated": "Generated",
        "window": "Window",
        "host_fallback": "unknown host",
    },
    "it": {
        "subject": "Nidan-ng Daily Digest",
        "test_badge": "DIGEST DI TEST",
        "title": "Digest Giornaliero di Sicurezza",
        "subtitle": "Eventi significativi nella finestra selezionata",
        "kpi_events": "Eventi significativi",
        "kpi_actionable": "Actionable non gestiti",
        "kpi_critical": "Eventi critici",
        "kpi_hosts": "Host coinvolti",
        "kpi_kev": "Esposizioni KEV",
        "kpi_maintenance": "Finestre di manutenzione",
        "events_title": "Eventi significativi",
        "kev_title": "Esposizioni KEV",
        "maintenance_title": "Finestre di manutenzione",
        "tls_title": "Alert certificati TLS",
        "update_title": "Aggiornamento Nidan-ng disponibile",
        "update_body": "È disponibile una nuova versione di Nidan-ng: {current} → {latest}.",
        "update_link": "Apri release su GitHub",
        "identity_swaps_title": "Swap identità host (MAC / certificato)",
        "col_signal": "Segnale",
        "col_previous": "Precedente",
        "col_current": "Corrente",
        "col_endpoint": "Endpoint",
        "col_days": "Giorni residui",
        "col_expires": "Scadenza",
        "col_issuer": "Emittente",
        "col_time": "Ora",
        "col_severity": "Severità",
        "col_event": "Evento",
        "col_host": "Host",
        "col_summary": "Descrizione",
        "col_ack": "ACK",
        "col_status": "Stato",
        "col_cve": "CVE",
        "col_cvss": "CVSS",
        "col_due": "Scadenza",
        "col_window": "Finestra",
        "col_scope": "Perimetro",
        "ack_needed": "Actionable",
        "ack_done": "Gestito",
        "empty": "Nessun evento significativo o alert nella finestra selezionata.",
        "empty_test": "Digest di test generato: nessun evento significativo nella finestra selezionata.",
        "footer_optout": "Ricevi questa email perché il Daily Digest è abilitato nelle tue preferenze Nidan-ng.",
        "footer_manage": "Gestisci o disattiva il Daily Digest in Preferenze → Daily Digest.",
        "footer_link": "Apri le preferenze Daily Digest",
        "generated": "Generato",
        "window": "Finestra",
        "host_fallback": "host sconosciuto",
    },
}

MONTHS = {
    "en": ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
    "it": ["gen", "feb", "mar", "apr", "mag", "giu", "lug", "ago", "set", "ott", "nov", "dic"],
}


def _e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _lang(language: str | None) -> str:
    return "it" if str(language or "").lower().startswith("it") else "en"


def _format_dt(raw: Any, language: str, timezone_name: str | None) -> str:
    if raw is None or str(raw).strip() == "":
        return "—"
    try:
        value = raw if isinstance(raw, datetime) else datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        try:
            tz = ZoneInfo(timezone_name or "UTC")
        except Exception:
            tz = ZoneInfo("UTC")
        if value.tzinfo is None:
            from datetime import timezone as dt_timezone

            value = value.replace(tzinfo=dt_timezone.utc)
        value = value.astimezone(tz)
    except Exception:
        return str(raw)
    months = MONTHS[_lang(language)]
    month = months[value.month - 1]
    if _lang(language) == "it":
        return f"{value.day:02d} {month} {value.year}, {value.hour:02d}:{value.minute:02d}"
    return f"{month} {value.day}, {value.year}, {value.hour:02d}:{value.minute:02d}"


def _logo_attachment() -> tuple[dict[str, tuple[bytes, str, str]], str | None]:
    smtp = get_smtp_settings()
    logo_path = str(smtp.logo_path or getattr(settings, "SMTP_LOGO_PATH", "") or "").strip()
    if not logo_path:
        return {}, None
    try:
        path = Path(logo_path)
        if not path.is_file():
            return {}, None
        data = path.read_bytes()
        if not data or len(data) > 512 * 1024:
            return {}, None
        return {LOGO_CID: (data, "png", path.name)}, LOGO_CID
    except OSError:
        return {}, None


def _severity_color(severity: str) -> tuple[str, str]:
    value = str(severity or "info").lower()
    if value == "critical":
        return "#fecdd3", "#9f1239"
    if value == "high":
        return "#ffedd5", "#c2410c"
    if value == "medium":
        return "#fef3c7", "#92400e"
    if value == "low":
        return "#dbeafe", "#1d4ed8"
    return "#e2e8f0", "#334155"


def render_digest_email(digest: dict[str, Any], *, language: str | None = None, is_test: bool = False) -> dict[str, Any]:
    lang = _lang(language or digest.get("language"))
    strings = STRINGS[lang]
    timezone_name = str(digest.get("timezone") or "UTC")
    counts = digest.get("counts") if isinstance(digest.get("counts"), dict) else {}
    events = digest.get("events") if isinstance(digest.get("events"), list) else []
    kev_items = digest.get("kev") if isinstance(digest.get("kev"), list) else []
    maintenance = digest.get("maintenance") if isinstance(digest.get("maintenance"), list) else []
    tls_items = digest.get("tls") if isinstance(digest.get("tls"), list) else []
    identity_swaps = digest.get("identity_swaps") if isinstance(digest.get("identity_swaps"), list) else []
    update_notice = digest.get("update_notice") if isinstance(digest.get("update_notice"), dict) else None
    digest_date = str(digest.get("date") or "")
    subject = f"[{strings['subject']}] {digest_date}" + (f" — {strings['test_badge']}" if is_test else "")

    inline_images, logo_cid = _logo_attachment()
    logo_html = (
        f'<img src="cid:{_e(logo_cid)}" width="36" height="36" alt="Nidan-ng" '
        'style="display:block;border-radius:50%;border:1px solid #22d3ee;">'
        if logo_cid
        else '<div style="font-size:20px;font-weight:bold;color:#22d3ee;letter-spacing:1px;">NIDAN-NG</div>'
    )

    def kpi_cell(label: str, value: Any, accent: str = "#22d3ee") -> str:
        return (
            '<td style="padding:10px 12px;border:1px solid #dbe3ee;border-radius:8px;'
            'background:#f8fafc;vertical-align:top;">'
            f'<div style="font-size:11px;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;">{_e(label)}</div>'
            f'<div style="font-size:22px;font-weight:700;color:{accent};'
            f'font-variant-numeric:tabular-nums;">{_e(value)}</div>'
            "</td>"
        )

    kpi_row = (
        '<table role="presentation" cellpadding="0" cellspacing="6" width="100%" '
        'style="border-collapse:separate;border-spacing:6px 6px;">'
        "<tr>"
        + kpi_cell(strings["kpi_events"], int(counts.get("events_total") or 0))
        + kpi_cell(strings["kpi_actionable"], int(counts.get("actionable_unacked") or 0), "#fb7185")
        + kpi_cell(strings["kpi_critical"], int(counts.get("critical_events") or 0), "#fb7185")
        + "</tr><tr>"
        + kpi_cell(strings["kpi_hosts"], int(counts.get("hosts_affected") or 0))
        + kpi_cell(strings["kpi_kev"], int(counts.get("kev_total") or 0), "#a855f7")
        + kpi_cell(strings["kpi_maintenance"], int(counts.get("maintenance_total") or 0), "#3b82f6")
        + "</tr></table>"
    )

    event_rows = []
    for event in events:
        if not isinstance(event, dict):
            continue
        sev = str(event.get("severity") or "info")
        sev_bg, sev_fg = _severity_color(sev)
        host = str(event.get("ip_address") or event.get("host") or strings["host_fallback"])
        if event.get("hostname"):
            host += f" ({event.get('hostname')})"
        ack = strings["ack_needed"] if bool(event.get("requires_ack")) and not bool(event.get("acknowledged")) else strings["ack_done"]
        event_rows.append(
            "<tr>"
            f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;white-space:nowrap;font-variant-numeric:tabular-nums;">{_e(_format_dt(event.get("detected_at"), lang, timezone_name))}</td>'
            f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;"><span style="display:inline-block;padding:2px 7px;border-radius:999px;background:{sev_bg};color:{sev_fg};font-size:11px;font-weight:600;">{_e(sev)}</span></td>'
            f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(event.get("event_type") or "")}</td>'
            f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(host)}</td>'
            f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(event.get("summary") or "")}</td>'
            f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;">{_e(ack)}</td>'
            "</tr>"
        )
    events_block = ""
    if event_rows:
        events_block = (
            f'<h2 style="margin:22px 0 8px;font-size:16px;color:#0f172a;">{_e(strings["events_title"])}</h2>'
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            'style="border-collapse:collapse;font-size:12px;color:#0f172a;">'
            "<thead><tr>"
            f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;color:#0b1524;">{_e(strings["col_time"])}</th>'
            f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;color:#0b1524;">{_e(strings["col_severity"])}</th>'
            f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;color:#0b1524;">{_e(strings["col_event"])}</th>'
            f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;color:#0b1524;">{_e(strings["col_host"])}</th>'
            f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;color:#0b1524;">{_e(strings["col_summary"])}</th>'
            f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;color:#0b1524;">{_e(strings["col_ack"])}</th>'
            "</tr></thead><tbody>"
            + "".join(event_rows)
            + "</tbody></table>"
        )

    kev_block = ""
    if kev_items:
        rows = []
        for item in kev_items:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or "")
            if item.get("hostname"):
                host += f" ({item.get('hostname')})"
            rows.append(
                "<tr>"
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;"><strong>{_e(item.get("cve_id") or "")}</strong></td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(item.get("title") or "")}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(host)}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;font-variant-numeric:tabular-nums;">{_e(item.get("cvss") if item.get("cvss") is not None else "—")}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;font-variant-numeric:tabular-nums;">{_e(item.get("due_date") or "—")}</td>'
                "</tr>"
            )
        if rows:
            kev_block = (
                f'<h2 style="margin:22px 0 8px;font-size:16px;color:#0f172a;">{_e(strings["kev_title"])}</h2>'
                '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                'style="border-collapse:collapse;font-size:12px;color:#0f172a;">'
                "<thead><tr>"
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_cve"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_summary"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_host"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_cvss"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_due"])}</th>'
                "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
            )

    maint_block = ""
    if maintenance:
        rows = []
        for item in maintenance:
            if not isinstance(item, dict):
                continue
            window = (
                _format_dt(item.get("starts_at"), lang, timezone_name)
                + " → "
                + _format_dt(item.get("ends_at"), lang, timezone_name)
            )
            rows.append(
                "<tr>"
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(item.get("name") or "")}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(item.get("scope_type") or "")}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;font-variant-numeric:tabular-nums;">{_e(window)}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;">{_e(item.get("status") or "")}</td>'
                "</tr>"
            )
        if rows:
            maint_block = (
                f'<h2 style="margin:22px 0 8px;font-size:16px;color:#0f172a;">{_e(strings["maintenance_title"])}</h2>'
                '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                'style="border-collapse:collapse;font-size:12px;color:#0f172a;">'
                "<thead><tr>"
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_window"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_scope"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["window"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_severity"])}</th>'
                "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
            )

    tls_block = ""
    if tls_items:
        rows = []
        for item in tls_items:
            if not isinstance(item, dict):
                continue
            host = str(item.get("ip_address") or item.get("host") or strings["host_fallback"])
            if item.get("hostname"):
                host += f" ({item.get('hostname')})"
            endpoint = f":{item.get('port')}" + (f" / {item.get('sni_host')}" if item.get("sni_host") else "")
            status_value = str(item.get("status") or "error")
            sev_bg, sev_fg = _severity_color("critical" if status_value in ("expired", "critical") else "medium")
            days_value = item.get("days_remaining")
            rows.append(
                "<tr>"
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(host)}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(endpoint)}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;"><span style="display:inline-block;padding:2px 7px;border-radius:999px;background:{sev_bg};color:{sev_fg};font-size:11px;font-weight:600;">{_e(status_value)}</span></td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;font-variant-numeric:tabular-nums;">{_e(days_value if days_value is not None else "—")}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;font-variant-numeric:tabular-nums;">{_e(_format_dt(item.get("not_after"), lang, timezone_name))}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(item.get("issuer_cn") or item.get("subject_cn") or "—")}</td>'
                "</tr>"
            )
        if rows:
            tls_block = (
                f'<h2 style="margin:22px 0 8px;font-size:16px;color:#0f172a;">{_e(strings["tls_title"])}</h2>'
                '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                'style="border-collapse:collapse;font-size:12px;color:#0f172a;">'
                "<thead><tr>"
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_host"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_endpoint"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_status"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_days"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_expires"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_issuer"])}</th>'
                "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
            )

    identity_swaps_block = ""
    if identity_swaps:
        rows = []
        for item in identity_swaps:
            if not isinstance(item, dict):
                continue
            host = str(item.get("ip_address") or item.get("host") or strings["host_fallback"])
            if item.get("hostname"):
                host += f" ({item.get('hostname')})"
            rows.append(
                "<tr>"
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;white-space:nowrap;font-variant-numeric:tabular-nums;">{_e(_format_dt(item.get("detected_at"), lang, timezone_name))}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;">{_e(host)}</td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;"><span style="display:inline-block;padding:2px 7px;border-radius:999px;background:#fef3c7;color:#92400e;font-size:11px;font-weight:600;">{_e(item.get("kind") or "")}</span></td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;"><code>{_e(item.get("old_value") or "—")}</code></td>'
                f'<td style="padding:7px 8px;border-bottom:1px solid #e2e8f0;overflow-wrap:anywhere;"><code>{_e(item.get("new_value") or "—")}</code></td>'
                "</tr>"
            )
        if rows:
            identity_swaps_block = (
                f'<h2 style="margin:22px 0 8px;font-size:16px;color:#0f172a;">{_e(strings["identity_swaps_title"])}</h2>'
                '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                'style="border-collapse:collapse;font-size:12px;color:#0f172a;">'
                "<thead><tr>"
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_time"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_host"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_signal"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_previous"])}</th>'
                f'<th align="left" style="padding:6px 8px;border-bottom:2px solid #0b1524;">{_e(strings["col_current"])}</th>'
                "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
            )

    update_block = ""
    if update_notice:
        upd_current = str(update_notice.get("current_version") or "").lstrip("vV")
        upd_latest = str(update_notice.get("latest_version") or "").lstrip("vV")
        upd_url = str(update_notice.get("release_url") or "").strip()
        upd_link = ""
        if upd_url.startswith("https://github.com/"):
            upd_link = (
                f'<p style="margin:6px 0 0;"><a href="{_e(upd_url)}" '
                'style="color:#0ea5e9;text-decoration:underline;">'
                f'{_e(strings["update_link"])}</a></p>'
            )
        update_block = (
            f'<div style="margin:18px 0;padding:12px 14px;border:1px solid #bae6fd;border-radius:8px;'
            'background:#f0f9ff;color:#0c4a6e;font-size:13px;">'
            f'<strong>{_e(strings["update_title"])}</strong>'
            f'<p style="margin:4px 0 0;">{_e(strings["update_body"].format(current="v" + upd_current, latest="v" + upd_latest))}</p>'
            f'{upd_link}</div>'
        )

    empty_block = ""
    if not events_block and not kev_block and not maint_block and not tls_block and not identity_swaps_block and not update_block:
        empty_text = strings["empty_test"] if is_test else strings["empty"]
        empty_block = (
            f'<p style="margin:18px 0;padding:12px;border:1px dashed #cbd5e1;border-radius:8px;'
            f'background:#f8fafc;color:#475569;font-size:13px;">{_e(empty_text)}</p>'
        )

    optout_url = str(digest.get("optout_url") or "").strip()
    if optout_url.startswith("http://") or optout_url.startswith("https://"):
        footer_link = (
            f'<p style="margin:8px 0 0;"><a href="{_e(optout_url)}" '
            'style="color:#22d3ee;text-decoration:underline;">'
            f'{_e(strings["footer_link"])}</a></p>'
        )
    else:
        footer_link = f'<p style="margin:8px 0 0;color:#94a3b8;">{_e(strings["footer_manage"])}</p>'

    test_badge_html = (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
        f'background:#3b82f6;color:#ffffff;font-size:11px;font-weight:700;">{_e(strings["test_badge"])}</span>'
        if is_test
        else ""
    )
    html_body = f"""<!DOCTYPE html>
<html lang="{_e(lang)}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#eef3f9;font-family:Arial,Helvetica,sans-serif;color:#0f172a;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef3f9;">
<tr><td align="center" style="padding:18px 10px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:720px;background:#ffffff;border:1px solid #dbe3ee;border-radius:12px;overflow:hidden;">
<tr><td style="background:#0b1524;padding:18px 22px;border-bottom:3px solid #22d3ee;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
<td width="44" valign="middle">{logo_html}</td>
<td valign="middle" style="padding-left:12px;">
<div style="font-size:18px;font-weight:700;color:#e6f1ff;letter-spacing:0.2px;">{_e(strings["title"])}</div>
<div style="font-size:12px;color:#93c5fd;margin-top:2px;">{_e(strings["subtitle"])} · {_e(digest_date)}</div>
</td>
<td align="right" valign="top">{test_badge_html}</td>
</tr></table>
</td></tr>
<tr><td style="padding:18px 22px;">
{kpi_row}
{empty_block}
{events_block}
{kev_block}
{maint_block}
{tls_block}
{identity_swaps_block}
{update_block}
</td></tr>
<tr><td style="background:#f8fafc;padding:14px 22px;border-top:1px solid #dbe3ee;font-size:11px;color:#64748b;">
<p style="margin:0;">{_e(strings["footer_optout"])}</p>
{footer_link}
<p style="margin:8px 0 0;">{_e(strings["generated"])}: {_e(_format_dt(digest.get("generated_at"), lang, timezone_name))}</p>
</td></tr>
</table>
</td></tr></table>
</body>
</html>"""

    text_lines = [
        f"{strings['title']} — {digest_date}" + (f" ({strings['test_badge']})" if is_test else ""),
        f"{strings['window']}: {_format_dt(digest.get('window_start'), lang, timezone_name)} → {_format_dt(digest.get('window_end'), lang, timezone_name)}",
        "",
        f"{strings['kpi_events']}: {int(counts.get('events_total') or 0)}",
        f"{strings['kpi_actionable']}: {int(counts.get('actionable_unacked') or 0)}",
        f"{strings['kpi_critical']}: {int(counts.get('critical_events') or 0)}",
        f"{strings['kpi_hosts']}: {int(counts.get('hosts_affected') or 0)}",
        f"{strings['kpi_kev']}: {int(counts.get('kev_total') or 0)}",
        f"{strings['kpi_maintenance']}: {int(counts.get('maintenance_total') or 0)}",
    ]
    if not events and not kev_items and not maintenance and not tls_items and not identity_swaps and not update_notice:
        text_lines.extend(["", strings["empty_test"] if is_test else strings["empty"]])
    if events:
        text_lines.extend(["", strings["events_title"] + ":"])
        for event in events:
            if not isinstance(event, dict):
                continue
            host = str(event.get("ip_address") or event.get("host") or strings["host_fallback"])
            if event.get("hostname"):
                host += f" ({event.get('hostname')})"
            text_lines.append(
                f"- [{event.get('severity')}] {_format_dt(event.get('detected_at'), lang, timezone_name)} "
                f"{event.get('event_type')} · {host} · {event.get('summary')}"
            )
    if kev_items:
        text_lines.extend(["", strings["kev_title"] + ":"])
        for item in kev_items:
            if not isinstance(item, dict):
                continue
            text_lines.append(
                f"- {item.get('cve_id')} · {item.get('title')} · "
                f"{item.get('host')}{(' (' + str(item.get('hostname')) + ')') if item.get('hostname') else ''} · "
                f"CVSS {item.get('cvss') if item.get('cvss') is not None else '—'}"
            )
    if maintenance:
        text_lines.extend(["", strings["maintenance_title"] + ":"])
        for item in maintenance:
            if not isinstance(item, dict):
                continue
            window = f"{_format_dt(item.get('starts_at'), lang, timezone_name)} → {_format_dt(item.get('ends_at'), lang, timezone_name)}"
            text_lines.append(f"- {item.get('name')} ({item.get('scope_type')}) · {window} · {item.get('status')}")
    if tls_items:
        text_lines.extend(["", strings["tls_title"] + ":"])
        for item in tls_items:
            if not isinstance(item, dict):
                continue
            host = str(item.get("ip_address") or item.get("host") or strings["host_fallback"])
            if item.get("hostname"):
                host += f" ({item.get('hostname')})"
            text_lines.append(
                f"- {host}:{item.get('port')} · {item.get('status')} · "
                f"days={item.get('days_remaining') if item.get('days_remaining') is not None else '—'} · "
                f"expires={_format_dt(item.get('not_after'), lang, timezone_name)} · "
                f"issuer={item.get('issuer_cn') or item.get('subject_cn') or '—'}"
            )
    if identity_swaps:
        text_lines.extend(["", strings["identity_swaps_title"] + ":"])
        for item in identity_swaps:
            if not isinstance(item, dict):
                continue
            host = str(item.get("ip_address") or strings["host_fallback"])
            if item.get("hostname"):
                host += f" ({item.get('hostname')})"
            text_lines.append(
                f"- {_format_dt(item.get('detected_at'), lang, timezone_name)} · {host} · "
                f"{item.get('kind')} · {item.get('old_value') or '—'} -> {item.get('new_value') or '—'}"
            )
    if update_notice:
        upd_current = str(update_notice.get("current_version") or "").lstrip("vV")
        upd_latest = str(update_notice.get("latest_version") or "").lstrip("vV")
        text_lines.extend(["", strings["update_title"] + ":"])
        text_lines.append(
            strings["update_body"].format(current="v" + upd_current, latest="v" + upd_latest)
        )
        upd_url = str(update_notice.get("release_url") or "").strip()
        if upd_url.startswith("https://github.com/"):
            text_lines.append(upd_url)
    text_lines.extend(
        [
            "",
            strings["footer_optout"],
            optout_url if optout_url.startswith(("http://", "https://")) else strings["footer_manage"],
            f"{strings['generated']}: {_format_dt(digest.get('generated_at'), lang, timezone_name)}",
        ]
    )
    text_body = "\n".join(text_lines)
    return {
        "subject": subject,
        "text": text_body,
        "html": html_body,
        "inline_images": inline_images,
        "logo_cid": logo_cid,
    }
