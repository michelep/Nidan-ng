# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Context builder deterministico per l'analisi di rischio LLM: redaction preventiva,
# pruning di tag/porte/CVE/banner e serializzazione compatta con limite caratteri.

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.maintenance import maintenance_context
from app.llm.config import llm_limits
from app.models.models import (
    ActionLog,
    CveEntry,
    Host,
    HostTechnology,
    HostTlsCertificate,
    HostVulnerability,
    NetworkChangeEvent,
    Technology,
    TopologyEdge,
    Vulnerability,
)
from app.scanner.banner_sanitizer import banner_payload, sanitize_label

BINARY_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
URL_CRED_RE = re.compile(r"://[^/\s@]+@")
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|community)\b\s*[:=]\s*[^\s,;]+"
)
HEX_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Fa-f0-9]{32,}(?![A-Za-z0-9])")
BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{48,}(?![A-Za-z0-9+/=_-])")

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "info": 0}


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.isoformat()
    return str(value)


def redact_text(value: Any, max_len: int | None = 500) -> str:
    text = str(value if value is not None else "")
    if not text:
        return ""
    if BINARY_RE.search(text):
        text = BINARY_RE.sub(" ", text)
    text = PEM_RE.sub("[private key omitted]", text)
    text = URL_CRED_RE.sub("://[redacted]@", text)
    text = BEARER_RE.sub("Bearer [redacted]", text)
    text = KV_SECRET_RE.sub(lambda match: f"{match.group(1)}=[redacted]", text)
    text = HEX_TOKEN_RE.sub("[hex omitted]", text)
    text = BASE64_TOKEN_RE.sub("[blob omitted]", text)
    text = re.sub(r"\s+", " ", text).strip()
    if max_len is not None and max_len >= 0 and len(text) > max_len:
        return text[:max_len]
    return text


def redact_object(value: Any, max_len: int = 500) -> Any:
    if isinstance(value, dict):
        return {str(key): redact_object(item, max_len=max_len) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_object(item, max_len=max_len) for item in value]
    if isinstance(value, str):
        return redact_text(value, max_len=max_len)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, datetime):
        return _iso(value)
    return redact_text(value, max_len=max_len)


def _parse_metadata(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _short_host_label(host: Host) -> dict[str, Any]:
    return {
        "id": host.id,
        "ip_address": host.ip_address,
        "hostname": redact_text(host.hostname or "", 120) or None,
        "status": host.status,
        "criticality": host.criticality,
        "risk_level": host.risk_level,
        "os_guess": redact_text(host.os_guess or "", 160) or None,
        "device_role": redact_text(host.device_role or "", 80) or None,
        "vuln_scan_enabled": bool(host.vuln_scan_enabled),
        "last_seen_at": _iso(host.last_seen_at),
        "last_scanned_at": _iso(host.last_scanned_at),
    }


def _collect_snmp_state(db: Session, host: Host) -> dict[str, Any]:
    diag = db.scalar(
        select(ActionLog)
        .where(
            ActionLog.action == "host.snmp_diagnostic",
            ActionLog.entity_type == "host",
            ActionLog.entity_id == str(host.id),
        )
        .order_by(ActionLog.created_at.desc(), ActionLog.id.desc())
        .limit(1)
    )
    if diag is not None:
        meta = _parse_metadata(diag.metadata_json)
        status = str(meta.get("status") or "unknown").strip().lower()
        error = redact_text(meta.get("error") or "", 160) or None
        return {
            "status": "ok" if status == "ok" else "error",
            "diagnostic_status": status,
            "error": error,
            "observed_at": _iso(diag.created_at),
        }
    edge_count = db.scalar(
        select(func.count(TopologyEdge.id)).where(
            TopologyEdge.source_host_id == host.id,
            TopologyEdge.stale_count == 0,
        )
    ) or 0
    if edge_count > 0:
        return {"status": "ok", "diagnostic_status": "ok", "error": None, "observed_at": None}
    return {"status": "unknown", "diagnostic_status": None, "error": None, "observed_at": None}


def _collect_ports(host: Host, max_ports: int, banner_len: int) -> tuple[list[dict[str, Any]], dict[str, int]]:
    ports_sorted = sorted(
        host.ports,
        key=lambda p: (0 if p.state == "open" else 1, str(p.protocol), int(p.port_number)),
    )
    relevant_ports = [
        port for port in ports_sorted if port.state in ("open", "open_filtered")
    ] or ports_sorted
    included: list[dict[str, Any]] = []
    banners_truncated = 0
    for port in relevant_ports[:max_ports]:
        service = redact_text(sanitize_label(port.service_name or "", 120), 120) or None
        daemon = redact_text(sanitize_label(port.daemon_name or "", 120), 120) or None
        version = redact_text(sanitize_label(port.daemon_version or "", 100), 100) or None
        banner_obj = banner_payload(port.banner_raw)
        banner_kind = str(banner_obj.get("banner_kind") or "none")
        banner_snippet = None
        if banner_kind == "binary":
            banner_snippet = "[binary omitted]"
        elif banner_kind == "text":
            raw_banner = redact_text(banner_obj.get("banner_raw") or "", banner_len)
            original_len = len(str(banner_obj.get("banner_raw") or ""))
            if original_len > banner_len:
                banners_truncated += 1
            banner_snippet = raw_banner or None
        included.append(
            {
                "proto": str(port.protocol),
                "port": int(port.port_number),
                "state": str(port.state),
                "service": service,
                "daemon": daemon,
                "version": version,
                "banner": banner_snippet,
            }
        )
    stats = {
        "ports_total": len(relevant_ports),
        "ports_all_total": len(ports_sorted),
        "banners_truncated": banners_truncated,
    }
    return included, stats


def _collect_vulnerabilities(
    db: Session, host: Host, max_cves: int
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rows = db.execute(
        select(HostVulnerability, Vulnerability, CveEntry)
        .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
        .outerjoin(CveEntry, Vulnerability.cve_id == CveEntry.cve_id)
        .where(HostVulnerability.host_id == host.id)
    ).all()

    def sort_key(item: Any) -> tuple:
        hv, vuln, cve = item
        is_kev = bool(cve.is_kev) if cve is not None else False
        cvss = float(vuln.cvss_score) if vuln.cvss_score is not None else 0.0
        severity = SEVERITY_RANK.get(str(vuln.severity or "none").lower(), 0)
        cve_id = str(vuln.cve_id or "")
        return (0 if is_kev else 1, -cvss, -severity, cve_id)

    sorted_rows = sorted(rows, key=sort_key)
    top: list[dict[str, Any]] = []
    for hv, vuln, cve in sorted_rows[:max_cves]:
        top.append(
            {
                "cve_id": str(vuln.cve_id) if vuln.cve_id else None,
                "title": redact_text(vuln.title or "", 200),
                "severity": str(vuln.severity or "none"),
                "cvss": round(float(vuln.cvss_score), 1) if vuln.cvss_score is not None else None,
                "status": str(hv.status or "open"),
                "is_kev": bool(cve.is_kev) if cve is not None else False,
                "kev_due_date": _iso(cve.kev_due_date) if cve is not None else None,
                "kev_ransomware": redact_text(cve.kev_ransomware or "", 40)
                if cve is not None and cve.kev_ransomware
                else None,
                "evidence": redact_text(hv.evidence or "", 160) or None,
            }
        )
    kev_count = sum(1 for _hv, _vuln, cve in rows if cve is not None and bool(cve.is_kev))
    return top, {
        "cves_total": len(rows),
        "kev_total": kev_count,
    }


def _collect_tls_certificates(db: Session, host: Host, limit: int = 5) -> tuple[list[dict[str, Any]], int]:
    rows = db.scalars(
        select(HostTlsCertificate)
        .where(HostTlsCertificate.host_id == host.id)
        .order_by(HostTlsCertificate.port.asc(), HostTlsCertificate.sni_host.asc())
    ).all()
    priority = {"expired": 0, "critical": 1, "error": 2, "warning": 3, "ok": 4}
    sorted_rows = sorted(
        rows,
        key=lambda row: (
            priority.get(str(row.status or "error"), 9),
            row.days_remaining if row.days_remaining is not None else 999999,
            int(row.port or 0),
        ),
    )
    items: list[dict[str, Any]] = []
    for row in sorted_rows[:limit]:
        items.append(
            {
                "port": int(row.port),
                "sni": redact_text(row.sni_host or "", 120),
                "status": str(row.status or "error"),
                "days_remaining": row.days_remaining,
                "not_after": _iso(row.not_after),
                "subject_cn": redact_text(row.subject_cn or "", 160) or None,
                "issuer_cn": redact_text(row.issuer_cn or "", 160) or None,
                "tls_version": redact_text(row.tls_version or "", 40) or None,
                "is_self_signed": bool(row.is_self_signed),
                "is_chain_valid": bool(row.is_chain_valid),
                "is_hostname_match": bool(row.is_hostname_match),
                "last_error": redact_text(row.last_error or "", 160) or None,
            }
        )
    return items, len(rows)


def _collect_technologies(host: Host, limit: int = 20) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for host_tech in sorted(
        host.technologies,
        key=lambda ht: (
            str(ht.technology.name if ht.technology else ""),
            str(ht.detected_version or ""),
        ),
    ):
        tech = host_tech.technology
        if tech is None:
            continue
        key = (
            str(tech.name or ""),
            str(tech.vendor or ""),
            str(host_tech.detected_version or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        items.append(
            {
                "name": redact_text(tech.name or "", 80),
                "vendor": redact_text(tech.vendor or "", 80) or None,
                "version": redact_text(host_tech.detected_version or "", 80) or None,
                "source": str(host_tech.source or ""),
                "confidence": str(host_tech.confidence or ""),
            }
        )
        if len(items) >= limit:
            break
    return items


def _prune_to_max_chars(snapshot: dict[str, Any], max_chars: int) -> tuple[str, dict[str, Any]]:
    def serialize(data: dict[str, Any]) -> str:
        return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    context_text = serialize(snapshot)
    if len(context_text) <= max_chars:
        return context_text, snapshot

    pruned = json.loads(context_text)
    list_paths = [
        ("exposure", "ports"),
        ("vulnerabilities", "top"),
        ("technologies", "items"),
        ("tls", "items"),
        ("objective_state", "actionable_unacked_recent"),
    ]
    while len(context_text) > max_chars:
        best_path = None
        best_len = 0
        for parent, key in list_paths:
            container = pruned.get(parent)
            if not isinstance(container, dict):
                continue
            arr = container.get(key)
            if isinstance(arr, list) and len(arr) > best_len:
                best_len = len(arr)
                best_path = (parent, key)
        if best_path is None:
            break
        pruned[best_path[0]][best_path[1]].pop()
        context_text = serialize(pruned)

    if len(context_text) > max_chars:
        pruned = {
            "schema_version": pruned.get("schema_version", "nidan-risk-context-v1"),
            "truncated": True,
            "host": pruned.get("host", {}),
            "objective_state": {
                "actionable_unacked_count": pruned.get("objective_state", {}).get(
                    "actionable_unacked_count", 0
                ),
                "maintenance": pruned.get("objective_state", {}).get("maintenance", {}),
                "snmp": pruned.get("objective_state", {}).get("snmp", {}),
            },
            "exposure": {"ports": [], "tags": [], "tech_tags_omitted": 0},
            "vulnerabilities": {"top": [], "total": 0, "omitted": 0},
            "technologies": {"items": []},
        }
        context_text = serialize(pruned)
    if len(context_text) > max_chars:
        context_text = context_text[:max_chars]
    return context_text, pruned


def build_host_context(db: Session, host: Host) -> dict[str, Any]:
    limits = llm_limits()
    max_context_chars = limits["max_context_chars"]
    max_ports = limits["max_ports"]
    max_cves = limits["max_cves"]
    banner_len = limits["banner_snippet_len"]

    tags = [redact_text(tag.name or "", 80) for tag in host.tags if (tag.name or "").strip()]
    relevant_tags: list[str] = []
    tech_tags_omitted = 0
    for tag_name in sorted(set(tags)):
        if tag_name.lower().startswith("tech:"):
            tech_tags_omitted += 1
        else:
            relevant_tags.append(tag_name)
    relevant_tags = relevant_tags[:24]

    ports, port_stats = _collect_ports(host, max_ports=max_ports, banner_len=banner_len)
    cves, cve_stats = _collect_vulnerabilities(db, host, max_cves=max_cves)
    technologies = _collect_technologies(host)
    tls_items, tls_total = _collect_tls_certificates(db, host)

    maintenance = maintenance_context(db, host_id=host.id)
    maintenance_windows = []
    for window in maintenance.get("windows", []) or []:
        maintenance_windows.append(
            {
                "name": redact_text(window.get("name") or "", 80),
                "scope_type": window.get("scope_type"),
                "status": window.get("status"),
                "starts_at": _iso(window.get("starts_at")),
                "ends_at": _iso(window.get("ends_at")),
                "suppress_notifications": bool(window.get("suppress_notifications")),
                "suppress_ack_actionable": bool(window.get("suppress_ack_actionable")),
            }
        )

    actionable_query = select(NetworkChangeEvent).where(
        NetworkChangeEvent.host_id == host.id,
        NetworkChangeEvent.acknowledged.is_(False),
        NetworkChangeEvent.requires_ack.is_(True),
    )
    actionable_count = db.scalar(
        select(func.count(NetworkChangeEvent.id)).where(
            NetworkChangeEvent.host_id == host.id,
            NetworkChangeEvent.acknowledged.is_(False),
            NetworkChangeEvent.requires_ack.is_(True),
        )
    ) or 0
    actionable_recent_rows = db.scalars(
        actionable_query.order_by(NetworkChangeEvent.detected_at.desc(), NetworkChangeEvent.id.desc()).limit(5)
    ).all()
    actionable_recent = [
        {
            "type": str(event.event_type),
            "severity": str(event.severity or "info"),
            "summary": redact_text(event.summary or "", 140),
            "detected_at": _iso(event.detected_at),
        }
        for event in actionable_recent_rows
    ]

    snapshot: dict[str, Any] = {
        "schema_version": "nidan-risk-context-v1",
        "host": _short_host_label(host),
        "objective_state": {
            "actionable_unacked_count": int(actionable_count),
            "actionable_unacked_recent": actionable_recent,
            "maintenance": {
                "in_maintenance": bool(maintenance.get("in_maintenance")),
                "suppress_notifications": bool(maintenance.get("suppress_notifications")),
                "suppress_ack_actionable": bool(maintenance.get("suppress_ack_actionable")),
                "windows": maintenance_windows,
            },
            "snmp": _collect_snmp_state(db, host),
        },
        "exposure": {
            "tags": relevant_tags,
            "tech_tags_omitted": int(tech_tags_omitted),
            "ports_total": int(port_stats["ports_total"]),
            "ports_omitted": max(0, int(port_stats["ports_total"]) - len(ports)),
            "ports": ports,
        },
        "vulnerabilities": {
            "total": int(cve_stats["cves_total"]),
            "kev_total": int(cve_stats["kev_total"]),
            "omitted": max(0, int(cve_stats["cves_total"]) - len(cves)),
            "top": cves,
        },
        "technologies": {
            "total": len(technologies),
            "items": technologies,
        },
        "tls": {
            "total": int(tls_total),
            "omitted": max(0, int(tls_total) - len(tls_items)),
            "items": tls_items,
        },
    }
    snapshot = redact_object(snapshot, max_len=600)
    context_text, pruned = _prune_to_max_chars(snapshot, max_context_chars)
    context_chars = len(context_text)
    estimated_tokens = max(1, math.ceil(context_chars / 4))
    prompt_hash = hashlib.sha256(context_text.encode("utf-8")).hexdigest()
    ports_included = len(pruned.get("exposure", {}).get("ports", [])) if isinstance(pruned.get("exposure"), dict) else 0
    cves_included = len(pruned.get("vulnerabilities", {}).get("top", [])) if isinstance(pruned.get("vulnerabilities"), dict) else 0
    tls_included = len(pruned.get("tls", {}).get("items", [])) if isinstance(pruned.get("tls"), dict) else 0
    stats = {
        "context_chars": context_chars,
        "estimated_tokens": estimated_tokens,
        "max_context_chars": max_context_chars,
        "max_ports": max_ports,
        "max_cves": max_cves,
        "banner_snippet_len": banner_len,
        "max_output_tokens": limits["max_output_tokens"],
        "cache_ttl_hours": limits["cache_ttl_hours"],
        "ports_total": int(port_stats["ports_total"]),
        "ports_included": int(ports_included),
        "cves_total": int(cve_stats["cves_total"]),
        "cves_included": int(cves_included),
        "kev_total": int(cve_stats["kev_total"]),
        "tech_tags_omitted": int(tech_tags_omitted),
        "banners_truncated": int(port_stats["banners_truncated"]),
        "tls_total": int(tls_total),
        "tls_included": int(tls_included),
        "truncated": bool(len(context_text) > max_context_chars or pruned.get("truncated")),
    }
    return {
        "context_text": context_text,
        "prompt_hash": prompt_hash,
        "snapshot": pruned,
        "stats": stats,
    }
