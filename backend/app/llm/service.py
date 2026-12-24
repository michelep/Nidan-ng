# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Servizio analisi di rischio LLM on-demand con cache MariaDB su prompt_hash e
# audit log privo di segreti/prompt completi.

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.llm.client import LLMError, call_llm
from app.llm.config import (
    default_provider_id,
    list_providers_payload,
    llm_enabled,
    llm_limits,
    resolve_provider,
)
from app.llm.context_builder import build_host_context, redact_text
from app.models.models import ActionLog, Host, HostAiAssessment, User
from app.retention.engine import sanitize_error_message

SYSTEM_PROMPT = (
    "You are a NOC/SecOps triage assistant for Nidan-ng. Analyze ONLY the provided normalized "
    "host JSON snapshot and never invent data. Return ONLY a valid JSON object (no markdown) with "
    "exactly these keys: risk_delta (object with direction: increased|decreased|stable|unknown, "
    "summary: short string, optional score number), correlations (array of short strings), "
    "quick_wins (array of short strings), blind_spots (array of short strings). Keep answers "
    "concise, defensive and actionable. Do not include secrets, credentials, raw banners or "
    "personal data in the output."
)


def _utc_naive_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_result_json(raw: Any) -> dict[str, Any]:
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


def serialize_assessment(
    row: HostAiAssessment,
    *,
    cache_fresh: bool = False,
    cache_expires_at: datetime | None = None,
) -> dict[str, Any]:
    return {
        "id": row.id,
        "host_id": row.host_id,
        "provider": row.provider,
        "model": row.model,
        "prompt_hash": row.prompt_hash,
        "context_chars": int(row.context_chars or 0),
        "estimated_tokens": int(row.estimated_tokens or 0),
        "result": _parse_result_json(row.result_json),
        "created_by": row.created_by,
        "created_at": row.created_at,
        "cache_fresh": bool(cache_fresh),
        "cache_expires_at": cache_expires_at,
    }


def _normalize_string_list(value: Any, *, max_items: int = 10, max_len: int = 320) -> list[str]:
    raw_items: list[Any]
    if isinstance(value, list):
        raw_items = value
    elif isinstance(value, str):
        raw_items = [value]
    else:
        raw_items = []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items[:max_items]:
        if isinstance(item, dict):
            parts = []
            for key in ("title", "summary", "description", "finding", "action", "gap", "detail"):
                text_value = item.get(key)
                if isinstance(text_value, str) and text_value.strip():
                    parts.append(text_value.strip())
                    break
            if not parts:
                try:
                    parts.append(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
                except Exception:
                    parts.append(str(item))
            text = " — ".join(parts)
        else:
            text = str(item)
        clean = redact_text(text, max_len)
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def parse_assessment_output(raw_text: str) -> dict[str, Any]:
    text = (raw_text or "").strip()
    if not text:
        raise LLMError("Risposta LLM vuota", code="empty_response", status_code=502)
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        raise LLMError("Risposta LLM non valida", code="invalid_response", status_code=502)
    try:
        data = json.loads(text[start : end + 1])
    except Exception as exc:
        raise LLMError("Risposta LLM non valida", code="invalid_response", status_code=502) from exc
    if not isinstance(data, dict):
        raise LLMError("Risposta LLM non valida", code="invalid_response", status_code=502)
    expected_keys = {"risk_delta", "correlations", "quick_wins", "blind_spots"}
    if not expected_keys.intersection(data.keys()):
        raise LLMError("Schema risposta LLM non valido", code="invalid_response", status_code=502)

    raw_risk = data.get("risk_delta")
    risk_delta: dict[str, Any] = {"direction": "unknown", "summary": ""}
    if isinstance(raw_risk, dict):
        direction = redact_text(raw_risk.get("direction") or raw_risk.get("level") or "unknown", 32).lower()
        if direction not in ("increased", "decreased", "stable", "unknown"):
            direction = "unknown"
        risk_delta["direction"] = direction
        risk_delta["summary"] = redact_text(
            raw_risk.get("summary")
            or raw_risk.get("rationale")
            or raw_risk.get("reason")
            or raw_risk.get("explanation")
            or "",
            600,
        )
        score = raw_risk.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            risk_delta["score"] = round(float(score), 2)
    elif isinstance(raw_risk, str):
        risk_delta["summary"] = redact_text(raw_risk, 600)

    return {
        "risk_delta": risk_delta,
        "correlations": _normalize_string_list(data.get("correlations")),
        "quick_wins": _normalize_string_list(data.get("quick_wins")),
        "blind_spots": _normalize_string_list(data.get("blind_spots")),
    }


def _overview_payload(
    db: Session,
    host: Host,
    context_bundle: dict[str, Any],
    *,
    latest_row: HostAiAssessment | None,
    cache_fresh: bool = False,
    cache_expires_at: datetime | None = None,
) -> dict[str, Any]:
    limits = llm_limits()
    stats = dict(context_bundle["stats"])
    stats["prompt_hash"] = context_bundle["prompt_hash"]
    return {
        "host_id": host.id,
        "llm_enabled": llm_enabled(),
        "providers": list_providers_payload(),
        "default_provider": default_provider_id(),
        "cache_ttl_hours": limits["cache_ttl_hours"],
        "context": stats,
        "latest": serialize_assessment(
            latest_row,
            cache_fresh=cache_fresh,
            cache_expires_at=cache_expires_at,
        )
        if latest_row is not None
        else None,
    }


def get_assessment_overview(db: Session, host: Host) -> dict[str, Any]:
    context_bundle = build_host_context(db, host)
    latest_row = db.scalar(
        select(HostAiAssessment)
        .where(HostAiAssessment.host_id == host.id)
        .order_by(HostAiAssessment.created_at.desc(), HostAiAssessment.id.desc())
        .limit(1)
    )
    ttl_hours = int(llm_limits()["cache_ttl_hours"])
    fresh = False
    expires_at: datetime | None = None
    if latest_row is not None:
        created = latest_row.created_at
        if created is not None and ttl_hours > 0:
            expires_at = created + timedelta(hours=ttl_hours)
            fresh = (
                latest_row.prompt_hash == context_bundle["prompt_hash"]
                and expires_at >= _utc_naive_now()
            )
    return _overview_payload(
        db,
        host,
        context_bundle,
        latest_row=latest_row,
        cache_fresh=fresh,
        cache_expires_at=expires_at,
    )


def analyze_host(
    db: Session,
    host: Host,
    *,
    provider_id: str | None = None,
    refresh: bool = False,
    confirm_external: bool = False,
    current_user: User | None = None,
    request_ip: str | None = None,
) -> dict[str, Any]:
    provider = resolve_provider(provider_id)
    if not provider.available:
        reason = provider.reason or "not_configured"
        messages = {
            "llm_disabled": "Analisi LLM disabilitata nella configurazione backend",
            "external_not_allowed": "Endpoint LLM esterno non abilitato nel backend",
            "invalid_endpoint": "Endpoint LLM non valido nella configurazione backend",
            "not_configured": "Provider LLM non configurato nel backend",
        }
        raise LLMError(messages.get(reason, "Provider LLM non disponibile"), code=reason, status_code=503)

    context_bundle = build_host_context(db, host)
    limits = llm_limits()
    ttl_hours = int(limits["cache_ttl_hours"])
    now = _utc_naive_now()
    cutoff = now - timedelta(hours=ttl_hours) if ttl_hours > 0 else None

    cached_row: HostAiAssessment | None = None
    if not refresh and ttl_hours > 0:
        cached_row = db.scalar(
            select(HostAiAssessment)
            .where(
                HostAiAssessment.host_id == host.id,
                HostAiAssessment.provider == provider.id,
                HostAiAssessment.model == provider.model,
                HostAiAssessment.prompt_hash == context_bundle["prompt_hash"],
                HostAiAssessment.created_at >= cutoff,
            )
            .order_by(HostAiAssessment.created_at.desc(), HostAiAssessment.id.desc())
            .limit(1)
        )

    user_id = current_user.id if current_user is not None else None
    username = current_user.username if current_user is not None else "llm-system"

    if cached_row is not None:
        db.add(
            ActionLog(
                user_id=user_id,
                username=username,
                action="llm.analysis",
                entity_type="host",
                entity_id=str(host.id),
                description=f"Analisi LLM da cache per nodo #{host.id} ({provider.id})",
                metadata_json={
                    "host_id": host.id,
                    "provider": provider.id,
                    "model": provider.model,
                    "prompt_hash": context_bundle["prompt_hash"][:16],
                    "context_chars": context_bundle["stats"]["context_chars"],
                    "estimated_tokens": context_bundle["stats"]["estimated_tokens"],
                    "cached": True,
                    "assessment_id": cached_row.id,
                },
                ip_address=request_ip,
            )
        )
        db.commit()
        expires_at = cached_row.created_at + timedelta(hours=ttl_hours) if cached_row.created_at else None
        payload = _overview_payload(
            db,
            host,
            context_bundle,
            latest_row=cached_row,
            cache_fresh=True,
            cache_expires_at=expires_at,
        )
        payload["cached"] = True
        payload["assessment"] = payload["latest"]
        return payload

    if provider.external and not confirm_external:
        raise LLMError(
            "Conferma esplicita richiesta per inviare il contesto a un endpoint LLM esterno",
            code="external_confirmation_required",
            status_code=400,
        )

    try:
        response = call_llm(
            provider.id,
            context_bundle["context_text"],
            SYSTEM_PROMPT,
            confirm_external=confirm_external,
        )
        normalized_result = parse_assessment_output(response["raw_text"])
    except LLMError as exc:
        error_text = sanitize_error_message(exc.message)
        db.add(
            ActionLog(
                user_id=user_id,
                username=username,
                action="llm.analysis_failed",
                entity_type="host",
                entity_id=str(host.id),
                description=f"Analisi LLM fallita per nodo #{host.id} ({provider.id}): {error_text}",
                metadata_json={
                    "host_id": host.id,
                    "provider": provider.id,
                    "model": provider.model,
                    "prompt_hash": context_bundle["prompt_hash"][:16],
                    "context_chars": context_bundle["stats"]["context_chars"],
                    "estimated_tokens": context_bundle["stats"]["estimated_tokens"],
                    "code": exc.code,
                    "error": error_text,
                },
                ip_address=request_ip,
            )
        )
        db.commit()
        raise
    except Exception as exc:
        error_text = sanitize_error_message(exc)
        db.add(
            ActionLog(
                user_id=user_id,
                username=username,
                action="llm.analysis_failed",
                entity_type="host",
                entity_id=str(host.id),
                description=f"Analisi LLM fallita per nodo #{host.id} ({provider.id}): {error_text}",
                metadata_json={
                    "host_id": host.id,
                    "provider": provider.id,
                    "model": provider.model,
                    "prompt_hash": context_bundle["prompt_hash"][:16],
                    "code": "unexpected_error",
                    "error": error_text,
                },
                ip_address=request_ip,
            )
        )
        db.commit()
        raise LLMError("Errore analisi LLM", code="unexpected_error", status_code=502) from exc

    now_after = _utc_naive_now()
    assessment = HostAiAssessment(
        host_id=host.id,
        provider=provider.id,
        model=provider.model,
        prompt_hash=context_bundle["prompt_hash"],
        result_json=normalized_result,
        context_chars=int(context_bundle["stats"]["context_chars"]),
        estimated_tokens=int(context_bundle["stats"]["estimated_tokens"]),
        created_by=user_id,
    )
    db.add(assessment)
    db.flush()
    db.add(
        ActionLog(
            user_id=user_id,
            username=username,
            action="llm.analysis",
            entity_type="host",
            entity_id=str(host.id),
            description=f"Analisi LLM completata per nodo #{host.id} ({provider.id})",
            metadata_json={
                "host_id": host.id,
                "provider": provider.id,
                "model": provider.model,
                "prompt_hash": context_bundle["prompt_hash"][:16],
                "context_chars": context_bundle["stats"]["context_chars"],
                "estimated_tokens": context_bundle["stats"]["estimated_tokens"],
                "cached": False,
                "assessment_id": assessment.id,
                "duration_ms": response.get("duration_ms"),
                "usage": response.get("usage") or {},
            },
            ip_address=request_ip,
        )
    )
    db.commit()
    db.refresh(assessment)
    expires_at = now_after + timedelta(hours=ttl_hours) if ttl_hours > 0 else None
    payload = _overview_payload(
        db,
        host,
        context_bundle,
        latest_row=assessment,
        cache_fresh=False,
        cache_expires_at=expires_at,
    )
    payload["cached"] = False
    payload["assessment"] = payload["latest"]
    return payload
