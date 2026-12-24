# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Client HTTP minimale per provider LLM (OpenWebUI/Gemini/Claude): nessun retry automatico,
# timeout stretti, endpoint e chiavi esclusivamente dal .env backend.

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

import httpx

from app.llm.config import llm_limits, llm_timeout, resolve_provider


class LLMError(Exception):
    def __init__(self, message: str, *, code: str = "llm_error", status_code: int = 502):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


def _validate_external(provider, confirm_external: bool) -> None:
    if not provider.available:
        reason = provider.reason or "not_configured"
        if reason == "llm_disabled":
            raise LLMError("Analisi LLM disabilitata nella configurazione backend", code="llm_disabled", status_code=503)
        if reason == "external_not_allowed":
            raise LLMError("Endpoint LLM esterno non abilitato nel backend", code="external_not_allowed", status_code=403)
        raise LLMError("Provider LLM non configurato", code=reason, status_code=503)
    if provider.external and not confirm_external:
        raise LLMError(
            "Conferma esplicita richiesta per inviare il contesto a un endpoint LLM esterno",
            code="external_confirmation_required",
            status_code=400,
        )


def _call_openwebui(provider, context_text: str, system_prompt: str, max_tokens: int, timeout: httpx.Timeout) -> tuple[str, dict]:
    base = provider.endpoint.rstrip("/")
    if base.endswith("/api") or base.endswith("/v1"):
        url = base + "/chat/completions"
    elif base.endswith("/chat/completions"):
        url = base
    else:
        url = base + "/api/chat/completions"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if provider.api_key:
        headers["Authorization"] = f"Bearer {provider.api_key}"
    payload = {
        "model": provider.model,
        "stream": False,
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": context_text},
        ],
    }
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        response = client.post(url, headers=headers, json=payload)
    if response.status_code < 200 or response.status_code >= 300:
        raise LLMError(f"Provider LLM HTTP {response.status_code}", code="provider_error", status_code=502)
    data = response.json()
    choices = data.get("choices") if isinstance(data, dict) else None
    text = ""
    if isinstance(choices, list) and choices:
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if isinstance(message, dict):
            text = str(message.get("content") or "")
    if not text.strip():
        raise LLMError("Risposta LLM vuota", code="empty_response", status_code=502)
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    return text, {
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "total_tokens": usage.get("total_tokens"),
    }


def _call_gemini(provider, context_text: str, system_prompt: str, max_tokens: int, timeout: httpx.Timeout) -> tuple[str, dict]:
    base = provider.endpoint.rstrip("/")
    url = f"{base}/models/{quote(provider.model, safe='')}:generateContent"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-goog-api-key": provider.api_key,
    }
    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": context_text}]}],
        "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0.2},
    }
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        response = client.post(url, headers=headers, json=payload)
    if response.status_code < 200 or response.status_code >= 300:
        raise LLMError(f"Provider LLM HTTP {response.status_code}", code="provider_error", status_code=502)
    data = response.json()
    text_parts: list[str] = []
    candidates = data.get("candidates") if isinstance(data, dict) else None
    if isinstance(candidates, list) and candidates:
        content = candidates[0].get("content") if isinstance(candidates[0], dict) else None
        parts = content.get("parts") if isinstance(content, dict) else None
        if isinstance(parts, list):
            for part in parts:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    text_parts.append(part["text"])
    text = "".join(text_parts)
    if not text.strip():
        raise LLMError("Risposta LLM vuota", code="empty_response", status_code=502)
    usage_meta = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
    return text, {
        "prompt_tokens": usage_meta.get("promptTokenCount"),
        "completion_tokens": usage_meta.get("candidatesTokenCount"),
        "total_tokens": usage_meta.get("totalTokenCount"),
    }


def _call_claude(provider, context_text: str, system_prompt: str, max_tokens: int, timeout: httpx.Timeout) -> tuple[str, dict]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-api-key": provider.api_key,
        "anthropic-version": "2023-06-01",
    }
    payload = {
        "model": provider.model,
        "max_tokens": max_tokens,
        "temperature": 0.2,
        "system": system_prompt,
        "messages": [{"role": "user", "content": context_text}],
    }
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        response = client.post(provider.endpoint, headers=headers, json=payload)
    if response.status_code < 200 or response.status_code >= 300:
        raise LLMError(f"Provider LLM HTTP {response.status_code}", code="provider_error", status_code=502)
    data = response.json()
    text_parts: list[str] = []
    content = data.get("content") if isinstance(data, dict) else None
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                text_parts.append(block["text"])
    text = "".join(text_parts)
    if not text.strip():
        raise LLMError("Risposta LLM vuota", code="empty_response", status_code=502)
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    return text, {
        "prompt_tokens": usage.get("input_tokens"),
        "completion_tokens": usage.get("output_tokens"),
        "total_tokens": (
            int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)
            if usage
            else None
        ),
    }


def call_llm(
    provider_id: str | None,
    context_text: str,
    system_prompt: str,
    *,
    confirm_external: bool = False,
) -> dict[str, Any]:
    provider = resolve_provider(provider_id)
    _validate_external(provider, confirm_external)
    limits = llm_limits()
    max_tokens = int(limits["max_output_tokens"])
    connect_timeout, read_timeout = llm_timeout()
    timeout = httpx.Timeout(read_timeout, connect=connect_timeout)
    started = time.monotonic()
    try:
        if provider.id == "openwebui":
            raw_text, usage = _call_openwebui(provider, context_text, system_prompt, max_tokens, timeout)
        elif provider.id == "gemini":
            raw_text, usage = _call_gemini(provider, context_text, system_prompt, max_tokens, timeout)
        else:
            raw_text, usage = _call_claude(provider, context_text, system_prompt, max_tokens, timeout)
    except LLMError:
        raise
    except httpx.TimeoutException as exc:
        raise LLMError("Timeout richiesta provider LLM", code="timeout", status_code=504) from exc
    except httpx.HTTPError as exc:
        raise LLMError("Errore comunicazione provider LLM", code="network_error", status_code=502) from exc
    except Exception as exc:
        raise LLMError("Errore provider LLM", code="provider_error", status_code=502) from exc
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    return {
        "provider": provider.id,
        "model": provider.model,
        "raw_text": raw_text,
        "usage": usage,
        "duration_ms": duration_ms,
    }
