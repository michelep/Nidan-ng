# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Configurazione provider LLM (locale/cloud), routing modelli, limiti token/cache e
# validazione endpoint esterni. I segreti restano esclusivamente nel .env backend.

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

from app.core.config import settings

PROVIDER_IDS = ("openwebui", "gemini", "claude")
PROVIDER_LABELS = {
    "openwebui": "OpenWebUI",
    "gemini": "Google Gemini",
    "claude": "Anthropic Claude",
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class ProviderConfig:
    id: str
    label: str
    endpoint: str
    model: str
    api_key: str
    scope: str
    external: bool
    configured: bool
    available: bool
    reason: str | None
    is_default: bool


def _setting_str(name: str, default: str = "") -> str:
    value = getattr(settings, name, default)
    return str(value if value is not None else default).strip()


def _setting_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(getattr(settings, name, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _setting_float(name: str, default: float, minimum: float, maximum: float) -> float:
    try:
        value = float(getattr(settings, name, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def llm_limits() -> dict[str, int]:
    return {
        "max_context_chars": _setting_int("LLM_MAX_CONTEXT_CHARS", 12000, 1000, 100000),
        "max_ports": _setting_int("LLM_MAX_PORTS", 25, 1, 500),
        "max_cves": _setting_int("LLM_MAX_CVES", 15, 1, 300),
        "banner_snippet_len": _setting_int("LLM_BANNER_SNIPPET_LEN", 120, 0, 2000),
        "max_output_tokens": _setting_int("LLM_MAX_OUTPUT_TOKENS", 800, 64, 8192),
        "cache_ttl_hours": _setting_int("LLM_CACHE_TTL_HOURS", 24, 0, 8760),
    }


def llm_timeout() -> tuple[float, float]:
    timeout = _setting_float("LLM_TIMEOUT_SECONDS", 20.0, 1.0, 300.0)
    connect = _setting_float("LLM_CONNECT_TIMEOUT_SECONDS", 5.0, 0.5, 60.0)
    return min(timeout, connect), timeout


def _valid_http_url(value: str) -> bool:
    if not value:
        return False
    try:
        parsed = urlparse(value)
    except Exception:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _is_local_url(value: str) -> bool:
    try:
        parsed = urlparse(value)
        host = (parsed.hostname or "").strip().lower()
    except Exception:
        return False
    if not host:
        return False
    if host in ("localhost", "host.docker.internal"):
        return True
    if host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        return False


def _provider_raw(provider_id: str) -> dict[str, str | bool]:
    if provider_id == "openwebui":
        return {
            "endpoint": _setting_str("LLM_OPENWEBUI_BASE_URL", "http://127.0.0.1:3000/api"),
            "model": _setting_str("LLM_OPENWEBUI_MODEL"),
            "api_key": _setting_str("LLM_OPENWEBUI_API_KEY"),
            "requires_api_key": False,
        }
    if provider_id == "gemini":
        return {
            "endpoint": _setting_str(
                "LLM_GEMINI_ENDPOINT", "https://generativelanguage.googleapis.com/v1beta"
            ),
            "model": _setting_str("LLM_GEMINI_MODEL", "gemini-2.0-flash"),
            "api_key": _setting_str("LLM_GEMINI_API_KEY"),
            "requires_api_key": True,
        }
    if provider_id == "claude":
        return {
            "endpoint": _setting_str(
                "LLM_CLAUDE_ENDPOINT", "https://api.anthropic.com/v1/messages"
            ),
            "model": _setting_str("LLM_CLAUDE_MODEL", "claude-3-5-sonnet-latest"),
            "api_key": _setting_str("LLM_CLAUDE_API_KEY"),
            "requires_api_key": True,
        }
    raise ValueError("Provider LLM non supportato")


def resolve_provider(provider_id: str | None = None) -> ProviderConfig:
    enabled = bool(getattr(settings, "LLM_ENABLED", False))
    default_provider = _setting_str("LLM_PROVIDER", "openwebui").lower()
    selected = (str(provider_id or default_provider or "openwebui").strip().lower())
    if selected not in PROVIDER_IDS:
        selected = "openwebui"
    raw = _provider_raw(selected)
    endpoint = str(raw["endpoint"] or "").strip()
    model = str(raw["model"] or "").strip()
    api_key = str(raw["api_key"] or "").strip()
    requires_key = bool(raw["requires_api_key"])
    external = not _is_local_url(endpoint)
    scope = "cloud" if external else "local"
    valid_url = _valid_http_url(endpoint)
    configured = bool(valid_url and model and (api_key or not requires_key))
    allow_external = bool(getattr(settings, "LLM_ALLOW_EXTERNAL_ENDPOINTS", False))
    reason: str | None = None
    if not enabled:
        reason = "llm_disabled"
    elif not valid_url:
        reason = "invalid_endpoint"
    elif not configured:
        reason = "not_configured"
    elif external and not allow_external:
        reason = "external_not_allowed"
    available = reason is None
    label = PROVIDER_LABELS.get(selected, selected)
    return ProviderConfig(
        id=selected,
        label=label,
        endpoint=endpoint,
        model=model,
        api_key=api_key,
        scope=scope,
        external=external,
        configured=configured,
        available=available,
        reason=reason,
        is_default=(selected == default_provider),
    )


def list_providers_payload() -> list[dict]:
    payload: list[dict] = []
    for provider_id in PROVIDER_IDS:
        provider = resolve_provider(provider_id)
        payload.append(
            {
                "id": provider.id,
                "label": provider.label,
                "model": provider.model,
                "scope": provider.scope,
                "external": provider.external,
                "requires_external_confirmation": provider.external,
                "configured": provider.configured,
                "available": provider.available,
                "reason": provider.reason,
                "is_default": provider.is_default,
            }
        )
    return payload


def default_provider_id() -> str:
    default_id = _setting_str("LLM_PROVIDER", "openwebui").lower()
    if default_id in PROVIDER_IDS:
        return default_id
    return "openwebui"


def llm_enabled() -> bool:
    return bool(getattr(settings, "LLM_ENABLED", False))
