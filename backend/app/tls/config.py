# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Configurazione e helper per la verifica periodica TLS/SSL degli endpoint HTTPS.

from __future__ import annotations

import re
from pathlib import Path

from app.core.config import settings


def _int_value(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(getattr(settings, name, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _float_value(name: str, default: float, minimum: float, maximum: float) -> float:
    try:
        value = float(getattr(settings, name, default))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def tls_warn_days() -> int:
    return _int_value("TLS_WARN_DAYS", 30, 0, 3650)


def tls_crit_days() -> int:
    return _int_value("TLS_CRIT_DAYS", 7, 0, 3650)


def tls_timeout_seconds() -> float:
    return _float_value("TLS_TIMEOUT_SEC", 5.0, 0.5, 60.0)


def tls_bundle_path() -> str:
    return str(getattr(settings, "TLS_CA_BUNDLE_PATH", "") or "").strip()


def tls_batch_size() -> int:
    return _int_value("TLS_BATCH_SIZE", 100, 1, 10000)


def parse_int_set(raw: str | None) -> set[int]:
    values: set[int] = set()
    for item in str(raw or "").split(","):
        token = item.strip()
        if token.isdigit() and int(token) > 0:
            values.add(int(token))
    return values


def tls_https_ports() -> set[int]:
    ports = parse_int_set(str(getattr(settings, "TLS_HTTPS_PORTS", "") or ""))
    if not ports:
        ports = {443, 8443, 9443, 4443, 10443}
    return ports


def tls_excluded_host_ids() -> set[int]:
    return parse_int_set(str(getattr(settings, "TLS_EXCLUDED_HOST_IDS", "") or ""))


def tls_excluded_ports() -> set[int]:
    return parse_int_set(str(getattr(settings, "TLS_EXCLUDED_PORTS", "") or ""))


def tls_bundle_usable() -> tuple[str | None, str | None]:
    raw = tls_bundle_path()
    if not raw:
        return None, None
    path = Path(raw).expanduser()
    if not path.is_file():
        return None, "TLS_CA_BUNDLE_PATH non trovato o non leggibile; usato bundle di sistema"
    return str(path), None


def sanitize_tls_error(message: object) -> str:
    value = str(message or "")
    value = re.sub(r"://[^/\s@]+@", "://***@", value)
    value = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|authorization|api[_-]?key|private[ _-]?key)\b\s*[:=]\s*[^\s,;]+",
        r"\1=***",
        value,
    )
    value = re.sub(r"\s+", " ", value).strip()
    return value[:300] or "Errore TLS sconosciuto"
