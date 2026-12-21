# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Sanitization helpers for service banners. Binary/non-UTF-8 payloads and control characters
# are never stored or returned raw: they are represented as a safe, truncated hex preview.

from __future__ import annotations

import re
from typing import Any

BINARY_PREFIX = "[binary payload]"
MAX_BANNER_CHARS = 500
MAX_HEX_BYTES = 64
DEFAULT_PREVIEW_CHARS = 180

_BINARY_RE = re.compile(r"^\[binary payload\]\s+size=(\d+)\s+hex=([0-9a-f ]*?)(?:\s+\.\.\.)?$")


def _looks_binary(value: Any) -> bool:
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        if not data:
            return False
        if b"\x00" in data:
            return True
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return True
        text_value = data.decode("utf-8", errors="ignore")
        return _looks_binary(text_value)
    if not isinstance(value, str):
        return True
    if not value:
        return False
    if "\ufffd" in value:
        return True
    for char in value:
        code = ord(char)
        if (code < 32 and char not in "\t\r\n") or code == 127 or 0xD800 <= code <= 0xDFFF:
            return True
    printable = sum(1 for char in value if char.isprintable() or char in "\t\r\n")
    return (printable / max(1, len(value))) < 0.85


def _bytes_for_binary(raw: Any) -> bytes:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="replace")
    return str(raw).encode("utf-8", errors="replace")


def _format_binary(data: bytes) -> str:
    hex_part = " ".join(f"{byte:02x}" for byte in data[:MAX_HEX_BYTES])
    suffix = " ..." if len(data) > MAX_HEX_BYTES else ""
    return f"{BINARY_PREFIX} size={len(data)} hex={hex_part}{suffix}".strip()


def _sanitize_text(value: str, max_chars: int) -> tuple[str, bool]:
    cleaned_chars: list[str] = []
    for char in value:
        code = ord(char)
        if char in "\r\n\t\f\v":
            cleaned_chars.append(" ")
            continue
        if code < 32 or code == 127 or 0xD800 <= code <= 0xDFFF:
            continue
        if char == "\ufffd":
            continue
        if not char.isprintable() and char != " ":
            continue
        cleaned_chars.append(char)
    cleaned = " ".join("".join(cleaned_chars).split())
    truncated = len(cleaned) > max_chars
    return cleaned[:max_chars], truncated


def sanitize_banner(raw: Any, max_chars: int = MAX_BANNER_CHARS) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, str) and raw.startswith(BINARY_PREFIX):
        safe, _ = _sanitize_text(raw, max_chars)
        return safe or None
    if _looks_binary(raw):
        return _format_binary(_bytes_for_binary(raw))
    if isinstance(raw, (bytes, bytearray)):
        try:
            text_value = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return _format_binary(bytes(raw))
    else:
        text_value = str(raw)
    safe, _ = _sanitize_text(text_value, max_chars)
    return safe or None


def sanitize_label(raw: Any, max_len: int = 120) -> str | None:
    if raw is None or isinstance(raw, (bytes, bytearray)):
        return None
    text_value = str(raw)
    if text_value.startswith(BINARY_PREFIX):
        return None
    safe, _ = _sanitize_text(text_value, max_len)
    value = safe.strip()
    return value[:max_len] if value else None


def banner_payload(
    raw: Any,
    *,
    preview_chars: int = DEFAULT_PREVIEW_CHARS,
) -> dict[str, Any]:
    safe = sanitize_banner(raw)
    if not safe:
        return {
            "banner_raw": None,
            "banner_kind": "none",
            "banner_preview": None,
            "banner_hex_preview": None,
            "banner_binary_size": None,
            "banner_truncated": False,
        }
    match = _BINARY_RE.match(safe)
    if safe.startswith(BINARY_PREFIX) or match:
        size = int(match.group(1)) if match else None
        hex_preview = match.group(2).strip() if match else safe[len(BINARY_PREFIX):].strip()
        return {
            "banner_raw": safe,
            "banner_kind": "binary",
            "banner_preview": None,
            "banner_hex_preview": hex_preview or None,
            "banner_binary_size": size,
            "banner_truncated": bool(
                (size is not None and size > MAX_HEX_BYTES) or safe.endswith("...")
            ),
        }
    truncated = len(safe) >= MAX_BANNER_CHARS or len(safe) > preview_chars
    return {
        "banner_raw": safe,
        "banner_kind": "text",
        "banner_preview": safe[:preview_chars],
        "banner_hex_preview": None,
        "banner_binary_size": None,
        "banner_truncated": truncated,
    }
