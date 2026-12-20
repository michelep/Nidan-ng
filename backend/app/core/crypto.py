# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Symmetric encryption helpers for sensitive integration credentials (e.g. SNMP profiles).

"""Fernet encryption helpers used for stored integration credentials."""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


def _fernet() -> Fernet:
    raw_key = (getattr(settings, "SNMP_ENCRYPTION_KEY", "") or "").strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception:
            pass
    derived = base64.urlsafe_b64encode(
        hashlib.sha256(str(settings.JWT_SECRET_KEY).encode("utf-8")).digest()
    )
    return Fernet(derived)


def encrypt_secret(value: str | None) -> str | None:
    clean = (value or "").strip()
    if not clean:
        return None
    return _fernet().encrypt(clean.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str | None) -> str | None:
    clean = (token or "").strip()
    if not clean:
        return None
    try:
        return _fernet().decrypt(clean.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return None


def has_secret(token: str | None) -> bool:
    return bool((token or "").strip())
