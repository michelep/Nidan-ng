# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# API preferenze Daily Digest (opt-in per utente) e invio test rate-limited.

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.digest.service import (
    DigestError,
    get_digest_settings_payload,
    get_or_create_preference,
    send_test_digest,
    update_preference,
)
from app.models.models import User

digest_router = APIRouter(prefix="/api/v1/me", tags=["digest"])


class DigestPreferenceUpdateIn(BaseModel):
    enabled: bool | None = None
    delivery_time: str | None = Field(default=None, max_length=5)
    timezone: str | None = Field(default=None, max_length=64)
    channel: str | None = Field(default=None, max_length=32)
    min_severity: str | None = Field(default=None, max_length=16)
    only_actionable_unacked: bool | None = None
    include_kev: bool | None = None
    include_maintenance: bool | None = None
    scope_mode: str | None = Field(default=None, max_length=16)
    skip_if_empty: bool | None = None


@digest_router.get("/digest")
def get_digest_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref, created = get_or_create_preference(db, current_user)
    if created:
        db.commit()
        db.refresh(pref)
    return get_digest_settings_payload(db, current_user)


@digest_router.patch("/digest")
def update_digest_settings(
    payload: DigestPreferenceUpdateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    values = payload.model_dump(exclude_unset=True)
    if not values:
        raise HTTPException(status_code=400, detail="Nessun campo da aggiornare")
    try:
        pref = update_preference(db, current_user, values)
    except DigestError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return get_digest_settings_payload(db, current_user) | {
        "preferences": {
            "id": pref.id,
            "user_id": pref.user_id,
            "enabled": bool(pref.enabled),
            "delivery_time": str(pref.delivery_time or "08:00"),
            "timezone": str(pref.timezone or "UTC"),
            "channel": str(pref.channel or "email"),
            "min_severity": str(pref.min_severity or "medium"),
            "only_actionable_unacked": bool(pref.only_actionable_unacked),
            "include_kev": bool(pref.include_kev),
            "include_maintenance": bool(pref.include_maintenance),
            "scope_mode": str(pref.scope_mode or "all"),
            "skip_if_empty": bool(pref.skip_if_empty),
            "created_at": pref.created_at,
            "updated_at": pref.updated_at,
        }
    }


@digest_router.post("/digest/test")
def send_digest_test(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        return send_test_digest(db, current_user)
    except DigestError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
