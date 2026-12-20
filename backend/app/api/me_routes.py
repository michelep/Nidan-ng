# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Authenticated user profile and preferences API: profile data, email update, password change and
# language selection.

"""
Router delle preferenze del profilo utente autenticato.

Consente a ciascun utente di consultare il proprio profilo, aggiornare l'indirizzo
e-mail e — per gli account locali — cambiare la password.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user, hash_password, verify_password
from app.models.models import ActionLog, User

me_router = APIRouter(prefix="/api/v1/me", tags=["me"])


class ProfileUpdateIn(BaseModel):
    email: EmailStr | None = None
    language: str | None = Field(default=None, pattern="^(en|it)$")


class PasswordChangeIn(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=255)
    new_password: str = Field(..., min_length=8, max_length=255)


def _record_log(
    db: Session,
    *,
    user: User,
    action: str,
    description: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=action,
            entity_type="user",
            entity_id=str(user.id),
            description=description[:500],
            metadata_json=metadata,
        )
    )


def _serialize_profile(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "auth_provider": user.auth_provider,
        "role": user.role,
        "language": user.language,
        "is_active": bool(user.is_active),
        "last_login_at": user.last_login_at,
        "created_at": user.created_at,
    }


@me_router.get("/profile")
def get_profile(current_user: User = Depends(get_current_user)):
    return _serialize_profile(current_user)


@me_router.patch("/profile")
def update_profile(
    payload: ProfileUpdateIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    fields = payload.model_fields_set
    if not fields.intersection({"email", "language"}):
        raise HTTPException(status_code=400, detail="Nessun campo da aggiornare")

    if "email" in fields and payload.email is not None:
        clean_email = str(payload.email).strip().lower()
        conflict = db.scalar(
            select(User).where(User.email == clean_email, User.id != current_user.id)
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Email già utilizzata da un altro account")
        current_user.email = clean_email
        _record_log(
            db,
            user=current_user,
            action="user.email_change",
            description=f"Utente '{current_user.username}' ha aggiornato l'email in '{clean_email}'",
            metadata={"email": clean_email},
        )

    if "language" in fields and payload.language is not None:
        current_user.language = payload.language
        _record_log(
            db,
            user=current_user,
            action="user.language_change",
            description=f"Utente '{current_user.username}' ha impostato la lingua '{payload.language}'",
            metadata={"language": payload.language},
        )

    db.commit()
    db.refresh(current_user)
    return _serialize_profile(current_user)


@me_router.post("/password")
def change_password(
    payload: PasswordChangeIn,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.auth_provider != "local":
        raise HTTPException(
            status_code=400,
            detail="La password è gestita dal provider esterno (LDAP) e non può essere modificata qui",
        )

    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Password attuale non corretta")

    if payload.current_password == payload.new_password:
        raise HTTPException(status_code=400, detail="La nuova password deve essere diversa da quella attuale")

    current_user.password_hash = hash_password(payload.new_password)
    _record_log(
        db,
        user=current_user,
        action="user.password_change",
        description=f"Utente '{current_user.username}' ha cambiato la password",
    )
    db.commit()
    return {"ok": True, "message": "Password aggiornata con successo"}
