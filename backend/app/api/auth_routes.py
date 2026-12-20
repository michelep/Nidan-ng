# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Authentication API endpoint that validates credentials via the configured local/LDAP provider
# and issues a JWT bearer token.

"""
Router di autenticazione di Nidan-ng.

Espone l'endpoint di login che valida le credenziali tramite il provider configurato
(`local` su database oppure `ldap`) e rilascia un JWT da usare come Bearer token.
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.security import create_access_token
from app.schemas.schemas import LoginRequest, TokenResponse

logger = logging.getLogger("nidan.auth")

auth_router = APIRouter(prefix="/api/v1", tags=["auth"])


@auth_router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    username = payload.username.strip()
    password = payload.password

    if not username or not password:
        raise HTTPException(
            status_code=422,
            detail="Username e password sono obbligatori",
        )

    provider = (settings.AUTH_PROVIDER or "local").strip().lower()

    try:
        if provider == "ldap":
            from app.auth.ldap_provider import authenticate_ldap

            user = authenticate_ldap(db, username, password)
        else:
            from app.auth.local_provider import authenticate_local

            user = authenticate_local(db, username, password)
    except Exception as exc:  # pragma: no cover - dipende da rete/LDAP
        db.rollback()
        logger.exception("Errore durante l'autenticazione (%s) per '%s'", provider, username)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Servizio di autenticazione non disponibile",
        ) from exc

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenziali non valide",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Utente disattivato",
        )

    token = create_access_token(
        {"sub": str(user.id), "username": user.username, "role": user.role}
    )
    return TokenResponse(access_token=token, role=user.role, language=user.language)
