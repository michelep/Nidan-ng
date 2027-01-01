# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# API identità nodi: fingerprint/IP history in lettura e merge/reject candidati riservato Admins.

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.acl import require_acl, require_admin
from app.core.database import get_db
from app.identity.service import (
    IdentityError,
    get_host_identity_payload,
    list_pending_candidates,
    merge_identity_candidate,
    reject_identity_candidate,
)
from app.models.models import Host, User

identity_router = APIRouter(prefix="/api/v1", tags=["identity"])


def _get_host_or_404(db: Session, host_id: int) -> Host:
    host = db.get(Host, int(host_id))
    if host is None:
        raise HTTPException(status_code=404, detail="Host non trovato")
    return host


@identity_router.get("/hosts/{host_id}/identity")
def host_identity_detail(
    host_id: int,
    db: Session = Depends(get_db),
    _hosts_acl: User = Depends(require_acl("hosts", "read")),
):
    host = _get_host_or_404(db, host_id)
    return get_host_identity_payload(db, host)


@identity_router.get("/hosts/identity/candidates")
def host_identity_candidates_list(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _hosts_acl: User = Depends(require_acl("hosts", "read")),
):
    return list_pending_candidates(db, limit=limit)


@identity_router.post("/hosts/identity/candidates/{candidate_id}/merge")
def host_identity_candidate_merge(
    candidate_id: int,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return merge_identity_candidate(
            db,
            candidate_id,
            user=current_user,
            request_ip=request.client.host if request.client else None,
        )
    except IdentityError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@identity_router.post("/hosts/identity/candidates/{candidate_id}/reject")
def host_identity_candidate_reject(
    candidate_id: int,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return reject_identity_candidate(
            db,
            candidate_id,
            user=current_user,
            request_ip=request.client.host if request.client else None,
        )
    except IdentityError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
