# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# API per l'analisi di rischio LLM on-demand del singolo nodo con cache e ACL dedicate.

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.llm.client import LLMError
from app.llm.service import analyze_host, get_assessment_overview
from app.models.models import Host, User

llm_router = APIRouter(prefix="/api/v1", tags=["llm"])


class HostAiAssessmentIn(BaseModel):
    provider: str | None = Field(default=None, max_length=32)
    refresh: bool = False
    confirm_external: bool = False


def _get_host_or_404(db: Session, host_id: int) -> Host:
    host = db.scalar(select(Host).where(Host.id == host_id))
    if host is None:
        raise HTTPException(status_code=404, detail="Host non trovato")
    return host


@llm_router.get("/hosts/{host_id}/ai/assessment")
def host_ai_assessment_overview(
    host_id: int,
    db: Session = Depends(get_db),
    _hosts_acl: User = Depends(require_acl("hosts", "read")),
    _llm_acl: User = Depends(require_acl("llm", "read")),
):
    host = _get_host_or_404(db, host_id)
    return get_assessment_overview(db, host)


@llm_router.post("/hosts/{host_id}/ai/assessment")
def host_ai_assessment_run(
    host_id: int,
    payload: HostAiAssessmentIn,
    request: Request,
    db: Session = Depends(get_db),
    _hosts_acl: User = Depends(require_acl("hosts", "read")),
    current_user: User = Depends(require_acl("llm", "write")),
):
    host = _get_host_or_404(db, host_id)
    try:
        return analyze_host(
            db,
            host,
            provider_id=payload.provider,
            refresh=bool(payload.refresh),
            confirm_external=bool(payload.confirm_external),
            current_user=current_user,
            request_ip=request.client.host if request.client else None,
        )
    except LLMError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
