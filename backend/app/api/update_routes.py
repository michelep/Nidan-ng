# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# API stato aggiornamenti (solo cache DB), dismiss notifica e avvio asincrono del worker CLI.

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.models.models import ActionLog, User
from app.updates.service import (
    UpdateCheckError,
    dismiss_update_version,
    get_update_status,
    update_check_settings,
)

update_router = APIRouter(prefix="/api/v1/system", tags=["updates"])


class UpdateDismissIn(BaseModel):
    version: str | None = Field(default=None, max_length=32)


@update_router.get("/update")
def system_update_status(
    current_user: User = Depends(require_acl("updates", "read")),
    db: Session = Depends(get_db),
):
    return get_update_status(db, current_user)


@update_router.post("/update/dismiss")
def system_update_dismiss(
    payload: UpdateDismissIn,
    request: Request,
    current_user: User = Depends(require_acl("updates", "read")),
    db: Session = Depends(get_db),
):
    try:
        return dismiss_update_version(db, current_user, payload.version)
    except UpdateCheckError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@update_router.post("/update/check", status_code=202)
def system_update_check_now(
    request: Request,
    current_user: User = Depends(require_acl("updates", "write")),
    db: Session = Depends(get_db),
):
    cfg = update_check_settings()
    if not cfg["enabled"]:
        raise HTTPException(status_code=400, detail="Controllo aggiornamenti disabilitato")
    worker_path = Path(__file__).resolve().parents[2] / "workers" / "update_check_worker.py"
    if not worker_path.is_file():
        raise HTTPException(status_code=500, detail="Worker aggiornamenti non disponibile")
    db.add(
        ActionLog(
            user_id=current_user.id,
            username=current_user.username,
            action="update.check_requested",
            entity_type="system_update",
            entity_id=None,
            description="Richiesto controllo manuale aggiornamenti Nidan-ng",
            metadata_json={"repo": cfg["repo"], "channel": cfg["channel"]},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    try:
        subprocess.Popen(
            [sys.executable, str(worker_path), "--force", "--json"],
            cwd=str(worker_path.parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Avvio controllo aggiornamenti fallito") from exc
    return {"started": True, "repo": cfg["repo"], "channel": cfg["channel"]}
