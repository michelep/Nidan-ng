# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# API di configurazione e controllo della retention dati: policy, storico run,
# dry-run e avvio asincrono del worker CLI.

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.core.worker_heartbeats import list_worker_heartbeats
from app.core.security import get_current_user
from app.models.models import ActionLog, RetentionPolicy, RetentionRun, User
from app.retention.engine import (
    DATASET_DEFINITIONS,
    MAX_BATCH_SIZE,
    MAX_RETENTION_DAYS,
    MIN_BATCH_SIZE,
    MIN_RETENTION_DAYS,
    ensure_default_policies,
    run_retention,
    serialize_policy,
    serialize_run,
)
from app.retention.telemetry import get_retention_telemetry

retention_router = APIRouter(prefix="/api/v1/retention", tags=["retention"])


class RetentionPolicyUpdateIn(BaseModel):
    raw_retention_days: int = Field(..., ge=MIN_RETENTION_DAYS, le=MAX_RETENTION_DAYS)
    rollup_retention_days: int | None = Field(
        default=None, ge=MIN_RETENTION_DAYS, le=MAX_RETENTION_DAYS
    )
    mode: str = Field(..., pattern="^(delete|rollup_then_delete)$")
    batch_size: int = Field(..., ge=MIN_BATCH_SIZE, le=MAX_BATCH_SIZE)
    enabled: bool = True


class RetentionRunActionIn(BaseModel):
    policy_id: int | None = Field(default=None, ge=1)


def _request_ip(request: Request | None) -> str | None:
    return request.client.host if (request and request.client) else None


def _log_retention_action(
    db: Session,
    *,
    user: User,
    action: str,
    description: str,
    metadata: dict | None = None,
    request: Request | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=action,
            entity_type="retention",
            entity_id=None,
            description=description[:500],
            metadata_json=metadata,
            ip_address=_request_ip(request),
        )
    )


@retention_router.get("/policies", dependencies=[Depends(require_acl("retention", "read"))])
def list_retention_policies(db: Session = Depends(get_db)):
    created = ensure_default_policies(db)
    if created:
        db.commit()
    rows = db.scalars(select(RetentionPolicy).order_by(RetentionPolicy.id.asc())).all()
    return [serialize_policy(policy) for policy in rows]


@retention_router.patch("/policies/{policy_id}")
def update_retention_policy(
    policy_id: int,
    payload: RetentionPolicyUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("retention", "write")),
    db: Session = Depends(get_db),
):
    policy = db.get(RetentionPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy di retention non trovata")
    dataset_key = str(policy.dataset_key)
    definition = DATASET_DEFINITIONS.get(dataset_key)
    if definition is None:
        raise HTTPException(status_code=400, detail="Dataset di retention non supportato")
    if payload.mode == "rollup_then_delete" and not bool(definition.get("supports_rollup")):
        raise HTTPException(
            status_code=400,
            detail=f"Modalita rollup_then_delete non supportata per il dataset {dataset_key}",
        )
    rollup_days = payload.rollup_retention_days if payload.mode == "rollup_then_delete" else None
    if rollup_days is not None and rollup_days < payload.raw_retention_days:
        raise HTTPException(
            status_code=400,
            detail="La retention del rollup deve essere maggiore o uguale alla retention raw",
        )

    policy.raw_retention_days = int(payload.raw_retention_days)
    policy.rollup_retention_days = rollup_days
    policy.mode = payload.mode
    policy.batch_size = int(payload.batch_size)
    policy.enabled = bool(payload.enabled)
    policy.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
    _log_retention_action(
        db,
        user=current_user,
        action="retention.policy_update",
        description=f"Policy retention '{dataset_key}' aggiornata",
        metadata={
            "policy_id": policy.id,
            "dataset_key": dataset_key,
            "raw_retention_days": policy.raw_retention_days,
            "rollup_retention_days": policy.rollup_retention_days,
            "mode": policy.mode,
            "batch_size": policy.batch_size,
            "enabled": bool(policy.enabled),
        },
        request=request,
    )
    db.commit()
    db.refresh(policy)
    return serialize_policy(policy)


@retention_router.get("/worker-heartbeats", dependencies=[Depends(require_acl("retention", "read"))])
def retention_worker_heartbeats(db: Session = Depends(get_db)):
    return {"items": list_worker_heartbeats(db)}


@retention_router.get("/telemetry", dependencies=[Depends(require_acl("retention", "read"))])
def retention_telemetry(db: Session = Depends(get_db)):
    return get_retention_telemetry(db)


@retention_router.get("/runs", dependencies=[Depends(require_acl("retention", "read"))])
def list_retention_runs(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(RetentionRun)
        .order_by(RetentionRun.started_at.desc(), RetentionRun.id.desc())
        .limit(limit)
    ).all()
    return [serialize_run(run) for run in rows]


@retention_router.post("/dry-run")
def retention_dry_run(
    payload: RetentionRunActionIn,
    request: Request,
    current_user: User = Depends(require_acl("retention", "write")),
    db: Session = Depends(get_db),
):
    if payload.policy_id is not None:
        policy = db.get(RetentionPolicy, payload.policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy di retention non trovata")
    result = run_retention(
        db,
        dry_run=True,
        policy_id=payload.policy_id,
        triggered_by=current_user,
        request_ip=_request_ip(request),
    )
    return result


@retention_router.post("/run", status_code=202)
def retention_run_now(
    payload: RetentionRunActionIn,
    request: Request,
    current_user: User = Depends(require_acl("retention", "write")),
    db: Session = Depends(get_db),
):
    dataset_key: str | None = None
    if payload.policy_id is not None:
        policy = db.get(RetentionPolicy, payload.policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy di retention non trovata")
        if not bool(policy.enabled):
            raise HTTPException(status_code=400, detail="Policy di retention disabilitata")
        dataset_key = str(policy.dataset_key)
    else:
        enabled_count = db.scalar(
            select(RetentionPolicy.id).where(RetentionPolicy.enabled.is_(True)).limit(1)
        )
        if enabled_count is None:
            raise HTTPException(status_code=400, detail="Nessuna policy di retention abilitata")

    worker_path = Path(__file__).resolve().parents[2] / "workers" / "retention_worker.py"
    if not worker_path.is_file():
        raise HTTPException(status_code=500, detail="Worker retention non disponibile")

    _log_retention_action(
        db,
        user=current_user,
        action="retention.run_requested",
        description=(
            f"Richiesta esecuzione retention per dataset '{dataset_key}'"
            if dataset_key
            else "Richiesta esecuzione retention per tutte le policy abilitate"
        ),
        metadata={"policy_id": payload.policy_id, "dataset_key": dataset_key},
        request=request,
    )
    db.commit()

    command = [sys.executable, str(worker_path)]
    if dataset_key:
        command.extend(["--dataset", dataset_key])
    try:
        subprocess.Popen(
            command,
            cwd=str(worker_path.parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Avvio worker retention fallito") from exc

    return {
        "started": True,
        "policy_id": payload.policy_id,
        "dataset_key": dataset_key,
        "dry_run": False,
    }
