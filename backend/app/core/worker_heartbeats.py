# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker heartbeat persistence and staleness evaluation for background loops.

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.models import WorkerHeartbeat

logger = logging.getLogger("nidan.heartbeat")

EXPECTED_WORKERS = ("monitor", "scan_scheduler", "intel_sync", "report_scheduler")


def utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _to_naive(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _stale_after_seconds(worker_name: str) -> int:
    name = str(worker_name or "").strip()
    if name in ("monitor", "monitor_worker", "monitor_cli"):
        poll = max(1, int(getattr(settings, "MONITOR_POLL_SECONDS", 10) or 10))
        return max(60, poll * 4)
    if name == "scan_scheduler":
        return 120
    if name == "report_scheduler":
        return 300
    if name == "intel_sync":
        interval = int(getattr(settings, "INTEL_SYNC_INTERVAL_SECONDS", 21600) or 21600)
        return max(900, min(interval * 2 + 300, 86400))
    return 300


def record_worker_heartbeat(
    worker_name: str,
    *,
    ok: bool = True,
    processed_count: int = 0,
    duration_ms: int | None = None,
    error: str | None = None,
    now: datetime | None = None,
) -> None:
    """Upsert a worker heartbeat; failures are logged and never crash the worker."""
    name = str(worker_name or "").strip()[:120]
    if not name:
        return
    now_naive = _to_naive(now) or utc_now_naive()
    error_text = str(error or "").strip()
    if error_text:
        error_text = error_text[:2000]
    db: Session = SessionLocal()
    try:
        row = db.scalar(select(WorkerHeartbeat).where(WorkerHeartbeat.worker_name == name))
        if row is None:
            row = WorkerHeartbeat(
                worker_name=name,
                pid=os.getpid(),
                started_at=now_naive,
                last_run_at=now_naive,
                last_ok_at=now_naive if ok else None,
                last_error=(error_text or None) if not ok else None,
                processed_count=max(0, int(processed_count or 0)),
                duration_ms=max(0, int(duration_ms)) if duration_ms is not None else None,
                created_at=now_naive,
                updated_at=now_naive,
            )
            db.add(row)
        else:
            row.pid = os.getpid()
            row.last_run_at = now_naive
            if ok:
                row.last_ok_at = now_naive
                row.last_error = None
            else:
                row.last_error = error_text or "worker error"
            row.processed_count = max(0, int(processed_count or 0))
            row.duration_ms = max(0, int(duration_ms)) if duration_ms is not None else None
            row.updated_at = now_naive
        db.commit()
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.exception("Impossibile registrare heartbeat worker '%s': %s", name, exc)
    finally:
        db.close()


def serialize_worker_heartbeat(row: WorkerHeartbeat | None, *, worker_name: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    now_naive = _to_naive(now) or utc_now_naive()
    name = str((row.worker_name if row is not None else worker_name) or "")
    stale_after = _stale_after_seconds(name)
    if row is None:
        return {
            "worker_name": name,
            "pid": None,
            "started_at": None,
            "last_run_at": None,
            "last_ok_at": None,
            "last_error": "Nessun heartbeat registrato",
            "processed_count": 0,
            "duration_ms": None,
            "updated_at": None,
            "age_seconds": None,
            "last_ok_age_seconds": None,
            "stale_after_seconds": stale_after,
            "stale": True,
            "state": "missing",
        }
    last_run = _to_naive(row.last_run_at)
    last_ok = _to_naive(row.last_ok_at)
    run_age = int((now_naive - last_run).total_seconds()) if last_run is not None else None
    ok_age = int((now_naive - last_ok).total_seconds()) if last_ok is not None else None
    stale = ok_age is None or ok_age > stale_after
    if stale:
        state = "stale"
    elif str(row.last_error or "").strip():
        state = "error"
    else:
        state = "ok"
    return {
        "worker_name": name,
        "pid": row.pid,
        "started_at": row.started_at,
        "last_run_at": row.last_run_at,
        "last_ok_at": row.last_ok_at,
        "last_error": row.last_error,
        "processed_count": int(row.processed_count or 0),
        "duration_ms": int(row.duration_ms) if row.duration_ms is not None else None,
        "updated_at": row.updated_at,
        "age_seconds": max(0, run_age) if run_age is not None else None,
        "last_ok_age_seconds": max(0, ok_age) if ok_age is not None else None,
        "stale_after_seconds": stale_after,
        "stale": bool(stale),
        "state": state,
    }


def list_worker_heartbeats(db: Session, *, now: datetime | None = None) -> list[dict[str, Any]]:
    rows = list(
        db.scalars(select(WorkerHeartbeat).order_by(WorkerHeartbeat.worker_name.asc())).all()
    )
    by_name = {row.worker_name: row for row in rows}
    names = list(EXPECTED_WORKERS)
    for row in rows:
        if row.worker_name not in names:
            names.append(row.worker_name)
    now_naive = _to_naive(now) or utc_now_naive()
    return [serialize_worker_heartbeat(by_name.get(name), worker_name=name, now=now_naive) for name in names]
