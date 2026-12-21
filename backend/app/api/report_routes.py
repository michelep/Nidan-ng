# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Executive Reports API: on-demand generation, history, artifact download, schedules and ACL.

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.models.models import ActionLog, ExecutiveReport, NotificationChannel, ReportSchedule, ScanNetwork, Site, User
from app.reports.render import report_artifact_path
from app.reports.service import compute_next_report_run, create_report, process_report_job
from app.reports.snapshot import REPORT_RANGES

report_router = APIRouter(prefix="/api/v1", tags=["reports"])

_CONTENT_TYPES = {
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
    "json": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
}


class ReportCreateIn(BaseModel):
    scope_type: str = Field(default="global", pattern="^(global|site|network)$")
    scope_id: int | None = None
    time_range: str = Field(default="24h", pattern="^(15m|1h|24h|7d|30d)$")
    format: str = Field(default="html", pattern="^(html|pdf|json|csv)$")
    language: str | None = Field(default=None, pattern="^(en|it)$")


class ReportScheduleCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    scope_type: str = Field(default="global", pattern="^(global|site|network)$")
    scope_id: int | None = None
    time_range: str = Field(default="24h", pattern="^(15m|1h|24h|7d|30d)$")
    format: str = Field(default="pdf", pattern="^(html|pdf|json|csv)$")
    language: str | None = Field(default=None, pattern="^(en|it)$")
    cadence: str = Field(default="manual", pattern="^(manual|weekly|monthly|cron)$")
    cron_expr: str | None = Field(default=None, max_length=100)
    channel_id: int | None = None
    is_enabled: bool = True


class ReportScheduleUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    scope_type: str | None = Field(default=None, pattern="^(global|site|network)$")
    scope_id: int | None = None
    time_range: str | None = Field(default=None, pattern="^(15m|1h|24h|7d|30d)$")
    format: str | None = Field(default=None, pattern="^(html|pdf|json|csv)$")
    language: str | None = Field(default=None, pattern="^(en|it)$")
    cadence: str | None = Field(default=None, pattern="^(manual|weekly|monthly|cron)$")
    cron_expr: str | None = Field(default=None, max_length=100)
    channel_id: int | None = None
    is_enabled: bool | None = None


def _audit(
    db: Session,
    *,
    user: User,
    action: str,
    description: str,
    entity_type: str,
    entity_id: int | str | None,
    metadata: dict[str, Any] | None = None,
    request: Request | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id) if entity_id is not None else None,
            description=description[:500],
            metadata_json=metadata,
            ip_address=request.client.host if (request and request.client) else None,
        )
    )


def _validate_scope(db: Session, scope_type: str, scope_id: int | None) -> None:
    if scope_type == "global":
        return
    if scope_id is None or scope_id <= 0:
        raise HTTPException(status_code=400, detail="scope_id obbligatorio per il perimetro selezionato")
    if scope_type == "site":
        if db.get(Site, scope_id) is None:
            raise HTTPException(status_code=404, detail="Sito non trovato")
        return
    if scope_type == "network":
        if db.get(ScanNetwork, scope_id) is None:
            raise HTTPException(status_code=404, detail="Rete non trovata")
        return
    raise HTTPException(status_code=400, detail="Perimetro report non valido")


def _validate_channel(db: Session, channel_id: int | None) -> None:
    if channel_id is None:
        return
    if channel_id <= 0 or db.get(NotificationChannel, channel_id) is None:
        raise HTTPException(status_code=404, detail="Canale di notifica non trovato")


def _language(value: str | None, user: User) -> str:
    raw = str(value or getattr(user, "language", "en") or "en").lower()
    return "it" if raw.startswith("it") else "en"


def _serialize_report(report: ExecutiveReport) -> dict[str, Any]:
    summary = report.summary_json if isinstance(report.summary_json, dict) else None
    artifact = summary.get("artifact") if isinstance(summary, dict) and isinstance(summary.get("artifact"), dict) else {}
    effective_format = artifact.get("effective_format") or (report.format if report.status == "completed" else None)
    pdf_fallback = bool(artifact.get("pdf_fallback"))
    return {
        "id": report.id,
        "scope_type": report.scope_type,
        "scope_id": report.scope_id,
        "time_range": report.time_range,
        "format": report.format,
        "effective_format": effective_format,
        "language": report.language,
        "status": report.status,
        "summary": summary,
        "has_artifact": bool(report.status == "completed" and report.file_path),
        "download_filename": Path(report.file_path).name if report.file_path else None,
        "pdf_fallback": pdf_fallback,
        "error_message": report.error_message,
        "requested_by": report.requested_by,
        "schedule_id": report.schedule_id,
        "created_at": report.created_at,
        "started_at": report.started_at,
        "finished_at": report.finished_at,
    }


def _scope_label(db: Session, scope_type: str, scope_id: int | None) -> str:
    if scope_type == "site" and scope_id is not None:
        site = db.get(Site, scope_id)
        return site.name if site else f"Site #{scope_id}"
    if scope_type == "network" and scope_id is not None:
        network = db.get(ScanNetwork, scope_id)
        return network.name if network else f"Network #{scope_id}"
    return "Global"


def _serialize_schedule(db: Session, schedule: ReportSchedule) -> dict[str, Any]:
    channel = db.get(NotificationChannel, schedule.channel_id) if schedule.channel_id else None
    return {
        "id": schedule.id,
        "name": schedule.name,
        "scope_type": schedule.scope_type,
        "scope_id": schedule.scope_id,
        "scope_label": _scope_label(db, schedule.scope_type, schedule.scope_id),
        "time_range": schedule.time_range,
        "format": schedule.format,
        "language": schedule.language,
        "cadence": schedule.cadence,
        "cron_expr": schedule.cron_expr,
        "channel_id": schedule.channel_id,
        "channel_name": channel.name if channel else None,
        "is_enabled": bool(schedule.is_enabled),
        "last_run_at": schedule.last_run_at,
        "next_run_at": schedule.next_run_at,
        "created_by": schedule.created_by,
        "created_at": schedule.created_at,
        "updated_at": schedule.updated_at,
    }


@report_router.post("/reports", status_code=202)
def create_executive_report(
    payload: ReportCreateIn,
    background_tasks: BackgroundTasks,
    request: Request,
    current_user: User = Depends(require_acl("reports", "write")),
    db: Session = Depends(get_db),
):
    _validate_scope(db, payload.scope_type, payload.scope_id)
    report = create_report(
        db,
        scope_type=payload.scope_type,
        scope_id=payload.scope_id if payload.scope_type != "global" else None,
        time_range=payload.time_range,
        format=payload.format,
        language=_language(payload.language, current_user),
        requested_by=current_user.id,
    )
    _audit(
        db,
        user=current_user,
        action="report.create",
        description=f"Richiesta generazione report esecutivo #{report.id} ({payload.scope_type}, {payload.time_range}, {payload.format})",
        entity_type="executive_report",
        entity_id=report.id,
        metadata={
            "scope_type": payload.scope_type,
            "scope_id": payload.scope_id,
            "time_range": payload.time_range,
            "format": payload.format,
        },
        request=request,
    )
    db.commit()
    db.refresh(report)
    background_tasks.add_task(process_report_job, report.id)
    return _serialize_report(report)


@report_router.get("/reports", dependencies=[Depends(require_acl("reports", "read"))])
def list_executive_reports(
    status: str | None = Query(default=None, pattern="^(queued|running|completed|failed)$"),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    stmt = select(ExecutiveReport)
    if status:
        stmt = stmt.where(ExecutiveReport.status == status)
    rows = db.scalars(
        stmt.order_by(ExecutiveReport.created_at.desc(), ExecutiveReport.id.desc()).limit(limit)
    ).all()
    return [_serialize_report(report) for report in rows]


@report_router.get("/reports/{report_id}", dependencies=[Depends(require_acl("reports", "read"))])
def get_executive_report(report_id: int, db: Session = Depends(get_db)):
    report = db.get(ExecutiveReport, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report non trovato")
    return _serialize_report(report)


@report_router.get("/reports/{report_id}/download")
def download_executive_report(
    report_id: int,
    current_user: User = Depends(require_acl("reports", "read")),
    db: Session = Depends(get_db),
):
    report = db.get(ExecutiveReport, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report non trovato")
    if report.status != "completed" or not report.file_path:
        raise HTTPException(status_code=409, detail="Report non ancora disponibile")
    try:
        path = report_artifact_path(report.file_path)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Artefatto report non trovato") from exc
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Artefatto report non trovato")
    summary = report.summary_json if isinstance(report.summary_json, dict) else {}
    artifact = summary.get("artifact") if isinstance(summary.get("artifact"), dict) else {}
    effective_format = str(artifact.get("effective_format") or path.suffix.lstrip(".") or report.format).lower()
    headers = {
        "X-Nidan-Report-Format": effective_format,
        "X-Nidan-Report-Requested-Format": report.format,
        "X-Nidan-Report-PDF-Fallback": "1" if artifact.get("pdf_fallback") else "0",
        "Cache-Control": "no-store",
    }
    return FileResponse(
        path,
        media_type=_CONTENT_TYPES.get(effective_format, "application/octet-stream"),
        filename=f"nidan-report-{report.id}.{effective_format}",
        headers=headers,
    )


@report_router.delete("/reports/{report_id}")
def delete_executive_report(
    report_id: int,
    request: Request,
    current_user: User = Depends(require_acl("reports", "write")),
    db: Session = Depends(get_db),
):
    report = db.get(ExecutiveReport, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report non trovato")
    if report.file_path:
        try:
            path = report_artifact_path(report.file_path)
            if path.is_file():
                path.unlink()
        except Exception:
            pass
    db.delete(report)
    _audit(
        db,
        user=current_user,
        action="report.delete",
        description=f"Rimosso report esecutivo #{report_id}",
        entity_type="executive_report",
        entity_id=report_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": report_id}


@report_router.get("/report-schedules", dependencies=[Depends(require_acl("reports", "read"))])
def list_report_schedules(db: Session = Depends(get_db)):
    rows = db.scalars(
        select(ReportSchedule).order_by(ReportSchedule.name.asc(), ReportSchedule.id.asc())
    ).all()
    return [_serialize_schedule(db, schedule) for schedule in rows]


@report_router.post("/report-schedules", status_code=201)
def create_report_schedule(
    payload: ReportScheduleCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("reports", "write")),
    db: Session = Depends(get_db),
):
    _validate_scope(db, payload.scope_type, payload.scope_id)
    _validate_channel(db, payload.channel_id)
    if payload.cadence == "cron" and not (payload.cron_expr or "").strip():
        raise HTTPException(status_code=400, detail="cron_expr obbligatoria per cadenza cron")
    now = datetime.now(timezone.utc)
    try:
        next_run = (
            compute_next_report_run(payload.cadence, payload.cron_expr, now)
            if payload.is_enabled
            else None
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    schedule = ReportSchedule(
        name=payload.name.strip(),
        scope_type=payload.scope_type,
        scope_id=payload.scope_id if payload.scope_type != "global" else None,
        time_range=payload.time_range,
        format=payload.format,
        language=_language(payload.language, current_user),
        cadence=payload.cadence,
        cron_expr=payload.cron_expr.strip() if payload.cron_expr else None,
        channel_id=payload.channel_id,
        is_enabled=payload.is_enabled,
        next_run_at=next_run,
        created_by=current_user.id,
    )
    db.add(schedule)
    db.flush()
    _audit(
        db,
        user=current_user,
        action="report.schedule_create",
        description=f"Creata pianificazione report '{schedule.name}' (cadenza={schedule.cadence})",
        entity_type="report_schedule",
        entity_id=schedule.id,
        metadata={"scope_type": schedule.scope_type, "scope_id": schedule.scope_id, "cadence": schedule.cadence},
        request=request,
    )
    db.commit()
    db.refresh(schedule)
    return _serialize_schedule(db, schedule)


@report_router.patch("/report-schedules/{schedule_id}")
def update_report_schedule(
    schedule_id: int,
    payload: ReportScheduleUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("reports", "write")),
    db: Session = Depends(get_db),
):
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Pianificazione report non trovata")
    fields = payload.model_fields_set
    if payload.name is not None:
        schedule.name = payload.name.strip()
    if payload.scope_type is not None:
        schedule.scope_type = payload.scope_type
        if payload.scope_type == "global":
            schedule.scope_id = None
    if "scope_id" in fields:
        schedule.scope_id = payload.scope_id if schedule.scope_type != "global" else None
    _validate_scope(db, schedule.scope_type, schedule.scope_id)
    if payload.time_range is not None:
        schedule.time_range = payload.time_range
    if payload.format is not None:
        schedule.format = payload.format
    if payload.language is not None:
        schedule.language = _language(payload.language, current_user)
    if payload.cadence is not None:
        schedule.cadence = payload.cadence
    if "cron_expr" in fields:
        schedule.cron_expr = payload.cron_expr.strip() if payload.cron_expr else None
    if "channel_id" in fields:
        _validate_channel(db, payload.channel_id)
        schedule.channel_id = payload.channel_id
    was_enabled = bool(schedule.is_enabled)
    if payload.is_enabled is not None:
        schedule.is_enabled = payload.is_enabled
    if schedule.cadence == "cron" and not (schedule.cron_expr or "").strip():
        raise HTTPException(status_code=400, detail="cron_expr obbligatoria per cadenza cron")
    if not schedule.is_enabled:
        schedule.next_run_at = None
    elif (not was_enabled) or schedule.next_run_at is None or payload.cadence is not None or "cron_expr" in fields:
        try:
            schedule.next_run_at = compute_next_report_run(
                schedule.cadence, schedule.cron_expr, datetime.now(timezone.utc)
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit(
        db,
        user=current_user,
        action="report.schedule_update",
        description=f"Aggiornata pianificazione report '{schedule.name}' (#{schedule.id})",
        entity_type="report_schedule",
        entity_id=schedule.id,
        request=request,
    )
    db.commit()
    db.refresh(schedule)
    return _serialize_schedule(db, schedule)


@report_router.delete("/report-schedules/{schedule_id}")
def delete_report_schedule(
    schedule_id: int,
    request: Request,
    current_user: User = Depends(require_acl("reports", "write")),
    db: Session = Depends(get_db),
):
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Pianificazione report non trovata")
    name = schedule.name
    db.delete(schedule)
    _audit(
        db,
        user=current_user,
        action="report.schedule_delete",
        description=f"Rimossa pianificazione report '{name}' (#{schedule_id})",
        entity_type="report_schedule",
        entity_id=schedule_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": schedule_id}


@report_router.post("/report-schedules/{schedule_id}/run", status_code=202)
def run_report_schedule_now(
    schedule_id: int,
    background_tasks: BackgroundTasks,
    request: Request,
    current_user: User = Depends(require_acl("reports", "write")),
    db: Session = Depends(get_db),
):
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Pianificazione report non trovata")
    _validate_scope(db, schedule.scope_type, schedule.scope_id)
    report = create_report(
        db,
        scope_type=schedule.scope_type,
        scope_id=schedule.scope_id,
        time_range=schedule.time_range,
        format=schedule.format,
        language=schedule.language,
        requested_by=current_user.id,
        schedule_id=schedule.id,
    )
    schedule.last_run_at = datetime.now(timezone.utc)
    _audit(
        db,
        user=current_user,
        action="report.schedule_run_now",
        description=f"Avvio immediato pianificazione report '{schedule.name}' (report #{report.id})",
        entity_type="report_schedule",
        entity_id=schedule.id,
        metadata={"report_id": report.id},
        request=request,
    )
    db.commit()
    db.refresh(report)
    background_tasks.add_task(process_report_job, report.id)
    return _serialize_report(report)
