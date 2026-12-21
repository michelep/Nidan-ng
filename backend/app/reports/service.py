# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Asynchronous Executive Report lifecycle, report schedule computation and channel delivery.

from __future__ import annotations

import calendar
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.models import (
    ActionLog,
    ExecutiveReport,
    NotificationChannel,
    ReportSchedule,
)
from app.notifications.sender import send_notification
from app.reports.render import generate_report_artifact
from app.reports.snapshot import REPORT_RANGES, build_executive_snapshot

logger = logging.getLogger("nidan.reports")


def _add_month(value: datetime) -> datetime:
    month = value.month + 1
    year = value.year
    if month > 12:
        month = 1
        year += 1
    last_day = calendar.monthrange(year, month)[1]
    return value.replace(year=year, month=month, day=min(value.day, last_day))


def compute_next_report_run(
    cadence: str,
    cron_expr: str | None = None,
    reference: datetime | None = None,
) -> datetime | None:
    ref = reference or datetime.now(timezone.utc)
    if ref.tzinfo is not None:
        ref = ref.astimezone(timezone.utc).replace(tzinfo=None)
    clean_cadence = str(cadence or "manual").strip().lower()
    if clean_cadence == "manual":
        return None
    if clean_cadence == "weekly":
        return ref + timedelta(days=7)
    if clean_cadence == "monthly":
        return _add_month(ref)
    if clean_cadence == "cron":
        expression = str(cron_expr or "").strip()
        if not expression:
            raise ValueError("cron_expr obbligatoria per cadenza cron")
        try:
            from croniter import croniter  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ValueError("Libreria croniter non disponibile per la cadenza cron") from exc
        if not croniter.is_valid(expression):
            raise ValueError("Espressione cron non valida")
        try:
            next_dt = croniter(expression, ref).get_next(datetime)
        except Exception as exc:
            raise ValueError(f"Espressione cron non valida: {exc}") from exc
        if next_dt.tzinfo is not None:
            next_dt = next_dt.astimezone(timezone.utc).replace(tzinfo=None)
        return next_dt
    raise ValueError("Cadenza report non valida")


def create_report(
    db: Session,
    *,
    scope_type: str = "global",
    scope_id: int | None = None,
    time_range: str = "24h",
    format: str = "html",
    language: str = "en",
    requested_by: int | None = None,
    schedule_id: int | None = None,
) -> ExecutiveReport:
    clean_range = time_range if time_range in REPORT_RANGES else "24h"
    report = ExecutiveReport(
        scope_type=scope_type if scope_type in ("global", "site", "network") else "global",
        scope_id=scope_id if scope_type in ("site", "network") else None,
        time_range=clean_range,
        format=format if format in ("html", "pdf", "json", "csv") else "html",
        language="it" if str(language).lower().startswith("it") else "en",
        status="queued",
        requested_by=requested_by,
        schedule_id=schedule_id,
    )
    db.add(report)
    db.flush()
    return report


def _notify_report_schedule(db: Session, report: ExecutiveReport) -> None:
    if not report.schedule_id:
        return
    schedule = db.get(ReportSchedule, report.schedule_id)
    if schedule is None or not schedule.channel_id:
        return
    channel = db.get(NotificationChannel, schedule.channel_id)
    if channel is None or not channel.is_active:
        db.add(
            ActionLog(
                user_id=None,
                username=None,
                action="report.notification_skipped",
                entity_type="executive_report",
                entity_id=str(report.id),
                description=(
                    f"Notifica report #{report.id} saltata: canale "
                    f"{schedule.channel_id} non trovato o non attivo"
                ),
                metadata_json={
                    "report_id": report.id,
                    "schedule_id": schedule.id,
                    "channel_id": schedule.channel_id,
                },
            )
        )
        db.commit()
        return

    snapshot = report.summary_json or {}
    kpi = snapshot.get("kpi") if isinstance(snapshot, dict) else {}
    artifact = snapshot.get("artifact") if isinstance(snapshot, dict) else {}
    effective_format = (artifact or {}).get("effective_format") or report.format
    download_path = f"/api/v1/reports/{report.id}/download"
    subject = f"[Nidan-ng] Executive Report #{report.id}"
    body = (
        f"Report Esecutivo #{report.id} generato.\n"
        f"Perimetro: {report.scope_type}"
        f"{' #' + str(report.scope_id) if report.scope_id is not None else ''}\n"
        f"Finestra: {report.time_range}\n"
        f"Formato: {effective_format}\n"
        f"Download: {download_path}\n"
        f"Risk score: {kpi.get('risk_score', 'N/A') if isinstance(kpi, dict) else 'N/A'}"
    )
    payload = {
        "report_id": report.id,
        "schedule_id": schedule.id,
        "scope_type": report.scope_type,
        "scope_id": report.scope_id,
        "time_range": report.time_range,
        "format": report.format,
        "effective_format": effective_format,
        "download_path": download_path,
        "kpi": kpi,
    }
    result = send_notification(db, channel, subject, body, payload=payload)
    db.commit()
    logger.info(
        "Notifica report #%s inviata tramite canale '%s': %s",
        report.id,
        channel.name,
        result.get("ok"),
    )


def process_report_job(report_id: int, db: Session | None = None) -> None:
    owns_session = db is None
    session = db or SessionLocal()
    try:
        report = session.get(ExecutiveReport, report_id)
        if report is None:
            return
        if report.status in ("completed", "failed"):
            return
        report.status = "running"
        report.started_at = datetime.now(timezone.utc)
        report.error_message = None
        session.commit()

        try:
            snapshot = build_executive_snapshot(
                session,
                scope_type=report.scope_type,
                scope_id=report.scope_id,
                time_range=report.time_range,
                language=report.language or "en",
            )
            artifact = generate_report_artifact(
                report_id=report.id,
                requested_format=report.format,
                snapshot=snapshot,
            )
            snapshot["artifact"] = artifact
            if artifact.get("warning"):
                warnings = list(snapshot.get("warnings") or [])
                warnings.append(str(artifact["warning"]))
                snapshot["warnings"] = warnings
            report.summary_json = snapshot
            report.file_path = str(artifact.get("file_name") or "")
            report.status = "completed"
            report.finished_at = datetime.now(timezone.utc)
            session.commit()
            _notify_report_schedule(session, report)
        except Exception as exc:
            session.rollback()
            logger.exception("Errore generazione report #%s: %s", report_id, exc)
            failed = session.get(ExecutiveReport, report_id)
            if failed is not None:
                failed.status = "failed"
                failed.error_message = str(exc)[:1000]
                failed.finished_at = datetime.now(timezone.utc)
                session.commit()
    finally:
        if owns_session:
            session.close()


def process_due_report_schedules(db: Session) -> list[int]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = db.scalars(
        select(ReportSchedule)
        .where(
            ReportSchedule.is_enabled.is_(True),
            ReportSchedule.next_run_at.is_not(None),
            ReportSchedule.next_run_at <= now,
        )
        .order_by(ReportSchedule.next_run_at.asc(), ReportSchedule.id.asc())
        .limit(25)
    ).all()
    created_ids: list[int] = []
    for schedule in rows:
        try:
            report = create_report(
                db,
                scope_type=schedule.scope_type,
                scope_id=schedule.scope_id,
                time_range=schedule.time_range,
                format=schedule.format,
                language=schedule.language,
                requested_by=schedule.created_by,
                schedule_id=schedule.id,
            )
            schedule.last_run_at = now
            try:
                schedule.next_run_at = compute_next_report_run(
                    schedule.cadence, schedule.cron_expr, now
                )
            except ValueError as exc:
                logger.warning("Schedule report #%s: %s", schedule.id, exc)
                schedule.next_run_at = None
            db.flush()
            db.add(
                ActionLog(
                    user_id=None,
                    username=None,
                    action="report.schedule_run",
                    entity_type="report_schedule",
                    entity_id=str(schedule.id),
                    description=f"Accodato report #{report.id} da pianificazione '{schedule.name}'",
                    metadata_json={
                        "schedule_id": schedule.id,
                        "report_id": report.id,
                        "cadence": schedule.cadence,
                    },
                )
            )
            db.commit()
            created_ids.append(report.id)
        except Exception as exc:
            db.rollback()
            logger.exception("Errore creazione report da schedule #%s: %s", schedule.id, exc)
    return created_ids


def process_queued_reports(db: Session, limit: int = 5) -> int:
    report_ids = db.scalars(
        select(ExecutiveReport.id)
        .where(ExecutiveReport.status == "queued")
        .order_by(ExecutiveReport.created_at.asc(), ExecutiveReport.id.asc())
        .limit(max(1, int(limit)))
    ).all()
    processed = 0
    for report_id in report_ids:
        process_report_job(int(report_id), db=db)
        processed += 1
    return processed
