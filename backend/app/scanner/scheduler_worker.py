# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Scan scheduler worker that finds due schedules and queues scan jobs for active registered
# agents.

import argparse
import logging
import signal
import sys
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from app.core.database import SessionLocal
from app.models.models import ScanAgent, ScanJob, scan_agent_networks_table

try:
    from croniter import croniter  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    croniter = None

logger = logging.getLogger("nidan.scheduler")

_STOP_REQUESTED = False


def _handle_signal(signum: int, _frame: Any) -> None:
    global _STOP_REQUESTED
    logger.info("Ricevuto segnale %s: arresto pulito dello scheduler in corso...", signum)
    _STOP_REQUESTED = True


def is_valid_cron(expression: str) -> bool:
    expr = str(expression or "").strip()
    if not expr:
        return False
    if croniter is None:
        return False
    try:
        return bool(croniter.is_valid(expr))
    except Exception:
        return False


def compute_next_run(schedule: dict[str, Any], reference_time: datetime) -> datetime | None:
    """Calcola il prossimo timestamp UTC in base a schedule_type."""
    ref_utc = reference_time.astimezone(timezone.utc) if reference_time.tzinfo else reference_time.replace(tzinfo=timezone.utc)
    stype = schedule["schedule_type"]

    if stype == "interval":
        minutes = int(schedule.get("interval_minutes") or 60)
        if minutes < 1:
            minutes = 1
        return ref_utc + timedelta(minutes=minutes)

    if stype == "cron":
        expr = (schedule.get("cron_expr") or "").strip()
        if not expr:
            logger.warning("Schedule id=%s ha schedule_type='cron' senza cron_expr; disabilito.", schedule["id"])
            return None
        if croniter is None:
            logger.error("Pacchetto 'croniter' non installato: impossibile calcolare next_run per cron '%s'.", expr)
            return ref_utc + timedelta(hours=1)
        try:
            itr = croniter(expr, ref_utc)
            next_dt = itr.get_next(datetime)
            return next_dt.astimezone(timezone.utc) if next_dt.tzinfo else next_dt.replace(tzinfo=timezone.utc)
        except Exception as exc:
            logger.error("Espressione cron non valida '%s' per schedule id=%s: %s", expr, schedule["id"], exc)
            return ref_utc + timedelta(hours=1)

    # 'manual' o altro: non riprogramma automaticamente
    return None


def _ensure_initial_next_runs(db: Session, now: datetime) -> None:
    """Inizializza next_run_at per schedule abilitate che non lo hanno ancora valorizzato."""
    rows = db.execute(
        text(
            """
            SELECT id, schedule_type, interval_minutes, cron_expr
            FROM scan_schedules
            WHERE is_enabled = 1
              AND next_run_at IS NULL
              AND schedule_type IN ('interval', 'cron')
            """
        )
    ).mappings().all()

    for r in rows:
        sched_dict = dict(r)
        nxt = compute_next_run(sched_dict, now)
        if nxt is not None:
            db.execute(
                text("UPDATE scan_schedules SET next_run_at = :nxt WHERE id = :id"),
                {"id": sched_dict["id"], "nxt": nxt},
            )
    if rows:
        db.commit()


def _fetch_due_schedules(db: Session, now: datetime) -> list[dict[str, Any]]:
    """Recupera le pianificazioni attive pronte per l'esecuzione."""
    rows = db.execute(
        text(
            """
            SELECT
                s.id,
                s.network_id,
                s.name,
                s.scan_type,
                s.scan_mode,
                s.tcp_ports_spec,
                s.udp_ports_spec,
                s.timeout_seconds,
                s.concurrency,
                s.schedule_type,
                s.interval_minutes,
                s.cron_expr,
                s.last_run_at,
                s.next_run_at,
                n.name AS network_name,
                n.cidr
            FROM scan_schedules s
            JOIN scan_networks n ON n.id = s.network_id
            WHERE s.is_enabled = 1
              AND n.is_active = 1
              AND s.next_run_at IS NOT NULL
              AND s.next_run_at <= :now
            ORDER BY s.next_run_at ASC, s.id ASC
            """
        ),
        {"now": now},
    ).mappings().all()
    return [dict(r) for r in rows]


def _has_active_job_for_schedule(db: Session, schedule_id: int) -> bool:
    """Evita sovrapposizioni se un job della stessa pianificazione è già in coda o in esecuzione."""
    row = db.execute(
        text(
            """
            SELECT id FROM scan_jobs
            WHERE schedule_id = :sched_id
              AND status IN ('queued', 'running')
            LIMIT 1
            """
        ),
        {"sched_id": schedule_id},
    ).first()
    return row is not None


def run_schedule_once(db: Session, schedule: dict[str, Any], now: datetime) -> int | None:
    """Crea un singolo ScanJob in coda per l'agente attivo della rete, aggiornando i timestamp."""
    sched_id = int(schedule["id"])
    if _has_active_job_for_schedule(db, sched_id):
        logger.info("Schedule id=%s (%s) ha già un job attivo: rinvio al ciclo successivo.", sched_id, schedule["name"])
        return None

    next_run = compute_next_run(schedule, now)
    assigned_agent = db.scalar(
        select(ScanAgent)
        .join(scan_agent_networks_table, scan_agent_networks_table.c.agent_id == ScanAgent.id)
        .where(
            scan_agent_networks_table.c.network_id == schedule["network_id"],
            ScanAgent.is_active.is_(True),
        )
        .order_by(ScanAgent.id.asc())
    )
    if assigned_agent is None:
        db.execute(
            text("UPDATE scan_schedules SET next_run_at = :next_run_at WHERE id = :sched_id"),
            {"sched_id": sched_id, "next_run_at": next_run},
        )
        db.commit()
        logger.warning(
            "Schedule id=%s ('%s'): nessun agente attivo registrato per la rete %s [%s]; esecuzione saltata.",
            sched_id,
            schedule["name"],
            schedule["network_name"],
            schedule["cidr"],
        )
        return None

    job = ScanJob(
        network_id=schedule["network_id"],
        schedule_id=sched_id,
        agent_id=assigned_agent.id,
        agent_name=assigned_agent.name,
        requested_by=None,
        targets=schedule["cidr"],
        scan_type=schedule["scan_type"],
        scan_mode=schedule["scan_mode"],
        status="queued",
    )
    db.add(job)

    db.execute(
        text(
            """
            UPDATE scan_schedules
            SET last_run_at = :last_run_at,
                next_run_at = :next_run_at
            WHERE id = :sched_id
            """
        ),
        {
            "sched_id": sched_id,
            "last_run_at": now,
            "next_run_at": next_run,
        },
    )
    db.commit()
    db.refresh(job)

    logger.info(
        "Accodato scan_job id=%s per schedule '%s' -> agente '%s' (rete=%s [%s], tipo=%s, modalità=%s, prossima esecuzione=%s).",
        job.id,
        schedule["name"],
        assigned_agent.name,
        schedule["network_name"],
        schedule["cidr"],
        schedule["scan_type"],
        schedule["scan_mode"],
        next_run,
    )
    return job.id


def tick(poll_seconds: int = 15) -> None:
    """Esegue un singolo ciclo di controllo e avvio delle scansioni pianificate."""
    db: Session = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        _ensure_initial_next_runs(db, now)
        due = _fetch_due_schedules(db, now)
        for sched in due:
            if _STOP_REQUESTED:
                break
            try:
                run_schedule_once(db, sched, now)
            except Exception as exc:
                db.rollback()
                logger.exception("Errore durante l'esecuzione della schedule id=%s: %s", sched["id"], exc)
    finally:
        db.close()
    _ = poll_seconds


def run_scheduler_loop(poll_seconds: int = 15, once: bool = False) -> None:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    logger.info("Scheduler Nidan avviato (poll_seconds=%s, once=%s).", poll_seconds, once)
    if once:
        tick(poll_seconds=poll_seconds)
        return

    while not _STOP_REQUESTED:
        tick(poll_seconds=poll_seconds)
        for _ in range(max(1, poll_seconds)):
            if _STOP_REQUESTED:
                break
            time.sleep(1)

    logger.info("Scheduler Nidan arrestato.")


def main() -> int:
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
        )
    parser = argparse.ArgumentParser(description="Worker di pianificazione scansioni per Nidan")
    parser.add_argument("--poll-seconds", type=int, default=15, help="Intervallo di polling in secondi (default: 15)")
    parser.add_argument("--once", action="store_true", help="Esegue un solo controllo e termina")
    args = parser.parse_args()
    run_scheduler_loop(poll_seconds=args.poll_seconds, once=args.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
