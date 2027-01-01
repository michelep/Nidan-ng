# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Supervised background loops for monitoring, scan/report scheduling, intel sync, with
# persistent worker heartbeats and automatic restart on task failure.

import asyncio
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from sqlalchemy import select

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.worker_heartbeats import record_worker_heartbeat
from app.intel.feed_sync import sync_cve_cwe_once
from app.monitoring.worker import monitor_config, run_monitor_tick
from app.reports.service import process_due_report_schedules, process_queued_reports
from app.scanner.job_timeout import expire_stale_scan_jobs
from app.scanner.scheduler_worker import (
    _ensure_initial_next_runs,
    _fetch_due_schedules,
    run_schedule_once,
)

logger = logging.getLogger("nidan.engine")

MAX_INTEL_INTERVAL_SECONDS = 6 * 3600  # Almeno una volta ogni 6 ore (21600s)


def _worker_id(prefix: str = "backend") -> str:
    return f"{prefix}:{os.getpid()}"


def _run_due_monitors_blocking() -> dict[str, Any]:
    result = run_monitor_tick(worker_id=_worker_id("backend"))
    # run_monitor_tick already catches per-monitor errors; fatal DB/selection errors raise
    # and are handled by the loop/heartbeat with an explicit last_error.
    return result


def _run_intel_sync_blocking() -> dict[str, Any]:
    db = SessionLocal()
    started = time.monotonic()
    try:
        stats = sync_cve_cwe_once(db)
        return {
            "ok": True,
            "processed": int(stats.get("hosts_recalculated") or 0),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "stats": stats,
        }
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.exception("Errore nel loop interno di sincronizzazione CVE/CWE: %s", exc)
        return {
            "ok": False,
            "processed": 0,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": str(exc)[:500],
        }
    finally:
        db.close()


def _run_scan_schedules_tick_blocking() -> dict[str, Any]:
    db = SessionLocal()
    started = time.monotonic()
    due_count = 0
    processed = 0
    errors = 0
    try:
        now = datetime.now(timezone.utc)
        expire_stale_scan_jobs(db)
        _ensure_initial_next_runs(db, now)
        due = _fetch_due_schedules(db, now)
        due_count = len(due)
        for sched in due:
            try:
                run_schedule_once(db, sched, now)
                processed += 1
            except Exception as exc:
                db.rollback()
                errors += 1
                logger.exception("Errore nell'esecuzione interna della schedule id=%s: %s", sched["id"], exc)
        return {
            "ok": errors == 0,
            "processed": processed,
            "due": due_count,
            "errors": errors,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": f"{errors} schedule errors" if errors else None,
        }
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.exception("Errore nel loop scan_schedules: %s", exc)
        return {
            "ok": False,
            "processed": processed,
            "due": due_count,
            "errors": errors,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": str(exc)[:500],
        }
    finally:
        db.close()


def _run_report_schedules_tick_blocking() -> dict[str, Any]:
    db = SessionLocal()
    started = time.monotonic()
    try:
        due_count = len(process_due_report_schedules(db) or [])
        queued = int(process_queued_reports(db, limit=3) or 0)
        return {
            "ok": True,
            "processed": due_count + queued,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.exception("Errore nel loop Report Esecutivi: %s", exc)
        return {
            "ok": False,
            "processed": 0,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": str(exc)[:500],
        }
    finally:
        db.close()


async def _record_heartbeat(
    worker_name: str,
    *,
    ok: bool,
    processed_count: int,
    duration_ms: int,
    error: str | None,
) -> None:
    try:
        await asyncio.to_thread(
            record_worker_heartbeat,
            worker_name,
            ok=ok,
            processed_count=processed_count,
            duration_ms=duration_ms,
            error=error,
        )
    except Exception as exc:
        logger.warning("Impossibile scrivere heartbeat '%s': %s", worker_name, exc)


async def _run_heartbeat_tick(
    worker_name: str,
    tick_callable: Callable[[], dict[str, Any]],
) -> None:
    started = time.monotonic()
    ok = True
    processed = 0
    error: str | None = None
    try:
        result = await asyncio.to_thread(tick_callable)
        if isinstance(result, dict):
            processed = int(result.get("processed") or 0)
            ok = bool(result.get("ok", True))
            error = result.get("error")
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        ok = False
        error = str(exc)[:500]
        logger.exception("Errore tick worker '%s': %s", worker_name, exc)
    duration_ms = int((time.monotonic() - started) * 1000)
    await _record_heartbeat(
        worker_name,
        ok=ok,
        processed_count=processed,
        duration_ms=duration_ms,
        error=error,
    )


async def monitor_loop(stop_event: asyncio.Event, poll_seconds: int | None = None) -> None:
    cfg = monitor_config()
    poll = max(1, int(poll_seconds if poll_seconds is not None else cfg["poll_seconds"]))
    logger.info("Motore backend: avvio loop monitoring attivo ogni %s secondi.", poll)
    while not stop_event.is_set():
        started = time.monotonic()
        ok = True
        processed = 0
        error: str | None = None
        try:
            result = await asyncio.to_thread(_run_due_monitors_blocking)
            processed = int(result.get("processed") or 0)
            errors = int(result.get("errors") or 0)
            fatal = result.get("fatal_error")
            if fatal:
                ok = False
                error = str(fatal)[:500]
            elif errors:
                ok = False
                error = f"{errors} monitor errors"
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            ok = False
            error = str(exc)[:500]
            logger.exception("Errore nel loop di monitoring attivo: %s", exc)
        duration_ms = int((time.monotonic() - started) * 1000)
        await _record_heartbeat(
            "monitor",
            ok=ok,
            processed_count=processed,
            duration_ms=duration_ms,
            error=error,
        )
        if stop_event.is_set():
            break
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=poll)
        except (asyncio.TimeoutError, TimeoutError):
            continue


async def intel_sync_loop(stop_event: asyncio.Event) -> None:
    raw_interval = int(getattr(settings, "INTEL_SYNC_INTERVAL_SECONDS", MAX_INTEL_INTERVAL_SECONDS) or MAX_INTEL_INTERVAL_SECONDS)
    interval = MAX_INTEL_INTERVAL_SECONDS if raw_interval <= 0 else min(raw_interval, MAX_INTEL_INTERVAL_SECONDS)
    logger.info("Motore backend: avvio loop periodico CVE/CWE ogni %s secondi.", interval)

    while not stop_event.is_set():
        await _run_heartbeat_tick("intel_sync", _run_intel_sync_blocking)
        if stop_event.is_set():
            break
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(1, interval))
        except (asyncio.TimeoutError, TimeoutError):
            continue


async def scan_schedules_loop(stop_event: asyncio.Event, poll_seconds: int = 15) -> None:
    logger.info("Motore backend: avvio loop periodico scan_schedules ogni %s secondi.", poll_seconds)

    while not stop_event.is_set():
        await _run_heartbeat_tick("scan_scheduler", _run_scan_schedules_tick_blocking)
        if stop_event.is_set():
            break
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(1, poll_seconds))
        except (asyncio.TimeoutError, TimeoutError):
            continue


async def report_schedules_loop(stop_event: asyncio.Event, poll_seconds: int = 60) -> None:
    logger.info("Motore backend: avvio loop Report Esecutivi ogni %s secondi.", poll_seconds)

    while not stop_event.is_set():
        await _run_heartbeat_tick("report_scheduler", _run_report_schedules_tick_blocking)
        if stop_event.is_set():
            break
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(1, poll_seconds))
        except (asyncio.TimeoutError, TimeoutError):
            continue


def _task_done_callback(worker_name: str, task: asyncio.Task) -> None:
    try:
        if task.cancelled():
            logger.info("Worker '%s' cancellato", worker_name)
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Worker '%s' terminato con eccezione: %s", worker_name, exc, exc_info=exc)
        else:
            logger.warning("Worker '%s' terminato inaspettatamente", worker_name)
    except Exception as callback_exc:
        logger.warning("Errore callback worker '%s': %s", worker_name, callback_exc)


async def supervise_worker(
    worker_name: str,
    loop_func: Callable[..., Awaitable[None]],
    stop_event: asyncio.Event,
    *,
    restart_delay: float = 2.0,
    **kwargs: Any,
) -> None:
    """Run a background loop with done-callback logging and automatic restart."""
    while not stop_event.is_set():
        task = asyncio.create_task(
            loop_func(stop_event, **kwargs),
            name=f"nidan-{worker_name}",
        )
        task.add_done_callback(lambda t, name=worker_name: _task_done_callback(name, t))
        try:
            await task
            if stop_event.is_set():
                break
            logger.error(
                "Worker '%s' terminato inaspettatamente senza stop richiesto; riavvio tra %.1fs",
                worker_name,
                restart_delay,
            )
            await _record_heartbeat(
                worker_name,
                ok=False,
                processed_count=0,
                duration_ms=0,
                error="loop exited unexpectedly",
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Supervisor worker '%s': errore fatale: %s", worker_name, exc)
            await _record_heartbeat(
                worker_name,
                ok=False,
                processed_count=0,
                duration_ms=0,
                error=str(exc)[:500],
            )
        if stop_event.is_set():
            break
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(0.1, restart_delay))
        except (asyncio.TimeoutError, TimeoutError):
            continue
