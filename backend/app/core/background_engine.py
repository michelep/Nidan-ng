# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Background asyncio loops for threat-intel synchronization, active monitoring checks, scan
# scheduling and stale scan-job timeouts.

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.intel.feed_sync import sync_cve_cwe_once
from app.models.models import Host, HostMonitor
from app.monitoring.checks import run_monitor_check
from app.monitoring.processor import process_monitor_result
from app.scanner.job_timeout import expire_stale_scan_jobs
from app.reports.service import process_due_report_schedules, process_queued_reports
from app.scanner.scheduler_worker import _ensure_initial_next_runs, _fetch_due_schedules, run_schedule_once

logger = logging.getLogger("nidan.engine")

MAX_INTEL_INTERVAL_SECONDS = 6 * 3600  # Almeno una volta ogni 6 ore (21600s)


def _run_intel_sync_blocking() -> None:
    db: Session = SessionLocal()
    try:
        sync_cve_cwe_once(db)
    except Exception as exc:
        db.rollback()
        logger.exception("Errore nel loop interno di sincronizzazione CVE/CWE: %s", exc)
    finally:
        db.close()


def _run_scan_schedules_tick_blocking() -> None:
    db: Session = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        expire_stale_scan_jobs(db)
        _ensure_initial_next_runs(db, now)
        due = _fetch_due_schedules(db, now)
        for sched in due:
            try:
                run_schedule_once(db, sched, now)
            except Exception as exc:
                db.rollback()
                logger.exception("Errore nell'esecuzione interna della schedule id=%s: %s", sched["id"], exc)
    finally:
        db.close()


def _run_due_monitors_blocking() -> None:
    db: Session = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        rows = db.execute(
            select(HostMonitor, Host)
            .join(Host, Host.id == HostMonitor.host_id)
            .where(
                HostMonitor.is_enabled.is_(True),
                HostMonitor.agent_id.is_(None),
                or_(HostMonitor.next_check_at.is_(None), HostMonitor.next_check_at <= now),
            )
            .order_by(HostMonitor.next_check_at.asc(), HostMonitor.id.asc())
            .limit(50)
        ).all()

        payloads = []
        for monitor, host in rows:
            interval = max(5, int(monitor.check_interval_seconds or 60))
            monitor.next_check_at = now + timedelta(seconds=interval)
            payloads.append(
                {
                    "id": monitor.id,
                    "monitor_type": monitor.monitor_type,
                    "ip_address": host.ip_address,
                    "port": monitor.port,
                    "path": monitor.path,
                    "use_tls": bool(monitor.use_tls),
                    "timeout_seconds": float(monitor.timeout_seconds or 5.0),
                }
            )
        if not payloads:
            return
        db.commit()

        for item in payloads:
            try:
                result = run_monitor_check(item)
                monitor = db.get(HostMonitor, item["id"])
                if monitor is not None:
                    process_monitor_result(db, monitor, result)
                    db.commit()
            except Exception as exc:
                db.rollback()
                logger.exception("Errore nell'esecuzione del monitor id=%s: %s", item["id"], exc)
    except Exception as exc:
        db.rollback()
        logger.exception("Errore nel loop di monitoring attivo: %s", exc)
    finally:
        db.close()


async def monitor_loop(stop_event: asyncio.Event, poll_seconds: int = 10) -> None:
    logger.info("Motore backend: avvio loop monitoring attivo ogni %s secondi.", poll_seconds)

    while not stop_event.is_set():
        await asyncio.to_thread(_run_due_monitors_blocking)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(1, poll_seconds))
        except TimeoutError:
            continue


async def intel_sync_loop(stop_event: asyncio.Event) -> None:
    raw_interval = int(getattr(settings, "INTEL_SYNC_INTERVAL_SECONDS", MAX_INTEL_INTERVAL_SECONDS) or MAX_INTEL_INTERVAL_SECONDS)
    interval = MAX_INTEL_INTERVAL_SECONDS if raw_interval <= 0 else min(raw_interval, MAX_INTEL_INTERVAL_SECONDS)
    logger.info("Motore backend: avvio loop periodico CVE/CWE ogni %s secondi.", interval)

    while not stop_event.is_set():
        await asyncio.to_thread(_run_intel_sync_blocking)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except TimeoutError:
            continue


async def scan_schedules_loop(stop_event: asyncio.Event, poll_seconds: int = 15) -> None:
    logger.info("Motore backend: avvio loop periodico scan_schedules ogni %s secondi.", poll_seconds)

    while not stop_event.is_set():
        await asyncio.to_thread(_run_scan_schedules_tick_blocking)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(1, poll_seconds))
        except TimeoutError:
            continue

def _run_report_schedules_tick_blocking() -> None:
    db: Session = SessionLocal()
    try:
        process_due_report_schedules(db)
        process_queued_reports(db, limit=3)
    except Exception as exc:
        db.rollback()
        logger.exception("Errore nel loop Report Esecutivi: %s", exc)
    finally:
        db.close()


async def report_schedules_loop(stop_event: asyncio.Event, poll_seconds: int = 60) -> None:
    logger.info("Motore backend: avvio loop Report Esecutivi ogni %s secondi.", poll_seconds)

    while not stop_event.is_set():
        await asyncio.to_thread(_run_report_schedules_tick_blocking)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(1, poll_seconds))
        except TimeoutError:
            continue

