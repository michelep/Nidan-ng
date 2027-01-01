# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Monitor scheduling with atomic lease claims, stale-lease recovery, backend/agent failover,
# bounded concurrency and idempotent agent result submission.

from __future__ import annotations

import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.monitoring.checks import run_monitor_check
from app.monitoring.processor import process_monitor_result
from app.models.models import ActionLog, Host, HostMonitor, ScanAgent

logger = logging.getLogger("nidan.monitoring.worker")


def utc_now_naive(value: datetime | None = None) -> datetime:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def monitor_config() -> dict[str, Any]:
    def _int(name: str, default: int, minimum: int, maximum: int) -> int:
        try:
            raw = getattr(settings, name, default)
            value = int(raw if raw is not None else default)
        except (TypeError, ValueError):
            value = default
        return max(minimum, min(maximum, value))

    return {
        "poll_seconds": _int("MONITOR_POLL_SECONDS", 10, 1, 300),
        "batch_size": _int("MONITOR_BATCH_SIZE", 200, 1, 5000),
        "max_concurrency": _int("MONITOR_MAX_CONCURRENCY", 16, 1, 128),
        "lease_seconds": _int("MONITOR_LEASE_SECONDS", 120, 10, 3600),
        "retry_seconds": _int("MONITOR_RETRY_SECONDS", 15, 1, 300),
        "agent_poll_limit": _int("MONITOR_AGENT_POLL_LIMIT", 100, 1, 1000),
        "agent_offline_seconds": _int("MONITOR_AGENT_OFFLINE_SECONDS", 90, 10, 3600),
        "agent_overdue_seconds": _int("MONITOR_AGENT_OVERDUE_SECONDS", 120, 10, 86400),
        "agent_failover_enabled": bool(getattr(settings, "MONITOR_AGENT_FAILOVER_ENABLED", True)),
        "agent_failover_alert_enabled": bool(
            getattr(settings, "MONITOR_AGENT_FAILOVER_ALERT_ENABLED", True)
        ),
    }


def compute_next_check_at(
    previous_next_check_at: datetime | None,
    now: datetime,
    interval_seconds: int | float | None,
) -> datetime:
    """Schedule next run after execution, minimizing drift and avoiding catch-up storms."""
    interval = max(5, int(interval_seconds or 60))
    now_naive = utc_now_naive(now)
    if previous_next_check_at is None:
        return now_naive + timedelta(seconds=interval)
    previous = utc_now_naive(previous_next_check_at)
    if previous < now_naive:
        overrun = (now_naive - previous).total_seconds()
        steps = int(overrun // interval) + 1
        nxt = previous + timedelta(seconds=interval * steps)
        if nxt <= now_naive:
            nxt = now_naive + timedelta(seconds=interval)
        return nxt
    return now_naive + timedelta(seconds=interval)


def _due_condition(now: datetime):
    return or_(HostMonitor.next_check_at.is_(None), HostMonitor.next_check_at <= now)


def _lease_available_condition(now: datetime):
    return or_(HostMonitor.locked_until.is_(None), HostMonitor.locked_until < now)


def _agent_unavailable_condition(now: datetime, cfg: dict[str, Any]):
    offline_cutoff = now - timedelta(seconds=int(cfg["agent_offline_seconds"]))
    return or_(
        ScanAgent.id.is_(None),
        ScanAgent.is_active.is_(False),
        ScanAgent.last_heartbeat.is_(None),
        ScanAgent.last_heartbeat < offline_cutoff,
    )


def _backend_eligibility_condition(now: datetime, cfg: dict[str, Any]):
    if not cfg["agent_failover_enabled"]:
        return HostMonitor.agent_id.is_(None)
    overdue_cutoff = now - timedelta(seconds=int(cfg["agent_overdue_seconds"]))
    agent_overdue = and_(
        HostMonitor.next_check_at.is_not(None),
        HostMonitor.next_check_at < overdue_cutoff,
    )
    return or_(
        HostMonitor.agent_id.is_(None),
        _agent_unavailable_condition(now, cfg),
        agent_overdue,
    )


def _agent_join():
    return select(HostMonitor, Host, ScanAgent).join(
        Host, Host.id == HostMonitor.host_id
    ).outerjoin(ScanAgent, ScanAgent.id == HostMonitor.agent_id)


def _failover_reason(
    monitor: HostMonitor,
    agent: ScanAgent | None,
    now: datetime,
    cfg: dict[str, Any],
) -> str | None:
    if monitor.agent_id is None:
        return None
    if agent is None or not bool(agent.is_active):
        return "agent_inactive_or_missing"
    hb = utc_now_naive(agent.last_heartbeat) if agent.last_heartbeat else None
    offline_cutoff = now - timedelta(seconds=int(cfg["agent_offline_seconds"]))
    if hb is None or hb < offline_cutoff:
        return "agent_offline"
    return "agent_overdue"


def _payload_from_monitor(
    monitor: HostMonitor,
    host: Host,
    *,
    lease_token: str,
    lease_until: datetime,
    failover_reason: str | None,
) -> dict[str, Any]:
    return {
        "id": int(monitor.id),
        "monitor_id": int(monitor.id),
        "monitor_type": monitor.monitor_type,
        "ip_address": host.ip_address,
        "port": monitor.port,
        "path": monitor.path,
        "use_tls": bool(monitor.use_tls),
        "timeout_seconds": float(monitor.timeout_seconds or 5.0),
        "lease_token": lease_token,
        "lease_until": lease_until,
        "previous_next_check_at": monitor.next_check_at,
        "interval_seconds": max(5, int(monitor.check_interval_seconds or 60)),
        "agent_id": monitor.agent_id,
        "failover_reason": failover_reason,
    }


def dry_run_monitor_selection(
    db: Session,
    *,
    now: datetime | None = None,
    cfg: dict[str, Any] | None = None,
    batch_size: int | None = None,
) -> dict[str, Any]:
    cfg = cfg or monitor_config()
    now_naive = utc_now_naive(now)
    limit = max(1, min(5000, int(batch_size or cfg["batch_size"])))
    started = time.monotonic()

    base_filters = [
        HostMonitor.is_enabled.is_(True),
        _due_condition(now_naive),
    ]
    due_total = int(
        db.scalar(
            select(func.count(HostMonitor.id))
            .select_from(HostMonitor)
            .join(Host, Host.id == HostMonitor.host_id)
            .where(*base_filters)
        )
        or 0
    )
    due_local = int(
        db.scalar(
            select(func.count(HostMonitor.id))
            .select_from(HostMonitor)
            .join(Host, Host.id == HostMonitor.host_id)
            .where(
                *base_filters,
                HostMonitor.agent_id.is_(None),
                _lease_available_condition(now_naive),
            )
        )
        or 0
    )
    due_failover_total = int(
        db.scalar(
            select(func.count(HostMonitor.id))
            .select_from(HostMonitor)
            .join(Host, Host.id == HostMonitor.host_id)
            .outerjoin(ScanAgent, ScanAgent.id == HostMonitor.agent_id)
            .where(
                *base_filters,
                HostMonitor.agent_id.is_not(None),
                _lease_available_condition(now_naive),
                or_(
                    _agent_unavailable_condition(now_naive, cfg),
                    and_(
                        HostMonitor.next_check_at.is_not(None),
                        HostMonitor.next_check_at
                        < now_naive - timedelta(seconds=int(cfg["agent_overdue_seconds"])),
                    ),
                ),
            )
        )
        or 0
    )
    eligible_stmt = (
        _agent_join()
        .where(
            *base_filters,
            _lease_available_condition(now_naive),
            _backend_eligibility_condition(now_naive, cfg),
        )
        .order_by(HostMonitor.next_check_at.asc(), HostMonitor.id.asc())
    )
    rows = db.execute(eligible_stmt.limit(limit)).all()
    claims: list[dict[str, Any]] = []
    failover = 0
    for monitor, host, agent in rows:
        reason = _failover_reason(monitor, agent, now_naive, cfg)
        if reason:
            failover += 1
        claims.append(
            {
                "monitor_id": int(monitor.id),
                "host_id": int(host.id),
                "ip_address": host.ip_address,
                "monitor_type": str(monitor.monitor_type or ""),
                "agent_id": monitor.agent_id,
                "next_check_at": monitor.next_check_at,
                "locked_by": monitor.locked_by,
                "locked_until": monitor.locked_until,
                "failover_reason": reason,
            }
        )
    active_leases = int(
        db.scalar(
            select(func.count(HostMonitor.id))
            .select_from(HostMonitor)
            .join(Host, Host.id == HostMonitor.host_id)
            .where(
                *base_filters,
                HostMonitor.locked_until.is_not(None),
                HostMonitor.locked_until >= now_naive,
            )
        )
        or 0
    )
    stale_leases = int(
        db.scalar(
            select(func.count(HostMonitor.id))
            .select_from(HostMonitor)
            .join(Host, Host.id == HostMonitor.host_id)
            .where(
                *base_filters,
                HostMonitor.locked_until.is_not(None),
                HostMonitor.locked_until < now_naive,
            )
        )
        or 0
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return {
        "dry_run": True,
        "now": now_naive.isoformat(),
        "batch_size": limit,
        "concurrency": cfg["max_concurrency"],
        "lease_seconds": cfg["lease_seconds"],
        "agent_failover_enabled": cfg["agent_failover_enabled"],
        "due_total": due_total,
        "due_local": due_local,
        "due_failover": due_failover_total if cfg["agent_failover_enabled"] else 0,
        "would_claim_failover": failover,
        "active_leases": active_leases,
        "stale_leases": stale_leases,
        "would_claim": len(claims),
        "claims": claims,
        "duration_ms": elapsed_ms,
    }


def claim_due_monitors(
    db: Session,
    *,
    worker_id: str,
    now: datetime | None = None,
    cfg: dict[str, Any] | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Atomically lease due backend/failover monitors; never advances next_check_at here."""
    cfg = cfg or monitor_config()
    now_naive = utc_now_naive(now)
    batch = max(1, min(5000, int(limit or cfg["batch_size"])))
    lease_seconds = int(cfg["lease_seconds"])
    locked_until = now_naive + timedelta(seconds=lease_seconds)
    stmt = (
        _agent_join()
        .where(
            HostMonitor.is_enabled.is_(True),
            _due_condition(now_naive),
            _lease_available_condition(now_naive),
            _backend_eligibility_condition(now_naive, cfg),
        )
        .order_by(HostMonitor.next_check_at.asc(), HostMonitor.id.asc())
        .limit(batch)
    )
    rows = db.execute(stmt).all()
    claimed: list[dict[str, Any]] = []
    failover_items: list[dict[str, Any]] = []
    for monitor, host, agent in rows:
        reason = _failover_reason(monitor, agent, now_naive, cfg)
        token = uuid.uuid4().hex
        result = db.execute(
            update(HostMonitor)
            .where(
                HostMonitor.id == monitor.id,
                HostMonitor.is_enabled.is_(True),
                _due_condition(now_naive),
                _lease_available_condition(now_naive),
            )
            .values(
                locked_by=worker_id[:120],
                locked_until=locked_until,
                lease_token=token,
            )
        )
        if result.rowcount != 1:
            continue
        payload = _payload_from_monitor(
            monitor,
            host,
            lease_token=token,
            lease_until=locked_until,
            failover_reason=reason,
        )
        claimed.append(payload)
        if reason:
            failover_items.append(
                {
                    "monitor_id": int(monitor.id),
                    "agent_id": monitor.agent_id,
                    "reason": reason,
                }
            )
    if claimed:
        if failover_items and cfg["agent_failover_alert_enabled"]:
            agent_ids = sorted({int(item["agent_id"]) for item in failover_items if item["agent_id"] is not None})
            reasons: dict[str, int] = {}
            for item in failover_items:
                reasons[item["reason"]] = reasons.get(item["reason"], 0) + 1
            db.add(
                ActionLog(
                    user_id=None,
                    username=worker_id[:120],
                    action="monitor.agent_failover",
                    entity_type="host_monitor",
                    entity_id=None,
                    description=(
                        f"Failover backend per {len(failover_items)} monitor agent-bound "
                        f"(agenti: {', '.join(str(a) for a in agent_ids[:10]) or '—'})"
                    )[:500],
                    metadata_json={
                        "worker_id": worker_id,
                        "monitor_count": len(failover_items),
                        "agent_ids": agent_ids[:50],
                        "reasons": reasons,
                        "monitor_ids": [item["monitor_id"] for item in failover_items[:100]],
                        "occurred_at": now_naive.isoformat(),
                    },
                )
            )
        db.commit()
    return claimed


def _release_failed_claim(
    db: Session,
    monitor_id: int,
    lease_token: str,
    *,
    retry_at: datetime,
    error_text: str,
) -> None:
    try:
        db.rollback()
        db.execute(
            update(HostMonitor)
            .where(
                HostMonitor.id == monitor_id,
                HostMonitor.lease_token == lease_token,
            )
            .values(
                locked_by=None,
                locked_until=None,
                lease_token=None,
                next_check_at=retry_at,
                last_error=error_text[:500],
            )
        )
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        logger.exception("Impossibile rilasciare lease monitor #%s dopo errore", monitor_id)


def _finalize_claimed_result(
    db: Session,
    item: dict[str, Any],
    result: dict[str, Any],
    *,
    now: datetime,
    cfg: dict[str, Any],
) -> bool:
    monitor_id = int(item["monitor_id"])
    lease_token = str(item["lease_token"])
    monitor = db.get(HostMonitor, monitor_id)
    if monitor is None:
        logger.error("Monitor #%s sparito durante il check", monitor_id)
        return False
    if str(monitor.lease_token or "") != lease_token:
        logger.warning(
            "Lease monitor #%s scaduta o riassegnata (lease_token mismatch): risultato ignorato",
            monitor_id,
        )
        db.rollback()
        return False
    try:
        process_monitor_result(db, monitor, result)
        monitor.next_check_at = compute_next_check_at(
            item.get("previous_next_check_at"),
            now,
            item.get("interval_seconds"),
        )
        monitor.locked_by = None
        monitor.locked_until = None
        monitor.lease_token = None
        monitor.last_result_token = lease_token
        db.commit()
        return True
    except Exception as exc:
        logger.exception("Errore finalizzazione monitor #%s: %s", monitor_id, exc)
        retry_at = now + timedelta(seconds=int(cfg["retry_seconds"]))
        _release_failed_claim(
            db,
            monitor_id,
            lease_token,
            retry_at=retry_at,
            error_text=f"Errore finalizzazione risultato: {exc}",
        )
        return False


def execute_claimed_monitors(
    db: Session,
    claimed: list[dict[str, Any]],
    *,
    concurrency: int | None = None,
    now: datetime | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = cfg or monitor_config()
    now_naive = utc_now_naive(now)
    if not claimed:
        return {"processed": 0, "errors": 0, "failover_count": 0, "duration_ms": 0}
    started = time.monotonic()
    max_workers = max(1, min(int(concurrency or cfg["max_concurrency"]), len(claimed)))
    processed = 0
    errors = 0
    failures: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="nidan-monitor") as pool:
        future_map: dict[Any, dict[str, Any]] = {}
        for item in claimed:
            check_payload = {
                "monitor_type": item.get("monitor_type"),
                "ip_address": item.get("ip_address"),
                "port": item.get("port"),
                "path": item.get("path"),
                "use_tls": item.get("use_tls"),
                "timeout_seconds": item.get("timeout_seconds"),
            }
            future = pool.submit(run_monitor_check, check_payload)
            future_map[future] = item
        for future in as_completed(future_map):
            item = future_map[future]
            try:
                result = future.result()
            except Exception as exc:
                errors += 1
                result = {
                    "ok": False,
                    "detail": f"Errore worker monitor: {exc}"[:300],
                    "latency_ms": None,
                    "status_code": None,
                }
                logger.exception("Errore esecuzione check monitor #%s", item.get("monitor_id"))
            result_now = max(now_naive, utc_now_naive())
            ok = _finalize_claimed_result(db, item, result, now=result_now, cfg=cfg)
            if ok:
                processed += 1
            else:
                errors += 1
                failures.append({"monitor_id": item.get("monitor_id"), "error": "finalize_failed"})
    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "processed": processed,
        "errors": errors,
        "failures": failures,
        "failover_count": sum(1 for item in claimed if item.get("failover_reason")),
        "claimed": len(claimed),
        "duration_ms": duration_ms,
    }


def run_monitor_tick(
    *,
    worker_id: str,
    dry_run: bool = False,
    batch_size: int | None = None,
    concurrency: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    cfg = monitor_config()
    started = time.monotonic()
    db: Session = SessionLocal()
    try:
        if dry_run:
            result = dry_run_monitor_selection(
                db,
                now=now,
                cfg=cfg,
                batch_size=batch_size,
            )
            result["duration_ms"] = int((time.monotonic() - started) * 1000)
            return result
        claimed = claim_due_monitors(
            db,
            worker_id=worker_id,
            now=now,
            cfg=cfg,
            limit=batch_size,
        )
        if not claimed:
            return {
                "dry_run": False,
                "claimed": 0,
                "processed": 0,
                "errors": 0,
                "failover_count": 0,
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
        execution = execute_claimed_monitors(
            db,
            claimed,
            concurrency=concurrency,
            now=now,
            cfg=cfg,
        )
        execution.update(
            {
                "dry_run": False,
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
        )
        return execution
    finally:
        db.close()


def claim_agent_monitors(
    db: Session,
    agent: ScanAgent,
    *,
    now: datetime | None = None,
    cfg: dict[str, Any] | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    cfg = cfg or monitor_config()
    now_naive = utc_now_naive(now)
    batch = max(1, min(1000, int(limit or cfg["agent_poll_limit"])))
    lease_seconds = int(cfg["lease_seconds"])
    locked_until = now_naive + timedelta(seconds=lease_seconds)
    rows = db.execute(
        select(HostMonitor, Host)
        .join(Host, Host.id == HostMonitor.host_id)
        .where(
            HostMonitor.is_enabled.is_(True),
            HostMonitor.agent_id == agent.id,
            _due_condition(now_naive),
            _lease_available_condition(now_naive),
        )
        .order_by(HostMonitor.next_check_at.asc(), HostMonitor.id.asc())
        .limit(batch)
    ).all()
    claimed: list[dict[str, Any]] = []
    for monitor, host in rows:
        token = uuid.uuid4().hex
        result = db.execute(
            update(HostMonitor)
            .where(
                HostMonitor.id == monitor.id,
                HostMonitor.is_enabled.is_(True),
                HostMonitor.agent_id == agent.id,
                _due_condition(now_naive),
                _lease_available_condition(now_naive),
            )
            .values(
                locked_by=f"agent:{agent.id}"[:120],
                locked_until=locked_until,
                lease_token=token,
            )
        )
        if result.rowcount != 1:
            continue
        claimed.append(
            _payload_from_monitor(
                monitor,
                host,
                lease_token=token,
                lease_until=locked_until,
                failover_reason=None,
            )
        )
    if claimed:
        db.commit()
    return claimed


def process_agent_monitor_results(
    db: Session,
    agent: ScanAgent,
    items: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = cfg or monitor_config()
    now_naive = utc_now_naive(now)
    processed = 0
    duplicates = 0
    rejected = 0
    errors = 0
    for item in items:
        try:
            monitor_id = int(item.get("monitor_id") or 0)
        except (TypeError, ValueError):
            rejected += 1
            continue
        monitor = db.get(HostMonitor, monitor_id) if monitor_id > 0 else None
        if monitor is None or monitor.agent_id != agent.id:
            rejected += 1
            continue
        token_raw = item.get("lease_token")
        token = str(token_raw).strip() if token_raw is not None and str(token_raw).strip() else None
        if token and str(monitor.last_result_token or "") == token:
            duplicates += 1
            continue
        if token:
            current_lease = str(monitor.lease_token or "")
            if current_lease != token:
                rejected += 1
                logger.warning(
                    "Risultato monitor #%s con lease_token non valido/stantio (agente=%s)",
                    monitor_id,
                    agent.id,
                )
                continue
        elif str(monitor.locked_by or "").startswith("backend:") or str(monitor.locked_by or "").startswith("worker:"):
            rejected += 1
            logger.warning(
                "Risultato legacy monitor #%s rifiutato: monitor in lease backend (%s)",
                monitor_id,
                monitor.locked_by,
            )
            continue
        try:
            result = {
                "ok": bool(item.get("ok")),
                "detail": item.get("detail"),
                "latency_ms": item.get("latency_ms"),
            }
            process_monitor_result(db, monitor, result)
            monitor.next_check_at = compute_next_check_at(
                monitor.next_check_at,
                now_naive if now is not None else utc_now_naive(),
                monitor.check_interval_seconds,
            )
            if token:
                monitor.last_result_token = token
            monitor.locked_by = None
            monitor.locked_until = None
            monitor.lease_token = None
            db.commit()
            processed += 1
        except Exception as exc:
            db.rollback()
            errors += 1
            logger.exception("Errore salvataggio risultato monitor #%s: %s", monitor_id, exc)
            if token:
                try:
                    retry_at = (now_naive if now is not None else utc_now_naive()) + timedelta(
                        seconds=int(cfg["retry_seconds"])
                    )
                    _release_failed_claim(
                        db,
                        monitor_id,
                        token,
                        retry_at=retry_at,
                        error_text=f"Errore salvataggio risultato agente: {exc}",
                    )
                except Exception:
                    pass
    return {
        "processed": processed,
        "duplicates": duplicates,
        "rejected": rejected,
        "errors": errors,
    }
