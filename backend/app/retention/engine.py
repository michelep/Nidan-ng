# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Configurable data retention engine: batched delete/rollup policies, dry-run estimations,
# run history and audit logging. Historical tables are only purged by the CLI worker or
# explicit dry-run/scheduled executions, never by ingest paths or web GET requests.

from __future__ import annotations

import re
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

from sqlalchemy import bindparam, func, select, text
from sqlalchemy.orm import Session

from app.models.models import (
    ActionLog,
    MonitorCheckRollup,
    RetentionPolicy,
    RetentionRun,
    User,
)
from app.retention.telemetry import (
    compact_telemetry_for_log,
    get_retention_telemetry,
    telemetry_warnings,
)

DATASET_DEFINITIONS: dict[str, dict[str, Any]] = {
    "monitor_checks": {
        "label": "Monitor checks",
        "table": "host_monitor_checks",
        "time_column": "checked_at",
        "supports_rollup": True,
        "defaults": {
            "raw_retention_days": 30,
            "rollup_retention_days": 180,
            "mode": "rollup_then_delete",
            "batch_size": 5000,
            "enabled": True,
        },
    },
    "port_history": {
        "label": "Port history",
        "table": "port_history",
        "time_column": "observed_at",
        "supports_rollup": False,
        "defaults": {
            "raw_retention_days": 90,
            "rollup_retention_days": None,
            "mode": "delete",
            "batch_size": 5000,
            "enabled": True,
        },
    },
    "action_logs": {
        "label": "Action logs",
        "table": "action_logs",
        "time_column": "created_at",
        "supports_rollup": False,
        "defaults": {
            "raw_retention_days": 365,
            "rollup_retention_days": None,
            "mode": "delete",
            "batch_size": 5000,
            "enabled": True,
        },
    },
    "notification_history": {
        "label": "Notification history",
        "table": "notification_history",
        "time_column": "created_at",
        "supports_rollup": False,
        "defaults": {
            "raw_retention_days": 90,
            "rollup_retention_days": None,
            "mode": "delete",
            "batch_size": 5000,
            "enabled": True,
        },
    },
}

DEFAULT_POLICY_ORDER = [
    "monitor_checks",
    "port_history",
    "action_logs",
    "notification_history",
]

MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650
MIN_BATCH_SIZE = 1
MAX_BATCH_SIZE = 100000


def utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def sanitize_error_message(message: Any) -> str:
    value = str(message or "")
    value = re.sub(r"://[^/\s@]+@", "://***@", value)
    value = re.sub(
        r"(?i)\b(password|passwd|pwd|secret|token|authorization)\b\s*[=:]\s*[^\s,;]+",
        r"\1=***",
        value,
    )
    value = re.sub(r"\s+", " ", value).strip()
    return value[:500] or "Errore sconosciuto"


def ensure_default_policies(db: Session) -> bool:
    existing = set(db.scalars(select(RetentionPolicy.dataset_key)).all())
    created = False
    for dataset_key in DEFAULT_POLICY_ORDER:
        if dataset_key in existing:
            continue
        defaults = dict(DATASET_DEFINITIONS[dataset_key]["defaults"])
        db.add(RetentionPolicy(dataset_key=dataset_key, **defaults))
        created = True
    if created:
        db.flush()
    return created


def serialize_policy(policy: RetentionPolicy) -> dict[str, Any]:
    definition = DATASET_DEFINITIONS.get(str(policy.dataset_key), {})
    return {
        "id": policy.id,
        "dataset_key": policy.dataset_key,
        "dataset_label": definition.get("label", policy.dataset_key),
        "table_name": definition.get("table"),
        "time_column": definition.get("time_column"),
        "supports_rollup": bool(definition.get("supports_rollup", False)),
        "raw_retention_days": int(policy.raw_retention_days or 0),
        "rollup_retention_days": int(policy.rollup_retention_days)
        if policy.rollup_retention_days is not None
        else None,
        "mode": policy.mode,
        "batch_size": int(policy.batch_size or 5000),
        "enabled": bool(policy.enabled),
        "last_run_at": policy.last_run_at,
        "last_status": policy.last_status,
        "last_deleted_rows": int(policy.last_deleted_rows or 0),
        "updated_at": policy.updated_at,
    }


def serialize_run(run: RetentionRun) -> dict[str, Any]:
    summary = run.summary_json
    if isinstance(summary, str):
        try:
            import json

            summary = json.loads(summary)
        except Exception:
            summary = None
    if not isinstance(summary, dict):
        summary = {}
    started = run.started_at
    finished = run.finished_at
    duration_ms = None
    if started is not None and finished is not None:
        duration_ms = max(0, int((finished - started).total_seconds() * 1000))
    return {
        "id": run.id,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "duration_ms": duration_ms,
        "status": run.status,
        "dry_run": bool(run.dry_run),
        "summary": summary,
        "error_message": run.error_message,
    }


def _as_naive_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, date):
        dt = datetime.combine(value, time.min)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _count_raw_rows(db: Session, dataset_key: str, cutoff: datetime) -> int:
    definition = DATASET_DEFINITIONS[dataset_key]
    table = definition["table"]
    time_column = definition["time_column"]
    value = db.scalar(
        text(f"SELECT COUNT(*) FROM `{table}` WHERE `{time_column}` < :cutoff"),
        {"cutoff": cutoff},
    )
    return int(value or 0)


def _count_rollup_buckets(db: Session, cutoff: datetime) -> int:
    value = db.scalar(
        text(
            "SELECT COUNT(*) FROM ("
            "SELECT 1 FROM `host_monitor_checks` "
            "WHERE `checked_at` < :cutoff "
            "GROUP BY `host_id`, `monitor_id`, DATE(`checked_at`)"
            ") AS rollup_keys"
        ),
        {"cutoff": cutoff},
    )
    return int(value or 0)


def _count_rollup_delete_rows(db: Session, cutoff_date: date | None) -> int:
    if cutoff_date is None:
        return 0
    value = db.scalar(
        text("SELECT COUNT(*) FROM `monitor_checks_rollups` WHERE `bucket_date` < :cutoff_date"),
        {"cutoff_date": cutoff_date},
    )
    return int(value or 0)


def _batch_delete_by_ids(db: Session, table: str, ids: list[int]) -> int:
    if not ids:
        return 0
    result = db.execute(
        text(f"DELETE FROM `{table}` WHERE `id` IN :ids").bindparams(
            bindparam("ids", expanding=True)
        ),
        {"ids": ids},
    )
    return int(result.rowcount if result.rowcount is not None else len(ids))


def _process_delete_dataset(
    db: Session,
    policy: RetentionPolicy,
    dataset_key: str,
    *,
    now: datetime,
    dry_run: bool,
    batch_size: int,
    max_batches: int | None,
) -> dict[str, Any]:
    definition = DATASET_DEFINITIONS[dataset_key]
    table = definition["table"]
    time_column = definition["time_column"]
    cutoff = now - timedelta(days=int(policy.raw_retention_days))
    summary: dict[str, Any] = {
        "dataset_key": dataset_key,
        "dataset_label": definition.get("label", dataset_key),
        "mode": policy.mode,
        "dry_run": bool(dry_run),
        "raw_retention_days": int(policy.raw_retention_days),
        "rollup_retention_days": int(policy.rollup_retention_days)
        if policy.rollup_retention_days is not None
        else None,
        "batch_size": int(batch_size),
        "cutoff": cutoff.isoformat(),
        "estimated_rows": None,
        "deleted_rows": 0,
        "estimated_rollup_buckets": None,
        "rolled_up_buckets": 0,
        "estimated_rollup_delete_rows": None,
        "rollup_deleted_rows": 0,
        "batches": 0,
        "status": "ok",
        "error": None,
    }
    if dry_run:
        summary["estimated_rows"] = _count_raw_rows(db, dataset_key, cutoff)
        return summary

    deleted_total = 0
    batches = 0
    truncated = False
    while True:
        if max_batches is not None and batches >= max_batches:
            truncated = bool(
                db.execute(
                    text(
                        f"SELECT 1 FROM `{table}` WHERE `{time_column}` < :cutoff LIMIT 1"
                    ),
                    {"cutoff": cutoff},
                ).first()
            )
            break
        rows = db.execute(
            text(
                f"SELECT `id` FROM `{table}` "
                f"WHERE `{time_column}` < :cutoff "
                f"ORDER BY `{time_column}` ASC, `id` ASC LIMIT :limit"
            ),
            {"cutoff": cutoff, "limit": batch_size},
        ).scalars().all()
        ids = [int(value) for value in rows if value is not None]
        if not ids:
            break
        _batch_delete_by_ids(db, table, ids)
        db.commit()
        deleted_total += len(ids)
        batches += 1
        if len(ids) < batch_size:
            break
    summary["deleted_rows"] = deleted_total
    summary["batches"] = batches
    if truncated:
        summary["status"] = "partial"
    return summary


def _process_monitor_checks_rollup(
    db: Session,
    policy: RetentionPolicy,
    *,
    now: datetime,
    dry_run: bool,
    batch_size: int,
    max_batches: int | None,
) -> dict[str, Any]:
    cutoff = now - timedelta(days=int(policy.raw_retention_days))
    rollup_days = (
        int(policy.rollup_retention_days) if policy.rollup_retention_days is not None else None
    )
    rollup_cutoff_date = (now - timedelta(days=rollup_days)).date() if rollup_days is not None else None
    summary: dict[str, Any] = {
        "dataset_key": "monitor_checks",
        "dataset_label": DATASET_DEFINITIONS["monitor_checks"].get("label", "Monitor checks"),
        "mode": policy.mode,
        "dry_run": bool(dry_run),
        "raw_retention_days": int(policy.raw_retention_days),
        "rollup_retention_days": rollup_days,
        "batch_size": int(batch_size),
        "cutoff": cutoff.isoformat(),
        "rollup_cutoff_date": rollup_cutoff_date.isoformat() if rollup_cutoff_date else None,
        "estimated_rows": None,
        "deleted_rows": 0,
        "estimated_rollup_buckets": None,
        "rolled_up_buckets": 0,
        "estimated_rollup_delete_rows": None,
        "rollup_deleted_rows": 0,
        "batches": 0,
        "status": "ok",
        "error": None,
    }
    if dry_run:
        summary["estimated_rows"] = _count_raw_rows(db, "monitor_checks", cutoff)
        summary["estimated_rollup_buckets"] = _count_rollup_buckets(db, cutoff)
        summary["estimated_rollup_delete_rows"] = _count_rollup_delete_rows(db, rollup_cutoff_date)
        return summary

    touched_keys: set[tuple[int, int, date]] = set()
    deleted_raw = 0
    batches = 0
    truncated = False

    while True:
        if max_batches is not None and batches >= max_batches:
            truncated = bool(
                db.execute(
                    text(
                        "SELECT 1 FROM `host_monitor_checks` "
                        "WHERE `checked_at` < :cutoff LIMIT 1"
                    ),
                    {"cutoff": cutoff},
                ).first()
            )
            break
        rows = db.execute(
            text(
                "SELECT `id`, `host_id`, `monitor_id`, `checked_at`, `ok`, `latency_ms` "
                "FROM `host_monitor_checks` "
                "WHERE `checked_at` < :cutoff "
                "ORDER BY `checked_at` ASC, `id` ASC LIMIT :limit"
            ),
            {"cutoff": cutoff, "limit": batch_size},
        ).mappings().all()
        if not rows:
            break
        ids: list[int] = []
        aggregates: dict[tuple[int, int, date], dict[str, Any]] = {}
        for row in rows:
            row_id = row.get("id")
            if row_id is not None:
                ids.append(int(row_id))
            checked_at = _as_naive_datetime(row.get("checked_at"))
            if checked_at is None:
                continue
            key = (int(row.get("host_id") or 0), int(row.get("monitor_id") or 0), checked_at.date())
            agg = aggregates.setdefault(
                key,
                {
                    "total": 0,
                    "ok": 0,
                    "failed": 0,
                    "latency_samples": 0,
                    "latency_sum": 0,
                    "latency_min": None,
                    "latency_max": None,
                },
            )
            agg["total"] += 1
            if bool(row.get("ok")):
                agg["ok"] += 1
            else:
                agg["failed"] += 1
            latency_raw = row.get("latency_ms")
            if latency_raw is not None:
                try:
                    latency = int(latency_raw)
                except (TypeError, ValueError):
                    latency = None
                if latency is not None and latency >= 0:
                    agg["latency_samples"] += 1
                    agg["latency_sum"] += latency
                    if agg["latency_min"] is None or latency < agg["latency_min"]:
                        agg["latency_min"] = latency
                    if agg["latency_max"] is None or latency > agg["latency_max"]:
                        agg["latency_max"] = latency

        if not ids:
            break

        if aggregates:
            bucket_dates = {key[2] for key in aggregates}
            host_ids = {key[0] for key in aggregates}
            monitor_ids = {key[1] for key in aggregates}
            existing_rows = db.scalars(
                select(MonitorCheckRollup).where(
                    MonitorCheckRollup.bucket_date.in_(list(bucket_dates)),
                    MonitorCheckRollup.host_id.in_(list(host_ids)),
                    MonitorCheckRollup.monitor_id.in_(list(monitor_ids)),
                )
            ).all()
            existing_map = {
                (int(row.host_id), int(row.monitor_id), row.bucket_date): row
                for row in existing_rows
            }
            for key, agg in aggregates.items():
                touched_keys.add(key)
                existing = existing_map.get(key)
                if existing is None:
                    existing = MonitorCheckRollup(
                        host_id=key[0],
                        monitor_id=key[1],
                        bucket_date=key[2],
                        checks_total=0,
                        checks_ok=0,
                        checks_failed=0,
                        latency_samples=0,
                        latency_sum_ms=0,
                        latency_min_ms=None,
                        latency_max_ms=None,
                    )
                    db.add(existing)
                    existing_map[key] = existing
                existing.checks_total = int(existing.checks_total or 0) + int(agg["total"])
                existing.checks_ok = int(existing.checks_ok or 0) + int(agg["ok"])
                existing.checks_failed = int(existing.checks_failed or 0) + int(agg["failed"])
                if agg["latency_samples"] > 0:
                    existing.latency_samples = int(existing.latency_samples or 0) + int(
                        agg["latency_samples"]
                    )
                    existing.latency_sum_ms = int(existing.latency_sum_ms or 0) + int(
                        agg["latency_sum"]
                    )
                    if existing.latency_min_ms is None or agg["latency_min"] < existing.latency_min_ms:
                        existing.latency_min_ms = agg["latency_min"]
                    if existing.latency_max_ms is None or agg["latency_max"] > existing.latency_max_ms:
                        existing.latency_max_ms = agg["latency_max"]

        _batch_delete_by_ids(db, "host_monitor_checks", ids)
        db.commit()
        deleted_raw += len(ids)
        batches += 1
        if len(ids) < batch_size:
            break

    rollup_deleted = 0
    if rollup_cutoff_date is not None:
        while True:
            rollup_ids_rows = db.execute(
                text(
                    "SELECT `id` FROM `monitor_checks_rollups` "
                    "WHERE `bucket_date` < :cutoff_date "
                    "ORDER BY `bucket_date` ASC, `id` ASC LIMIT :limit"
                ),
                {"cutoff_date": rollup_cutoff_date, "limit": batch_size},
            ).scalars().all()
            rollup_ids = [int(value) for value in rollup_ids_rows if value is not None]
            if not rollup_ids:
                break
            _batch_delete_by_ids(db, "monitor_checks_rollups", rollup_ids)
            db.commit()
            rollup_deleted += len(rollup_ids)
            batches += 1
            if len(rollup_ids) < batch_size:
                break

    summary["deleted_rows"] = deleted_raw
    summary["rolled_up_buckets"] = len(touched_keys)
    summary["rollup_deleted_rows"] = rollup_deleted
    summary["batches"] = batches
    if truncated:
        summary["status"] = "partial"
    return summary


def process_policy(
    db: Session,
    policy: RetentionPolicy,
    *,
    dry_run: bool,
    now: datetime,
    batch_size_override: int | None = None,
    max_batches: int | None = None,
) -> dict[str, Any]:
    dataset_key = str(policy.dataset_key)
    if dataset_key not in DATASET_DEFINITIONS:
        raise ValueError(f"Dataset di retention sconosciuto: {dataset_key}")
    definition = DATASET_DEFINITIONS[dataset_key]
    mode = str(policy.mode or "delete")
    if mode == "rollup_then_delete" and not definition.get("supports_rollup"):
        raise ValueError(f"Modalita rollup_then_delete non supportata per il dataset {dataset_key}")
    batch_size = int(batch_size_override or policy.batch_size or 5000)
    batch_size = max(MIN_BATCH_SIZE, min(MAX_BATCH_SIZE, batch_size))
    if mode == "rollup_then_delete":
        return _process_monitor_checks_rollup(
            db,
            policy,
            now=now,
            dry_run=dry_run,
            batch_size=batch_size,
            max_batches=max_batches,
        )
    return _process_delete_dataset(
        db,
        policy,
        dataset_key,
        now=now,
        dry_run=dry_run,
        batch_size=batch_size,
        max_batches=max_batches,
    )


def _compact_log_datasets(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    compact: list[dict[str, Any]] = []
    for item in results:
        compact.append(
            {
                "dataset_key": item.get("dataset_key"),
                "status": item.get("status"),
                "mode": item.get("mode"),
                "deleted_rows": int(item.get("deleted_rows") or 0),
                "estimated_rows": item.get("estimated_rows"),
                "rolled_up_buckets": int(item.get("rolled_up_buckets") or 0),
                "rollup_deleted_rows": int(item.get("rollup_deleted_rows") or 0),
                "batches": int(item.get("batches") or 0),
            }
        )
    return compact


def run_retention(
    db: Session,
    *,
    dry_run: bool = False,
    policy_id: int | None = None,
    dataset_key: str | None = None,
    batch_size_override: int | None = None,
    max_batches: int | None = None,
    triggered_by: User | None = None,
    request_ip: str | None = None,
) -> dict[str, Any]:
    started_at = utc_now_naive()
    ensure_default_policies(db)
    db.commit()

    run = RetentionRun(
        started_at=started_at,
        status="running",
        dry_run=bool(dry_run),
        summary_json=None,
        error_message=None,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    run_id = int(run.id)

    def _safe_telemetry(force_refresh: bool) -> dict[str, Any]:
        try:
            if triggered_by is None:
                force_refresh = True
            return get_retention_telemetry(db, force_refresh=force_refresh)
        except Exception:
            return {
                "collected_at": None,
                "overall_status": "unknown",
                "database": {"status": "unknown", "available": False},
                "disk": {"status": "unknown", "available": False, "mounts": [], "unavailable": []},
                "guardrails": {},
            }

    telemetry_start = _safe_telemetry(False)
    results: list[dict[str, Any]] = []
    fatal_error: str | None = None
    try:
        stmt = select(RetentionPolicy).order_by(RetentionPolicy.id.asc())
        if policy_id is not None:
            stmt = stmt.where(RetentionPolicy.id == policy_id)
        elif dataset_key:
            stmt = stmt.where(RetentionPolicy.dataset_key == dataset_key)
        else:
            stmt = stmt.where(RetentionPolicy.enabled.is_(True))
        policies = list(db.scalars(stmt).all())

        if not policies:
            fatal_error = "Nessuna policy di retention trovata o abilitata"
        else:
            for policy in policies:
                policy_key = str(policy.dataset_key)
                if not dry_run and not bool(policy.enabled):
                    results.append(
                        {
                            "dataset_key": policy_key,
                            "dataset_label": DATASET_DEFINITIONS.get(policy_key, {}).get(
                                "label", policy_key
                            ),
                            "mode": policy.mode,
                            "dry_run": False,
                            "raw_retention_days": int(policy.raw_retention_days or 0),
                            "rollup_retention_days": policy.rollup_retention_days,
                            "batch_size": int(policy.batch_size or 5000),
                            "estimated_rows": None,
                            "deleted_rows": 0,
                            "estimated_rollup_buckets": None,
                            "rolled_up_buckets": 0,
                            "estimated_rollup_delete_rows": None,
                            "rollup_deleted_rows": 0,
                            "batches": 0,
                            "status": "skipped",
                            "error": None,
                        }
                    )
                    continue
                try:
                    result = process_policy(
                        db,
                        policy,
                        dry_run=dry_run,
                        now=started_at,
                        batch_size_override=batch_size_override,
                        max_batches=max_batches,
                    )
                    if not dry_run:
                        current = db.get(RetentionPolicy, policy.id)
                        if current is not None:
                            current.last_run_at = utc_now_naive()
                            current.last_status = str(result.get("status") or "ok")
                            current.last_deleted_rows = int(result.get("deleted_rows") or 0) + int(
                                result.get("rollup_deleted_rows") or 0
                            )
                            db.commit()
                    results.append(result)
                except Exception as exc:
                    db.rollback()
                    error_text = sanitize_error_message(exc)
                    results.append(
                        {
                            "dataset_key": policy_key,
                            "dataset_label": DATASET_DEFINITIONS.get(policy_key, {}).get(
                                "label", policy_key
                            ),
                            "mode": policy.mode,
                            "dry_run": bool(dry_run),
                            "raw_retention_days": int(policy.raw_retention_days or 0),
                            "rollup_retention_days": policy.rollup_retention_days,
                            "batch_size": int(policy.batch_size or 5000),
                            "estimated_rows": None,
                            "deleted_rows": 0,
                            "estimated_rollup_buckets": None,
                            "rolled_up_buckets": 0,
                            "estimated_rollup_delete_rows": None,
                            "rollup_deleted_rows": 0,
                            "batches": 0,
                            "status": "failed",
                            "error": error_text,
                        }
                    )
                    if not dry_run:
                        try:
                            current = db.get(RetentionPolicy, policy.id)
                            if current is not None:
                                current.last_run_at = utc_now_naive()
                                current.last_status = "failed"
                                current.last_deleted_rows = 0
                                db.commit()
                        except Exception:
                            db.rollback()
    except Exception as exc:
        db.rollback()
        fatal_error = sanitize_error_message(exc)

    failed_count = sum(1 for item in results if item.get("status") == "failed")
    partial_count = sum(1 for item in results if item.get("status") == "partial")
    if fatal_error:
        overall_status = "failed"
    elif failed_count and failed_count < len(results):
        overall_status = "partial"
    elif failed_count and failed_count == len(results):
        overall_status = "failed"
    elif partial_count:
        overall_status = "partial"
    else:
        overall_status = "ok"

    finished_at = utc_now_naive()
    telemetry_end = _safe_telemetry(True)
    warnings: list[str] = []
    notices: list[str] = []
    for telemetry_item in (telemetry_start, telemetry_end):
        item_warnings, item_notices = telemetry_warnings(telemetry_item)
        for message in item_warnings:
            if message not in warnings:
                warnings.append(message)
        for message in item_notices:
            if message not in notices:
                notices.append(message)
    summary: dict[str, Any] = {
        "dry_run": bool(dry_run),
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_ms": max(0, int((finished_at - started_at).total_seconds() * 1000)),
        "batch_size_override": batch_size_override,
        "max_batches": max_batches,
        "datasets": results,
        "telemetry": compact_telemetry_for_log(telemetry_end),
        "warnings": warnings,
        "notices": notices,
    }
    error_messages = [
        f"{item.get('dataset_key')}: {item.get('error')}"
        for item in results
        if item.get("error")
    ]
    if fatal_error:
        error_messages.insert(0, fatal_error)
    error_message = sanitize_error_message(" | ".join(error_messages)) if error_messages else None

    try:
        current_run = db.get(RetentionRun, run_id)
        if current_run is not None:
            current_run.finished_at = finished_at
            current_run.status = overall_status
            current_run.summary_json = summary
            current_run.error_message = error_message
        summary_meta = {
            "run_id": run_id,
            "status": overall_status,
            "dry_run": bool(dry_run),
            "datasets": _compact_log_datasets(results),
            "warnings": warnings,
            "telemetry_status": telemetry_end.get("overall_status"),
        }
        if triggered_by is not None:
            action_user_id = triggered_by.id
            action_username = triggered_by.username
        else:
            action_user_id = None
            action_username = "retention-worker"
        db.add(
            ActionLog(
                user_id=action_user_id,
                username=action_username,
                action="retention.dry_run" if dry_run else "retention.run",
                entity_type="retention",
                entity_id=str(run_id),
                description=(
                    f"Dry-run retention #{run_id}: stato {overall_status}"
                    if dry_run
                    else f"Esecuzione retention #{run_id}: stato {overall_status}"
                ),
                metadata_json=summary_meta,
                ip_address=request_ip,
            )
        )
        if warnings:
            db.add(
                ActionLog(
                    user_id=action_user_id,
                    username=action_username,
                    action="retention.warning",
                    entity_type="retention",
                    entity_id=str(run_id),
                    description=sanitize_error_message("Avvisi retention: " + "; ".join(warnings)),
                    metadata_json={"run_id": run_id, "warnings": warnings, "notices": notices},
                    ip_address=request_ip,
                )
            )
        db.commit()
    except Exception as exc:
        db.rollback()
        # Best effort: keep run status failed if the final persist failed.
        try:
            current_run = db.get(RetentionRun, run_id)
            if current_run is not None:
                current_run.finished_at = finished_at
                current_run.status = "failed"
                current_run.error_message = sanitize_error_message(exc)
                db.commit()
        except Exception:
            db.rollback()
        overall_status = "failed"

    return {
        "run_id": run_id,
        "status": overall_status,
        "dry_run": bool(dry_run),
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": summary["duration_ms"],
        "error_message": error_message,
        "datasets": results,
        "telemetry": summary["telemetry"],
        "warnings": warnings,
        "notices": notices,
    }
