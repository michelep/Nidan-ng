# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Telemetria DB/spazio disco per la Data Retention con cache TTL breve e fallback N/A.
# Non espone credenziali; i percorsi sono restituiti solo agli utenti autorizzati dalle API.

from __future__ import annotations

import copy
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings

_CACHE_LOCK = threading.Lock()
_CACHE_SNAPSHOT: dict[str, Any] | None = None
_CACHE_EPOCH: float = 0.0

PATH_LABELS: dict[str, str] = {
    "mariadb_datadir": "MariaDB datadir",
    "backup_export": "Export/Backup",
    "logs": "Logs",
}

DEFAULT_TELEMETRY_TTL_SECONDS = 120


def _float_setting(name: str, default: float) -> float:
    try:
        value = float(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default
    return value


def _int_setting(name: str, default: int) -> int:
    try:
        value = int(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default
    return value


def telemetry_ttl_seconds() -> int:
    ttl = _int_setting("RETENTION_TELEMETRY_CACHE_TTL_SECONDS", DEFAULT_TELEMETRY_TTL_SECONDS)
    return max(0, min(3600, ttl))


def backup_import_max_bytes() -> int:
    max_gb = _float_setting("RETENTION_BACKUP_IMPORT_MAX_GB", 5.0)
    if max_gb <= 0:
        return 0
    return int(max_gb * 1024 * 1024 * 1024)


def _status_label(status: str) -> dict[str, Any]:
    return {
        "status": status,
        "badge": {
            "ok": "up",
            "warning": "maintenance",
            "critical": "down",
            "unknown": "",
        }.get(status, ""),
    }


def _worst_status(statuses: list[str]) -> str:
    available = [status for status in statuses if status and status != "unknown"]
    if not available:
        return "unknown"
    if "critical" in available:
        return "critical"
    if "warning" in available:
        return "warning"
    return "ok"


def _db_status(size_bytes: int | None) -> str:
    if size_bytes is None:
        return "unknown"
    size_gb = size_bytes / (1024.0**3)
    critical_gb = _float_setting("RETENTION_DB_CRITICAL_GB", 100.0)
    warning_gb = _float_setting("RETENTION_DB_WARNING_GB", 50.0)
    if critical_gb > 0 and size_gb >= critical_gb:
        return "critical"
    if warning_gb > 0 and size_gb >= warning_gb:
        return "warning"
    return "ok"


def _disk_status(free_bytes: int, total_bytes: int) -> str:
    if total_bytes <= 0:
        return "unknown"
    free_percent = (free_bytes / total_bytes) * 100.0
    free_gb = free_bytes / (1024.0**3)
    critical_pct = _float_setting("RETENTION_DISK_CRITICAL_FREE_PERCENT", 5.0)
    warning_pct = _float_setting("RETENTION_DISK_WARNING_FREE_PERCENT", 15.0)
    critical_gb = _float_setting("RETENTION_DISK_CRITICAL_FREE_GB", 5.0)
    warning_gb = _float_setting("RETENTION_DISK_WARNING_FREE_GB", 20.0)
    if free_percent <= critical_pct or free_gb <= critical_gb:
        return "critical"
    if free_percent <= warning_pct or free_gb <= warning_gb:
        return "warning"
    return "ok"


def _collect_database_metrics(db: Session, top_limit: int) -> dict[str, Any]:
    thresholds = {
        "warning_gb": _float_setting("RETENTION_DB_WARNING_GB", 50.0),
        "critical_gb": _float_setting("RETENTION_DB_CRITICAL_GB", 100.0),
    }
    result: dict[str, Any] = {
        "available": False,
        "status": "unknown",
        "size_bytes": None,
        "data_bytes": None,
        "index_bytes": None,
        "free_bytes": None,
        "table_count": None,
        "top_tables": [],
        "thresholds": thresholds,
        "trend": {"available": False},
        "error": None,
    }
    try:
        rows = db.execute(
            text(
                "SELECT TABLE_NAME, TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH, DATA_FREE "
                "FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'"
            )
        ).mappings().all()
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        dialect = ""
        try:
            dialect = str(db.get_bind().dialect.name or "")
        except Exception:
            dialect = ""
        result["error"] = "unavailable" if dialect in ("mysql", "mariadb") else "unsupported_dialect"
        return result

    tables: list[dict[str, Any]] = []
    total_data = 0
    total_index = 0
    total_free = 0
    for row in rows:
        data_bytes = int(row.get("DATA_LENGTH") or 0)
        index_bytes = int(row.get("INDEX_LENGTH") or 0)
        free_bytes = int(row.get("DATA_FREE") or 0)
        total_bytes = data_bytes + index_bytes
        total_data += data_bytes
        total_index += index_bytes
        total_free += free_bytes
        tables.append(
            {
                "table_name": str(row.get("TABLE_NAME") or ""),
                "rows_estimate": int(row.get("TABLE_ROWS") or 0),
                "data_bytes": data_bytes,
                "index_bytes": index_bytes,
                "size_bytes": total_bytes,
                "free_bytes": free_bytes,
            }
        )
    tables.sort(key=lambda item: (item["size_bytes"], item["free_bytes"], item["table_name"]), reverse=True)
    total_size = total_data + total_index
    for table in tables:
        table["percent_of_db"] = round((table["size_bytes"] / total_size) * 100.0, 2) if total_size > 0 else 0.0

    if not rows:
        result["error"] = "no_tables"
        return result
    result.update(
        {
            "available": True,
            "size_bytes": total_size,
            "data_bytes": total_data,
            "index_bytes": total_index,
            "free_bytes": total_free,
            "table_count": len(tables),
            "top_tables": tables[: max(1, min(50, top_limit))],
            "status": _db_status(total_size),
        }
    )
    return result


def _query_datadir(db: Session) -> str:
    try:
        value = db.execute(text("SELECT @@datadir")).scalar()
        if value:
            return str(value)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    return os.environ.get("NIDAN_MYSQL_DATADIR") or "/var/lib/mysql"


def _resolve_existing_path(raw_path: str) -> Path | None:
    if not raw_path:
        return None
    try:
        path = Path(raw_path).expanduser()
        if path.exists():
            return path if path.is_dir() else path.parent
        current = path
        while not current.exists() and current != current.parent:
            current = current.parent
        return current if current.exists() else None
    except OSError:
        return None


def _find_mount_point(path: Path) -> str:
    try:
        resolved = path.resolve()
        current = resolved
        device = os.stat(current).st_dev
        while current != current.parent:
            parent = current.parent
            try:
                if os.stat(parent).st_dev != device:
                    break
            except OSError:
                break
            current = parent
        return str(current)
    except OSError:
        return str(path)


def _disk_path_metrics(raw_path: str) -> dict[str, Any] | None:
    resolved = _resolve_existing_path(raw_path)
    if resolved is None:
        return None
    try:
        stat = os.statvfs(str(resolved))
        fragment_size = int(getattr(stat, "f_frsize", 0) or getattr(stat, "f_bsize", 0) or 0)
        total_bytes = int(stat.f_blocks) * fragment_size
        free_bytes = int(stat.f_bavail) * fragment_size
        if total_bytes <= 0 or fragment_size <= 0:
            return None
        used_bytes = max(0, total_bytes - free_bytes)
        free_percent = round((free_bytes / total_bytes) * 100.0, 2)
        used_percent = round((used_bytes / total_bytes) * 100.0, 2)
        status = _disk_status(free_bytes, total_bytes)
        return {
            "mount": _find_mount_point(resolved),
            "path": raw_path,
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
            "used_bytes": used_bytes,
            "free_percent": free_percent,
            "used_percent": used_percent,
            "status": status,
        }
    except (OSError, PermissionError, ValueError):
        return None


def _collect_disk_metrics(db: Session) -> dict[str, Any]:
    backend_dir = Path(__file__).resolve().parents[2]
    default_backup_dir = str(backend_dir / "backups")
    default_log_dir = str(backend_dir / "logs")
    backup_dir = str(getattr(settings, "BACKUP_EXPORT_DIR", "") or "").strip() or default_backup_dir
    log_dir = str(getattr(settings, "LOG_DIR", "") or "").strip() or default_log_dir
    targets = [
        ("mariadb_datadir", _query_datadir(db)),
        ("backup_export", backup_dir),
        ("logs", log_dir),
    ]
    thresholds = {
        "warning_free_percent": _float_setting("RETENTION_DISK_WARNING_FREE_PERCENT", 15.0),
        "critical_free_percent": _float_setting("RETENTION_DISK_CRITICAL_FREE_PERCENT", 5.0),
        "warning_free_gb": _float_setting("RETENTION_DISK_WARNING_FREE_GB", 20.0),
        "critical_free_gb": _float_setting("RETENTION_DISK_CRITICAL_FREE_GB", 5.0),
    }
    mounts_by_key: dict[str, dict[str, Any]] = {}
    unavailable: list[dict[str, Any]] = []
    for label, configured_path in targets:
        metrics = _disk_path_metrics(configured_path)
        if metrics is None:
            unavailable.append(
                {
                    "label": label,
                    "label_text": PATH_LABELS.get(label, label),
                    "path": configured_path,
                    "status": "unknown",
                }
            )
            continue
        key = metrics["mount"]
        existing = mounts_by_key.get(key)
        if existing is None:
            metrics["labels"] = [label]
            metrics["paths"] = [configured_path]
            mounts_by_key[key] = metrics
        else:
            if label not in existing["labels"]:
                existing["labels"].append(label)
            if configured_path not in existing["paths"]:
                existing["paths"].append(configured_path)

    mounts = list(mounts_by_key.values())
    for mount in mounts:
        mount["label_texts"] = [PATH_LABELS.get(label, label) for label in mount["labels"]]
    disk_status = _worst_status([str(mount.get("status") or "unknown") for mount in mounts])
    return {
        "available": bool(mounts),
        "status": disk_status,
        "mounts": mounts,
        "unavailable": unavailable,
        "thresholds": thresholds,
    }


def _compute_trend(
    current_db: dict[str, Any],
    previous_snapshot: dict[str, Any] | None,
    previous_epoch: float,
    now_epoch: float,
) -> dict[str, Any]:
    if not previous_snapshot:
        return {"available": False}
    previous_db = previous_snapshot.get("database")
    if not isinstance(previous_db, dict):
        return {"available": False}
    current_size = current_db.get("size_bytes")
    previous_size = previous_db.get("size_bytes")
    if current_size is None or previous_size is None or previous_epoch <= 0:
        return {"available": False}
    elapsed = max(1.0, now_epoch - previous_epoch)
    delta_bytes = int(current_size) - int(previous_size)
    delta_percent = round((delta_bytes / previous_size) * 100.0, 2) if previous_size > 0 else None
    bytes_per_hour = round(delta_bytes / (elapsed / 3600.0), 1)
    if delta_bytes > 0:
        direction = "up"
    elif delta_bytes < 0:
        direction = "down"
    else:
        direction = "stable"
    return {
        "available": True,
        "direction": direction,
        "delta_bytes": delta_bytes,
        "delta_percent": delta_percent,
        "bytes_per_hour": bytes_per_hour,
        "previous_collected_at": previous_snapshot.get("collected_at"),
    }


def _build_snapshot(db: Session) -> dict[str, Any]:
    now_epoch = time.time()
    collected_at = datetime.now(timezone.utc).isoformat()
    top_limit = _int_setting("RETENTION_TOP_TABLES_LIMIT", 10)
    database = _collect_database_metrics(db, top_limit)
    disk = _collect_disk_metrics(db)
    database["trend"] = {"available": False}
    guardrail_max_bytes = backup_import_max_bytes()
    guardrails = {
        "backup_import_max_bytes": guardrail_max_bytes,
        "backup_import_max_gb": _float_setting("RETENTION_BACKUP_IMPORT_MAX_GB", 5.0)
        if guardrail_max_bytes > 0
        else 0.0,
        "disk_warning": disk.get("status") in ("warning", "critical"),
        "disk_critical": disk.get("status") == "critical",
        "database_warning": database.get("status") in ("warning", "critical"),
        "database_critical": database.get("status") == "critical",
    }
    overall_status = _worst_status([str(database.get("status") or "unknown"), str(disk.get("status") or "unknown")])
    return {
        "collected_at": collected_at,
        "collected_epoch": now_epoch,
        "overall_status": overall_status,
        "database": database,
        "disk": disk,
        "guardrails": guardrails,
        "status_badges": {
            "database": _status_label(str(database.get("status") or "unknown")),
            "disk": _status_label(str(disk.get("status") or "unknown")),
            "overall": _status_label(overall_status),
        },
    }


def get_retention_telemetry(
    db: Session,
    *,
    force_refresh: bool = False,
    ttl_seconds: int | None = None,
) -> dict[str, Any]:
    global _CACHE_SNAPSHOT, _CACHE_EPOCH
    ttl = telemetry_ttl_seconds() if ttl_seconds is None else max(0, int(ttl_seconds))
    now_epoch = time.time()
    with _CACHE_LOCK:
        cached = _CACHE_SNAPSHOT
        age = max(0.0, now_epoch - _CACHE_EPOCH) if _CACHE_EPOCH > 0 else 0.0
        if cached is not None and not force_refresh and ttl > 0 and age < ttl:
            response = copy.deepcopy(cached)
            response["cache"] = {
                "ttl_seconds": ttl,
                "cached": True,
                "age_seconds": round(age, 1),
            }
            return response

        previous_snapshot = cached
        previous_epoch = _CACHE_EPOCH
        snapshot = _build_snapshot(db)
        snapshot["database"]["trend"] = _compute_trend(
            snapshot["database"], previous_snapshot, previous_epoch, snapshot["collected_epoch"]
        )
        _CACHE_SNAPSHOT = copy.deepcopy(snapshot)
        _CACHE_EPOCH = snapshot["collected_epoch"]
        response = copy.deepcopy(snapshot)
        response["cache"] = {
            "ttl_seconds": ttl,
            "cached": False,
            "age_seconds": 0.0,
        }
        return response


def clear_telemetry_cache() -> None:
    global _CACHE_SNAPSHOT, _CACHE_EPOCH
    with _CACHE_LOCK:
        _CACHE_SNAPSHOT = None
        _CACHE_EPOCH = 0.0


def compact_telemetry_for_log(telemetry: dict[str, Any]) -> dict[str, Any]:
    database = telemetry.get("database") if isinstance(telemetry.get("database"), dict) else {}
    disk = telemetry.get("disk") if isinstance(telemetry.get("disk"), dict) else {}
    trend = database.get("trend") if isinstance(database.get("trend"), dict) else {}
    mounts = []
    for mount in disk.get("mounts") or []:
        if not isinstance(mount, dict):
            continue
        mounts.append(
            {
                "labels": mount.get("labels") or [],
                "status": mount.get("status"),
                "free_percent": mount.get("free_percent"),
                "free_bytes": mount.get("free_bytes"),
                "total_bytes": mount.get("total_bytes"),
            }
        )
    return {
        "collected_at": telemetry.get("collected_at"),
        "overall_status": telemetry.get("overall_status"),
        "database": {
            "available": bool(database.get("available")),
            "status": database.get("status"),
            "size_bytes": database.get("size_bytes"),
            "free_bytes": database.get("free_bytes"),
            "table_count": database.get("table_count"),
            "trend_available": bool(trend.get("available")),
            "trend_delta_bytes": trend.get("delta_bytes"),
            "trend_bytes_per_hour": trend.get("bytes_per_hour"),
        },
        "disk": {
            "available": bool(disk.get("available")),
            "status": disk.get("status"),
            "mounts": mounts,
            "unavailable_labels": [
                item.get("label")
                for item in (disk.get("unavailable") or [])
                if isinstance(item, dict)
            ],
        },
        "guardrails": telemetry.get("guardrails") or {},
    }


def telemetry_warnings(telemetry: dict[str, Any]) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    notices: list[str] = []
    database = telemetry.get("database") if isinstance(telemetry.get("database"), dict) else {}
    disk = telemetry.get("disk") if isinstance(telemetry.get("disk"), dict) else {}
    db_status = str(database.get("status") or "unknown")
    size_bytes = database.get("size_bytes")
    if db_status == "critical":
        size_gb = (float(size_bytes) / (1024.0**3)) if size_bytes is not None else 0.0
        warnings.append(f"Database size critical ({size_gb:.2f} GB)")
    elif db_status == "warning":
        size_gb = (float(size_bytes) / (1024.0**3)) if size_bytes is not None else 0.0
        notices.append(f"Database size warning ({size_gb:.2f} GB)")
    for mount in disk.get("mounts") or []:
        if not isinstance(mount, dict):
            continue
        labels = ", ".join(PATH_LABELS.get(str(label), str(label)) for label in (mount.get("labels") or []))
        status = str(mount.get("status") or "unknown")
        free_percent = mount.get("free_percent")
        free_text = f"{float(free_percent):.1f}% free" if free_percent is not None else "free space N/A"
        if status == "critical":
            warnings.append(f"Disk space critical on {labels or 'mount'} ({free_text})")
        elif status == "warning":
            notices.append(f"Disk space warning on {labels or 'mount'} ({free_text})")
    return warnings, notices
