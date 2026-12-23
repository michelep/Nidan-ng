# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Admin-only full database JSON export/import and recovery helpers for Nidan-ng.

"""Admin-only database backup/restore API endpoints."""

from __future__ import annotations

import base64
import json
from datetime import date, datetime, time, timezone
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.acl import is_user_admin
from app.core.config import settings
from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import ActionLog, User
from app.retention.telemetry import backup_import_max_bytes

backup_router = APIRouter(prefix="/api/v1/backup", tags=["backup"])

BACKUP_FORMAT = "nidan-backup"


def require_admin(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    if not is_user_admin(db, current_user):
        raise HTTPException(status_code=403, detail="Unauthorized")
    return current_user


def _quote_identifier(value: str) -> str:
    return "`" + str(value).replace("`", "``") + "`"


def _serialize_value(value: Any) -> Any:
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.isoformat(sep=" ")
    if isinstance(value, (date, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__nidan_bytes__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, dict):
        return {str(key): _serialize_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize_value(item) for item in value]
    return value


def _deserialize_for_db(value: Any) -> Any:
    if isinstance(value, dict) and set(value.keys()) == {"__nidan_bytes__"}:
        try:
            return base64.b64decode(str(value.get("__nidan_bytes__") or ""))
        except Exception:
            return b""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, bool):
        return 1 if value else 0
    return value


def _configuration_snapshot() -> dict[str, Any]:
    return {
        "app_name": settings.APP_NAME,
        "app_version": settings.APP_VERSION,
        "auth_provider": settings.AUTH_PROVIDER,
        "access_token_expire_minutes": settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        "scan_job_timeout_minutes": settings.SCAN_JOB_TIMEOUT_MINUTES,
        "intel": {
            "sync_interval_seconds": settings.INTEL_SYNC_INTERVAL_SECONDS,
            "sync_lookback_hours": settings.INTEL_SYNC_LOOKBACK_HOURS,
            "sync_overlap_minutes": settings.INTEL_SYNC_OVERLAP_MINUTES,
            "nvd_api_base_url": settings.NVD_API_BASE_URL,
            "cisa_kev_feed_url": settings.CISA_KEV_FEED_URL,
        },
        "ldap": {
            "server_uri": settings.LDAP_SERVER_URI,
            "base_dn": settings.LDAP_BASE_DN,
            "user_dn_template": settings.LDAP_USER_DN_TEMPLATE,
            "search_filter": settings.LDAP_SEARCH_FILTER,
            "default_role": settings.LDAP_DEFAULT_ROLE,
            "admin_group": settings.LDAP_ADMIN_GROUP,
            "operator_group": settings.LDAP_OPERATOR_GROUP,
        },
        "snmp": {
            "encryption_key_configured": bool(settings.SNMP_ENCRYPTION_KEY),
        },
        "secrets_excluded": [
            "DATABASE_URL",
            "JWT_SECRET_KEY",
            "SNMP_ENCRYPTION_KEY",
            "NVD_API_KEY",
            "LDAP bind credentials (not stored in application settings)",
        ],
    }


@backup_router.get("/export")
def export_database(
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inspector = inspect(db.get_bind())
    tables = sorted(inspector.get_table_names())
    dump_tables: dict[str, Any] = {}
    total_rows = 0
    for table in tables:
        quoted = _quote_identifier(table)
        columns = [str(col["name"]) for col in inspector.get_columns(table)]
        rows = db.execute(text(f"SELECT * FROM {quoted}")).mappings().all()
        serialized_rows = [
            {column: _serialize_value(row.get(column)) for column in columns}
            for row in rows
        ]
        total_rows += len(serialized_rows)
        dump_tables[table] = {
            "columns": columns,
            "rows": serialized_rows,
        }

    db.add(
        ActionLog(
            user_id=current_user.id,
            username=current_user.username,
            action="backup.export",
            entity_type="system",
            description=f"Esportato backup database JSON ({len(tables)} tabelle, {total_rows} righe)",
            metadata_json={"tables": len(tables), "rows": total_rows},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()

    return {
        "format": BACKUP_FORMAT,
        "version": settings.APP_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "database": {
            "dialect": db.get_bind().dialect.name,
            "tables": dump_tables,
        },
        "configuration": _configuration_snapshot(),
        "stats": {
            "tables": len(tables),
            "rows": total_rows,
        },
    }


@backup_router.post("/import")
def import_database(
    payload: dict[str, Any],
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not isinstance(payload, dict) or payload.get("format") != BACKUP_FORMAT:
        raise HTTPException(status_code=400, detail="Formato backup non valido o non supportato")
    max_bytes = backup_import_max_bytes()
    if max_bytes > 0:
        try:
            payload_size = len(json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"))
        except Exception:
            payload_size = None
        if payload_size is not None and payload_size > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    "Backup troppo grande per il ripristino: "
                    f"{payload_size / (1024 ** 3):.2f} GB > limite "
                    f"{max_bytes / (1024 ** 3):.2f} GB"
                ),
            )
    database_payload = payload.get("database")
    if not isinstance(database_payload, dict):
        raise HTTPException(status_code=400, detail="Sezione database mancante nel backup")
    tables_payload = database_payload.get("tables")
    if not isinstance(tables_payload, dict) or not tables_payload:
        raise HTTPException(status_code=400, detail="Nessuna tabella presente nel backup")

    inspector = inspect(db.get_bind())
    existing_tables = set(inspector.get_table_names())
    existing_columns: dict[str, set[str]] = {}
    for table in tables_payload:
        if not isinstance(table, str) or table not in existing_tables:
            raise HTTPException(status_code=400, detail=f"Tabella non compatibile o mancante: {table}")
        existing_columns[table] = {str(col["name"]) for col in inspector.get_columns(table)}

    ordered_tables = sorted(tables_payload.keys())
    validated: dict[str, tuple[list[str], list[dict[str, Any]]]] = {}
    for table in ordered_tables:
        entry = tables_payload.get(table)
        if not isinstance(entry, dict):
            raise HTTPException(status_code=400, detail=f"Formato tabella non valido: {table}")
        columns = entry.get("columns")
        rows = entry.get("rows")
        if not isinstance(columns, list) or not all(isinstance(col, str) for col in columns):
            raise HTTPException(status_code=400, detail=f"Colonne non valide per la tabella: {table}")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise HTTPException(status_code=400, detail=f"Righe non valide per la tabella: {table}")
        missing_columns = set(columns) - existing_columns[table]
        if missing_columns:
            raise HTTPException(
                status_code=400,
                detail=f"Colonne non compatibili nella tabella {table}: {sorted(missing_columns)}",
            )
        validated[table] = (columns, rows)

    dialect = db.get_bind().dialect.name
    fk_disabled = False
    table_rows: dict[str, int] = {}
    total_rows = 0
    db_error: SQLAlchemyError | None = None
    try:
        if dialect in ("mysql", "mariadb"):
            db.execute(text("SET FOREIGN_KEY_CHECKS = 0"))
            fk_disabled = True
        elif dialect == "sqlite":
            db.execute(text("PRAGMA foreign_keys = OFF"))
            fk_disabled = True

        for table in ordered_tables:
            db.execute(text(f"DELETE FROM {_quote_identifier(table)}"))

        for table in ordered_tables:
            columns, rows = validated[table]
            table_rows[table] = 0
            if not columns or not rows:
                continue
            quoted_table = _quote_identifier(table)
            quoted_columns = ", ".join(_quote_identifier(col) for col in columns)
            placeholders = ", ".join(f":v{index}" for index in range(len(columns)))
            insert_sql = text(f"INSERT INTO {quoted_table} ({quoted_columns}) VALUES ({placeholders})")
            for row in rows:
                params = {
                    f"v{index}": _deserialize_for_db(row.get(col))
                    for index, col in enumerate(columns)
                }
                db.execute(insert_sql, params)
                table_rows[table] += 1
                total_rows += 1

        if dialect in ("mysql", "mariadb"):
            db.execute(text("SET FOREIGN_KEY_CHECKS = 1"))
            fk_disabled = False
        elif dialect == "sqlite":
            db.execute(text("PRAGMA foreign_keys = ON"))
            fk_disabled = False

        db.add(
            ActionLog(
                user_id=current_user.id,
                username=current_user.username,
                action="backup.import",
                entity_type="system",
                description=f"Ripristinato backup database JSON ({len(ordered_tables)} tabelle, {total_rows} righe)",
                metadata_json={
                    "tables": len(ordered_tables),
                    "rows": total_rows,
                    "configuration_included": "configuration" in payload,
                },
                ip_address=request.client.host if request.client else None,
            )
        )
        db.commit()
        db.expire_all()
    except SQLAlchemyError as exc:
        db.rollback()
        db_error = exc
    finally:
        if fk_disabled:
            try:
                if dialect in ("mysql", "mariadb"):
                    db.execute(text("SET FOREIGN_KEY_CHECKS = 1"))
                elif dialect == "sqlite":
                    db.execute(text("PRAGMA foreign_keys = ON"))
                db.commit()
            except Exception:
                db.rollback()

    if db_error is not None:
        raise HTTPException(
            status_code=400,
            detail=f"Errore ripristino database: {str(db_error)[:300]}",
        )

    return {
        "imported": True,
        "tables": len(ordered_tables),
        "rows": total_rows,
        "table_rows": table_rows,
        "configuration_included": isinstance(payload.get("configuration"), dict),
    }
