# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Controllo aggiornamenti GitHub via cache MariaDB: worker CLI con TTL, ETag/304,
# fallback releases/latest -> tags, version compare e dismiss per utente.
# Nessuna chiamata GitHub viene mai eseguita da login o pagine web.

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx
from packaging.version import InvalidVersion, Version
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.acl import is_user_admin
from app.core.config import settings
from app.models.models import ActionLog, SystemUpdateCheck, User, UserUpdateDismissal

DEFAULT_REPO = "michelep/Nidan-ng"
VALID_CHANNELS = ("stable", "prerelease", "tags")


class UpdateCheckError(Exception):
    pass


def update_check_settings() -> dict[str, Any]:
    raw_repo = str(getattr(settings, "UPDATE_CHECK_REPO", DEFAULT_REPO) or DEFAULT_REPO).strip()
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", raw_repo):
        raw_repo = DEFAULT_REPO
    channel = str(getattr(settings, "UPDATE_CHECK_CHANNEL", "stable") or "stable").strip().lower()
    if channel not in VALID_CHANNELS:
        channel = "stable"
    try:
        ttl_hours = int(getattr(settings, "UPDATE_CHECK_TTL_HOURS", 24))
    except (TypeError, ValueError):
        ttl_hours = 24
    ttl_hours = max(1, min(720, ttl_hours))
    try:
        timeout = float(getattr(settings, "UPDATE_CHECK_TIMEOUT_SEC", 5.0))
    except (TypeError, ValueError):
        timeout = 5.0
    timeout = max(1.0, min(60.0, timeout))
    token = str(getattr(settings, "GITHUB_TOKEN", "") or "").strip()
    return {
        "enabled": bool(getattr(settings, "UPDATE_CHECK_ENABLED", True)),
        "repo": raw_repo,
        "channel": channel,
        "ttl_hours": ttl_hours,
        "timeout_sec": timeout,
        "token": token,
        "current_version": str(settings.APP_VERSION or "0.0.0"),
    }


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _naive_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def normalize_version(raw: Any) -> str | None:
    text = str(raw or "").strip()
    if not text:
        return None
    text = text.lstrip("vV")
    match = re.search(r"\d+(?:\.\d+)+(?:[-+._A-Za-z0-9]*)", text)
    if not match:
        return None
    return match.group(0).strip("-_.")


def _version_obj(value: str) -> Version | None:
    normalized = normalize_version(value)
    if not normalized:
        return None
    try:
        return Version(normalized)
    except InvalidVersion:
        # Retry common prerelease formats (e.g. 0.0.7-rc1 -> 0.0.7rc1).
        try:
            return Version(re.sub(r"-([A-Za-z])", r"\1", normalized))
        except InvalidVersion:
            return None


def version_compare(current: str, latest: str) -> int:
    current_obj = _version_obj(current)
    latest_obj = _version_obj(latest)
    if current_obj is not None and latest_obj is not None:
        if latest_obj > current_obj:
            return 1
        if latest_obj < current_obj:
            return -1
        return 0
    current_norm = normalize_version(current) or str(current or "")
    latest_norm = normalize_version(latest) or str(latest or "")
    if latest_norm > current_norm:
        return 1
    if latest_norm < current_norm:
        return -1
    return 0


def is_update_available(latest: str | None, current: str | None = None) -> bool:
    if not latest:
        return False
    return version_compare(current or str(settings.APP_VERSION or "0.0.0"), latest) > 0


def sanitize_update_error(error: Any) -> str:
    value = str(error or "")
    value = re.sub(r"(?i)(authorization|token|bearer|password|secret|api[_-]?key)\s*[:=]\s*\S+", r"\1=***", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:300] or "Errore controllo aggiornamenti"


def _release_tag_url(repo: str, tag: str) -> str:
    return f"https://github.com/{repo}/releases/tag/{quote(str(tag), safe='')}"


def _parse_github_payload(payload: Any, endpoint: str, repo: str) -> tuple[str, str] | None:
    tag = None
    url = None
    if endpoint.startswith("releases/latest"):
        if isinstance(payload, dict):
            tag = payload.get("tag_name") or payload.get("name")
            url = payload.get("html_url")
    elif endpoint.startswith("releases"):
        if isinstance(payload, list):
            for entry in payload:
                if not isinstance(entry, dict) or entry.get("draft"):
                    continue
                tag = entry.get("tag_name") or entry.get("name")
                url = entry.get("html_url")
                if tag:
                    break
    elif endpoint.startswith("tags"):
        if isinstance(payload, list):
            for entry in payload:
                if not isinstance(entry, dict):
                    continue
                tag = entry.get("name")
                if tag:
                    break
    if not tag:
        return None
    normalized = normalize_version(tag)
    if not normalized:
        return None
    release_url = str(url or "").strip()
    if not release_url.startswith("https://github.com/"):
        release_url = _release_tag_url(repo, str(tag))
    return normalized, release_url


def _github_get(
    repo: str,
    endpoint: str,
    cfg: dict[str, Any],
    *,
    etag: str | None,
    transport: httpx.BaseTransport | None = None,
) -> tuple[int, Any, str | None]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"Nidan-ng/{cfg['current_version']}",
    }
    if cfg["token"]:
        headers["Authorization"] = f"Bearer {cfg['token']}"
    if etag:
        headers["If-None-Match"] = etag
    url = f"https://api.github.com/repos/{cfg['repo']}/{endpoint}"
    timeout = httpx.Timeout(cfg["timeout_sec"], connect=min(cfg["timeout_sec"], 5.0))
    try:
        client_kwargs: dict[str, Any] = {"timeout": timeout, "follow_redirects": False}
        if transport is not None:
            client_kwargs["transport"] = transport
        with httpx.Client(**client_kwargs) as client:
            response = client.get(url, headers=headers)
    except httpx.TimeoutException as exc:
        raise UpdateCheckError("Timeout controllo aggiornamenti GitHub") from exc
    except httpx.HTTPError as exc:
        raise UpdateCheckError("Errore comunicazione GitHub") from exc
    response_etag = response.headers.get("etag") or response.headers.get("ETag")
    if response.status_code == 304:
        return 304, None, response_etag
    if response.status_code != 200:
        return response.status_code, None, response_etag
    try:
        payload = response.json()
    except Exception as exc:
        raise UpdateCheckError("Risposta GitHub non valida") from exc
    return 200, payload, response_etag


def _fetch_latest_release(
    cfg: dict[str, Any],
    *,
    cached_etag: str | None,
    cached_latest: str | None,
    cached_url: str | None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    channel = cfg["channel"]
    if channel == "tags":
        endpoints = ["tags?per_page=1"]
    elif channel == "prerelease":
        endpoints = ["releases?per_page=10", "tags?per_page=1"]
    else:
        endpoints = ["releases/latest", "tags?per_page=1"]

    etag_to_send = cached_etag if cached_latest else None
    last_error: str | None = None
    fallback_used = False
    for index, endpoint in enumerate(endpoints):
        if index > 0:
            fallback_used = True
            etag_to_send = None
        status_code, payload, response_etag = _github_get(
            cfg["repo"], endpoint, cfg, etag=etag_to_send, transport=transport
        )
        if status_code == 304:
            if cached_latest:
                return {
                    "not_modified": True,
                    "latest_version": cached_latest,
                    "release_url": cached_url,
                    "etag": response_etag or cached_etag,
                    "fallback_used": fallback_used,
                }
            continue
        if status_code in (404, 422) or (status_code == 200 and not payload):
            last_error = f"GitHub API HTTP {status_code}" if status_code != 200 else "Nessuna release trovata"
            continue
        if status_code == 200:
            parsed = _parse_github_payload(payload, endpoint, cfg["repo"])
            if parsed is None:
                last_error = "Nessuna versione valida trovata su GitHub"
                if index + 1 < len(endpoints):
                    continue
                break
            latest_version, release_url = parsed
            return {
                "not_modified": False,
                "latest_version": latest_version,
                "release_url": release_url,
                "etag": response_etag,
                "fallback_used": fallback_used,
            }
        if status_code in (403, 429):
            raise UpdateCheckError(f"GitHub API HTTP {status_code} (rate limit o accesso negato)")
        raise UpdateCheckError(f"GitHub API HTTP {status_code}")
    raise UpdateCheckError(last_error or "Controllo aggiornamenti GitHub fallito")


def _serialize_check_row(row: SystemUpdateCheck | None, cfg: dict[str, Any]) -> dict[str, Any]:
    enabled = bool(cfg["enabled"])
    latest = row.latest_version if row is not None else None
    status = str(row.status or "unknown") if row is not None else "unknown"
    update_available = bool(
        enabled and row is not None and status == "ok" and is_update_available(latest, cfg["current_version"])
    )
    return {
        "enabled": enabled,
        "repo": cfg["repo"],
        "channel": cfg["channel"],
        "current_version": cfg["current_version"],
        "latest_version": latest,
        "release_url": row.release_url if row is not None else None,
        "status": status,
        "last_error": row.last_error if row is not None else None,
        "notified_version": row.notified_version if row is not None else None,
        "checked_at": row.checked_at if row is not None else None,
        "update_available": update_available,
        "cache_present": row is not None,
        "ttl_hours": int(cfg["ttl_hours"]),
    }


def _cache_is_fresh(row: SystemUpdateCheck | None, cfg: dict[str, Any], now: datetime) -> bool:
    if row is None or row.checked_at is None:
        return False
    if str(row.current_version or "") != str(cfg["current_version"]):
        return False
    checked = _naive_utc(row.checked_at)
    now_naive = _naive_utc(now)
    if checked is None or now_naive is None:
        return False
    return (now_naive - checked) < timedelta(hours=int(cfg["ttl_hours"]))


def check_updates(
    db: Session,
    *,
    dry_run: bool = False,
    force: bool = False,
    now: datetime | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    cfg = update_check_settings()
    now_utc = now or _utc_now()
    now_naive = _naive_utc(now_utc) or _naive_utc(_utc_now())
    row = db.scalar(
        select(SystemUpdateCheck).where(
            SystemUpdateCheck.repo == cfg["repo"],
            SystemUpdateCheck.channel == cfg["channel"],
        )
    )
    if not cfg["enabled"]:
        summary = _serialize_check_row(row, cfg)
        summary.update({"dry_run": bool(dry_run), "skipped_ttl": False, "not_modified": False, "fallback_used": False})
        return summary
    if not force and _cache_is_fresh(row, cfg, now_utc):
        summary = _serialize_check_row(row, cfg)
        summary.update({"dry_run": bool(dry_run), "skipped_ttl": True, "not_modified": False, "fallback_used": False})
        return summary

    cached_etag = row.etag if row is not None else None
    cached_latest = row.latest_version if row is not None else None
    cached_url = row.release_url if row is not None else None
    try:
        fetched = _fetch_latest_release(
            cfg,
            cached_etag=cached_etag,
            cached_latest=cached_latest,
            cached_url=cached_url,
            transport=transport,
        )
    except UpdateCheckError as exc:
        error_text = sanitize_update_error(exc)
        if not dry_run:
            if row is None:
                row = SystemUpdateCheck(
                    repo=cfg["repo"],
                    channel=cfg["channel"],
                    current_version=cfg["current_version"],
                    status="error",
                    last_error=error_text,
                    checked_at=now_naive,
                )
                db.add(row)
            else:
                row.current_version = cfg["current_version"]
                row.status = "error"
                row.last_error = error_text
                row.checked_at = now_naive
            db.add(
                ActionLog(
                    user_id=None,
                    username="update-worker",
                    action="update.check",
                    entity_type="system_update",
                    entity_id=None,
                    description=f"Controllo aggiornamenti fallito: {error_text}",
                    metadata_json={"repo": cfg["repo"], "channel": cfg["channel"], "status": "error"},
                )
            )
            db.commit()
        summary = _serialize_check_row(row, cfg)
        summary.update(
            {
                "dry_run": bool(dry_run),
                "skipped_ttl": False,
                "not_modified": False,
                "fallback_used": False,
                "status": "error",
                "last_error": error_text,
            }
        )
        return summary

    latest_version = fetched["latest_version"]
    release_url = fetched["release_url"]
    not_modified = bool(fetched.get("not_modified"))
    if not dry_run:
        if row is None:
            row = SystemUpdateCheck(
                repo=cfg["repo"],
                channel=cfg["channel"],
                current_version=cfg["current_version"],
                latest_version=latest_version,
                release_url=release_url,
                etag=fetched.get("etag"),
                status="ok",
                last_error=None,
                checked_at=now_naive,
            )
            db.add(row)
        else:
            row.current_version = cfg["current_version"]
            row.latest_version = latest_version
            row.release_url = release_url
            if fetched.get("etag"):
                row.etag = fetched["etag"]
            row.status = "ok"
            row.last_error = None
            row.checked_at = now_naive
        db.add(
            ActionLog(
                user_id=None,
                username="update-worker",
                action="update.check",
                entity_type="system_update",
                entity_id=None,
                description=(
                    f"Controllo aggiornamenti: current={cfg['current_version']} "
                    f"latest={latest_version} status=ok"
                ),
                metadata_json={
                    "repo": cfg["repo"],
                    "channel": cfg["channel"],
                    "current_version": cfg["current_version"],
                    "latest_version": latest_version,
                    "not_modified": not_modified,
                    "fallback_used": bool(fetched.get("fallback_used")),
                    "update_available": is_update_available(latest_version, cfg["current_version"]),
                },
            )
        )
        db.commit()
        db.refresh(row)
    summary = _serialize_check_row(row, cfg)
    summary.update(
        {
            "dry_run": bool(dry_run),
            "skipped_ttl": False,
            "not_modified": not_modified,
            "fallback_used": bool(fetched.get("fallback_used")),
            "latest_version": latest_version,
            "release_url": release_url,
            "status": "ok",
            "last_error": None,
            "checked_at": now_naive,
            "update_available": bool(is_update_available(latest_version, cfg["current_version"])),
        }
    )
    return summary


def get_update_status(db: Session, user: User) -> dict[str, Any]:
    cfg = update_check_settings()
    row = db.scalar(
        select(SystemUpdateCheck).where(
            SystemUpdateCheck.repo == cfg["repo"],
            SystemUpdateCheck.channel == cfg["channel"],
        )
    )
    payload = _serialize_check_row(row, cfg)
    latest = payload.get("latest_version")
    dismissal = None
    if latest:
        dismissal = db.scalar(
            select(UserUpdateDismissal).where(
                UserUpdateDismissal.user_id == user.id,
                UserUpdateDismissal.dismissed_version == latest,
            )
        )
    payload["dismissed"] = dismissal is not None
    payload["dismissed_version"] = dismissal.dismissed_version if dismissal is not None else None
    payload["is_stale"] = bool(
        row is not None and row.checked_at is not None and not _cache_is_fresh(row, cfg, _utc_now())
    )
    return payload


def dismiss_update_version(db: Session, user: User, version: str | None) -> dict[str, Any]:
    cfg = update_check_settings()
    clean = str(version or "").strip()
    if not clean:
        row = db.scalar(
            select(SystemUpdateCheck).where(
                SystemUpdateCheck.repo == cfg["repo"],
                SystemUpdateCheck.channel == cfg["channel"],
            )
        )
        clean = str(row.latest_version or "") if row is not None else ""
    if not clean or len(clean) > 32:
        raise UpdateCheckError("Versione aggiornamento non valida")
    dismissal = db.scalar(
        select(UserUpdateDismissal).where(
            UserUpdateDismissal.user_id == user.id,
            UserUpdateDismissal.dismissed_version == clean,
        )
    )
    now_naive = _naive_utc(_utc_now())
    if dismissal is None:
        dismissal = UserUpdateDismissal(
            user_id=user.id,
            dismissed_version=clean,
            dismissed_at=now_naive,
        )
        db.add(dismissal)
    else:
        dismissal.dismissed_at = now_naive
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action="update.dismiss",
            entity_type="system_update",
            entity_id=None,
            description=f"Notifica aggiornamento versione {clean} archiviata",
            metadata_json={"version": clean},
        )
    )
    db.commit()
    return {"dismissed": True, "version": clean}


def get_admin_update_notice(db: Session, user: User) -> dict[str, Any] | None:
    try:
        if not is_user_admin(db, user):
            return None
    except Exception:
        return None
    cfg = update_check_settings()
    if not cfg["enabled"]:
        return None
    row = db.scalar(
        select(SystemUpdateCheck).where(
            SystemUpdateCheck.repo == cfg["repo"],
            SystemUpdateCheck.channel == cfg["channel"],
        )
    )
    if row is None or row.status != "ok" or not row.latest_version:
        return None
    if not is_update_available(row.latest_version, cfg["current_version"]):
        return None
    if row.notified_version and row.notified_version == row.latest_version:
        return None
    return {
        "current_version": cfg["current_version"],
        "latest_version": row.latest_version,
        "release_url": row.release_url,
        "repo": cfg["repo"],
        "channel": cfg["channel"],
    }


def mark_update_notified(db: Session, version: str) -> None:
    if not version:
        return
    cfg = update_check_settings()
    row = db.scalar(
        select(SystemUpdateCheck).where(
            SystemUpdateCheck.repo == cfg["repo"],
            SystemUpdateCheck.channel == cfg["channel"],
        )
    )
    if row is not None:
        row.notified_version = str(version)[:32]
        row.updated_at = _naive_utc(_utc_now())
