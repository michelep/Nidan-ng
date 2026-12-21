# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Centralized maintenance window evaluation (mute rules) for events, acknowledgements,
# notifications, webhooks and dashboards. All stored/compared timestamps are naive UTC.

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.models.models import (
    ChangeHostLink,
    Host,
    HostMonitor,
    MaintenanceWindow,
    ScanNetwork,
)


def utc_now_naive(value: datetime | None = None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    return to_utc_naive(value)


def to_utc_naive(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def effective_window_status(window: MaintenanceWindow, now: datetime | None = None) -> str:
    reference = utc_now_naive(now)
    if str(window.status or "") == "cancelled":
        return "cancelled"
    if str(window.status or "") == "expired":
        return "expired"
    if not bool(window.is_active):
        return "cancelled"
    if window.ends_at is not None and utc_now_naive(window.ends_at) <= reference:
        return "expired"
    if window.starts_at is not None and utc_now_naive(window.starts_at) <= reference:
        return "active"
    return "scheduled"


def serialize_window(window: MaintenanceWindow, *, now: datetime | None = None) -> dict[str, Any]:
    return {
        "id": window.id,
        "name": window.name,
        "reason": window.reason,
        "scope_type": window.scope_type,
        "scope_id": window.scope_id,
        "change_request_id": window.change_request_id,
        "starts_at": window.starts_at,
        "ends_at": window.ends_at,
        "is_active": bool(window.is_active),
        "status": effective_window_status(window, now),
        "suppress_notifications": bool(window.suppress_notifications),
        "suppress_ack_actionable": bool(window.suppress_ack_actionable),
        "created_by": window.created_by,
        "created_at": window.created_at,
        "updated_at": window.updated_at,
    }


def _resolve_scope_context(
    db: Session,
    *,
    host_id: int | None = None,
    network_id: int | None = None,
    site_id: int | None = None,
    change_request_id: int | None = None,
    monitor_id: int | None = None,
) -> tuple[int | None, int | None, int | None, set[int]]:
    if host_id is None and monitor_id is not None:
        monitor = db.get(HostMonitor, monitor_id)
        if monitor is not None:
            host_id = monitor.host_id
    if host_id is not None:
        host = db.get(Host, host_id)
        if host is not None:
            if network_id is None:
                network_id = host.network_id
            if site_id is None:
                site_id = host.site_id
    if network_id is not None:
        network = db.get(ScanNetwork, network_id)
        if network is not None and site_id is None:
            site_id = network.site_id
    change_ids: set[int] = set()
    if change_request_id is not None:
        change_ids.add(int(change_request_id))
    if host_id is not None:
        linked = db.scalars(
            select(ChangeHostLink.change_id).where(ChangeHostLink.host_id == host_id)
        ).all()
        change_ids.update(int(value) for value in linked if value is not None)
    return host_id, network_id, site_id, change_ids


def active_windows(
    db: Session,
    *,
    at: datetime | None = None,
    suppress_notifications_only: bool = False,
    suppress_ack_only: bool = False,
) -> list[MaintenanceWindow]:
    now = utc_now_naive(at)
    stmt = select(MaintenanceWindow).where(
        MaintenanceWindow.is_active.is_(True),
        MaintenanceWindow.status.notin_(("cancelled", "expired")),
        MaintenanceWindow.starts_at <= now,
        MaintenanceWindow.ends_at > now,
    )
    if suppress_notifications_only:
        stmt = stmt.where(MaintenanceWindow.suppress_notifications.is_(True))
    if suppress_ack_only:
        stmt = stmt.where(MaintenanceWindow.suppress_ack_actionable.is_(True))
    return list(db.scalars(stmt.order_by(MaintenanceWindow.starts_at.desc(), MaintenanceWindow.id.desc())).all())


def get_active_maintenance_windows(
    db: Session,
    *,
    host_id: int | None = None,
    network_id: int | None = None,
    site_id: int | None = None,
    change_request_id: int | None = None,
    monitor_id: int | None = None,
    at: datetime | None = None,
) -> list[MaintenanceWindow]:
    now = utc_now_naive(at)
    host_id, network_id, site_id, change_ids = _resolve_scope_context(
        db,
        host_id=host_id,
        network_id=network_id,
        site_id=site_id,
        change_request_id=change_request_id,
        monitor_id=monitor_id,
    )
    scope_conditions: list[Any] = [MaintenanceWindow.scope_type == "global"]
    if host_id is not None:
        scope_conditions.append(
            and_(MaintenanceWindow.scope_type == "host", MaintenanceWindow.scope_id == host_id)
        )
    if network_id is not None:
        scope_conditions.append(
            and_(MaintenanceWindow.scope_type == "network", MaintenanceWindow.scope_id == network_id)
        )
    if site_id is not None:
        scope_conditions.append(
            and_(MaintenanceWindow.scope_type == "site", MaintenanceWindow.scope_id == site_id)
        )
    if change_ids:
        scope_conditions.append(
            and_(
                MaintenanceWindow.scope_type == "change_request",
                or_(
                    MaintenanceWindow.scope_id.in_(change_ids),
                    MaintenanceWindow.change_request_id.in_(change_ids),
                ),
            )
        )
    stmt = (
        select(MaintenanceWindow)
        .where(
            MaintenanceWindow.is_active.is_(True),
            MaintenanceWindow.status.notin_(("cancelled", "expired")),
            MaintenanceWindow.starts_at <= now,
            MaintenanceWindow.ends_at > now,
            or_(*scope_conditions),
        )
        .order_by(MaintenanceWindow.starts_at.desc(), MaintenanceWindow.id.desc())
    )
    return list(db.scalars(stmt).all())


def is_in_maintenance_window(
    db: Session,
    *,
    host_id: int | None = None,
    network_id: int | None = None,
    site_id: int | None = None,
    change_request_id: int | None = None,
    monitor_id: int | None = None,
    at: datetime | None = None,
) -> MaintenanceWindow | None:
    windows = get_active_maintenance_windows(
        db,
        host_id=host_id,
        network_id=network_id,
        site_id=site_id,
        change_request_id=change_request_id,
        monitor_id=monitor_id,
        at=at,
    )
    return windows[0] if windows else None


def maintenance_context(
    db: Session,
    *,
    host_id: int | None = None,
    network_id: int | None = None,
    site_id: int | None = None,
    change_request_id: int | None = None,
    monitor_id: int | None = None,
    at: datetime | None = None,
) -> dict[str, Any]:
    now = utc_now_naive(at)
    windows = get_active_maintenance_windows(
        db,
        host_id=host_id,
        network_id=network_id,
        site_id=site_id,
        change_request_id=change_request_id,
        monitor_id=monitor_id,
        at=now,
    )
    brief = [
        {
            "id": window.id,
            "name": window.name,
            "scope_type": window.scope_type,
            "scope_id": window.scope_id,
            "starts_at": window.starts_at,
            "ends_at": window.ends_at,
            "status": effective_window_status(window, now),
            "suppress_notifications": bool(window.suppress_notifications),
            "suppress_ack_actionable": bool(window.suppress_ack_actionable),
        }
        for window in windows
    ]
    return {
        "in_maintenance": bool(windows),
        "suppress_notifications": any(bool(window.suppress_notifications) for window in windows),
        "suppress_ack_actionable": any(bool(window.suppress_ack_actionable) for window in windows),
        "window_ids": [window.id for window in windows],
        "windows": brief,
    }


def maintenance_host_map(
    db: Session,
    host_ids: list[int],
    *,
    at: datetime | None = None,
) -> dict[int, dict[str, Any]]:
    ids = [int(value) for value in host_ids if int(value or 0) > 0]
    if not ids:
        return {}
    now = utc_now_naive(at)
    windows = active_windows(db, at=now)
    if not windows:
        return {}
    global_windows = [window for window in windows if window.scope_type == "global"]
    if global_windows:
        # All hosts match at least the global windows plus any specific window.
        hosts = db.scalars(select(Host).where(Host.id.in_(ids))).all()
        links: dict[int, set[int]] = {}
        if hosts:
            rows = db.execute(
                select(ChangeHostLink.host_id, ChangeHostLink.change_id).where(
                    ChangeHostLink.host_id.in_([host.id for host in hosts])
                )
            ).all()
            for hid, cid in rows:
                if hid is not None and cid is not None:
                    links.setdefault(int(hid), set()).add(int(cid))
        out: dict[int, dict[str, Any]] = {}
        for host in hosts:
            matched = list(global_windows)
            for window in windows:
                if window in matched:
                    continue
                if window.scope_type == "host" and window.scope_id == host.id:
                    matched.append(window)
                elif window.scope_type == "network" and window.scope_id == host.network_id:
                    matched.append(window)
                elif window.scope_type == "site" and window.scope_id == host.site_id:
                    matched.append(window)
                elif window.scope_type == "change_request" and (
                    (window.scope_id is not None and window.scope_id in links.get(host.id, set()))
                    or (
                        window.change_request_id is not None
                        and window.change_request_id in links.get(host.id, set())
                    )
                ):
                    matched.append(window)
            brief = [
                {
                    "id": window.id,
                    "name": window.name,
                    "scope_type": window.scope_type,
                    "scope_id": window.scope_id,
                    "ends_at": window.ends_at,
                    "suppress_notifications": bool(window.suppress_notifications),
                    "suppress_ack_actionable": bool(window.suppress_ack_actionable),
                }
                for window in matched
            ]
            out[host.id] = {
                "in_maintenance": True,
                "suppress_notifications": any(bool(window.suppress_notifications) for window in matched),
                "suppress_ack_actionable": any(bool(window.suppress_ack_actionable) for window in matched),
                "window_ids": [window.id for window in matched],
                "windows": brief,
            }
        return out

    hosts = db.scalars(select(Host).where(Host.id.in_(ids))).all()
    links: dict[int, set[int]] = {}
    if hosts:
        rows = db.execute(
            select(ChangeHostLink.host_id, ChangeHostLink.change_id).where(
                ChangeHostLink.host_id.in_([host.id for host in hosts])
            )
        ).all()
        for hid, cid in rows:
            if hid is not None and cid is not None:
                links.setdefault(int(hid), set()).add(int(cid))

    windows_by_scope: dict[tuple[str, int], list[MaintenanceWindow]] = {}
    windows_by_change: dict[int, list[MaintenanceWindow]] = {}
    for window in windows:
        if window.scope_type in ("host", "network", "site") and window.scope_id is not None:
            windows_by_scope.setdefault((window.scope_type, int(window.scope_id)), []).append(window)
        elif window.scope_type == "change_request":
            for cid in {window.scope_id, window.change_request_id}:
                if cid is not None:
                    windows_by_change.setdefault(int(cid), []).append(window)

    out: dict[int, dict[str, Any]] = {}
    seen: dict[int, set[int]] = {}
    matched_map: dict[int, list[MaintenanceWindow]] = {}
    for host in hosts:
        candidates: list[MaintenanceWindow] = []
        candidates.extend(windows_by_scope.get(("host", host.id), []))
        if host.network_id is not None:
            candidates.extend(windows_by_scope.get(("network", int(host.network_id)), []))
        if host.site_id is not None:
            candidates.extend(windows_by_scope.get(("site", int(host.site_id)), []))
        for cid in links.get(host.id, set()):
            candidates.extend(windows_by_change.get(cid, []))
        unique: list[MaintenanceWindow] = []
        for window in candidates:
            if window.id in seen.setdefault(host.id, set()):
                continue
            seen[host.id].add(window.id)
            unique.append(window)
        if unique:
            matched_map[host.id] = unique
    for host_id, matched in matched_map.items():
        brief = [
            {
                "id": window.id,
                "name": window.name,
                "scope_type": window.scope_type,
                "scope_id": window.scope_id,
                "ends_at": window.ends_at,
                "suppress_notifications": bool(window.suppress_notifications),
                "suppress_ack_actionable": bool(window.suppress_ack_actionable),
            }
            for window in matched
        ]
        out[host_id] = {
            "in_maintenance": True,
            "suppress_notifications": any(bool(window.suppress_notifications) for window in matched),
            "suppress_ack_actionable": any(bool(window.suppress_ack_actionable) for window in matched),
            "window_ids": [window.id for window in matched],
            "windows": brief,
        }
    return out


def actionable_suppression_condition(
    db: Session,
    event_model: Any,
    *,
    at: datetime | None = None,
) -> bool | Any | None:
    """Return True if a global window suppresses all actionable events, None if none, or a SQL clause."""
    windows = active_windows(db, at=at, suppress_ack_only=True)
    if not windows:
        return None
    if any(window.scope_type == "global" for window in windows):
        return True
    conditions: list[Any] = []
    for window in windows:
        if window.scope_type == "host" and window.scope_id is not None:
            conditions.append(event_model.host_id == int(window.scope_id))
        elif window.scope_type == "network" and window.scope_id is not None:
            network_id = int(window.scope_id)
            conditions.append(
                or_(
                    event_model.network_id == network_id,
                    event_model.host_id.in_(
                        select(Host.id).where(Host.network_id == network_id)
                    ),
                )
            )
        elif window.scope_type == "site" and window.scope_id is not None:
            site_id = int(window.scope_id)
            conditions.append(
                or_(
                    event_model.host_id.in_(select(Host.id).where(Host.site_id == site_id)),
                    event_model.network_id.in_(
                        select(ScanNetwork.id).where(ScanNetwork.site_id == site_id)
                    ),
                )
            )
        elif window.scope_type == "change_request":
            change_ids = {
                int(value)
                for value in (window.scope_id, window.change_request_id)
                if value is not None
            }
            if change_ids:
                conditions.append(
                    event_model.host_id.in_(
                        select(ChangeHostLink.host_id).where(
                            ChangeHostLink.change_id.in_(change_ids)
                        )
                    )
                )
    if not conditions:
        return None
    return or_(*conditions)


def apply_actionable_suppression(
    stmt: Any,
    db: Session,
    event_model: Any,
    *,
    at: datetime | None = None,
) -> Any | None:
    """Apply exclusion of actionable events in active maintenance; None means all suppressed."""
    condition = actionable_suppression_condition(db, event_model, at=at)
    if condition is True:
        return None
    if condition is None:
        return stmt
    return stmt.where(func.coalesce(condition, False).is_(False))
