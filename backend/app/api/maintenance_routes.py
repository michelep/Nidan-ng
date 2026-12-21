# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Maintenance windows (mute rules) API: CRUD, early termination, status filtering and overlap
# warnings. Timestamps are stored and compared as naive UTC.

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.core.maintenance import (
    effective_window_status,
    serialize_window,
    to_utc_naive,
    utc_now_naive,
)
from app.models.models import (
    ActionLog,
    ChangeRequest,
    Host,
    MaintenanceWindow,
    ScanNetwork,
    Site,
    User,
)

maintenance_router = APIRouter(prefix="/api/v1", tags=["maintenance"])


class MaintenanceWindowCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    reason: str | None = None
    scope_type: str = Field(..., pattern="^(host|network|site|change_request|global)$")
    scope_id: int | None = None
    change_request_id: int | None = None
    starts_at: datetime
    ends_at: datetime
    is_active: bool = True
    suppress_notifications: bool = True
    suppress_ack_actionable: bool = True


class MaintenanceWindowUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    reason: str | None = None
    scope_type: str | None = Field(default=None, pattern="^(host|network|site|change_request|global)$")
    scope_id: int | None = None
    change_request_id: int | None = None
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    is_active: bool | None = None
    suppress_notifications: bool | None = None
    suppress_ack_actionable: bool | None = None


def _audit(
    db: Session,
    *,
    user: User,
    action: str,
    description: str,
    window_id: int | None,
    metadata: dict[str, Any] | None = None,
    request: Request | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=action,
            entity_type="maintenance_window",
            entity_id=str(window_id) if window_id is not None else None,
            description=description[:500],
            metadata_json=metadata,
            ip_address=request.client.host if (request and request.client) else None,
        )
    )


def _normalize_scope(
    db: Session,
    *,
    scope_type: str,
    scope_id: int | None,
    change_request_id: int | None,
) -> tuple[int | None, int | None]:
    if scope_type == "global":
        scope_id = None
        if change_request_id is not None and db.get(ChangeRequest, change_request_id) is None:
            raise HTTPException(status_code=404, detail="Change Request collegato non trovato")
        return scope_id, change_request_id

    if scope_type == "change_request":
        resolved = change_request_id if change_request_id is not None else scope_id
        if resolved is None or resolved <= 0:
            raise HTTPException(status_code=400, detail="Change Request obbligatorio per questo perimetro")
        if db.get(ChangeRequest, resolved) is None:
            raise HTTPException(status_code=404, detail="Change Request non trovato")
        return resolved, resolved

    if scope_id is None or scope_id <= 0:
        raise HTTPException(status_code=400, detail="scope_id obbligatorio per questo perimetro")
    model = {"host": Host, "network": ScanNetwork, "site": Site}.get(scope_type)
    if model is None or db.get(model, scope_id) is None:
        label = {"host": "Nodo", "network": "Rete", "site": "Sito"}.get(scope_type, "Perimetro")
        raise HTTPException(status_code=404, detail=f"{label} non trovato")
    if change_request_id is not None and db.get(ChangeRequest, change_request_id) is None:
        raise HTTPException(status_code=404, detail="Change Request collegato non trovato")
    return scope_id, change_request_id


def _scope_labels(db: Session, windows: list[MaintenanceWindow]) -> dict[int, dict[str, Any]]:
    host_ids = {w.scope_id for w in windows if w.scope_type == "host" and w.scope_id}
    network_ids = {w.scope_id for w in windows if w.scope_type == "network" and w.scope_id}
    site_ids = {w.scope_id for w in windows if w.scope_type == "site" and w.scope_id}
    change_ids = {
        int(value)
        for w in windows
        for value in (w.scope_id, w.change_request_id)
        if (w.scope_type == "change_request" or w.change_request_id is not None) and value is not None
    }
    hosts = {
        h.id: h
        for h in (db.scalars(select(Host).where(Host.id.in_(host_ids))).all() if host_ids else [])
    }
    networks = {
        n.id: n
        for n in (
            db.scalars(select(ScanNetwork).where(ScanNetwork.id.in_(network_ids))).all()
            if network_ids
            else []
        )
    }
    sites = {
        s.id: s
        for s in (db.scalars(select(Site).where(Site.id.in_(site_ids))).all() if site_ids else [])
    }
    changes = {
        c.id: c
        for c in (
            db.scalars(select(ChangeRequest).where(ChangeRequest.id.in_(change_ids))).all()
            if change_ids
            else []
        )
    }
    labels: dict[int, dict[str, Any]] = {}
    for window in windows:
        scope_label = "Global"
        change_code = None
        if window.scope_type == "host" and window.scope_id:
            host = hosts.get(int(window.scope_id))
            scope_label = (
                f"{host.ip_address}" + (f" ({host.hostname})" if host and host.hostname else "")
                if host
                else f"Host #{window.scope_id}"
            )
        elif window.scope_type == "network" and window.scope_id:
            network = networks.get(int(window.scope_id))
            scope_label = (
                f"{network.name} ({network.cidr})" if network else f"Network #{window.scope_id}"
            )
        elif window.scope_type == "site" and window.scope_id:
            site = sites.get(int(window.scope_id))
            scope_label = site.name if site else f"Site #{window.scope_id}"
        elif window.scope_type == "change_request":
            change = changes.get(int(window.change_request_id or window.scope_id or 0))
            scope_label = f"{change.code} — {change.title}" if change else "Change Request"
            change_code = change.code if change else None
        if window.change_request_id and window.scope_type != "change_request":
            change = changes.get(int(window.change_request_id))
            if change:
                change_code = change.code
        labels[window.id] = {"scope_label": scope_label, "change_request_code": change_code}
    return labels


def _serialize_window_with_label(
    db: Session,
    window: MaintenanceWindow,
    labels: dict[int, dict[str, Any]] | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    label_map = labels if labels is not None else _scope_labels(db, [window])
    data = serialize_window(window, now=now)
    info = label_map.get(window.id, {})
    data["scope_label"] = info.get("scope_label") or "Global"
    data["change_request_code"] = info.get("change_request_code")
    return data


def _overlapping_windows(
    db: Session,
    *,
    starts_at: datetime,
    ends_at: datetime,
    scope_type: str,
    scope_id: int | None,
    change_request_id: int | None,
    exclude_id: int | None = None,
) -> list[dict[str, Any]]:
    stmt = select(MaintenanceWindow).where(
        MaintenanceWindow.is_active.is_(True),
        MaintenanceWindow.status.notin_(("cancelled", "expired")),
        MaintenanceWindow.starts_at < ends_at,
        MaintenanceWindow.ends_at > starts_at,
    )
    if exclude_id is not None:
        stmt = stmt.where(MaintenanceWindow.id != exclude_id)
    if scope_type == "global":
        pass
    else:
        scope_conditions = [MaintenanceWindow.scope_type == "global"]
        if scope_id is not None:
            scope_conditions.append(
                (MaintenanceWindow.scope_type == scope_type)
                & (MaintenanceWindow.scope_id == scope_id)
            )
        if change_request_id is not None:
            scope_conditions.append(MaintenanceWindow.change_request_id == change_request_id)
        if scope_type == "change_request" and scope_id is not None:
            scope_conditions.append(
                (MaintenanceWindow.scope_type == "change_request")
                & (MaintenanceWindow.scope_id == scope_id)
            )
        stmt = stmt.where(or_(*scope_conditions))
    rows = db.scalars(stmt.order_by(MaintenanceWindow.starts_at.asc())).all()
    if not rows:
        return []
    labels = _scope_labels(db, rows)
    return [
        {
            "id": row.id,
            "name": row.name,
            "scope_type": row.scope_type,
            "scope_id": row.scope_id,
            "scope_label": labels.get(row.id, {}).get("scope_label", "Global"),
            "starts_at": row.starts_at,
            "ends_at": row.ends_at,
            "status": effective_window_status(row),
        }
        for row in rows
    ]


def _sync_window_statuses(db: Session, now: datetime) -> None:
    changed = False
    result = db.execute(
        update(MaintenanceWindow)
        .where(
            MaintenanceWindow.is_active.is_(True),
            MaintenanceWindow.status.in_(("scheduled", "active")),
            MaintenanceWindow.ends_at <= now,
        )
        .values(status="expired")
    )
    changed = changed or bool(result.rowcount)
    result = db.execute(
        update(MaintenanceWindow)
        .where(
            MaintenanceWindow.is_active.is_(True),
            MaintenanceWindow.status == "scheduled",
            MaintenanceWindow.starts_at <= now,
            MaintenanceWindow.ends_at > now,
        )
        .values(status="active")
    )
    changed = changed or bool(result.rowcount)
    result = db.execute(
        update(MaintenanceWindow)
        .where(
            MaintenanceWindow.is_active.is_(True),
            MaintenanceWindow.status == "active",
            MaintenanceWindow.starts_at > now,
        )
        .values(status="scheduled")
    )
    changed = changed or bool(result.rowcount)
    if changed:
        db.commit()


@maintenance_router.get("/maintenance-windows", dependencies=[Depends(require_acl("maintenance", "read"))])
def list_maintenance_windows(
    status: str = Query(default="all", pattern="^(all|active|upcoming|past)$"),
    db: Session = Depends(get_db),
):
    now = utc_now_naive()
    _sync_window_statuses(db, now)
    rows = db.scalars(
        select(MaintenanceWindow).order_by(
            MaintenanceWindow.starts_at.desc(), MaintenanceWindow.id.desc()
        )
    ).all()
    labels = _scope_labels(db, list(rows))
    out = []
    for row in rows:
        item = _serialize_window_with_label(db, row, labels, now=now)
        effective = item["status"]
        if status == "active" and effective != "active":
            continue
        if status == "upcoming" and effective != "scheduled":
            continue
        if status == "past" and effective not in ("expired", "cancelled"):
            continue
        out.append(item)
    return out


@maintenance_router.get(
    "/maintenance-windows/{window_id}",
    dependencies=[Depends(require_acl("maintenance", "read"))],
)
def get_maintenance_window(window_id: int, db: Session = Depends(get_db)):
    window = db.get(MaintenanceWindow, window_id)
    if window is None:
        raise HTTPException(status_code=404, detail="Finestra di manutenzione non trovata")
    return _serialize_window_with_label(db, window)


@maintenance_router.post("/maintenance-windows", status_code=201)
def create_maintenance_window(
    payload: MaintenanceWindowCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("maintenance", "write")),
    db: Session = Depends(get_db),
):
    starts_at = to_utc_naive(payload.starts_at)
    ends_at = to_utc_naive(payload.ends_at)
    if starts_at is None or ends_at is None or ends_at <= starts_at:
        raise HTTPException(
            status_code=400,
            detail="La data/ora di fine deve essere successiva alla data/ora di inizio",
        )
    scope_id, change_request_id = _normalize_scope(
        db,
        scope_type=payload.scope_type,
        scope_id=payload.scope_id,
        change_request_id=payload.change_request_id,
    )
    now = utc_now_naive()
    if not payload.is_active:
        initial_status = "cancelled"
    elif ends_at <= now:
        initial_status = "expired"
    elif starts_at <= now:
        initial_status = "active"
    else:
        initial_status = "scheduled"
    window = MaintenanceWindow(
        name=payload.name.strip(),
        reason=payload.reason.strip() if payload.reason else None,
        scope_type=payload.scope_type,
        scope_id=scope_id,
        change_request_id=change_request_id,
        starts_at=starts_at,
        ends_at=ends_at,
        is_active=payload.is_active,
        status=initial_status,
        suppress_notifications=payload.suppress_notifications,
        suppress_ack_actionable=payload.suppress_ack_actionable,
        created_by=current_user.id,
    )
    db.add(window)
    db.flush()
    overlaps = _overlapping_windows(
        db,
        starts_at=starts_at,
        ends_at=ends_at,
        scope_type=payload.scope_type,
        scope_id=scope_id,
        change_request_id=change_request_id,
        exclude_id=window.id,
    )
    _audit(
        db,
        user=current_user,
        action="maintenance.create",
        description=f"Creata finestra di manutenzione '{window.name}'",
        window_id=window.id,
        metadata={
            "scope_type": window.scope_type,
            "scope_id": window.scope_id,
            "change_request_id": window.change_request_id,
            "starts_at": starts_at.isoformat(),
            "ends_at": ends_at.isoformat(),
            "overlaps": [item["id"] for item in overlaps],
        },
        request=request,
    )
    db.commit()
    db.refresh(window)
    data = _serialize_window_with_label(db, window, now=now)
    data["overlapping_windows"] = overlaps
    return data


@maintenance_router.patch("/maintenance-windows/{window_id}")
def update_maintenance_window(
    window_id: int,
    payload: MaintenanceWindowUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("maintenance", "write")),
    db: Session = Depends(get_db),
):
    window = db.get(MaintenanceWindow, window_id)
    if window is None:
        raise HTTPException(status_code=404, detail="Finestra di manutenzione non trovata")
    fields = payload.model_fields_set
    new_name = payload.name.strip() if payload.name is not None else window.name
    if not new_name:
        raise HTTPException(status_code=400, detail="Nome finestra non valido")
    new_reason = window.reason
    if "reason" in fields:
        new_reason = payload.reason.strip() if payload.reason and payload.reason.strip() else None
    new_scope_type = payload.scope_type if "scope_type" in fields and payload.scope_type else window.scope_type
    incoming_scope_id = payload.scope_id if "scope_id" in fields else window.scope_id
    incoming_change_id = (
        payload.change_request_id
        if "change_request_id" in fields
        else window.change_request_id
    )
    if "scope_type" in fields and payload.scope_type and payload.scope_type != window.scope_type:
        if "scope_id" not in fields:
            incoming_scope_id = None
        if "change_request_id" not in fields:
            incoming_change_id = None
    scope_id, change_request_id = _normalize_scope(
        db,
        scope_type=new_scope_type,
        scope_id=incoming_scope_id,
        change_request_id=incoming_change_id,
    )
    starts_at = (
        to_utc_naive(payload.starts_at)
        if "starts_at" in fields and payload.starts_at is not None
        else to_utc_naive(window.starts_at)
    )
    ends_at = (
        to_utc_naive(payload.ends_at)
        if "ends_at" in fields and payload.ends_at is not None
        else to_utc_naive(window.ends_at)
    )
    if starts_at is None or ends_at is None or ends_at <= starts_at:
        raise HTTPException(
            status_code=400,
            detail="La data/ora di fine deve essere successiva alla data/ora di inizio",
        )
    new_active = (
        bool(payload.is_active)
        if "is_active" in fields and payload.is_active is not None
        else bool(window.is_active)
    )
    now = utc_now_naive()
    if not new_active:
        new_status = "cancelled"
    elif str(window.status) == "cancelled" and new_active:
        new_status = "active" if starts_at <= now < ends_at else ("expired" if ends_at <= now else "scheduled")
    elif ends_at <= now:
        new_status = "expired"
    elif starts_at <= now:
        new_status = "active"
    else:
        new_status = "scheduled"

    window.name = new_name
    window.reason = new_reason
    window.scope_type = new_scope_type
    window.scope_id = scope_id
    window.change_request_id = change_request_id
    window.starts_at = starts_at
    window.ends_at = ends_at
    window.is_active = new_active
    window.status = new_status
    if "suppress_notifications" in fields and payload.suppress_notifications is not None:
        window.suppress_notifications = bool(payload.suppress_notifications)
    if "suppress_ack_actionable" in fields and payload.suppress_ack_actionable is not None:
        window.suppress_ack_actionable = bool(payload.suppress_ack_actionable)

    overlaps = _overlapping_windows(
        db,
        starts_at=starts_at,
        ends_at=ends_at,
        scope_type=new_scope_type,
        scope_id=scope_id,
        change_request_id=change_request_id,
        exclude_id=window.id,
    )
    _audit(
        db,
        user=current_user,
        action="maintenance.update",
        description=f"Aggiornata finestra di manutenzione '{window.name}' (#{window.id})",
        window_id=window.id,
        metadata={
            "scope_type": window.scope_type,
            "scope_id": window.scope_id,
            "change_request_id": window.change_request_id,
            "starts_at": starts_at.isoformat(),
            "ends_at": ends_at.isoformat(),
            "status": new_status,
            "fields": sorted(fields),
            "overlaps": [item["id"] for item in overlaps],
        },
        request=request,
    )
    db.commit()
    db.refresh(window)
    data = _serialize_window_with_label(db, window, now=now)
    data["overlapping_windows"] = overlaps
    return data


@maintenance_router.post("/maintenance-windows/{window_id}/end")
def end_maintenance_window(
    window_id: int,
    request: Request,
    current_user: User = Depends(require_acl("maintenance", "write")),
    db: Session = Depends(get_db),
):
    window = db.get(MaintenanceWindow, window_id)
    if window is None:
        raise HTTPException(status_code=404, detail="Finestra di manutenzione non trovata")
    now = utc_now_naive()
    window.ends_at = min(to_utc_naive(window.ends_at) or now, now)
    window.status = "expired"
    _audit(
        db,
        user=current_user,
        action="maintenance.end",
        description=f"Terminata anticipatamente finestra di manutenzione '{window.name}' (#{window.id})",
        window_id=window.id,
        metadata={"ended_at": window.ends_at.isoformat()},
        request=request,
    )
    db.commit()
    db.refresh(window)
    return _serialize_window_with_label(db, window, now=now)


@maintenance_router.delete("/maintenance-windows/{window_id}")
def delete_maintenance_window(
    window_id: int,
    request: Request,
    current_user: User = Depends(require_acl("maintenance", "write")),
    db: Session = Depends(get_db),
):
    window = db.get(MaintenanceWindow, window_id)
    if window is None:
        raise HTTPException(status_code=404, detail="Finestra di manutenzione non trovata")
    name = window.name
    db.delete(window)
    _audit(
        db,
        user=current_user,
        action="maintenance.delete",
        description=f"Rimossa finestra di manutenzione '{name}' (#{window_id})",
        window_id=window_id,
        metadata={"name": name},
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": window_id, "name": name}
