# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Webhook management API: CRUD endpoints and the list of event types available for subscriptions.

"""
Router di gestione dei webhook di notifica eventi.

Permette di creare, modificare ed eliminare endpoint webhook, scegliendo a quali
tipi di evento sottoscriversi. Espone anche l'elenco dei tipi di evento disponibili.
"""

from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.core.events import EVENT_TYPES
from app.models.models import ActionLog, User, WebhookEndpoint

webhook_router = APIRouter(prefix="/api/v1", tags=["webhooks"])


class WebhookCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    url: str = Field(..., min_length=8, max_length=512)
    secret: str | None = Field(default=None, max_length=255)
    event_types: list[str] = Field(default_factory=list)
    is_active: bool = True


class WebhookUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    url: str | None = Field(default=None, min_length=8, max_length=512)
    secret: str | None = Field(default=None, max_length=255)
    event_types: list[str] | None = None
    is_active: bool | None = None


def _validate_url(url: str) -> str:
    clean_url = url.strip()
    parsed = urlparse(clean_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="URL webhook non valida: usare http:// o https://")
    return clean_url


def _normalize_event_types(event_types: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in event_types:
        item = str(raw).strip()
        if not item:
            continue
        if item == "*":
            return []
        if item not in EVENT_TYPES:
            raise HTTPException(status_code=400, detail=f"Tipo evento non valido: {item}")
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


def _serialize_webhook(hook: WebhookEndpoint) -> dict:
    subscribed = hook.event_types or []
    return {
        "id": hook.id,
        "name": hook.name,
        "url": hook.url,
        "event_types": subscribed,
        "subscribes_all": not subscribed,
        "is_active": bool(hook.is_active),
        "has_secret": bool(hook.secret),
        "last_status": hook.last_status,
        "last_triggered_at": hook.last_triggered_at,
        "last_error": hook.last_error,
        "created_at": hook.created_at,
    }


def _record_log(
    db: Session,
    *,
    user: User,
    action: str,
    description: str,
    entity_id: int,
    request: Request | None = None,
    metadata: dict | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=action,
            entity_type="webhook",
            entity_id=str(entity_id),
            description=description[:500],
            metadata_json=metadata,
            ip_address=request.client.host if (request and request.client) else None,
        )
    )


@webhook_router.get("/events/types", dependencies=[Depends(require_acl("webhooks", "read"))])
def list_event_types():
    return [{"key": key, "label": label} for key, label in EVENT_TYPES.items()]


@webhook_router.get("/webhooks", dependencies=[Depends(require_acl("webhooks", "read"))])
def list_webhooks(db: Session = Depends(get_db)):
    hooks = db.scalars(select(WebhookEndpoint).order_by(WebhookEndpoint.name.asc())).all()
    return [_serialize_webhook(hook) for hook in hooks]


@webhook_router.post("/webhooks", status_code=201)
def create_webhook(
    payload: WebhookCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("webhooks", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if db.scalar(select(WebhookEndpoint).where(WebhookEndpoint.name == clean_name)):
        raise HTTPException(status_code=409, detail="Esiste già un webhook con questo nome")

    hook = WebhookEndpoint(
        name=clean_name,
        url=_validate_url(payload.url),
        secret=(payload.secret.strip() or None) if payload.secret else None,
        event_types=_normalize_event_types(payload.event_types),
        is_active=payload.is_active,
        created_by=current_user.id,
    )
    db.add(hook)
    db.flush()

    _record_log(
        db,
        user=current_user,
        action="webhook.create",
        description=f"Creato webhook '{hook.name}' su {hook.url}",
        entity_id=hook.id,
        request=request,
        metadata={"event_types": hook.event_types or ["*"], "is_active": bool(hook.is_active)},
    )
    db.commit()
    db.refresh(hook)
    return _serialize_webhook(hook)


@webhook_router.patch("/webhooks/{webhook_id}")
def update_webhook(
    webhook_id: int,
    payload: WebhookUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("webhooks", "write")),
    db: Session = Depends(get_db),
):
    hook = db.scalar(select(WebhookEndpoint).where(WebhookEndpoint.id == webhook_id))
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook non trovato")

    if payload.name is not None:
        clean_name = payload.name.strip()
        conflict = db.scalar(
            select(WebhookEndpoint).where(
                WebhookEndpoint.name == clean_name, WebhookEndpoint.id != webhook_id
            )
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Nome webhook già in uso")
        hook.name = clean_name

    if payload.url is not None:
        hook.url = _validate_url(payload.url)

    if payload.secret is not None:
        hook.secret = payload.secret.strip() or None

    if payload.event_types is not None:
        hook.event_types = _normalize_event_types(payload.event_types)

    if payload.is_active is not None:
        hook.is_active = payload.is_active

    _record_log(
        db,
        user=current_user,
        action="webhook.update",
        description=f"Aggiornato webhook '{hook.name}'",
        entity_id=hook.id,
        request=request,
        metadata={"event_types": hook.event_types or ["*"], "is_active": bool(hook.is_active)},
    )
    db.commit()
    db.refresh(hook)
    return _serialize_webhook(hook)


@webhook_router.delete("/webhooks/{webhook_id}")
def delete_webhook(
    webhook_id: int,
    request: Request,
    current_user: User = Depends(require_acl("webhooks", "write")),
    db: Session = Depends(get_db),
):
    hook = db.scalar(select(WebhookEndpoint).where(WebhookEndpoint.id == webhook_id))
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook non trovato")

    hook_name = hook.name
    db.delete(hook)
    _record_log(
        db,
        user=current_user,
        action="webhook.delete",
        description=f"Rimosso webhook '{hook_name}' (ID #{webhook_id})",
        entity_id=webhook_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": webhook_id, "name": hook_name}
