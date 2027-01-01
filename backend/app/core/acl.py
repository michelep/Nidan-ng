# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# ACL feature definitions, effective permission resolution and FastAPI route authorization
# dependencies.

from typing import Literal
from fastapi import Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import GroupAclRule, User, UserGroup, UserGroupMember

ADMIN_GROUP_NAME = "Admins"

ACL_FEATURES: dict[str, str] = {
    "dashboard": "Dashboard",
    "network_map": "Network Map",
    "reports": "Report Esecutivi",
    "networks": "Reti monitorate",
    "schedules": "Pianificazioni Scansioni",
    "agents": "Agenti Distribuiti",
    "hosts": "Nodi di Rete & Porte",
    "contacts_groups": "Referenti",
    "vulnerabilities": "Vulnerabilities",
    "changes": "Change Management",
    "maintenance": "Finestre di Manutenzione",
    "intel": "CVE / CWE / KEV / Tech",
    "logs": "Audit & Action Logs",
    "webhooks": "Webhook & Notifiche Eventi",
    "monitoring": "Monitoring Attivo",
    "notifications": "Canali di Notifica",
    "users": "Gestione Utenti, Gruppi & ACL",
    "retention": "Data Retention & System Health",
    "llm": "LLM Risk Analysis",
    "updates": "System Updates",
}


def ensure_admins_group_full_acl(db: Session) -> UserGroup:
    """Garantisce che il gruppo 'Admins' esista e abbia read/write su tutte le feature."""
    admin_group = db.scalar(select(UserGroup).where(UserGroup.name == ADMIN_GROUP_NAME))
    if not admin_group:
        admin_group = UserGroup(
            name=ADMIN_GROUP_NAME,
            description="Amministratori con accesso completo in lettura e scrittura su tutte le funzionalità",
        )
        db.add(admin_group)
        db.flush()

    existing_rules = {
        r.feature: r
        for r in db.scalars(select(GroupAclRule).where(GroupAclRule.group_id == admin_group.id)).all()
    }

    for feature in ACL_FEATURES:
        rule = existing_rules.get(feature)
        if not rule:
            db.add(
                GroupAclRule(
                    group_id=admin_group.id,
                    feature=feature,
                    can_read=True,
                    can_write=True,
                )
            )
        else:
            rule.can_read = True
            rule.can_write = True

    db.flush()
    return admin_group


def get_user_group_names(db: Session, user_id: int) -> list[str]:
    rows = db.scalars(
        select(UserGroup.name)
        .join(UserGroupMember, UserGroupMember.group_id == UserGroup.id)
        .where(
            UserGroupMember.user_id == user_id,
            UserGroupMember.member_type == "user",
        )
    ).all()
    return list(rows)


def is_user_admin(db: Session, user: User) -> bool:
    if not user.is_active:
        return False
    if user.role == "admin":
        return True
    group_names = {g.lower() for g in get_user_group_names(db, user.id)}
    return ADMIN_GROUP_NAME.lower() in group_names


def get_effective_permissions(db: Session, user: User) -> dict[str, dict[str, bool]]:
    """
    Restituisce per ogni funzionalità {'read': bool, 'write': bool}.
    Se l'utente appartiene al gruppo 'Admins' (o ha ruolo admin), ha read=True e write=True ovunque.
    """
    if not user.is_active:
        return {f: {"read": False, "write": False} for f in ACL_FEATURES}

    if is_user_admin(db, user):
        return {f: {"read": True, "write": True} for f in ACL_FEATURES}

    perms = {f: {"read": False, "write": False} for f in ACL_FEATURES}

    group_ids = db.scalars(
        select(UserGroupMember.group_id).where(
            UserGroupMember.user_id == user.id,
            UserGroupMember.member_type == "user",
        )
    ).all()

    if not group_ids:
        return perms

    rules = db.scalars(
        select(GroupAclRule).where(GroupAclRule.group_id.in_(list(group_ids)))
    ).all()

    for r in rules:
        if r.feature not in perms:
            continue
        if r.can_write:
            perms[r.feature]["write"] = True
            perms[r.feature]["read"] = True
        elif r.can_read:
            perms[r.feature]["read"] = True

    return perms


def has_acl_access(db: Session, user: User, feature: str, access: Literal["read", "write"] = "read") -> bool:
    if feature not in ACL_FEATURES:
        return False
    perms = get_effective_permissions(db, user)
    f_perms = perms.get(feature, {"read": False, "write": False})
    if access == "write":
        return bool(f_perms["write"])
    return bool(f_perms["read"] or f_perms["write"])


def require_acl(feature: str, access: Literal["read", "write"] = "read"):
    def _dependency(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if not has_acl_access(db, current_user, feature=feature, access=access):
            raise HTTPException(
                status_code=403,
                detail="Unauthorized",
            )
        return current_user

    return _dependency


def require_admin(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    if not is_user_admin(db, current_user):
        raise HTTPException(status_code=403, detail="Unauthorized")
    return current_user
