# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# ACL management API endpoints: users, groups, memberships, group permissions and effective user
# ACL.

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.acl import (
    ACL_FEATURES,
    ADMIN_GROUP_NAME,
    ensure_admins_group_full_acl,
    get_effective_permissions,
    get_user_group_names,
    is_user_admin,
    require_acl,
)
from app.core.database import get_db
from app.core.security import get_current_user, hash_password
from app.models.models import ActionLog, GroupAclRule, User, UserGroup, UserGroupMember

acl_router = APIRouter(prefix="/api/v1/acl", tags=["acl"])


class GroupCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str | None = None


class AclRuleItemIn(BaseModel):
    feature: str = Field(..., min_length=1, max_length=64)
    can_read: bool = False
    can_write: bool = False


class GroupAclUpdateIn(BaseModel):
    rules: list[AclRuleItemIn]


class UserGroupsUpdateIn(BaseModel):
    group_ids: list[int] = Field(default_factory=list)


class UserCreateIn(BaseModel):
    username: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)
    role: str = Field(default="viewer", pattern="^(admin|operator|viewer)$")
    group_ids: list[int] = Field(default_factory=list)


class UserUpdateIn(BaseModel):
    username: str | None = Field(default=None, min_length=2, max_length=120)
    email: str | None = Field(default=None, min_length=5, max_length=255)
    password: str | None = Field(default=None, max_length=255)
    role: str | None = Field(default=None, pattern="^(admin|operator|viewer)$")
    group_ids: list[int] | None = None


class GroupUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = None


def _record_acl_log(
    db: Session,
    *,
    user: User,
    action: str,
    description: str,
    entity_id: int | str | None,
    request: Request | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id,
            username=user.username,
            action=action,
            entity_type="acl",
            entity_id=str(entity_id) if entity_id is not None else None,
            description=description[:500],
            ip_address=request.client.host if (request and request.client) else None,
        )
    )


@acl_router.get("/me")
def get_my_acl(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return {
        "user_id": current_user.id,
        "username": current_user.username,
        "is_admin": is_user_admin(db, current_user),
        "language": current_user.language,
        "groups": get_user_group_names(db, current_user.id),
        "features": ACL_FEATURES,
        "permissions": get_effective_permissions(db, current_user),
    }


@acl_router.get("/features", dependencies=[Depends(require_acl("users", "read"))])
def list_features():
    return [{"key": k, "label": v} for k, v in ACL_FEATURES.items()]


@acl_router.get("/groups", dependencies=[Depends(require_acl("users", "read"))])
def list_groups_with_acl(db: Session = Depends(get_db)):
    ensure_admins_group_full_acl(db)
    db.commit()

    groups = db.scalars(select(UserGroup).order_by(UserGroup.name.asc())).all()
    all_rules = db.scalars(select(GroupAclRule)).all()
    rules_by_group: dict[int, dict[str, dict[str, bool]]] = {}
    for r in all_rules:
        rules_by_group.setdefault(r.group_id, {})[r.feature] = {
            "can_read": bool(r.can_read),
            "can_write": bool(r.can_write),
        }

    out = []
    for g in groups:
        is_admin_grp = g.name.lower() == ADMIN_GROUP_NAME.lower()
        g_rules = {}
        for feat in ACL_FEATURES:
            if is_admin_grp:
                g_rules[feat] = {"can_read": True, "can_write": True}
            else:
                existing = rules_by_group.get(g.id, {}).get(feat, {"can_read": False, "can_write": False})
                can_w = bool(existing["can_write"])
                can_r = True if can_w else bool(existing["can_read"])
                g_rules[feat] = {"can_read": can_r, "can_write": can_w}

        out.append(
            {
                "id": g.id,
                "name": g.name,
                "description": g.description,
                "is_system_admin": is_admin_grp,
                "rules": g_rules,
            }
        )
    return out


@acl_router.post("/groups", status_code=201)
def create_group(
    payload: GroupCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    existing = db.scalar(select(UserGroup).where(UserGroup.name == clean_name))
    if existing:
        raise HTTPException(status_code=409, detail="Esiste già un gruppo con questo nome")

    grp = UserGroup(
        name=clean_name,
        description=payload.description.strip() if payload.description else None,
    )
    db.add(grp)
    db.flush()

    is_admin_grp = clean_name.lower() == ADMIN_GROUP_NAME.lower()
    for feat in ACL_FEATURES:
        db.add(
            GroupAclRule(
                group_id=grp.id,
                feature=feat,
                can_read=is_admin_grp,
                can_write=is_admin_grp,
                updated_by=current_user.id,
            )
        )

    _record_acl_log(
        db,
        user=current_user,
        action="acl.group.create",
        description=f"Creato gruppo ACL '{grp.name}' (ID #{grp.id})",
        entity_id=grp.id,
        request=request,
    )
    db.commit()
    db.refresh(grp)
    return {"id": grp.id, "name": grp.name, "description": grp.description}


@acl_router.put("/groups/{group_id}/rules")
def set_group_acl_rules(
    group_id: int,
    payload: GroupAclUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    grp = db.scalar(select(UserGroup).where(UserGroup.id == group_id))
    if not grp:
        raise HTTPException(status_code=404, detail="Gruppo non trovato")

    is_admin_grp = grp.name.lower() == ADMIN_GROUP_NAME.lower()
    existing_map = {
        r.feature: r
        for r in db.scalars(select(GroupAclRule).where(GroupAclRule.group_id == grp.id)).all()
    }

    for item in payload.rules:
        if item.feature not in ACL_FEATURES:
            raise HTTPException(status_code=400, detail=f"Funzionalità ACL non valida: {item.feature}")
        can_write = True if is_admin_grp else bool(item.can_write)
        can_read = True if (is_admin_grp or can_write) else bool(item.can_read)

        rule = existing_map.get(item.feature)
        if not rule:
            db.add(
                GroupAclRule(
                    group_id=grp.id,
                    feature=item.feature,
                    can_read=can_read,
                    can_write=can_write,
                    updated_by=current_user.id,
                )
            )
        else:
            rule.can_read = can_read
            rule.can_write = can_write
            rule.updated_by = current_user.id

    _record_acl_log(
        db,
        user=current_user,
        action="acl.group.rules_update",
        description=f"Aggiornate regole ACL per il gruppo '{grp.name}'",
        entity_id=grp.id,
        request=request,
    )
    db.commit()
    return {"group_id": grp.id, "group_name": grp.name, "updated": True}


@acl_router.patch("/groups/{group_id}")
def update_group(
    group_id: int,
    payload: GroupUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    grp = db.scalar(select(UserGroup).where(UserGroup.id == group_id))
    if not grp:
        raise HTTPException(status_code=404, detail="Gruppo non trovato")

    fields = payload.model_fields_set
    if payload.name is not None:
        clean_name = payload.name.strip()
        if len(clean_name) < 2:
            raise HTTPException(status_code=400, detail="Il nome del gruppo è troppo corto")
        if grp.name.lower() == ADMIN_GROUP_NAME.lower() and clean_name != grp.name:
            raise HTTPException(status_code=400, detail="Il gruppo 'Admins' non può essere rinominato")
        conflict = db.scalar(
            select(UserGroup).where(UserGroup.name == clean_name, UserGroup.id != group_id)
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Esiste già un gruppo con questo nome")
        grp.name = clean_name
    if "description" in fields:
        grp.description = payload.description.strip() if payload.description else None

    _record_acl_log(
        db,
        user=current_user,
        action="acl.group.update",
        description=f"Aggiornato gruppo ACL '{grp.name}' (ID #{grp.id})",
        entity_id=grp.id,
        request=request,
    )
    db.commit()
    db.refresh(grp)
    return {
        "id": grp.id,
        "name": grp.name,
        "description": grp.description,
        "is_system_admin": grp.name.lower() == ADMIN_GROUP_NAME.lower(),
    }


@acl_router.delete("/groups/{group_id}")
def delete_group(
    group_id: int,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    grp = db.scalar(select(UserGroup).where(UserGroup.id == group_id))
    if not grp:
        raise HTTPException(status_code=404, detail="Gruppo non trovato")
    if grp.name.lower() == ADMIN_GROUP_NAME.lower():
        raise HTTPException(status_code=400, detail="Il gruppo 'Admins' non può essere eliminato")

    grp_name = grp.name
    db.delete(grp)
    _record_acl_log(
        db,
        user=current_user,
        action="acl.group.delete",
        description=f"Eliminato gruppo ACL '{grp_name}' (ID #{group_id})",
        entity_id=group_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": group_id, "name": grp_name}


@acl_router.get("/users", dependencies=[Depends(require_acl("users", "read"))])
def list_users_and_groups(db: Session = Depends(get_db)):
    users = db.scalars(
        select(User).where(User.is_active.is_(True)).order_by(User.username.asc())
    ).all()
    memberships = db.scalars(
        select(UserGroupMember).where(UserGroupMember.member_type == "user", UserGroupMember.user_id.is_not(None))
    ).all()

    user_groups_map: dict[int, list[int]] = {}
    for m in memberships:
        if m.user_id is not None:
            user_groups_map.setdefault(m.user_id, []).append(m.group_id)

    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "is_active": bool(u.is_active),
            "is_builtin_admin": u.username.strip().lower() == "admin",
            "group_ids": user_groups_map.get(u.id, []),
        }
        for u in users
    ]


@acl_router.post("/users", status_code=201)
def create_user_with_groups(
    payload: UserCreateIn,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    clean_username = payload.username.strip()
    clean_email = payload.email.strip().lower()
    dup = db.scalar(select(User).where((User.username == clean_username) | (User.email == clean_email)))
    if dup:
        raise HTTPException(status_code=409, detail="Username o email già esistente")

    new_user = User(
        username=clean_username,
        email=clean_email,
        auth_provider="local",
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(new_user)
    db.flush()

    valid_group_ids = set(
        db.scalars(select(UserGroup.id).where(UserGroup.id.in_(payload.group_ids))).all()
    ) if payload.group_ids else set()

    for gid in valid_group_ids:
        db.add(
            UserGroupMember(
                group_id=gid,
                member_type="user",
                user_id=new_user.id,
                role_in_group="member",
            )
        )

    _record_acl_log(
        db,
        user=current_user,
        action="acl.user.create",
        description=f"Creato utente '{new_user.username}' con gruppi {sorted(valid_group_ids)}",
        entity_id=new_user.id,
        request=request,
    )
    db.commit()
    db.refresh(new_user)
    return {
        "id": new_user.id,
        "username": new_user.username,
        "email": new_user.email,
        "group_ids": sorted(valid_group_ids),
    }


@acl_router.put("/users/{user_id}/groups")
def set_user_groups(
    user_id: int,
    payload: UserGroupsUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    target_user = db.scalar(select(User).where(User.id == user_id))
    if not target_user:
        raise HTTPException(status_code=404, detail="Utente non trovato")

    requested_ids = sorted({int(x) for x in payload.group_ids if int(x) > 0})
    if requested_ids:
        found_ids = set(db.scalars(select(UserGroup.id).where(UserGroup.id.in_(requested_ids))).all())
        missing = set(requested_ids) - found_ids
        if missing:
            raise HTTPException(status_code=404, detail=f"Gruppi non trovati: {sorted(missing)}")

    db.execute(
        delete(UserGroupMember).where(
            UserGroupMember.user_id == user_id,
            UserGroupMember.member_type == "user",
        )
    )
    for gid in requested_ids:
        db.add(
            UserGroupMember(
                group_id=gid,
                member_type="user",
                user_id=user_id,
                role_in_group="member",
            )
        )

    _record_acl_log(
        db,
        user=current_user,
        action="acl.user.groups_update",
        description=f"Aggiornati gruppi dell'utente '{target_user.username}': {requested_ids}",
        entity_id=target_user.id,
        request=request,
    )
    db.commit()
    return {"user_id": user_id, "group_ids": requested_ids}

@acl_router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdateIn,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    target_user = db.scalar(select(User).where(User.id == user_id))
    if not target_user:
        raise HTTPException(status_code=404, detail="Utente non trovato")

    fields = payload.model_fields_set
    if payload.username is not None:
        clean_username = payload.username.strip()
        if len(clean_username) < 2:
            raise HTTPException(status_code=400, detail="Username troppo corto")
        conflict = db.scalar(
            select(User).where(User.username == clean_username, User.id != user_id)
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Username già esistente")
        target_user.username = clean_username
    if payload.email is not None:
        clean_email = payload.email.strip().lower()
        conflict = db.scalar(
            select(User).where(User.email == clean_email, User.id != user_id)
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Email già esistente")
        target_user.email = clean_email
    if payload.role is not None:
        target_user.role = payload.role
    if payload.password is not None and payload.password != "":
        if len(payload.password) < 8:
            raise HTTPException(status_code=400, detail="La password deve contenere almeno 8 caratteri")
        target_user.password_hash = hash_password(payload.password)

    if "group_ids" in fields and payload.group_ids is not None:
        requested_ids = sorted({int(x) for x in payload.group_ids if int(x) > 0})
        if requested_ids:
            found_ids = set(db.scalars(select(UserGroup.id).where(UserGroup.id.in_(requested_ids))).all())
            missing = set(requested_ids) - found_ids
            if missing:
                raise HTTPException(status_code=404, detail=f"Gruppi non trovati: {sorted(missing)}")
        db.execute(
            delete(UserGroupMember).where(
                UserGroupMember.user_id == user_id,
                UserGroupMember.member_type == "user",
            )
        )
        for gid in requested_ids:
            db.add(
                UserGroupMember(
                    group_id=gid,
                    member_type="user",
                    user_id=user_id,
                    role_in_group="member",
                )
            )

    _record_acl_log(
        db,
        user=current_user,
        action="acl.user.update",
        description=f"Aggiornato utente '{target_user.username}' (ID #{target_user.id})",
        entity_id=target_user.id,
        request=request,
    )
    db.commit()
    db.refresh(target_user)
    current_groups = [
        int(row[0])
        for row in db.execute(
            select(UserGroupMember.group_id).where(
                UserGroupMember.user_id == user_id,
                UserGroupMember.member_type == "user",
            )
        ).all()
    ]
    return {
        "id": target_user.id,
        "username": target_user.username,
        "email": target_user.email,
        "role": target_user.role,
        "group_ids": sorted(current_groups),
    }


@acl_router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_acl("users", "write")),
    db: Session = Depends(get_db),
):
    target_user = db.scalar(select(User).where(User.id == user_id))
    if not target_user:
        raise HTTPException(status_code=404, detail="Utente non trovato")
    if target_user.username.strip().lower() == "admin":
        raise HTTPException(status_code=400, detail="L'utente admin non può essere eliminato")
    if target_user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Non puoi eliminare l'utente corrente")

    username = target_user.username
    db.delete(target_user)
    _record_acl_log(
        db,
        user=current_user,
        action="acl.user.delete",
        description=f"Eliminato utente '{username}' (ID #{user_id})",
        entity_id=user_id,
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": user_id, "username": username}

