# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# LDAP authentication provider: authenticates users against the directory and maps LDAP groups to
# local roles.

from datetime import datetime, timezone
from ldap3 import ALL, Connection, Server, SUBTREE
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import settings
from app.models.models import User


def _resolve_role_from_groups(entry_json: dict) -> str:
    attrs = entry_json.get("attributes", {})
    groups = attrs.get("memberOf", [])
    if isinstance(groups, str):
        groups = [groups]
    group_set = {g.lower() for g in groups}
    if settings.LDAP_ADMIN_GROUP.lower() in group_set:
        return "admin"
    if settings.LDAP_OPERATOR_GROUP.lower() in group_set:
        return "operator"
    return settings.LDAP_DEFAULT_ROLE


def authenticate_ldap(db: Session, username: str, password: str) -> User | None:
    if not password:
        return None
    server = Server(settings.LDAP_SERVER_URI, get_info=ALL)
    user_dn = settings.LDAP_USER_DN_TEMPLATE.format(username=username, base_dn=settings.LDAP_BASE_DN)
    conn = Connection(server, user=user_dn, password=password, auto_bind=False)
    if not conn.bind():
        return None

    try:
        search_filter = settings.LDAP_SEARCH_FILTER.format(username=username)
        conn.search(
            search_base=settings.LDAP_BASE_DN,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=["mail", "cn", "uid", "sAMAccountName", "memberOf"],
        )
        email = f"{username}@localhost"
        role = settings.LDAP_DEFAULT_ROLE
        if conn.entries:
            entry_dict = conn.entries[0].entry_to_json()
            attrs = entry_dict.get("attributes", {})
            mail_val = attrs.get("mail")
            if isinstance(mail_val, list) and mail_val:
                email = str(mail_val[0])
            elif isinstance(mail_val, str) and mail_val:
                email = mail_val
            role = _resolve_role_from_groups(entry_dict)
    finally:
        conn.unbind()

    user = db.scalar(select(User).where(User.username == username))
    if not user:
        user = User(
            username=username,
            email=email,
            auth_provider="ldap",
            role=role,
            is_active=True,
        )
        db.add(user)
    else:
        user.email = email
        user.auth_provider = "ldap"
        user.role = role

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    return user
