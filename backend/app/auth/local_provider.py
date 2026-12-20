# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Local database authentication provider verifying username/email and password hashes.

from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.security import verify_password
from app.models.models import User


def authenticate_local(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(
        select(User).where(
            (User.username == username) | (User.email == username),
            User.auth_provider == "local",
            User.is_active.is_(True),
        )
    )
    if not user or not verify_password(password, user.password_hash):
        return None
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    return user
