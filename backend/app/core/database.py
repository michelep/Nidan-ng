# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# SQLAlchemy engine, session factory and declarative base configuration for the application
# database, with explicit pool/connect timeout settings.

from typing import Any, Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from app.core.config import settings


def _engine_kwargs() -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "pool_pre_ping": True,
        "pool_recycle": max(60, int(getattr(settings, "DB_POOL_RECYCLE_SECONDS", 1800) or 1800)),
        "future": True,
    }
    url = str(settings.DATABASE_URL or "")
    if not url.startswith("sqlite"):
        kwargs.update(
            {
                "pool_size": max(1, int(getattr(settings, "DB_POOL_SIZE", 5) or 5)),
                "max_overflow": max(0, int(getattr(settings, "DB_MAX_OVERFLOW", 10) or 10)),
                "pool_timeout": max(1, int(getattr(settings, "DB_POOL_TIMEOUT", 30) or 30)),
                "connect_args": {
                    "connect_timeout": max(1, int(getattr(settings, "DB_CONNECT_TIMEOUT_SECONDS", 10) or 10))
                },
            }
        )
    return kwargs


engine = create_engine(settings.DATABASE_URL, **_engine_kwargs())

SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, class_=Session)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
