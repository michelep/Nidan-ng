# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Structured backend logging setup: stderr/journald always, optional rotating file under LOG_DIR
# with explicit permission/fallback handling.

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from app.core.config import settings

_CONFIGURED = False
_LOGGER = logging.getLogger("nidan.logging")


def _resolve_log_dir() -> Path:
    raw = str(getattr(settings, "LOG_DIR", "") or "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parents[2] / "logs"


def setup_logging(*, force: bool = False) -> bool:
    """Configure root logging; safe and idempotent (stderr always, file optional)."""
    global _CONFIGURED
    if _CONFIGURED and not force:
        return True
    root = logging.getLogger()
    if force:
        for handler in list(root.handlers):
            if getattr(handler, "_nidan_handler", False):
                root.removeHandler(handler)
    else:
        if any(getattr(handler, "_nidan_handler", False) for handler in root.handlers):
            _CONFIGURED = True
            return True

    level_name = str(getattr(settings, "LOG_LEVEL", "INFO") or "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)
    root.setLevel(level)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s pid=%(process)d %(message)s"
    )

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setLevel(level)
    stream_handler.setFormatter(formatter)
    setattr(stream_handler, "_nidan_handler", True)
    root.addHandler(stream_handler)

    file_ok = False
    if bool(getattr(settings, "LOG_ENABLE_FILE", False)):
        log_dir = _resolve_log_dir()
        file_name = str(getattr(settings, "LOG_FILE_NAME", "nidan-backend.log") or "nidan-backend.log").strip()
        if not file_name:
            file_name = "nidan-backend.log"
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / file_name
            max_bytes = max(1024, int(getattr(settings, "LOG_ROTATE_MAX_BYTES", 20_000_000) or 20_000_000))
            backup_count = max(1, int(getattr(settings, "LOG_ROTATE_BACKUP_COUNT", 5) or 5))
            file_handler = RotatingFileHandler(
                str(log_path),
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(formatter)
            setattr(file_handler, "_nidan_handler", True)
            root.addHandler(file_handler)
            file_ok = True
        except OSError as exc:
            _LOGGER.warning(
                "LOG_ENABLE_FILE attivo ma directory/file log non utilizzabile (%s): fallback su stderr/journald.",
                exc,
            )

    _CONFIGURED = True
    _LOGGER.info(
        "Logging configurato level=%s file=%s",
        logging.getLevelName(level),
        "enabled" if file_ok else "disabled/fallback",
    )
    return file_ok


def shutdown_logging() -> None:
    logging.shutdown()
