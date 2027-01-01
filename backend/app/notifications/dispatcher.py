# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Bounded asynchronous monitor notification action dispatcher (own DB session per job).

from __future__ import annotations

import logging

from app.core.bounded_dispatcher import BoundedDispatcher
from app.core.config import settings
from app.core.database import SessionLocal

logger = logging.getLogger("nidan.notifications.dispatcher")


def _run_monitor_notification_action(job: dict) -> None:
    monitor_id = int(job.get("monitor_id") or 0)
    if monitor_id <= 0:
        return
    db = SessionLocal()
    try:
        from app.models.models import HostMonitor
        from app.monitoring.processor import _trigger_monitor_action

        monitor = db.get(HostMonitor, monitor_id)
        if monitor is None:
            logger.warning("Azione notifica monitor #%s saltata: monitor non trovato", monitor_id)
            return
        _trigger_monitor_action(db, monitor, str(job.get("detail") or monitor.last_error or ""))
        db.commit()
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.exception("Errore azione notifica monitor #%s: %s", monitor_id, exc)
    finally:
        db.close()


_NOTIFICATION_DISPATCHER = BoundedDispatcher(
    "notification",
    _run_monitor_notification_action,
    maxsize=max(1, int(getattr(settings, "NOTIFICATION_QUEUE_MAXSIZE", 200) or 200)),
    workers=max(1, int(getattr(settings, "NOTIFICATION_WORKERS", 2) or 2)),
)


def enqueue_monitor_notification_action(monitor_id: int, detail: str | None) -> bool:
    return _NOTIFICATION_DISPATCHER.submit(
        {"monitor_id": int(monitor_id), "detail": detail or ""}
    )


def pending_notifications() -> int:
    return _NOTIFICATION_DISPATCHER.pending()


def flush_notifications(timeout: float | None = None) -> bool:
    return _NOTIFICATION_DISPATCHER.flush(timeout=timeout)
