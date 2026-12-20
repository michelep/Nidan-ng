# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Marks stale running scan jobs as failed after the configured timeout and writes an audit log
# entry.

"""
Gestione timeout dei job di scansione rimasti in stato `running`.

Un job avviato ma mai completato (es. agente disconnesso) viene marcato come
`failed` dopo `SCAN_JOB_TIMEOUT_MINUTES` minuti, evitando che resti in esecuzione
per sempre nello storico scansioni e bloccando le pianificazioni collegate.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.models import ActionLog, ScanJob


def expire_stale_scan_jobs(db: Session) -> int:
    timeout_minutes = max(1, int(getattr(settings, "SCAN_JOB_TIMEOUT_MINUTES", 60) or 60))
    now_utc = datetime.now(timezone.utc)
    cutoff = (now_utc - timedelta(minutes=timeout_minutes)).replace(tzinfo=None)

    jobs = db.scalars(
        select(ScanJob).where(
            ScanJob.status == "running",
            ScanJob.started_at.is_not(None),
            ScanJob.started_at < cutoff,
        )
    ).all()
    if not jobs:
        return 0

    for job in jobs:
        job.status = "failed"
        job.finished_at = now_utc
        job.error_message = f"Timeout: job in esecuzione oltre {timeout_minutes} minuti"
        db.add(
            ActionLog(
                user_id=None,
                username=None,
                action="scan_job.timeout",
                entity_type="scan_job",
                entity_id=str(job.id),
                description=(
                    f"Job #{job.id} marcato come failed per timeout "
                    f"({timeout_minutes} minuti)"
                ),
                metadata_json={"timeout_minutes": timeout_minutes},
            )
        )
    db.commit()
    return len(jobs)
