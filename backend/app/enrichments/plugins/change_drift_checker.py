# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Host enrichment plugin that checks recent port changes against change requests to detect
# unexpected drift.

from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.enrichments.base import BaseEnricher
from app.models.models import ChangeHostLink, ChangeRequest, PortHistory


class ChangeDriftCheckerEnricher(BaseEnricher):
    name = "change_drift_checker"
    enabled = True

    def enrich_host(self, db: Session, host_id: int) -> dict:
        recent_changes = db.scalars(
            select(PortHistory.event_type).where(
                PortHistory.host_id == host_id,
                PortHistory.event_type.in_(["opened", "closed", "banner_changed", "daemon_changed"]),
            )
        ).all()

        links = db.scalars(
            select(ChangeHostLink)
            .join(ChangeRequest, ChangeHostLink.change_id == ChangeRequest.id)
            .where(ChangeHostLink.host_id == host_id)
        ).all()

        now = datetime.now(timezone.utc)
        updated_links = 0

        for link in links:
            chg = link.change
            in_window = (
                (chg.planned_start_at is None or chg.planned_start_at <= now)
                and (chg.planned_end_at is None or now <= chg.planned_end_at)
            )
            if chg.status in ("approved", "in_progress", "completed") and recent_changes:
                link.drift_status = "compliant"
                link.verified_at = now
                updated_links += 1
            elif not in_window and chg.status not in ("completed", "cancelled", "rejected"):
                link.drift_status = "unverified"
                link.verified_at = now
                updated_links += 1

        return {
            "plugin": self.name,
            "host_id": host_id,
            "observed_events": len(recent_changes),
            "updated_links": updated_links,
        }
