# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Host intelligence helpers: applies automatic tags, updates risk level and stores nuclei
# vulnerability scan results and history.

"""
Helper per l'arricchimento dei nodi con tag automatici e risultati nuclei.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.events import emit_event
from app.models.models import ActionLog, Host, HostNucleiScan, Tag, host_tags_table

_TAG_CLEAN_RE = re.compile(r"[^a-z0-9._:-]+")


def sanitize_tag_name(value: str) -> str:
    clean = _TAG_CLEAN_RE.sub("-", str(value or "").strip().lower()).strip("-")
    return clean[:80]


def attach_host_tags(
    db: Session,
    host: Host,
    tag_names: list[str] | None,
    assigned_by: int | None = None,
) -> list[str]:
    """Associa un elenco di tag (normalizzati) a un host, evitando duplicati."""
    added: list[str] = []
    for raw in tag_names or []:
        name = sanitize_tag_name(raw)
        if not name:
            continue
        tag = db.scalar(select(Tag).where(Tag.name == name))
        if tag is None:
            tag = Tag(name=name)
            db.add(tag)
            db.flush()
        linked = db.execute(
            select(host_tags_table.c.host_id).where(
                host_tags_table.c.host_id == host.id,
                host_tags_table.c.tag_id == tag.id,
            )
        ).first()
        if linked is None:
            db.execute(
                host_tags_table.insert().values(
                    host_id=host.id,
                    tag_id=tag.id,
                    assigned_by=assigned_by,
                )
            )
            added.append(name)
    return added


def process_nuclei_scan(
    db: Session,
    host: Host,
    findings: list[dict[str, Any]] | None,
    scan_job_id: int | None = None,
) -> HostNucleiScan:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    normalized: list[dict[str, Any]] = []
    tags: list[str] = []

    for raw in findings or []:
        if not isinstance(raw, dict):
            continue
        template_id = str(
            raw.get("template_id") or raw.get("template-id") or raw.get("templateID") or ""
        ).strip()
        name = str(raw.get("name") or template_id or "finding").strip()
        severity = str(raw.get("severity") or "info").strip().lower()
        if severity not in counts:
            severity = "info"
        matched_at = str(raw.get("matched_at") or raw.get("matched-at") or "").strip()[:500]
        description = str(raw.get("description") or "").strip()[:2000]

        counts[severity] += 1
        normalized.append(
            {
                "template_id": template_id,
                "name": name,
                "severity": severity,
                "matched_at": matched_at,
                "description": description,
            }
        )
        if template_id:
            tags.append(f"nuclei:{template_id}")

    if counts["critical"] > 0:
        risk_level = "critical"
    elif counts["high"] > 0:
        risk_level = "danger"
    elif counts["medium"] > 0:
        risk_level = "warning"
    else:
        risk_level = "normal"

    scan = HostNucleiScan(
        host_id=host.id,
        scan_job_id=scan_job_id,
        risk_level=risk_level,
        findings_count=len(normalized),
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        info_count=counts["info"],
        findings_json=normalized,
    )
    db.add(scan)
    host.risk_level = risk_level
    added_tags = attach_host_tags(db, host, tags)

    emit_event(
        db,
        event_type="nuclei_scan",
        ip_address=host.ip_address,
        host_id=host.id,
        summary=(
            f"Scansione nuclei su {host.ip_address}: livello {risk_level} "
            f"({len(normalized)} findings)"
        ),
        details={
            "risk_level": risk_level,
            "findings_count": len(normalized),
            "critical_count": counts["critical"],
            "high_count": counts["high"],
            "medium_count": counts["medium"],
            "low_count": counts["low"],
            "info_count": counts["info"],
            "tags_added": added_tags,
            "findings": normalized[:50],
        },
    )
    db.add(
        ActionLog(
            user_id=None,
            username=None,
            action="host.nuclei_scan",
            entity_type="host",
            entity_id=str(host.id),
            description=(
                f"Scansione nuclei su {host.ip_address}: livello {risk_level}, "
                f"{len(normalized)} findings"
            )[:500],
            metadata_json={"risk_level": risk_level, "counts": counts, "tags_added": added_tags},
        )
    )
    return scan
