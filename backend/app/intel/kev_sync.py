# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# CISA KEV catalog synchronization service updating CVE entries, vulnerability severities and
# ransomware metadata.

"""
Modulo di sincronizzazione del feed CISA KEV (Known Exploited Vulnerabilities).

Cosa fa questo codice:
- Scarica il catalogo ufficiale CISA KEV in formato JSON.
- Normalizza le date in UTC per evitare conflitti tra timestamp naive e aware.
- Aggiorna o inserisce le voci in `cve_entries` (arricchendo i metadati KEV e alzando la severità
  a `critical` in presenza di campagne ransomware note) e allinea il catalogo `vulnerabilities`.
- Supporta l'aggiornamento incrementale tramite finestra temporale (`since_dt`) o sincronizzazione completa.
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.models import CveEntry, Vulnerability

logger = logging.getLogger("nidan.intel.kev")


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_kev_date(raw_date: str | None) -> datetime | None:
    if not raw_date:
        return None
    val = raw_date.strip()
    try:
        if len(val) == 10:
            dt = datetime.strptime(val, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        else:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _kev_severity(item: dict[str, Any], existing_severity: str | None) -> str:
    ransomware = str(item.get("knownRansomwareCampaignUse") or "").strip().lower()
    if ransomware == "known":
        return "critical"
    if existing_severity in ("none", "low", "medium", "high", "critical") and existing_severity != "none":
        return existing_severity
    return "high"


def fetch_cisa_kev_catalog(feed_url: str | None = None) -> list[dict[str, Any]]:
    url = (feed_url or settings.CISA_KEV_FEED_URL).strip()
    headers = {"User-Agent": "Nidan-ng-IntelSync/1.0", "Accept": "application/json"}
    with httpx.Client(timeout=30.0, headers=headers) as client:
        resp = client.get(url)
        resp.raise_for_status()
        payload = resp.json()

    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(vulns, list):
        return []
    return [item for item in vulns if isinstance(item, dict)]


def upsert_kev_items(
    db: Session,
    items: list[dict[str, Any]],
    since_dt: datetime | None = None,
) -> dict[str, int]:
    processed = 0
    skipped_older = 0
    vuln_upserted = 0
    since_utc = _as_utc(since_dt)

    for item in items:
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id:
            continue

        date_added_dt = _as_utc(_parse_kev_date(item.get("dateAdded")))
        if since_utc is not None and date_added_dt is not None and date_added_dt < since_utc:
            skipped_older += 1
            continue

        vendor_proj = str(item.get("vendorProject") or "").strip()
        product = str(item.get("product") or "").strip()
        vuln_name = str(item.get("vulnerabilityName") or cve_id).strip()
        short_desc = str(item.get("shortDescription") or vuln_name).strip()
        required_action = str(item.get("requiredAction") or "").strip()
        due_date_str = str(item.get("dueDate") or "").strip()
        due_date_dt = _parse_kev_date(due_date_str)
        ransomware_use = str(item.get("knownRansomwareCampaignUse") or "").strip()

        summary_kev = f"[CISA KEV] {vendor_proj} {product} - {vuln_name}: {short_desc}".strip()

        cve_entry = db.scalar(select(CveEntry).where(CveEntry.cve_id == cve_id))
        sev = _kev_severity(item, cve_entry.severity if cve_entry else None)

        kev_meta = {
            "kev": {
                "vendorProject": vendor_proj,
                "product": product,
                "vulnerabilityName": vuln_name,
                "dateAdded": item.get("dateAdded"),
                "shortDescription": short_desc,
                "requiredAction": required_action,
                "dueDate": due_date_str,
                "knownRansomwareCampaignUse": ransomware_use,
                "notes": item.get("notes"),
                "cwes": item.get("cwes") or [],
            }
        }

        if not cve_entry:
            cve_entry = CveEntry(
                cve_id=cve_id,
                summary=summary_kev,
                severity=sev,
                published_at=date_added_dt,
                modified_at=date_added_dt,
                source_feed="cisa_kev",
                is_kev=True,
                kev_due_date=due_date_dt,
                kev_ransomware=ransomware_use[:32] or None,
                raw_json=kev_meta,
            )
            db.add(cve_entry)
            db.flush()
        else:
            existing_raw = dict(cve_entry.raw_json) if isinstance(cve_entry.raw_json, dict) else {}
            existing_raw.update(kev_meta)
            cve_entry.raw_json = existing_raw
            cve_entry.is_kev = True
            if due_date_dt is not None:
                cve_entry.kev_due_date = due_date_dt
            if ransomware_use:
                cve_entry.kev_ransomware = ransomware_use[:32]
            if cve_entry.source_feed == "nvd":
                cve_entry.source_feed = "nvd+cisa_kev"
            existing_mod = _as_utc(cve_entry.modified_at)
            if date_added_dt and (existing_mod is None or date_added_dt > existing_mod):
                cve_entry.modified_at = date_added_dt
            if sev == "critical":
                cve_entry.severity = "critical"

        # Allinea anche il catalogo vulnerabilities per esposizione diretta sui nodi
        vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id))
        remediation_text = required_action or None
        if due_date_str:
            due_note = f"Scadenza CISA KEV: {due_date_str}"
            remediation_text = f"{remediation_text} ({due_note})" if remediation_text else due_note

        ref_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        if not vuln:
            db.add(
                Vulnerability(
                    cve_id=cve_id,
                    external_ref=f"KEV-{cve_id}",
                    title=f"[KEV] {vuln_name}"[:255],
                    description=short_desc,
                    severity=sev,
                    cvss_score=float(cve_entry.cvss_v3_score) if cve_entry.cvss_v3_score is not None else None,
                    remediation=remediation_text,
                    reference_url=ref_url,
                )
            )
            vuln_upserted += 1
        else:
            if not vuln.title.startswith("[KEV]"):
                vuln.title = f"[KEV] {vuln.title}"[:255]
            if remediation_text:
                vuln.remediation = remediation_text
            if sev == "critical":
                vuln.severity = "critical"
            vuln_upserted += 1

        processed += 1

    db.flush()
    return {
        "kev_processed": processed,
        "kev_skipped_older": skipped_older,
        "kev_vulnerabilities_synced": vuln_upserted,
    }


def sync_cisa_kev_once(
    db: Session,
    lookback_hours: int | None = None,
    overlap_minutes: int | None = None,
    force_lookback: bool = False,
) -> dict[str, Any]:
    """Recupera il feed CISA KEV e applica gli aggiornamenti recenti (o completi se richiesto)."""
    now = datetime.now(timezone.utc)
    overlap = overlap_minutes if overlap_minutes is not None else settings.INTEL_SYNC_OVERLAP_MINUTES

    has_any_kev = db.scalar(
        select(CveEntry.id).where(CveEntry.source_feed.in_(["cisa_kev", "nvd+cisa_kev"])).limit(1)
    )

    since_dt: datetime | None = None
    if has_any_kev is not None and not force_lookback:
        hours = lookback_hours if lookback_hours is not None else settings.INTEL_SYNC_LOOKBACK_HOURS
        since_dt = now - timedelta(hours=max(1, hours)) - timedelta(minutes=max(0, overlap))

    items = fetch_cisa_kev_catalog()
    stats = upsert_kev_items(db, items, since_dt=since_dt)
    return {
        **stats,
        "kev_total_in_feed": len(items),
        "kev_since": since_dt.isoformat() if since_dt else None,
    }
