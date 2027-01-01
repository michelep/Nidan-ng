# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Threat-intelligence synchronization service downloading NVD CVE/CWE data incrementally with rate
# limiting and triggering KEV sync and enrichment.

"""
Modulo di sincronizzazione threat intelligence (NVD CVE/CWE + CISA KEV).

Cosa fa questo codice:
- Determina l'ultimo watermark temporale presente su `cve_entries` per eseguire sync incrementali
  (oppure un lookback iniziale quando il database non ha ancora dati).
- Interroga l'API NVD paginando i risultati e rispettando i rate limit.
- Salva/aggiorna `CveEntry`, collega le `CweEntry`, estrae i range CPE per le tecnologie monitorate
  in `CveAffectedTechnology` e avvia la sincronizzazione CISA KEV.
- Ricalcola gli enrichment e le vulnerabilità sugli host che presentano tecnologie rilevate.
"""

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any
import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.enrichments.loader import run_enrichments_for_host
from app.intel.kev_sync import _as_utc, sync_cisa_kev_once
from app.models.models import (
    CveAffectedTechnology,
    CveEntry,
    CweEntry,
    HostTechnology,
    Technology,
)
from app.tech.service import build_cpe_alias_index, resolve_cpe_technology

logger = logging.getLogger("nidan.intel.sync")

COMMON_CWE_INFO: dict[str, tuple[str, str]] = {
    "CWE-20": ("Improper Input Validation", "https://cwe.mitre.org/data/definitions/20.html"),
    "CWE-78": ("OS Command Injection", "https://cwe.mitre.org/data/definitions/78.html"),
    "CWE-79": ("Improper Neutralization of Input During Web Page Generation (XSS)", "https://cwe.mitre.org/data/definitions/79.html"),
    "CWE-89": ("SQL Injection", "https://cwe.mitre.org/data/definitions/89.html"),
    "CWE-119": ("Improper Restriction of Operations within the Bounds of a Memory Buffer", "https://cwe.mitre.org/data/definitions/119.html"),
    "CWE-125": ("Out-of-bounds Read", "https://cwe.mitre.org/data/definitions/125.html"),
    "CWE-200": ("Exposure of Sensitive Information to an Unauthorized Actor", "https://cwe.mitre.org/data/definitions/200.html"),
    "CWE-287": ("Improper Authentication", "https://cwe.mitre.org/data/definitions/287.html"),
    "CWE-352": ("Cross-Site Request Forgery (CSRF)", "https://cwe.mitre.org/data/definitions/352.html"),
    "CWE-416": ("Use After Free", "https://cwe.mitre.org/data/definitions/416.html"),
    "CWE-787": ("Out-of-bounds Write", "https://cwe.mitre.org/data/definitions/787.html"),
    "CWE-862": ("Missing Authorization", "https://cwe.mitre.org/data/definitions/862.html"),
    "CWE-918": ("Server-Side Request Forgery (SSRF)", "https://cwe.mitre.org/data/definitions/918.html"),
}


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return _as_utc(dt)
    except ValueError:
        return None


def _format_nvd_dt(dt: datetime) -> str:
    utc_dt = _as_utc(dt) or datetime.now(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def get_latest_cve_watermark(db: Session) -> datetime | None:
    """Restituisce il timestamp più recente già salvato su cve_entries (UTC)."""
    latest_dt = db.scalar(
        select(
            func.max(
                func.coalesce(
                    CveEntry.modified_at,
                    CveEntry.published_at,
                    CveEntry.created_at,
                )
            )
        )
    )
    return _as_utc(latest_dt)


def _extract_cvss_and_severity(metrics: dict[str, Any]) -> tuple[float | None, float | None, str]:
    cvss_v3: float | None = None
    cvss_v4: float | None = None
    severity = "none"

    for key in ("cvssMetricV40", "cvssMetricV4"):
        items = metrics.get(key)
        if isinstance(items, list) and items:
            data = items[0].get("cvssData", {})
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                cvss_v4 = float(score)
            sev = str(data.get("baseSeverity") or "").lower()
            if sev in ("none", "low", "medium", "high", "critical"):
                severity = sev
            break

    for key in ("cvssMetricV31", "cvssMetricV30"):
        items = metrics.get(key)
        if isinstance(items, list) and items:
            data = items[0].get("cvssData", {})
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                cvss_v3 = float(score)
            sev = str(data.get("baseSeverity") or items[0].get("baseSeverity") or "").lower()
            if sev in ("none", "low", "medium", "high", "critical") and severity == "none":
                severity = sev
            break

    if severity == "none":
        ref_score = cvss_v3 if cvss_v3 is not None else cvss_v4
        if ref_score is not None:
            if ref_score >= 9.0:
                severity = "critical"
            elif ref_score >= 7.0:
                severity = "high"
            elif ref_score >= 4.0:
                severity = "medium"
            elif ref_score > 0.0:
                severity = "low"

    return cvss_v3, cvss_v4, severity


def _ensure_cwe(db: Session, cwe_id: str) -> CweEntry:
    norm_id = cwe_id.strip().upper()
    cwe = db.scalar(select(CweEntry).where(CweEntry.cwe_id == norm_id))
    if cwe:
        return cwe

    name, url = COMMON_CWE_INFO.get(
        norm_id,
        (
            norm_id,
            f"https://cwe.mitre.org/data/definitions/{norm_id.replace('CWE-', '')}.html"
            if norm_id.startswith("CWE-")
            else None,
        ),
    )
    cwe = CweEntry(cwe_id=norm_id, name=name, url=url)
    db.add(cwe)
    db.flush()
    return cwe


def _match_technology(
    db: Session,
    vendor: str | None,
    product: str | None,
    *,
    alias_index: list[dict[str, Any]] | None = None,
    tech_cache: dict[str, Technology | None] | None = None,
) -> Technology | None:
    return resolve_cpe_technology(
        db,
        vendor=vendor,
        product=product,
        alias_index=alias_index,
        tech_cache=tech_cache,
    )


def _extract_cpe_ranges(
    configurations: list[dict[str, Any]],
    db: Session,
    *,
    alias_index: list[dict[str, Any]] | None = None,
    tech_cache: dict[str, Technology | None] | None = None,
) -> list[dict[str, Any]]:
    entries = alias_index if alias_index is not None else build_cpe_alias_index(db)
    cache = tech_cache if tech_cache is not None else {}
    ranges: list[dict[str, Any]] = []

    def _walk_nodes(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            for cpe_match in node.get("cpeMatch", []) or []:
                if not cpe_match.get("vulnerable", True):
                    continue
                cpe_uri = str(cpe_match.get("criteria") or "")
                parts = cpe_uri.split(":")
                if len(parts) < 5:
                    continue
                vendor = parts[3] if parts[3] != "*" else None
                product = parts[4].lower() if parts[4] != "*" else None
                tech = resolve_cpe_technology(
                    db,
                    vendor=vendor,
                    product=product,
                    cpe_uri=cpe_uri,
                    alias_index=entries,
                    tech_cache=cache,
                )
                if not tech or not bool(tech.is_tracked):
                    continue

                fixed_ver = parts[5] if len(parts) > 5 and parts[5] not in ("*", "-") else None
                v_start_inc = cpe_match.get("versionStartIncluding") or fixed_ver
                v_start_exc = cpe_match.get("versionStartExcluding")
                v_end_inc = cpe_match.get("versionEndIncluding") or (
                    fixed_ver if not cpe_match.get("versionEndExcluding") and not v_start_inc else None
                )
                v_end_exc = cpe_match.get("versionEndExcluding")

                ranges.append(
                    {
                        "technology_id": tech.id,
                        "version_start_including": v_start_inc,
                        "version_start_excluding": v_start_exc,
                        "version_end_including": v_end_inc,
                        "version_end_excluding": v_end_exc,
                    }
                )

            children = node.get("children") or []
            if isinstance(children, list) and children:
                _walk_nodes(children)

    for cfg in configurations:
        nodes = cfg.get("nodes") or []
        if isinstance(nodes, list):
            _walk_nodes(nodes)

    return ranges


def fetch_nvd_cves(
    pub_start: datetime,
    pub_end: datetime,
    api_key: str | None = None,
    results_per_page: int = 200,
) -> list[dict[str, Any]]:
    headers: dict[str, str] = {"User-Agent": "Nidan-ng-IntelSync/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    start_index = 0
    total_results: int | None = None
    vulnerabilities: list[dict[str, Any]] = []

    with httpx.Client(timeout=30.0, headers=headers) as client:
        while total_results is None or start_index < total_results:
            params = {
                "lastModStartDate": _format_nvd_dt(pub_start),
                "lastModEndDate": _format_nvd_dt(pub_end),
                "startIndex": start_index,
                "resultsPerPage": results_per_page,
            }
            resp = client.get(settings.NVD_API_BASE_URL, params=params)
            resp.raise_for_status()
            payload = resp.json()

            if total_results is None:
                total_results = int(payload.get("totalResults", 0))

            batch = payload.get("vulnerabilities") or []
            if not batch:
                break

            vulnerabilities.extend(batch)
            start_index += len(batch)

            if start_index < total_results:
                time.sleep(0.6 if api_key else 6.0)

    return vulnerabilities


def upsert_nvd_items(db: Session, items: list[dict[str, Any]]) -> dict[str, int]:
    cve_count = 0
    cwe_links_count = 0
    tech_links_count = 0
    alias_index = build_cpe_alias_index(db)
    tech_cache: dict[str, Technology | None] = {}

    for wrapper in items:
        cve_obj = wrapper.get("cve") or {}
        cve_id = str(cve_obj.get("id") or "").strip().upper()
        if not cve_id:
            continue

        descriptions = cve_obj.get("descriptions") or []
        summary = ""
        for d in descriptions:
            if d.get("lang") == "en" and d.get("value"):
                summary = str(d["value"])
                break
        if not summary and descriptions:
            summary = str(descriptions[0].get("value") or "")
        if not summary:
            summary = f"Vulnerability entry {cve_id}"

        cvss_v3, cvss_v4, severity = _extract_cvss_and_severity(cve_obj.get("metrics") or {})
        published_at = _parse_iso_dt(cve_obj.get("published"))
        modified_at = _parse_iso_dt(cve_obj.get("lastModified"))

        entry = db.scalar(select(CveEntry).where(CveEntry.cve_id == cve_id))
        if not entry:
            entry = CveEntry(
                cve_id=cve_id,
                summary=summary,
                cvss_v3_score=cvss_v3,
                cvss_v4_score=cvss_v4,
                severity=severity,
                published_at=published_at,
                modified_at=modified_at,
                source_feed="nvd",
                raw_json=cve_obj,
            )
            db.add(entry)
            db.flush()
        else:
            entry.summary = summary
            entry.cvss_v3_score = cvss_v3
            entry.cvss_v4_score = cvss_v4
            entry.severity = severity
            entry.modified_at = modified_at or entry.modified_at
            entry.raw_json = cve_obj

        cve_count += 1

        for weakness in cve_obj.get("weaknesses") or []:
            for desc in weakness.get("description") or []:
                val = str(desc.get("value") or "").strip().upper()
                if val.startswith("CWE-"):
                    cwe = _ensure_cwe(db, val)
                    if cwe not in entry.cwes:
                        entry.cwes.append(cwe)
                        cwe_links_count += 1

        extracted_ranges = _extract_cpe_ranges(
            cve_obj.get("configurations") or [],
            db,
            alias_index=alias_index,
            tech_cache=tech_cache,
        )
        for r in extracted_ranges:
            exists = db.scalar(
                select(CveAffectedTechnology).where(
                    CveAffectedTechnology.cve_id == cve_id,
                    CveAffectedTechnology.technology_id == r["technology_id"],
                    CveAffectedTechnology.version_start_including == r["version_start_including"],
                    CveAffectedTechnology.version_start_excluding == r["version_start_excluding"],
                    CveAffectedTechnology.version_end_including == r["version_end_including"],
                    CveAffectedTechnology.version_end_excluding == r["version_end_excluding"],
                )
            )
            if not exists:
                db.add(
                    CveAffectedTechnology(
                        cve_id=cve_id,
                        technology_id=r["technology_id"],
                        version_start_including=r["version_start_including"],
                        version_start_excluding=r["version_start_excluding"],
                        version_end_including=r["version_end_including"],
                        version_end_excluding=r["version_end_excluding"],
                        is_vulnerable=True,
                    )
                )
                tech_links_count += 1

    db.flush()
    return {
        "cves_processed": cve_count,
        "cwe_links_added": cwe_links_count,
        "tech_ranges_added": tech_links_count,
    }


def sync_cve_cwe_once(
    db: Session,
    lookback_hours: int | None = None,
    overlap_minutes: int | None = None,
    force_lookback: bool = False,
) -> dict[str, Any]:
    """Verifica l'ultimo CVE presente nel DB e scarica solo gli aggiornamenti successivi."""
    now = datetime.now(timezone.utc)
    overlap = overlap_minutes if overlap_minutes is not None else settings.INTEL_SYNC_OVERLAP_MINUTES
    watermark = None if force_lookback else get_latest_cve_watermark(db)

    if watermark is not None:
        start_dt = watermark - timedelta(minutes=max(0, overlap))
        mode = "incremental_from_db"
    else:
        hours = lookback_hours if lookback_hours is not None else settings.INTEL_SYNC_LOOKBACK_HOURS
        start_dt = now - timedelta(hours=max(1, hours))
        mode = "lookback_initial"

    if start_dt >= now:
        start_dt = now - timedelta(minutes=max(1, overlap))

    logger.info("Sincronizzazione CVE/CWE (%s): da %s a %s", mode, start_dt.isoformat(), now.isoformat())
    raw_items = fetch_nvd_cves(
        pub_start=start_dt,
        pub_end=now,
        api_key=settings.NVD_API_KEY,
    )
    stats = upsert_nvd_items(db, raw_items)
    kev_stats = sync_cisa_kev_once(
        db,
        lookback_hours=lookback_hours,
        overlap_minutes=overlap,
        force_lookback=force_lookback,
    )

    # Persist feed updates before potentially long host enrichment and process hosts in
    # bounded committed batches to avoid a single huge transaction at ~10k hosts.
    db.commit()
    try:
        batch_size = int(getattr(settings, "FEED_SYNC_HOST_BATCH_SIZE", 200) or 200)
    except (TypeError, ValueError):
        batch_size = 200
    batch_size = max(1, min(5000, batch_size))
    recalculated = 0
    enrich_batches = 0
    enrich_errors = 0
    last_host_id = 0
    while True:
        host_ids = list(
            db.scalars(
                select(HostTechnology.host_id)
                .where(HostTechnology.host_id > last_host_id)
                .distinct()
                .order_by(HostTechnology.host_id.asc())
                .limit(batch_size)
            ).all()
        )
        if not host_ids:
            break
        for raw_host_id in host_ids:
            host_id = int(raw_host_id)
            last_host_id = max(last_host_id, host_id)
            recalculated += 1
            try:
                with db.begin_nested():
                    run_enrichments_for_host(db, host_id)
            except Exception as exc:
                enrich_errors += 1
                logger.exception("Errore enrichment host #%s durante sync CVE/CWE: %s", host_id, exc)
        db.commit()
        enrich_batches += 1

    result = {
        **stats,
        **kev_stats,
        "sync_mode": mode,
        "since": start_dt.isoformat(),
        "until": now.isoformat(),
        "hosts_recalculated": recalculated,
        "host_enrich_batches": enrich_batches,
        "host_enrich_errors": enrich_errors,
        "synced_at": now.isoformat(),
    }
    logger.info("Sincronizzazione CVE/CWE/KEV completata: %s", result)
    return result
