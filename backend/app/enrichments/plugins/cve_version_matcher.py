# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Host enrichment plugin matching normalized host technologies and versions against CVE
# affected ranges, recording host_cve_matches and confirmed HostVulnerability findings.

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.events import emit_event
from app.enrichments.base import BaseEnricher
from app.models.models import (
    Host,
    HostCveMatch,
    HostTechnology,
    HostVulnerability,
    Port,
    Technology,
    Vulnerability,
)
from app.tech.service import normalize_host_technologies, rebuild_host_cve_matches


def _emit_vulnerability_event(
    db: Session,
    *,
    host_id: int,
    host_vulnerability: HostVulnerability,
    cve_id: str,
    severity: str,
    cvss_v3_score,
    tech_key: str,
    version_norm: str | None,
    port_id: int | None,
) -> None:
    host = db.get(Host, host_id)
    if not host:
        return
    port = db.get(Port, port_id) if port_id else None
    location = f" ({port.protocol.upper()}/{port.port_number})" if port else ""
    emit_event(
        db,
        event_type="vulnerability_discovered",
        ip_address=host.ip_address,
        host_id=host.id,
        port_id=port.id if port else None,
        port_number=port.port_number if port else None,
        protocol=port.protocol if port else None,
        summary=f"Nuova vulnerabilità {cve_id} su {host.ip_address}{location}",
        details={
            "cve_id": cve_id,
            "severity": severity,
            "cvss_v3_score": float(cvss_v3_score) if cvss_v3_score is not None else None,
            "technology": tech_key,
            "tech_key": tech_key,
            "detected_version": version_norm,
            "host_vulnerability_id": host_vulnerability.id,
            "vulnerability_id": host_vulnerability.vulnerability_id,
        },
    )


class CveVersionMatcherEnricher(BaseEnricher):
    name = "cve_version_matcher"
    enabled = True

    def enrich_host(self, db: Session, host_id: int) -> dict:
        unnormalized = db.scalar(
            select(HostTechnology.id)
            .where(HostTechnology.host_id == host_id, HostTechnology.tech_key.is_(None))
            .limit(1)
        )
        if unnormalized is not None:
            normalize_host_technologies(db, host_id)
        match_result = rebuild_host_cve_matches(db, host_id)
        matches = match_result.get("matches") or []
        matched_cves: list[str] = []
        needs_review_cves: list[str] = []
        unverified_cves: list[str] = []
        for item in matches:
            status = str(item.get("status") or "")
            cve_id = str(item.get("cve_id") or "")
            if status == "needs_review":
                if cve_id and cve_id not in needs_review_cves:
                    needs_review_cves.append(cve_id)
                continue
            if status == "unverified":
                if cve_id and cve_id not in unverified_cves:
                    unverified_cves.append(cve_id)
                continue
            if status != "matched":
                continue
            cve = item.get("cve")
            ht = item.get("host_technology")
            if cve is None or ht is None:
                continue
            tech_key = str(item.get("tech_key") or ht.tech_key or "")
            tech = db.get(Technology, ht.technology_id) if ht.technology_id else None
            tech_name = tech.name if tech is not None else tech_key
            vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve.cve_id))
            if not vuln:
                vuln = Vulnerability(
                    cve_id=cve.cve_id,
                    title=f"{cve.cve_id} su tecnologia {tech_name}",
                    description=cve.summary,
                    severity=cve.severity if cve.severity != "none" else "medium",
                    cvss_score=cve.cvss_v3_score or cve.cvss_v4_score,
                )
                db.add(vuln)
                db.flush()
            port_id = item.get("port_id")
            hv = db.scalar(
                select(HostVulnerability).where(
                    HostVulnerability.host_id == host_id,
                    HostVulnerability.vulnerability_id == vuln.id,
                    HostVulnerability.port_id == port_id,
                )
            )
            if hv is None:
                version_label = item.get("version_norm") or ht.detected_version or "n/d"
                hv = HostVulnerability(
                    host_id=host_id,
                    port_id=port_id,
                    vulnerability_id=vuln.id,
                    source="cve_matcher",
                    status="open",
                    evidence=f"Tecnologia {tech_key} versione {version_label}",
                )
                db.add(hv)
                db.flush()
                _emit_vulnerability_event(
                    db,
                    host_id=host_id,
                    host_vulnerability=hv,
                    cve_id=cve.cve_id,
                    severity=cve.severity if cve.severity != "none" else "medium",
                    cvss_v3_score=cve.cvss_v3_score,
                    tech_key=tech_key,
                    version_norm=item.get("version_norm"),
                    port_id=port_id,
                )
            if cve.cve_id not in matched_cves:
                matched_cves.append(cve.cve_id)
        return {
            "plugin": self.name,
            "host_id": host_id,
            "matched_cves": matched_cves,
            "needs_review_cves": needs_review_cves,
            "unverified_cves": unverified_cves,
            "counts": match_result.get("counts") or {},
        }
