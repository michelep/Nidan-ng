# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Host enrichment plugin matching detected technologies and versions against CVE affected ranges,
# recording vulnerable findings and events.

from packaging.version import InvalidVersion, Version
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.events import emit_event
from app.enrichments.base import BaseEnricher
from app.models.models import (
    CveAffectedTechnology,
    CveEntry,
    Host,
    HostTechnology,
    HostVulnerability,
    Port,
    Technology,
    Vulnerability,
)


def _emit_vulnerability_event(
    db: Session,
    *,
    host_id: int,
    host_vulnerability: HostVulnerability,
    cve: CveEntry,
    vulnerability: Vulnerability,
    host_technology: HostTechnology,
) -> None:
    host = db.get(Host, host_id)
    if not host:
        return

    port = db.get(Port, host_technology.port_id) if host_technology.port_id else None
    location = f" ({port.protocol.upper()}/{port.port_number})" if port else ""
    emit_event(
        db,
        event_type="vulnerability_discovered",
        ip_address=host.ip_address,
        host_id=host.id,
        port_id=port.id if port else None,
        port_number=port.port_number if port else None,
        protocol=port.protocol if port else None,
        summary=f"Nuova vulnerabilità {cve.cve_id} su {host.ip_address}{location}",
        details={
            "cve_id": cve.cve_id,
            "severity": cve.severity,
            "cvss_v3_score": float(cve.cvss_v3_score) if cve.cvss_v3_score is not None else None,
            "technology": host_technology.technology.name if host_technology.technology else None,
            "detected_version": host_technology.detected_version,
            "host_vulnerability_id": host_vulnerability.id,
            "vulnerability_id": vulnerability.id,
        },
    )


def _parse_ver(v: str | None) -> Version | None:
    if not v:
        return None
    cleaned = v.strip().lstrip("vV")
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def _version_in_range(detected: str | None, aff: CveAffectedTechnology) -> bool:
    if not detected:
        return False
    v_det = _parse_ver(detected)
    if v_det is None:
        return False

    s_inc = _parse_ver(aff.version_start_including)
    s_exc = _parse_ver(aff.version_start_excluding)
    e_inc = _parse_ver(aff.version_end_including)
    e_exc = _parse_ver(aff.version_end_excluding)

    if s_inc is not None and v_det < s_inc:
        return False
    if s_exc is not None and v_det <= s_exc:
        return False
    if e_inc is not None and v_det > e_inc:
        return False
    if e_exc is not None and v_det >= e_exc:
        return False
    return True


class CveVersionMatcherEnricher(BaseEnricher):
    name = "cve_version_matcher"
    enabled = True

    def enrich_host(self, db: Session, host_id: int) -> dict:
        matched_cves: list[str] = []
        host_techs = db.scalars(
            select(HostTechnology)
            .join(Technology, HostTechnology.technology_id == Technology.id)
            .where(HostTechnology.host_id == host_id, Technology.is_tracked.is_(True))
        ).all()

        for ht in host_techs:
            affected_rows = db.scalars(
                select(CveAffectedTechnology).where(
                    CveAffectedTechnology.technology_id == ht.technology_id,
                    CveAffectedTechnology.is_vulnerable.is_(True),
                )
            ).all()

            for aff in affected_rows:
                if _version_in_range(ht.detected_version, aff):
                    cve = db.scalar(select(CveEntry).where(CveEntry.cve_id == aff.cve_id))
                    if not cve:
                        continue

                    vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve.cve_id))
                    if not vuln:
                        vuln = Vulnerability(
                            cve_id=cve.cve_id,
                            title=f"{cve.cve_id} su tecnologia {ht.technology.name}",
                            description=cve.summary,
                            severity=cve.severity if cve.severity != "none" else "medium",
                            cvss_score=cve.cvss_v3_score or cve.cvss_v4_score,
                        )
                        db.add(vuln)
                        db.flush()

                    hv = db.scalar(
                        select(HostVulnerability).where(
                            HostVulnerability.host_id == host_id,
                            HostVulnerability.vulnerability_id == vuln.id,
                            HostVulnerability.port_id == ht.port_id,
                        )
                    )
                    if not hv:
                        hv = HostVulnerability(
                            host_id=host_id,
                            port_id=ht.port_id,
                            vulnerability_id=vuln.id,
                            source="cve_matcher",
                            status="open",
                            evidence=f"Tecnologia {ht.technology.name} versione {ht.detected_version}",
                        )
                        db.add(hv)
                        db.flush()
                        _emit_vulnerability_event(
                            db,
                            host_id=host_id,
                            host_vulnerability=hv,
                            cve=cve,
                            vulnerability=vuln,
                            host_technology=ht,
                        )
                    matched_cves.append(cve.cve_id)

        return {"plugin": self.name, "host_id": host_id, "matched_cves": matched_cves}
