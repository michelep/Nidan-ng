# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Shared scan helper functions: expands target ranges/CIDRs and synchronizes detected host
# technologies.

import ipaddress
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models.models import HostTechnology, Technology
from app.scanner.daemon_fingerprinter import fingerprint_banner


def expand_targets(raw_targets: str) -> list[str]:
    ips: list[str] = []
    for token in [t.strip() for t in raw_targets.split(",") if t.strip()]:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            for host_ip in net.hosts():
                ips.append(str(host_ip))
        elif "-" in token and not token.count(":") > 1:
            start_s, end_s = token.split("-", 1)
            start_ip = ipaddress.ip_address(start_s.strip())
            end_ip = ipaddress.ip_address(end_s.strip())
            if start_ip.version == end_ip.version and int(start_ip) <= int(end_ip):
                for val in range(int(start_ip), int(end_ip) + 1):
                    ips.append(str(ipaddress.ip_address(val)))
        else:
            ips.append(token)
    return ips


def _sync_host_technology(
    db: Session,
    host_id: int,
    port_id: int,
    banner: str | None,
    port_number: int,
    protocol: str,
) -> None:
    fp = fingerprint_banner(banner, port_number, protocol)
    if not fp.technology_name:
        return

    tech = db.scalar(select(Technology).where(Technology.name == fp.technology_name))
    if not tech:
        tech = Technology(name=fp.technology_name, category="network_service", is_tracked=True)
        db.add(tech)
        db.flush()

    host_tech = db.scalar(
        select(HostTechnology).where(
            HostTechnology.host_id == host_id,
            HostTechnology.technology_id == tech.id,
            HostTechnology.port_id == port_id,
            HostTechnology.detected_version == fp.daemon_version,
        )
    )
    if not host_tech:
        db.add(
            HostTechnology(
                host_id=host_id,
                port_id=port_id,
                technology_id=tech.id,
                detected_version=fp.daemon_version,
                source="scanner_fingerprint",
                confidence="high" if fp.daemon_version else "medium",
            )
        )
    else:
        host_tech.last_seen_at = datetime.now(timezone.utc)
