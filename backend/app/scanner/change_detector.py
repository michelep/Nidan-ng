# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Processes scan observations into host/port changes, records port history and emits network
# change events.

import hashlib
from typing import Any
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.events import emit_event
from app.models.models import Host, Port, PortHistory
from app.scanner.banner_sanitizer import sanitize_banner, sanitize_label
from app.scanner.daemon_fingerprinter import fingerprint_banner


def _banner_hash(banner: str | None) -> str | None:
    safe = sanitize_banner(banner)
    if not safe:
        return None
    return hashlib.sha256(safe.encode("utf-8", errors="replace")).hexdigest()


def _emit_event(
    db: Session,
    *,
    scan_job_id: int | None,
    network_id: int | None,
    host: Host,
    port: Port | None,
    event_type: str,
    port_number: int | None,
    protocol: str | None,
    summary: str,
    details: dict[str, Any] | None = None,
) -> None:
    emit_event(
        db,
        event_type=event_type,
        ip_address=host.ip_address,
        host_id=host.id,
        network_id=network_id,
        port_id=port.id if port else None,
        scan_job_id=scan_job_id,
        port_number=port_number,
        protocol=protocol,
        summary=summary,
        details=details,
    )


def _record_port_history(
    db: Session,
    *,
    host: Host,
    port: Port | None,
    scan_job_id: int | None,
    port_number: int,
    protocol: str,
    event_type: str,
    state: str,
    service_name: str | None,
    daemon_name: str | None,
    daemon_version: str | None,
    banner_raw: str | None,
) -> None:
    db.add(
        PortHistory(
            host_id=host.id,
            port_id=port.id if port else None,
            scan_job_id=scan_job_id,
            port_number=port_number,
            protocol=protocol,
            event_type=event_type,
            state=state,
            service_name=service_name,
            daemon_name=daemon_name,
            daemon_version=daemon_version,
            banner_hash=_banner_hash(banner_raw),
            banner_raw=banner_raw,
        )
    )


def handle_host_presence(
    db: Session,
    *,
    host: Host,
    is_new_host: bool,
    was_up: bool,
    is_now_up: bool,
    scan_job_id: int | None,
    network_id: int | None,
) -> None:
    if is_new_host and is_now_up:
        host.status = "up"
        _emit_event(
            db,
            scan_job_id=scan_job_id,
            network_id=network_id,
            host=host,
            port=None,
            event_type="host_discovered",
            port_number=None,
            protocol=None,
            summary=f"Nuovo host rilevato: {host.ip_address}",
            details={"hostname": host.hostname},
        )
    elif is_now_up and not was_up:
        host.status = "up"
        _emit_event(
            db,
            scan_job_id=scan_job_id,
            network_id=network_id,
            host=host,
            port=None,
            event_type="host_up",
            port_number=None,
            protocol=None,
            summary=f"Host tornato attivo: {host.ip_address}",
            details={"hostname": host.hostname},
        )
    elif not is_now_up and was_up:
        host.status = "down"
        _emit_event(
            db,
            scan_job_id=scan_job_id,
            network_id=network_id,
            host=host,
            port=None,
            event_type="host_down",
            port_number=None,
            protocol=None,
            summary=f"Host non raggiungibile / down: {host.ip_address}",
            details={"hostname": host.hostname},
        )
    elif is_now_up:
        host.status = "up"


def handle_open_service(
    db: Session,
    *,
    host: Host,
    scan_job_id: int | None,
    network_id: int | None,
    port_number: int,
    protocol: str,
    banner: str | None,
    override_service_name: str | None = None,
    override_daemon_name: str | None = None,
    override_daemon_version: str | None = None,
    state: str = "open",
) -> Port:
    safe_banner = sanitize_banner(banner)
    safe_state = state if state in ("open", "closed", "filtered", "open_filtered") else "open"
    fp = fingerprint_banner(safe_banner, port_number, protocol)
    service_name = sanitize_label(override_service_name, 120) or fp.service_name
    daemon_name = sanitize_label(override_daemon_name, 120) or fp.daemon_name
    daemon_version = sanitize_label(override_daemon_version, 100) or fp.daemon_version

    port_obj = db.scalar(
        select(Port).where(
            Port.host_id == host.id,
            Port.port_number == port_number,
            Port.protocol == protocol,
        )
    )

    if not port_obj:
        port_obj = Port(
            host_id=host.id,
            port_number=port_number,
            protocol=protocol,
            state=safe_state,
            service_name=service_name,
            daemon_name=daemon_name,
            daemon_version=daemon_version,
            banner_raw=safe_banner,
        )
        db.add(port_obj)
        db.flush()

        _record_port_history(
            db,
            host=host,
            port=port_obj,
            scan_job_id=scan_job_id,
            port_number=port_number,
            protocol=protocol,
            event_type="opened",
            state=safe_state,
            service_name=service_name,
            daemon_name=daemon_name,
            daemon_version=daemon_version,
            banner_raw=safe_banner,
        )
        _emit_event(
            db,
            scan_job_id=scan_job_id,
            network_id=network_id,
            host=host,
            port=port_obj,
            event_type="service_discovered",
            port_number=port_number,
            protocol=protocol,
            summary=f"Nuovo servizio {protocol.upper()}/{port_number} su {host.ip_address}",
            details={
                "service_name": service_name,
                "daemon_name": daemon_name,
                "daemon_version": daemon_version,
                "banner": safe_banner,
                "state": safe_state,
            },
        )
        return port_obj

    old_state = port_obj.state
    was_closed = old_state != "open"
    old_daemon = port_obj.daemon_name
    old_version = port_obj.daemon_version
    old_banner_hash = _banner_hash(port_obj.banner_raw)
    new_banner_hash = _banner_hash(safe_banner)

    daemon_changed = (
        (daemon_name and daemon_name != old_daemon)
        or (daemon_version and daemon_version != old_version)
    )
    banner_changed = bool(new_banner_hash and new_banner_hash != old_banner_hash)
    state_changed = safe_state != old_state

    port_obj.state = safe_state
    if service_name:
        port_obj.service_name = service_name
    if daemon_name:
        port_obj.daemon_name = daemon_name
    if daemon_version:
        port_obj.daemon_version = daemon_version
    if safe_banner:
        port_obj.banner_raw = safe_banner
    db.flush()

    if was_closed:
        _record_port_history(
            db,
            host=host,
            port=port_obj,
            scan_job_id=scan_job_id,
            port_number=port_number,
            protocol=protocol,
            event_type="opened",
            state=port_obj.state,
            service_name=port_obj.service_name,
            daemon_name=port_obj.daemon_name,
            daemon_version=port_obj.daemon_version,
            banner_raw=port_obj.banner_raw,
        )
        _emit_event(
            db,
            scan_job_id=scan_job_id,
            network_id=network_id,
            host=host,
            port=port_obj,
            event_type="service_discovered",
            port_number=port_number,
            protocol=protocol,
            summary=f"Servizio riaperto {protocol.upper()}/{port_number} su {host.ip_address}",
            details={
                "service_name": port_obj.service_name,
                "daemon_name": port_obj.daemon_name,
                "daemon_version": port_obj.daemon_version,
            },
        )
    elif daemon_changed or banner_changed or state_changed:
        hist_type = (
            "daemon_changed"
            if daemon_changed
            else ("banner_changed" if banner_changed else "observed")
        )
        _record_port_history(
            db,
            host=host,
            port=port_obj,
            scan_job_id=scan_job_id,
            port_number=port_number,
            protocol=protocol,
            event_type=hist_type,
            state=port_obj.state,
            service_name=port_obj.service_name,
            daemon_name=port_obj.daemon_name,
            daemon_version=port_obj.daemon_version,
            banner_raw=port_obj.banner_raw,
        )
        _emit_event(
            db,
            scan_job_id=scan_job_id,
            network_id=network_id,
            host=host,
            port=port_obj,
            event_type="service_changed",
            port_number=port_number,
            protocol=protocol,
            summary=f"Modifica servizio {protocol.upper()}/{port_number} su {host.ip_address}",
            details={
                "old_daemon": old_daemon,
                "new_daemon": port_obj.daemon_name,
                "old_version": old_version,
                "new_version": port_obj.daemon_version,
                "banner_changed": banner_changed,
                "old_state": old_state,
                "new_state": port_obj.state,
            },
        )

    return port_obj


def handle_closed_services_for_host(
    db: Session,
    *,
    host: Host,
    scan_job_id: int | None,
    network_id: int | None,
    checked_protocols: set[str],
    open_keys_in_scan: set[tuple[str, int]],
) -> None:
    if not checked_protocols:
        return

    existing_open_ports = db.scalars(
        select(Port).where(
            Port.host_id == host.id,
            Port.state.in_(("open", "open_filtered")),
            Port.protocol.in_(list(checked_protocols)),
        )
    ).all()

    for p in existing_open_ports:
        if (p.protocol, p.port_number) not in open_keys_in_scan:
            p.state = "closed"
            _record_port_history(
                db,
                host=host,
                port=p,
                scan_job_id=scan_job_id,
                port_number=p.port_number,
                protocol=p.protocol,
                event_type="closed",
                state="closed",
                service_name=p.service_name,
                daemon_name=p.daemon_name,
                daemon_version=p.daemon_version,
                banner_raw=p.banner_raw,
            )
            _emit_event(
                db,
                scan_job_id=scan_job_id,
                network_id=network_id,
                host=host,
                port=p,
                event_type="service_closed",
                port_number=p.port_number,
                protocol=p.protocol,
                summary=f"Servizio chiuso {p.protocol.upper()}/{p.port_number} su {host.ip_address}",
                details={"service_name": p.service_name, "daemon_name": p.daemon_name},
            )
