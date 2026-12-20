# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Distributed scan agent API: registration, token management, capabilities, heartbeat, job
# polling/results, monitors and host result processing.

"""
Router FastAPI per la gestione e l'operatività degli agenti di scansione distribuiti.

Cosa fa questo codice:
- Espone gli endpoint amministrativi per registrare, aggiornare, attivare/disattivare ed eliminare
  agenti (`scan_agents`), associandoli a un segmento di rete (`network_id`) e generando un token
  autenticato tramite hash SHA-256.
- Gestisce l'heartbeat periodico degli agenti (`online` / `busy`), l'IP sorgente e la versione.
- Instrada i `scan_job` in coda verso l'agente assegnato al relativo segmento di rete (o al job).
- Riceve i risultati di scansione dall'agente, include `agent_name` nel job e nel `result_payload`,
  aggiorna `Host`, `Port`, `PortHistory`, tecnologie e eventi di rete, ed esegue gli enrichment.
"""

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from app.core.acl import require_acl
from app.core.database import get_db
from app.core.security import get_current_user
from app.enrichments.loader import run_enrichments_for_host
from app.models.models import ActionLog, Host, HostMonitor, Port, ScanAgent, ScanJob, ScanNetwork, SnmpProfile, User
from app.monitoring.processor import process_monitor_result
from app.scanner.change_detector import (
    handle_closed_services_for_host,
    handle_host_presence,
    handle_open_service,
)
from app.scanner.host_identity import build_port_signatures, resolve_host_for_observation
from app.scanner.host_intel import attach_host_tags, process_nuclei_scan
from app.scanner.topology import ingest_snmp_result
from app.scanner.port_parser import resolve_mode_defaults
from app.scanner.tcp_udp_scanner import _sync_host_technology, expand_targets as expand_scan_targets

agent_router = APIRouter(prefix="/api/v1/agents", tags=["agents"])


class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    zone_label: str | None = Field(default=None, max_length=120)
    network_id: int | None = None


class AgentUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    zone_label: str | None = Field(default=None, max_length=120)
    network_id: int | None = None
    is_active: bool | None = None


class AgentHeartbeatRequest(BaseModel):
    status: str = Field(default="online", pattern="^(online|busy)$")
    version: str | None = Field(default="1.0.0", max_length=64)


class AgentCapabilitiesRequest(BaseModel):
    capabilities: dict[str, Any] = Field(default_factory=dict)


class PortObservationIn(BaseModel):
    port_number: int = Field(..., ge=1, le=65535)
    protocol: str = Field(..., pattern="^(tcp|udp)$")
    banner: str | None = None
    service_name: str | None = None
    daemon_name: str | None = None
    daemon_version: str | None = None


class NucleiFindingIn(BaseModel):
    template_id: str | None = None
    name: str | None = None
    severity: str | None = None
    matched_at: str | None = None
    description: str | None = None


class SnmpInterfaceIn(BaseModel):
    index: int | None = None
    name: str | None = None
    descr: str | None = None
    type: int | None = None
    speed: int | None = None
    oper_status: int | None = None
    phys_address: str | None = None


class SnmpNeighborIn(BaseModel):
    protocol: str = Field(..., pattern="^(lldp|cdp)$")
    local_if: str | None = None
    remote_sys_name: str | None = None
    remote_chassis_id: str | None = None
    remote_port: str | None = None


class SnmpArpEntryIn(BaseModel):
    ip: str | None = None
    mac: str | None = None
    interface: str | None = None


class SnmpFdbEntryIn(BaseModel):
    mac: str | None = None
    port: str | None = None
    status: str | None = None


class HostSnmpDataIn(BaseModel):
    status: str = Field(..., pattern="^(ok|auth_failed|timeout|unsupported)$")
    error: str | None = None
    observed_at: datetime | None = None
    scan_id: int | str | None = None
    profile_name: str | None = None
    identity: dict[str, Any] = Field(default_factory=dict)
    interfaces: list[SnmpInterfaceIn] = Field(default_factory=list)
    neighbors: list[SnmpNeighborIn] = Field(default_factory=list)
    arp: list[SnmpArpEntryIn] = Field(default_factory=list)
    fdb: list[SnmpFdbEntryIn] = Field(default_factory=list)


class HostScanResultIn(BaseModel):
    ip_address: str
    hostname: str | None = None
    mac_address: str | None = None
    open_ports: list[PortObservationIn] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    nuclei_scanned: bool = False
    nuclei_findings: list[NucleiFindingIn] = Field(default_factory=list)
    snmp: HostSnmpDataIn | None = None


class JobResultSubmitRequest(BaseModel):
    status: str = Field(..., pattern="^(completed|failed)$")
    error_message: str | None = None
    hosts: list[HostScanResultIn] = Field(default_factory=list)


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _record_agent_log(
    db: Session,
    *,
    user: User | None,
    action: str,
    description: str,
    entity_id: int | str | None,
    metadata: dict[str, Any] | None = None,
    request: Request | None = None,
) -> None:
    db.add(
        ActionLog(
            user_id=user.id if user else None,
            username=user.username if user else None,
            action=action,
            entity_type="agent",
            entity_id=str(entity_id) if entity_id is not None else None,
            description=description[:500],
            metadata_json=metadata,
            ip_address=request.client.host if (request and request.client) else None,
        )
    )


def get_current_agent(
    x_agent_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> ScanAgent:
    if not x_agent_token:
        raise HTTPException(status_code=401, detail="Header X-Agent-Token mancante")
    token_hash = _hash_token(x_agent_token.strip())
    agent = db.scalar(
        select(ScanAgent).where(ScanAgent.token_hash == token_hash, ScanAgent.is_active.is_(True))
    )
    if not agent:
        raise HTTPException(status_code=401, detail="Token agente non valido o agente disattivato")
    return agent


@agent_router.get("", dependencies=[Depends(require_acl("agents", "read"))])
def list_agents(db: Session = Depends(get_db)):
    rows = db.execute(
        text(
            """
            SELECT a.id, a.name, a.zone_label, a.network_id, n.name AS network_name,
                   n.cidr AS network_cidr, a.ip_address, a.version, a.status,
                   a.is_active, a.last_heartbeat, a.capabilities
            FROM scan_agents a
            LEFT JOIN scan_networks n ON n.id = a.network_id
            ORDER BY a.name ASC
            """
        )
    ).mappings().all()
    out = []
    for row in rows:
        item = dict(row)
        capabilities = item.get("capabilities")
        if isinstance(capabilities, (bytes, bytearray)):
            capabilities = capabilities.decode("utf-8", "replace")
        if isinstance(capabilities, str):
            try:
                item["capabilities"] = json.loads(capabilities)
            except Exception:
                item["capabilities"] = None
        out.append(item)
    return out


@agent_router.post("", status_code=201)
def register_agent(
    payload: AgentCreateRequest,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    clean_name = payload.name.strip()
    if db.scalar(select(ScanAgent).where(ScanAgent.name == clean_name)):
        raise HTTPException(status_code=409, detail="Esiste già un agente con questo nome")

    if payload.network_id is not None:
        net = db.execute(
            text("SELECT id FROM scan_networks WHERE id = :id"),
            {"id": payload.network_id},
        ).first()
        if not net:
            raise HTTPException(status_code=404, detail="Segmento di rete non trovato")

    raw_token = secrets.token_urlsafe(32)
    agent = ScanAgent(
        name=clean_name,
        token_hash=_hash_token(raw_token),
        zone_label=payload.zone_label.strip() if payload.zone_label else None,
        network_id=payload.network_id,
        status="offline",
        is_active=True,
    )
    db.add(agent)
    db.flush()

    _record_agent_log(
        db,
        user=current_user,
        action="agent.create",
        description=f"Registrato agente '{agent.name}' (network_id={agent.network_id})",
        entity_id=agent.id,
        metadata={"name": agent.name, "network_id": agent.network_id},
        request=request,
    )
    db.commit()
    db.refresh(agent)
    return {
        "id": agent.id,
        "name": agent.name,
        "zone_label": agent.zone_label,
        "network_id": agent.network_id,
        "token": raw_token,
        "warning": "Salva ora il token: non verrà più mostrato in chiaro.",
    }


@agent_router.patch("/{agent_id}")
def update_agent(
    agent_id: int,
    payload: AgentUpdateRequest,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    agent = db.scalar(select(ScanAgent).where(ScanAgent.id == agent_id))
    if not agent:
        raise HTTPException(status_code=404, detail="Agente non trovato")

    if payload.name is not None:
        clean_name = payload.name.strip()
        conflict = db.scalar(
            select(ScanAgent).where(ScanAgent.name == clean_name, ScanAgent.id != agent_id)
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Nome agente già in uso")
        agent.name = clean_name

    if payload.zone_label is not None:
        agent.zone_label = payload.zone_label.strip() or None

    if "network_id" in payload.model_fields_set:
        if payload.network_id is None:
            agent.network_id = None
        else:
            net = db.execute(
                text("SELECT id FROM scan_networks WHERE id = :id"),
                {"id": payload.network_id},
            ).first()
            if not net:
                raise HTTPException(status_code=404, detail="Segmento di rete non trovato")
            agent.network_id = payload.network_id

    if payload.is_active is not None:
        agent.is_active = payload.is_active
        if not payload.is_active:
            agent.status = "offline"

    _record_agent_log(
        db,
        user=current_user,
        action="agent.update",
        description=f"Aggiornato agente '{agent.name}' (network_id={agent.network_id}, active={agent.is_active})",
        entity_id=agent.id,
        metadata={
            "name": agent.name,
            "zone_label": agent.zone_label,
            "network_id": agent.network_id,
            "is_active": agent.is_active,
        },
        request=request,
    )
    db.commit()
    return {
        "id": agent.id,
        "name": agent.name,
        "zone_label": agent.zone_label,
        "network_id": agent.network_id,
        "status": agent.status,
        "is_active": bool(agent.is_active),
    }


@agent_router.delete("/{agent_id}")
def delete_agent(
    agent_id: int,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    agent = db.scalar(select(ScanAgent).where(ScanAgent.id == agent_id))
    if not agent:
        raise HTTPException(status_code=404, detail="Agente non trovato")

    agent_name = agent.name
    db.delete(agent)
    _record_agent_log(
        db,
        user=current_user,
        action="agent.delete",
        description=f"Rimosso agente '{agent_name}' (ID #{agent_id})",
        entity_id=agent_id,
        metadata={"name": agent_name},
        request=request,
    )
    db.commit()
    return {"deleted": True, "id": agent_id, "name": agent_name}


@agent_router.post("/{agent_id}/reset-token")
def reset_agent_token(
    agent_id: int,
    request: Request,
    current_user: User = Depends(require_acl("agents", "write")),
    db: Session = Depends(get_db),
):
    agent = db.scalar(select(ScanAgent).where(ScanAgent.id == agent_id))
    if not agent:
        raise HTTPException(status_code=404, detail="Agente non trovato")

    raw_token = secrets.token_urlsafe(32)
    agent.token_hash = _hash_token(raw_token)
    db.flush()
    _record_agent_log(
        db,
        user=current_user,
        action="agent.reset_token",
        description=f"Reimpostata chiave agente '{agent.name}' (ID #{agent_id})",
        entity_id=agent.id,
        metadata={"name": agent.name},
        request=request,
    )
    db.commit()
    return {
        "id": agent.id,
        "name": agent.name,
        "token": raw_token,
        "warning": "Salva ora il token: non verrà più mostrato in chiaro.",
    }


@agent_router.post("/heartbeat")
def agent_heartbeat(
    payload: AgentHeartbeatRequest,
    request: Request,
    agent: ScanAgent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    agent.status = payload.status
    agent.version = payload.version
    if request.client and request.client.host:
        agent.ip_address = request.client.host
    agent.last_heartbeat = now
    db.commit()
    return {"ok": True, "agent_name": agent.name, "server_time": now.isoformat()}


@agent_router.post("/capabilities")
def report_agent_capabilities(
    payload: AgentCapabilitiesRequest,
    agent: ScanAgent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    agent.capabilities = payload.capabilities
    db.commit()
    return {"ok": True, "agent_name": agent.name}


@agent_router.get("/jobs/next")
def poll_next_job(
    agent: ScanAgent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    if agent.network_id is not None:
        routing_cond = or_(
            ScanJob.agent_id == agent.id,
            (ScanJob.agent_id.is_(None)) & (ScanJob.network_id == agent.network_id),
        )
    else:
        routing_cond = or_(
            ScanJob.agent_id == agent.id,
            (ScanJob.agent_id.is_(None)) & (ScanJob.network_id.is_(None)),
        )

    job = db.scalar(
        select(ScanJob)
        .where(ScanJob.status == "queued", routing_cond)
        .order_by(ScanJob.created_at.asc(), ScanJob.id.asc())
    )
    if not job:
        return {"job": None}

    def_tcp, def_udp, def_timeout = resolve_mode_defaults(job.scan_mode)
    now = datetime.now(timezone.utc)
    job.status = "running"
    job.started_at = now
    job.agent_id = agent.id
    job.agent_name = agent.name
    db.commit()
    db.refresh(job)

    enabled_hosts = db.scalars(select(Host).where(Host.vuln_scan_enabled.is_(True))).all()
    vuln_targets: list[str] = []
    if enabled_hosts:
        try:
            target_set = set(expand_scan_targets(job.targets))
        except Exception:
            target_set = None
        for host in enabled_hosts:
            if target_set is None or host.ip_address in target_set:
                vuln_targets.append(host.ip_address)

    snmp_profiles = db.scalars(
        select(SnmpProfile)
        .where(SnmpProfile.is_active.is_(True))
        .order_by(SnmpProfile.id.asc())
    ).all()
    snmp_profile_metadata = [
        {
            "id": profile.id,
            "name": profile.name,
            "version": profile.version,
            "security_level": profile.security_level,
            "port": int(profile.port or 161),
            "timeout_seconds": float(profile.timeout_seconds or 2.0),
            "retries": int(profile.retries or 1),
        }
        for profile in snmp_profiles
    ]
    network_id = job.network_id or agent.network_id
    snmp_seed_ips: list[str] = []
    if network_id is not None:
        seed_hosts = db.scalars(
            select(Host)
            .where(Host.network_id == network_id)
            .order_by(Host.ip_address.asc())
            .limit(32)
        ).all()
        for host in seed_hosts:
            if host.ip_address not in snmp_seed_ips:
                snmp_seed_ips.append(host.ip_address)
        snmp_161_hosts = db.scalars(
            select(Host)
            .join(Port, Port.host_id == Host.id)
            .where(
                Host.network_id == network_id,
                Port.protocol == "udp",
                Port.port_number == 161,
                Port.state == "open",
            )
            .order_by(Host.ip_address.asc())
            .limit(64)
        ).all()
        for host in snmp_161_hosts:
            if host.ip_address not in snmp_seed_ips:
                snmp_seed_ips.append(host.ip_address)

    return {
        "job": {
            "id": job.id,
            "network_id": job.network_id,
            "agent_id": agent.id,
            "agent_name": agent.name,
            "targets": job.targets,
            "scan_type": job.scan_type,
            "scan_mode": job.scan_mode,
            "tcp_ports": def_tcp if job.scan_type in ("tcp", "both") else [],
            "udp_ports": def_udp if job.scan_type in ("udp", "both") else [],
            "timeout": def_timeout,
            "vuln_targets": vuln_targets,
            "snmp_profiles": snmp_profile_metadata,
            "snmp_seed_ips": snmp_seed_ips,
        }
    }


@agent_router.post("/jobs/{job_id}/results")
def submit_job_results(
    job_id: int,
    payload: JobResultSubmitRequest,
    agent: ScanAgent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id))
    if not job:
        raise HTTPException(status_code=404, detail="Job non trovato")
    if job.agent_id not in (None, agent.id):
        raise HTTPException(status_code=403, detail="Job assegnato a un altro agente")

    now = datetime.now(timezone.utc)
    job.agent_id = agent.id
    job.agent_name = agent.name

    if payload.status == "failed":
        job.status = "failed"
        job.error_message = payload.error_message
        job.finished_at = now
        job.result_payload = {
            "agent_id": agent.id,
            "agent_name": agent.name,
            "network_id": job.network_id,
            "status": "failed",
            "error_message": payload.error_message,
            "hosts": [],
        }
        db.commit()
        return {"job_id": job.id, "agent_name": agent.name, "status": "failed"}

    checked_protocols: set[str] = set()
    if job.scan_type in ("tcp", "both"):
        checked_protocols.add("tcp")
    if job.scan_type in ("udp", "both"):
        checked_protocols.add("udp")

    for h_in in payload.hosts:
        observations = [
            {
                "port_number": p.port_number,
                "protocol": p.protocol,
                "banner": p.banner,
                "service_name": p.service_name,
                "daemon_name": p.daemon_name,
                "daemon_version": p.daemon_version,
            }
            for p in h_in.open_ports
        ]
        host, is_new_host, was_up = resolve_host_for_observation(
            db,
            ip_address=h_in.ip_address,
            hostname=h_in.hostname,
            mac_address=h_in.mac_address,
            port_signatures=build_port_signatures(observations),
        )

        if job.network_id is not None:
            network = db.get(ScanNetwork, job.network_id)
            if network is not None:
                if is_new_host and host.network_id is None:
                    host.network_id = network.id
                    if network.default_criticality and network.default_criticality != "normal":
                        host.criticality = network.default_criticality
                elif host.network_id is None:
                    host.network_id = network.id
                if host.site_id is None and network.site_id is not None:
                    host.site_id = network.site_id

        is_now_up = len(h_in.open_ports) > 0
        host.last_scanned_at = now
        if is_now_up:
            host.last_seen_at = now

        handle_host_presence(
            db=db,
            host=host,
            is_new_host=is_new_host,
            was_up=was_up,
            is_now_up=is_now_up,
            scan_job_id=job.id,
            network_id=job.network_id,
        )

        open_keys: set[tuple[str, int]] = set()
        if is_now_up:
            for p_in in h_in.open_ports:
                open_keys.add((p_in.protocol, p_in.port_number))
                port_obj = handle_open_service(
                    db=db,
                    host=host,
                    scan_job_id=job.id,
                    network_id=job.network_id,
                    port_number=p_in.port_number,
                    protocol=p_in.protocol,
                    banner=p_in.banner,
                    override_service_name=p_in.service_name,
                    override_daemon_name=p_in.daemon_name,
                    override_daemon_version=p_in.daemon_version,
                )
                _sync_host_technology(
                    db=db,
                    host_id=host.id,
                    port_id=port_obj.id,
                    banner=p_in.banner,
                    port_number=p_in.port_number,
                    protocol=p_in.protocol,
                )

            handle_closed_services_for_host(
                db=db,
                host=host,
                scan_job_id=job.id,
                network_id=job.network_id,
                checked_protocols=checked_protocols,
                open_keys_in_scan=open_keys,
            )

        if h_in.tags:
            attach_host_tags(db, host, h_in.tags)

        if h_in.nuclei_scanned:
            process_nuclei_scan(
                db,
                host,
                [finding.model_dump() for finding in h_in.nuclei_findings],
                scan_job_id=job.id,
            )

        if h_in.snmp is not None:
            snmp_payload = h_in.snmp.model_dump(mode="json")
            if snmp_payload.get("scan_id") is None:
                snmp_payload["scan_id"] = job.id
            ingest_snmp_result(db, host=host, snmp=snmp_payload, agent_id=agent.id)

        db.flush()
        run_enrichments_for_host(db, host.id)

    result_body = payload.model_dump(mode="json")
    result_body["agent_id"] = agent.id
    result_body["agent_name"] = agent.name
    result_body["network_id"] = job.network_id

    job.status = "completed"
    job.finished_at = now
    job.result_payload = result_body
    db.commit()
    return {
        "job_id": job.id,
        "agent_name": agent.name,
        "status": "completed",
        "hosts_processed": len(payload.hosts),
    }


class MonitorResultIn(BaseModel):
    monitor_id: int
    ok: bool
    detail: str | None = None
    latency_ms: int | None = None


class MonitorResultsSubmitRequest(BaseModel):
    results: list[MonitorResultIn] = Field(default_factory=list)


@agent_router.get("/monitors/next")
def poll_next_monitors(
    agent: ScanAgent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(HostMonitor, Host)
        .join(Host, Host.id == HostMonitor.host_id)
        .where(
            HostMonitor.is_enabled.is_(True),
            HostMonitor.agent_id == agent.id,
            or_(HostMonitor.next_check_at.is_(None), HostMonitor.next_check_at <= now),
        )
        .order_by(HostMonitor.next_check_at.asc(), HostMonitor.id.asc())
        .limit(25)
    ).all()

    monitors = []
    for monitor, host in rows:
        interval = max(5, int(monitor.check_interval_seconds or 60))
        monitor.next_check_at = now + timedelta(seconds=interval)
        monitors.append(
            {
                "id": monitor.id,
                "monitor_type": monitor.monitor_type,
                "ip_address": host.ip_address,
                "port": monitor.port,
                "path": monitor.path,
                "use_tls": bool(monitor.use_tls),
                "timeout_seconds": float(monitor.timeout_seconds or 5.0),
            }
        )
    if monitors:
        db.commit()
    return {"monitors": monitors}


@agent_router.post("/monitors/results")
def submit_monitor_results(
    payload: MonitorResultsSubmitRequest,
    agent: ScanAgent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    processed = 0
    for item in payload.results:
        monitor = db.get(HostMonitor, item.monitor_id)
        if monitor is None or monitor.agent_id != agent.id:
            continue
        process_monitor_result(
            db,
            monitor,
            {
                "ok": item.ok,
                "detail": item.detail,
                "latency_ms": item.latency_ms,
            },
        )
        processed += 1
    db.commit()
    return {"processed": processed}
