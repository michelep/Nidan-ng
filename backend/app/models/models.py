# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# SQLAlchemy ORM models defining all database tables and relationships for Nidan.ng.

from datetime import date, datetime
from typing import Any
from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Table,
    Text,
    UniqueConstraint,
    event,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

host_tags_table = Table(
    "host_tags",
    Base.metadata,
    Column("host_id", ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
    Column("assigned_by", ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
    Column("assigned_at", DateTime(6), server_default=func.now(), nullable=False),
)

cve_cwe_links_table = Table(
    "cve_cwe_links",
    Base.metadata,
    Column("cve_id", ForeignKey("cve_entries.cve_id", ondelete="CASCADE"), primary_key=True),
    Column("cwe_id", ForeignKey("cwe_entries.cwe_id", ondelete="RESTRICT"), primary_key=True),
)

scan_agent_networks_table = Table(
    "scan_agent_networks",
    Base.metadata,
    Column("agent_id", ForeignKey("scan_agents.id", ondelete="CASCADE"), primary_key=True),
    Column("network_id", ForeignKey("scan_networks.id", ondelete="CASCADE"), primary_key=True),
    Column("created_at", DateTime(6), server_default=func.now(), nullable=False),
)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    auth_provider: Mapped[str] = mapped_column(Enum("local", "ldap"), default="local", nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(Enum("admin", "operator", "viewer"), default="viewer", nullable=False)
    language: Mapped[str] = mapped_column(String(8), default="en", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class Site(Base):
    __tablename__ = "sites"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    parent_site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="SET NULL"), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class AckPolicy(Base):
    __tablename__ = "ack_policies"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    ack_criticalities_json: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    override_high_severity: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    bulk_spike_threshold: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class Contact(Base):
    __tablename__ = "contacts"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    first_name: Mapped[str] = mapped_column(String(120), nullable=False)
    last_name: Mapped[str] = mapped_column(String(120), nullable=False)
    tax_code: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class ContactGroup(Base):
    __tablename__ = "contact_groups"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)

    members: Mapped[list["ContactGroupMember"]] = relationship(
        back_populates="group", cascade="all, delete-orphan"
    )


class ContactGroupMember(Base):
    __tablename__ = "contact_group_members"
    __table_args__ = (
        UniqueConstraint("group_id", "contact_id", name="uq_contact_group_members"),
        Index("idx_contact_group_members_contact", "contact_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(
        ForeignKey("contact_groups.id", ondelete="CASCADE"), nullable=False
    )
    contact_id: Mapped[int] = mapped_column(
        ForeignKey("contacts.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)

    group: Mapped["ContactGroup"] = relationship(back_populates="members")


class UserGroup(Base):
    __tablename__ = "user_groups"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)

    members: Mapped[list["UserGroupMember"]] = relationship(back_populates="group", cascade="all, delete-orphan")


class UserGroupMember(Base):
    __tablename__ = "user_group_members"

    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("user_groups.id", ondelete="CASCADE"), nullable=False)
    member_type: Mapped[str] = mapped_column(Enum("user", "contact"), nullable=False)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    contact_id: Mapped[int | None] = mapped_column(ForeignKey("contacts.id", ondelete="CASCADE"), nullable=True)
    role_in_group: Mapped[str] = mapped_column(String(80), default="member", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)

    group: Mapped["UserGroup"] = relationship(back_populates="members")


class ScanNetwork(Base):
    __tablename__ = "scan_networks"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="SET NULL"), nullable=True)
    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    default_criticality: Mapped[str] = mapped_column(
        Enum("critical", "important", "relevant", "normal", "negligible"),
        default="normal",
        nullable=False,
    )
    cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class ScanAgent(Base):
    __tablename__ = "scan_agents"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    zone_label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capabilities: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    snmp_profile_id: Mapped[int | None] = mapped_column(
        ForeignKey("snmp_profiles.id", ondelete="SET NULL"), nullable=True
    )
    snmp_seed_ips: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(Enum("online", "offline", "busy"), default="offline", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class SnmpProfile(Base):
    __tablename__ = "snmp_profiles"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    version: Mapped[str] = mapped_column(Enum("v1", "v2c", "v3"), default="v2c", nullable=False)
    security_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    auth_protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    priv_protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    community_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    auth_password_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    priv_password_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    port: Mapped[int] = mapped_column(Integer, default=161, nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Numeric(5, 2), default=2.0, nullable=False)
    retries: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("scan_networks.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    scan_type: Mapped[str] = mapped_column(Enum("tcp", "udp", "both"), default="both", nullable=False)
    scan_mode: Mapped[str] = mapped_column(
        Enum("quick", "standard", "deep", "banner_only"), default="standard", nullable=False
    )
    tcp_ports_spec: Mapped[str] = mapped_column(String(512), default="22,80,443,3306,5432,8080", nullable=False)
    udp_ports_spec: Mapped[str] = mapped_column(String(512), default="53,123,161", nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Numeric(4, 2), default=1.00, nullable=False)
    concurrency: Mapped[int] = mapped_column(Integer, default=50, nullable=False)
    schedule_type: Mapped[str] = mapped_column(Enum("manual", "interval", "cron"), default="interval", nullable=False)
    interval_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cron_expr: Mapped[str | None] = mapped_column(String(100), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int | None] = mapped_column(ForeignKey("scan_networks.id", ondelete="SET NULL"), nullable=True)
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("scan_schedules.id", ondelete="SET NULL"), nullable=True)
    agent_id: Mapped[int | None] = mapped_column(ForeignKey("scan_agents.id", ondelete="SET NULL"), nullable=True)
    agent_name: Mapped[str | None] = mapped_column(String(150), nullable=True)
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    targets: Mapped[str] = mapped_column(Text, nullable=False)
    scan_type: Mapped[str] = mapped_column(Enum("tcp", "udp", "both"), default="both", nullable=False)
    scan_mode: Mapped[str] = mapped_column(
        Enum("quick", "standard", "deep", "banner_only"), default="standard", nullable=False
    )
    status: Mapped[str] = mapped_column(Enum("queued", "running", "completed", "failed"), default="queued", nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    result_payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (
        Index("idx_hosts_mac_norm", "mac_norm"),
        Index("idx_hosts_status_criticality", "status", "criticality"),
        Index("idx_hosts_site_status", "site_id", "status"),
        Index("idx_hosts_network_id", "network_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False)
    site_id: Mapped[int | None] = mapped_column(ForeignKey("sites.id", ondelete="SET NULL"), nullable=True)
    network_id: Mapped[int | None] = mapped_column(ForeignKey("scan_networks.id", ondelete="SET NULL"), nullable=True)
    device_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True)
    mac_norm: Mapped[str | None] = mapped_column(String(12), nullable=True)
    fingerprint: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_guess: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(Enum("up", "down", "unknown"), default="unknown", nullable=False)
    criticality: Mapped[str] = mapped_column(
        Enum("critical", "important", "relevant", "normal", "negligible"),
        default="normal",
        nullable=False,
    )
    vuln_scan_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    risk_level: Mapped[str] = mapped_column(
        Enum("critical", "danger", "warning", "normal"),
        default="normal",
        nullable=False,
    )
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)

    ports: Mapped[list["Port"]] = relationship(back_populates="host", cascade="all, delete-orphan")
    tags: Mapped[list["Tag"]] = relationship(secondary=host_tags_table)
    assignments: Mapped[list["HostAssignment"]] = relationship(cascade="all, delete-orphan")
    notes: Mapped[list["HostNote"]] = relationship(back_populates="host", cascade="all, delete-orphan")
    technologies: Mapped[list["HostTechnology"]] = relationship(cascade="all, delete-orphan")
    vulnerabilities: Mapped[list["HostVulnerability"]] = relationship(cascade="all, delete-orphan")


class TopologyEdge(Base):
    __tablename__ = "topology_edges"
    __table_args__ = (
        Index("idx_topology_edges_source", "source_host_id", "protocol"),
        Index("idx_topology_edges_target", "target_host_id"),
        Index("idx_topology_edges_last_seen", "last_seen_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    target_host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True)
    protocol: Mapped[str] = mapped_column(Enum("lldp", "cdp", "manual", "fdb"), nullable=False)
    local_if: Mapped[str | None] = mapped_column(String(120), nullable=True)
    remote_sys_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    remote_chassis_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    remote_port: Mapped[str | None] = mapped_column(String(120), nullable=True)
    agent_id: Mapped[int | None] = mapped_column(ForeignKey("scan_agents.id", ondelete="SET NULL"), nullable=True)
    stale_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class Tag(Base):
    __tablename__ = "tags"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    color: Mapped[str | None] = mapped_column(String(16), nullable=True)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class HostAssignment(Base):
    __tablename__ = "host_assignments"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    assignment_kind: Mapped[str] = mapped_column(Enum("user", "contact", "group"), nullable=False)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    contact_id: Mapped[int | None] = mapped_column(ForeignKey("contacts.id", ondelete="CASCADE"), nullable=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("user_groups.id", ondelete="CASCADE"), nullable=True)
    responsibility: Mapped[str] = mapped_column(
        Enum("technical", "administrative", "assignee"), default="assignee", nullable=False
    )
    notes: Mapped[str | None] = mapped_column(String(500), nullable=True)
    assigned_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class HostNote(Base):
    __tablename__ = "host_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_name: Mapped[str | None] = mapped_column(String(150), nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)

    host: Mapped["Host"] = relationship(back_populates="notes")


class Port(Base):
    __tablename__ = "ports"
    __table_args__ = (UniqueConstraint("host_id", "port_number", "protocol", name="uq_ports_host_port_proto"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    port_number: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(Enum("tcp", "udp"), nullable=False)
    state: Mapped[str] = mapped_column(Enum("open", "closed", "filtered", "open_filtered"), default="open", nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    daemon_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    daemon_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    banner_raw: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)

    host: Mapped["Host"] = relationship(back_populates="ports")


class PortHistory(Base):
    __tablename__ = "port_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    port_id: Mapped[int | None] = mapped_column(ForeignKey("ports.id", ondelete="SET NULL"), nullable=True)
    scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    port_number: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(Enum("tcp", "udp"), nullable=False)
    event_type: Mapped[str] = mapped_column(
        Enum("opened", "closed", "banner_changed", "daemon_changed", "observed"), nullable=False
    )
    state: Mapped[str] = mapped_column(Enum("open", "closed", "filtered", "open_filtered"), default="open", nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    daemon_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    daemon_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    banner_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    banner_raw: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class NetworkChangeEvent(Base):
    __tablename__ = "network_change_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    network_id: Mapped[int | None] = mapped_column(ForeignKey("scan_networks.id", ondelete="SET NULL"), nullable=True)
    host_id: Mapped[int | None] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=True)
    port_id: Mapped[int | None] = mapped_column(ForeignKey("ports.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(
        Enum(
            "host_discovered",
            "host_up",
            "host_down",
            "host_removed",
            "service_discovered",
            "service_closed",
            "service_changed",
            "vulnerability_discovered",
            "monitor_notification",
            "nuclei_scan",
        ),
        nullable=False,
    )
    severity: Mapped[str] = mapped_column(
        Enum("info", "low", "medium", "high", "critical"),
        default="info",
        nullable=False,
    )
    requires_ack: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    port_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(Enum("tcp", "udp"), nullable=True)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    details_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    acknowledged_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class Technology(Base):
    __tablename__ = "technologies"
    __table_args__ = (
        UniqueConstraint("name", "vendor", name="uq_technologies_name_vendor"),
        Index("idx_technologies_tech_key", "tech_key"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    tech_key: Mapped[str | None] = mapped_column(String(120), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    category: Mapped[str] = mapped_column(
        Enum("os", "web_server", "database", "runtime", "network_service", "other"),
        default="other",
        nullable=False,
    )
    cpe_prefix: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_tracked: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class TechAlias(Base):
    __tablename__ = "tech_aliases"
    __table_args__ = (
        UniqueConstraint("tech_key", "alias", "regex", name="uq_tech_aliases_key_alias_regex"),
        Index("idx_tech_aliases_key", "tech_key"),
        Index("idx_tech_aliases_active", "is_active", "priority"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tech_key: Mapped[str] = mapped_column(String(120), nullable=False)
    alias: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    regex: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    cpe_prefix: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    category: Mapped[str] = mapped_column(String(32), default="other", nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class HostTechnology(Base):
    __tablename__ = "host_technologies"
    __table_args__ = (
        UniqueConstraint("host_id", "technology_id", "port_id", "detected_version", name="uq_host_tech_port_version"),
        Index("idx_host_technologies_tech_key", "tech_key"),
        Index("idx_host_technologies_host_port", "host_id", "port", "proto"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    port_id: Mapped[int | None] = mapped_column(ForeignKey("ports.id", ondelete="SET NULL"), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    proto: Mapped[str | None] = mapped_column(String(8), nullable=True)
    technology_id: Mapped[int] = mapped_column(ForeignKey("technologies.id", ondelete="RESTRICT"), nullable=False)
    tech_key: Mapped[str | None] = mapped_column(String(120), nullable=True)
    detected_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version_norm: Mapped[str | None] = mapped_column(String(100), nullable=True)
    distro_tag: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(
        Enum("scanner_fingerprint", "banner", "enrichment_plugin", "manual"),
        default="scanner_fingerprint",
        nullable=False,
    )
    confidence: Mapped[str] = mapped_column(Enum("high", "medium", "low"), default="medium", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)

    technology: Mapped["Technology"] = relationship()


class HostCveMatch(Base):
    __tablename__ = "host_cve_matches"
    __table_args__ = (
        Index("idx_host_cve_matches_host", "host_id", "status"),
        Index("idx_host_cve_matches_host_port", "host_id", "port_id"),
        Index("idx_host_cve_matches_cve", "cve_id"),
        Index("idx_host_cve_matches_tech_key", "tech_key"),
        Index("idx_host_cve_matches_kev", "is_kev", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    tech_key: Mapped[str] = mapped_column(String(120), nullable=False)
    port_id: Mapped[int | None] = mapped_column(ForeignKey("ports.id", ondelete="SET NULL"), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    proto: Mapped[str | None] = mapped_column(String(8), nullable=True)
    version_norm: Mapped[str | None] = mapped_column(String(100), nullable=True)
    distro_tag: Mapped[str | None] = mapped_column(String(64), nullable=True)
    match_type: Mapped[str] = mapped_column(String(32), default="version_range", nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="matched", nullable=False)
    matched_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class CweEntry(Base):
    __tablename__ = "cwe_entries"

    cwe_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class CveEntry(Base):
    __tablename__ = "cve_entries"

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    cvss_v3_score: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    cvss_v4_score: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    severity: Mapped[str] = mapped_column(Enum("none", "low", "medium", "high", "critical"), default="none", nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    source_feed: Mapped[str] = mapped_column(String(64), default="nvd", nullable=False)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_due_date: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    kev_ransomware: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)

    cwes: Mapped[list["CweEntry"]] = relationship(secondary=cve_cwe_links_table)
    affected_technologies: Mapped[list["CveAffectedTechnology"]] = relationship(cascade="all, delete-orphan")


class CveAffectedTechnology(Base):
    __tablename__ = "cve_affected_technologies"

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("cve_entries.cve_id", ondelete="CASCADE"), nullable=False)
    technology_id: Mapped[int] = mapped_column(ForeignKey("technologies.id", ondelete="CASCADE"), nullable=False)
    version_start_including: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version_start_excluding: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version_end_including: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version_end_excluding: Mapped[str | None] = mapped_column(String(100), nullable=True)
    is_vulnerable: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str | None] = mapped_column(ForeignKey("cve_entries.cve_id", ondelete="SET NULL"), nullable=True)
    external_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(Enum("none", "low", "medium", "high", "critical"), default="medium", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    reference_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class HostVulnerability(Base):
    __tablename__ = "host_vulnerabilities"

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    port_id: Mapped[int | None] = mapped_column(ForeignKey("ports.id", ondelete="SET NULL"), nullable=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False)
    source: Mapped[str] = mapped_column(
        Enum("cve_matcher", "enrichment_plugin", "scanner", "manual"),
        default="cve_matcher",
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        Enum("open", "mitigated", "accepted_risk", "false_positive", "closed"),
        default="open",
        nullable=False,
    )
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    vulnerability: Mapped["Vulnerability"] = relationship()


class ChangeRequest(Base):
    __tablename__ = "change_requests"

    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    change_type: Mapped[str] = mapped_column(Enum("standard", "normal", "emergency"), default="normal", nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("draft", "pending_approval", "approved", "in_progress", "completed", "rolled_back", "rejected", "cancelled"),
        default="draft",
        nullable=False,
    )
    planned_start_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    planned_end_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    actual_start_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    actual_end_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    requested_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)

    host_links: Mapped[list["ChangeHostLink"]] = relationship(back_populates="change", cascade="all, delete-orphan")


class MaintenanceWindow(Base):
    __tablename__ = "maintenance_windows"
    __table_args__ = (
        Index("idx_maintenance_windows_scope", "scope_type", "scope_id", "starts_at", "ends_at"),
        Index("idx_maintenance_windows_time", "starts_at", "ends_at"),
        Index("idx_maintenance_windows_active", "is_active", "status", "starts_at", "ends_at"),
        Index("idx_maintenance_windows_change_request", "change_request_id"),
        Index("idx_maintenance_windows_created_by", "created_by"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    scope_type: Mapped[str] = mapped_column(
        Enum("host", "network", "site", "change_request", "global"),
        default="global",
        nullable=False,
    )
    scope_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    change_request_id: Mapped[int | None] = mapped_column(
        ForeignKey("change_requests.id", ondelete="SET NULL"), nullable=True
    )
    starts_at: Mapped[datetime] = mapped_column(DateTime(6), nullable=False)
    ends_at: Mapped[datetime] = mapped_column(DateTime(6), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("scheduled", "active", "expired", "cancelled"),
        default="scheduled",
        nullable=False,
    )
    suppress_notifications: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    suppress_ack_actionable: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class ChangeHostLink(Base):
    __tablename__ = "change_host_links"
    __table_args__ = (UniqueConstraint("change_id", "host_id", name="uq_change_host"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    change_id: Mapped[int] = mapped_column(ForeignKey("change_requests.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    expected_changes: Mapped[str | None] = mapped_column(Text, nullable=True)
    drift_status: Mapped[str] = mapped_column(
        Enum("pending", "compliant", "unexpected_drift", "unverified"),
        default="pending",
        nullable=False,
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    change: Mapped["ChangeRequest"] = relationship(back_populates="host_links")


class ActionLog(Base):
    __tablename__ = "action_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    description: Mapped[str] = mapped_column(String(500), nullable=False)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)

class GroupAclRule(Base):
    __tablename__ = "group_acl_rules"
    __table_args__ = (UniqueConstraint("group_id", "feature", name="uq_group_acl_feature"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("user_groups.id", ondelete="CASCADE"), nullable=False)
    feature: Mapped[str] = mapped_column(String(64), nullable=False)
    can_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    can_write: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class WebhookEndpoint(Base):
    __tablename__ = "webhook_endpoints"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_types: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_triggered_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    channel_type: Mapped[str] = mapped_column(Enum("mail", "telegram", "webhook"), nullable=False)
    config: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    allowed_criticalities_json: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    min_severity: Mapped[str] = mapped_column(
        Enum("info", "low", "medium", "high", "critical"),
        default="info",
        nullable=False,
    )
    include_high_sev_override: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    delivery_mode: Mapped[str] = mapped_column(
        Enum("realtime", "digest_15m", "digest_1h"),
        default="realtime",
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_triggered_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class HostMonitor(Base):
    __tablename__ = "host_monitors"
    __table_args__ = (
        Index("idx_host_monitors_due_agent", "is_enabled", "agent_id", "next_check_at"),
        Index("idx_host_monitors_due", "is_enabled", "next_check_at"),
        Index("idx_host_monitors_lease", "locked_until"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str | None] = mapped_column(String(150), nullable=True)
    monitor_type: Mapped[str] = mapped_column(Enum("ping", "tcp", "http"), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    use_tls: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    check_interval_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Numeric(5, 2), default=5.0, nullable=False)
    failure_threshold: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    action_type: Mapped[str] = mapped_column(
        Enum("none", "webhook", "notification"), default="none", nullable=False
    )
    action_webhook_id: Mapped[int | None] = mapped_column(
        ForeignKey("webhook_endpoints.id", ondelete="SET NULL"), nullable=True
    )
    action_notification_id: Mapped[int | None] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="SET NULL"), nullable=True
    )
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_agents.id", ondelete="SET NULL"), nullable=True
    )
    last_status: Mapped[str] = mapped_column(
        Enum("unknown", "up", "down"), default="unknown", nullable=False
    )
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    consecutive_successes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_failure_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    next_check_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_result_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class MonitorCheck(Base):
    __tablename__ = "host_monitor_checks"
    __table_args__ = (
        Index("idx_monitor_checks_host_time", "host_id", "checked_at"),
        Index("idx_monitor_checks_monitor_time", "monitor_id", "checked_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    monitor_id: Mapped[int] = mapped_column(
        ForeignKey("host_monitors.id", ondelete="CASCADE"), nullable=False
    )
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)


class NotificationHistory(Base):
    __tablename__ = "notification_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    channel_id: Mapped[int | None] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="SET NULL"), nullable=True
    )
    channel_name: Mapped[str | None] = mapped_column(String(150), nullable=True)
    channel_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    monitor_id: Mapped[int | None] = mapped_column(
        ForeignKey("host_monitors.id", ondelete="SET NULL"), nullable=True
    )
    host_id: Mapped[int | None] = mapped_column(
        ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class HostNucleiScan(Base):
    __tablename__ = "host_nuclei_scans"
    __table_args__ = (Index("idx_host_nuclei_scans_host_time", "host_id", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    scan_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    risk_level: Mapped[str] = mapped_column(
        Enum("critical", "danger", "warning", "normal"), default="normal", nullable=False
    )
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    high_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    medium_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    low_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    info_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_json: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)

class ReportSchedule(Base):
    __tablename__ = "report_schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    scope_type: Mapped[str] = mapped_column(
        Enum("global", "site", "network"), default="global", nullable=False
    )
    scope_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    time_range: Mapped[str] = mapped_column(String(16), default="24h", nullable=False)
    format: Mapped[str] = mapped_column(
        Enum("html", "pdf", "json", "csv"), default="pdf", nullable=False
    )
    language: Mapped[str] = mapped_column(String(8), default="en", nullable=False)
    cadence: Mapped[str] = mapped_column(
        Enum("manual", "weekly", "monthly", "cron"), default="manual", nullable=False
    )
    cron_expr: Mapped[str | None] = mapped_column(String(100), nullable=True)
    channel_id: Mapped[int | None] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="SET NULL"), nullable=True
    )
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False)


class ExecutiveReport(Base):
    __tablename__ = "executive_reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    scope_type: Mapped[str] = mapped_column(
        Enum("global", "site", "network"), default="global", nullable=False
    )
    scope_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    time_range: Mapped[str] = mapped_column(String(16), default="24h", nullable=False)
    format: Mapped[str] = mapped_column(
        Enum("html", "pdf", "json", "csv"), default="html", nullable=False
    )
    language: Mapped[str] = mapped_column(String(8), default="en", nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("queued", "running", "completed", "failed"), default="queued", nullable=False
    )
    summary_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    schedule_id: Mapped[int | None] = mapped_column(
        ForeignKey("report_schedules.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)

class RetentionPolicy(Base):
    __tablename__ = "retention_policies"
    __table_args__ = (
        UniqueConstraint("dataset_key", name="uq_retention_policies_dataset_key"),
        Index("idx_retention_policies_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    dataset_key: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_retention_days: Mapped[int] = mapped_column(Integer, nullable=False)
    rollup_retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mode: Mapped[str] = mapped_column(
        Enum("delete", "rollup_then_delete"), default="delete", nullable=False
    )
    batch_size: Mapped[int] = mapped_column(Integer, default=5000, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_deleted_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class RetentionRun(Base):
    __tablename__ = "retention_runs"
    __table_args__ = (
        Index("idx_retention_runs_started_at", "started_at"),
        Index("idx_retention_runs_status", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    status: Mapped[str] = mapped_column(
        Enum("running", "ok", "partial", "failed"), default="running", nullable=False
    )
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    summary_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class MonitorCheckRollup(Base):
    __tablename__ = "monitor_checks_rollups"
    __table_args__ = (
        UniqueConstraint("host_id", "monitor_id", "bucket_date", name="uq_monitor_checks_rollups_bucket"),
        Index("idx_monitor_checks_rollups_bucket_date", "bucket_date"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    monitor_id: Mapped[int] = mapped_column(
        ForeignKey("host_monitors.id", ondelete="CASCADE"), nullable=False
    )
    bucket_date: Mapped[date] = mapped_column(Date, nullable=False)
    checks_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    checks_ok: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    checks_failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_sum_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_min_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latency_max_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )

class HostAiAssessment(Base):
    __tablename__ = "host_ai_assessments"
    __table_args__ = (
        Index("idx_host_ai_assessments_host_time", "host_id", "created_at"),
        Index("idx_host_ai_assessments_prompt", "host_id", "provider", "model", "prompt_hash", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(120), nullable=False)
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    result_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    context_chars: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    estimated_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class UserDigestPreference(Base):
    __tablename__ = "user_digest_preferences"
    __table_args__ = (
        UniqueConstraint("user_id", name="uq_user_digest_preferences_user"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    delivery_time: Mapped[str] = mapped_column(String(5), default="08:00", nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    channel: Mapped[str] = mapped_column(String(32), default="email", nullable=False)
    min_severity: Mapped[str] = mapped_column(
        Enum("info", "low", "medium", "high", "critical"), default="medium", nullable=False
    )
    only_actionable_unacked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    include_kev: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    include_maintenance: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    scope_mode: Mapped[str] = mapped_column(
        Enum("all", "critical", "assigned"), default="all", nullable=False
    )
    skip_if_empty: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class UserDigestDelivery(Base):
    __tablename__ = "user_digest_deliveries"
    __table_args__ = (
        UniqueConstraint("user_id", "digest_date", name="uq_user_digest_deliveries_user_date"),
        Index("idx_user_digest_deliveries_user_created", "user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    digest_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("sent", "skipped", "failed"), default="skipped", nullable=False
    )
    summary_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )

class HostTlsCertificate(Base):
    __tablename__ = "host_tls_certificates"
    __table_args__ = (
        UniqueConstraint("host_id", "port", "sni_host", name="uq_host_tls_certificates_endpoint"),
        Index("idx_host_tls_certificates_expiry", "not_after", "status"),
        Index("idx_host_tls_certificates_status", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    sni_host: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    subject_cn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    issuer_cn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    serial_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tls_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cipher_suite: Mapped[str | None] = mapped_column(String(128), nullable=True)
    not_before: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_self_signed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_chain_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_hostname_match: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("ok", "warning", "critical", "expired", "error"), default="error", nullable=False
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )

class HostScanObservation(Base):
    __tablename__ = "host_scan_observations"
    __table_args__ = (
        UniqueConstraint("scan_job_id", "host_id", name="uq_host_scan_observations_job_host"),
        Index("idx_host_scan_observations_host_time", "host_id", "observed_at"),
        Index("idx_host_scan_observations_time", "observed_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    scan_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    observed_at: Mapped[datetime] = mapped_column(DateTime(6), nullable=False)
    is_up: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    open_ports_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)

class HostFingerprint(Base):
    __tablename__ = "host_fingerprints"
    __table_args__ = (
        UniqueConstraint("host_id", name="uq_host_fingerprints_host"),
        Index("idx_host_fingerprints_mac", "mac", "is_mac_randomized"),
        Index("idx_host_fingerprints_mac_norm", "mac_norm"),
        Index("idx_host_fingerprints_fqdn", "fqdn_norm"),
        Index("idx_host_fingerprints_tls", "tls_sha256"),
        Index("idx_host_fingerprints_ssh", "ssh_sha256"),
        Index("idx_host_fingerprints_snmp", "snmp_id"),
        Index("idx_host_fingerprints_ports", "port_sig_hash"),
        Index("idx_host_fingerprints_fp_hash", "fp_hash"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    mac_norm: Mapped[str | None] = mapped_column(String(12), nullable=True)
    is_mac_randomized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    fqdn_norm: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tls_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ssh_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    snmp_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port_sig_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fp_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class HostMacHistory(Base):
    __tablename__ = "host_mac_history"
    __table_args__ = (
        UniqueConstraint("host_id", "mac_norm", name="uq_host_mac_history_host_mac"),
        Index("idx_host_mac_history_mac_norm", "mac_norm"),
        Index("idx_host_mac_history_host_current", "host_id", "is_current"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    mac_norm: Mapped[str] = mapped_column(String(12), nullable=False)
    is_randomized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)


class HostIpHistory(Base):
    __tablename__ = "host_ip_history"
    __table_args__ = (
        UniqueConstraint("host_id", "ip", name="uq_host_ip_history_host_ip"),
        Index("idx_host_ip_history_host_current", "host_id", "is_current"),
        Index("idx_host_ip_history_ip_current", "ip", "is_current"),
        Index("idx_host_ip_history_last_seen", "last_seen"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False
    )
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class HostIdentityCandidate(Base):
    __tablename__ = "host_identity_candidates"
    __table_args__ = (
        Index("idx_host_identity_candidates_status", "status", "created_at"),
        Index("idx_host_identity_candidates_source", "source_host_id", "status"),
        Index("idx_host_identity_candidates_target", "target_host_id", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_host_id: Mapped[int | None] = mapped_column(
        ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    target_host_id: Mapped[int | None] = mapped_column(
        ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True
    )
    score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reasons_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    resolved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class WorkerHeartbeat(Base):
    __tablename__ = "worker_heartbeats"
    __table_args__ = (
        UniqueConstraint("worker_name", name="uq_worker_heartbeats_worker_name"),
        Index("idx_worker_heartbeats_last_ok", "last_ok_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    worker_name: Mapped[str] = mapped_column(String(120), nullable=False)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    processed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SystemUpdateCheck(Base):
    __tablename__ = "system_update_checks"
    __table_args__ = (
        UniqueConstraint("repo", "channel", name="uq_system_update_checks_repo_channel"),
        Index("idx_system_update_checks_checked_at", "checked_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(String(120), nullable=False)
    channel: Mapped[str] = mapped_column(String(32), default="stable", nullable=False)
    current_version: Mapped[str] = mapped_column(String(32), nullable=False)
    latest_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    release_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    etag: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    notified_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(6), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(6), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class UserUpdateDismissal(Base):
    __tablename__ = "user_update_dismissals"
    __table_args__ = (
        UniqueConstraint("user_id", "dismissed_version", name="uq_user_update_dismissals_user_version"),
        Index("idx_user_update_dismissals_user", "user_id", "dismissed_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    dismissed_version: Mapped[str] = mapped_column(String(32), nullable=False)
    dismissed_at: Mapped[datetime] = mapped_column(DateTime(6), server_default=func.now(), nullable=False)



_MAC_NORM_RE = __import__("re").compile(r"[^0-9a-f]")


def normalize_mac_norm_value(value: Any) -> str | None:
    if value is None:
        return None
    hexchars = _MAC_NORM_RE.sub("", str(value).strip().lower())
    if len(hexchars) != 12:
        return None
    return hexchars


@event.listens_for(Host, "before_insert")
@event.listens_for(Host, "before_update")
def _sync_host_mac_norm(_mapper, _connection, target: Host) -> None:
    target.mac_norm = normalize_mac_norm_value(target.mac_address)


@event.listens_for(HostFingerprint, "before_insert")
@event.listens_for(HostFingerprint, "before_update")
def _sync_fingerprint_mac_norm(_mapper, _connection, target: HostFingerprint) -> None:
    target.mac_norm = normalize_mac_norm_value(target.mac)
