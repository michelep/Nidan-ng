# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Normalizzazione banner/daemon in tech_key + CPE/versione/distro e matching
# tecnologie rilevate verso CVE/KEV (backport-aware, fingerprint sospetti).

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from packaging.version import InvalidVersion, Version
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.models.models import (
    CveAffectedTechnology,
    CveEntry,
    Host,
    HostCveMatch,
    HostTechnology,
    Port,
    TechAlias,
    Technology,
)
from app.scanner.banner_sanitizer import sanitize_banner, sanitize_label
from app.scanner.fingerprint_diagnostics import analyze_host_ports

VALID_CATEGORIES = ("os", "web_server", "database", "runtime", "network_service", "other")

DEFAULT_ALIASES: list[tuple[str, str, str, str, str, str, int]] = [
    ("openssh", "", "openssh", "cpe:2.3:a:openbsd:openssh", "openbsd", "network_service", 10),
    ("openssh", "sshd", "", "cpe:2.3:a:openbsd:openssh", "openbsd", "network_service", 20),
    ("apache", "", "apache", "cpe:2.3:a:apache:http_server", "apache", "web_server", 10),
    ("apache", "", "httpd", "cpe:2.3:a:apache:http_server", "apache", "web_server", 15),
    ("apache", "apache2", "", "cpe:2.3:a:apache:http_server", "apache", "web_server", 20),
    ("nginx", "", "nginx", "cpe:2.3:a:nginx:nginx", "nginx", "web_server", 10),
    ("samba", "", "samba", "cpe:2.3:a:samba:samba", "samba", "network_service", 10),
    ("samba", "smbd", "", "cpe:2.3:a:samba:samba", "samba", "network_service", 20),
    ("mariadb", "", "mariadb", "cpe:2.3:a:mariadb:mariadb", "mariadb", "database", 10),
    ("mysql", "", "mysql", "cpe:2.3:a:oracle:mysql", "oracle", "database", 15),
    ("postgresql", "", "postgresql", "cpe:2.3:a:postgresql:postgresql", "postgresql", "database", 10),
    ("postgresql", "", "postgres", "cpe:2.3:a:postgresql:postgresql", "postgresql", "database", 15),
    ("redis", "", "redis", "cpe:2.3:a:redis:redis", "redis", "database", 10),
    ("php", "", "php", "cpe:2.3:a:php:php", "php", "runtime", 10),
    ("bind", "", "bind", "cpe:2.3:a:isc:bind", "isc", "network_service", 10),
    ("bind", "", "named", "cpe:2.3:a:isc:bind", "isc", "network_service", 15),
    ("dnsmasq", "", "dnsmasq", "cpe:2.3:a:thekelleys:dnsmasq", "thekelleys", "network_service", 10),
    ("openssl", "", "openssl", "cpe:2.3:a:openssl:openssl", "openssl", "other", 10),
    ("lighttpd", "", "lighttpd", "cpe:2.3:a:lighttpd:lighttpd", "lighttpd", "web_server", 10),
    ("vsftpd", "", "vsftpd", "cpe:2.3:a:beasts:vsftpd", "beasts", "network_service", 10),
    ("proftpd", "", "proftpd", "cpe:2.3:a:proftpd:proftpd", "proftpd", "network_service", 10),
    ("postfix", "", "postfix", "cpe:2.3:a:wietse_venema:postfix", "wietse_venema", "network_service", 10),
    ("exim", "", "exim", "cpe:2.3:a:exim:exim", "exim", "network_service", 10),
    ("dovecot", "", "dovecot", "cpe:2.3:a:dovecot:dovecot", "dovecot", "network_service", 10),
    ("dropbear", "", "dropbear", "cpe:2.3:a:matt_johnston:dropbear", "matt_johnston", "network_service", 10),
    ("busybox", "", "busybox", "cpe:2.3:a:busybox:busybox", "busybox", "other", 10),
]

DISTRO_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ubuntu", re.compile(r"\bubuntu\b", re.I)),
    ("debian", re.compile(r"\bdebian\b|\+deb\d|deb\d+u\d|~deb\d", re.I)),
    ("centos", re.compile(r"\bcentos\b", re.I)),
    ("rhel", re.compile(r"\brhel\b|\bred\s*hat\b", re.I)),
    ("fedora", re.compile(r"\bfedora\b", re.I)),
    ("alpine", re.compile(r"\balpine\b", re.I)),
    ("suse", re.compile(r"\bsuse\b|\bsles\b|\bopensuse\b", re.I)),
    ("arch", re.compile(r"\barch\s+linux\b", re.I)),
]

VERSION_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "openssh": [re.compile(r"openssh[_-]?v?(\d+(?:\.\d+)*(?:p\d+)?)", re.I)],
    "apache": [
        re.compile(r"apache(?:/|\s+v?)(\d+(?:\.\d+)+)", re.I),
        re.compile(r"httpd(?:/|\s+v?)(\d+(?:\.\d+)+)", re.I),
    ],
    "nginx": [re.compile(r"nginx(?:/|\s+v?)(\d+(?:\.\d+)+)", re.I)],
    "samba": [re.compile(r"samba(?:\s+smbd)?[ /_-]?(?:version\s+)?v?(\d+(?:\.\d+)+)", re.I)],
    "mariadb": [
        re.compile(r"(\d+(?:\.\d+)+)[^\r\n]{0,30}mariadb", re.I),
        re.compile(r"mariadb(?:\s+v)?(\d+(?:\.\d+)+)", re.I),
    ],
    "mysql": [
        re.compile(r"(\d+(?:\.\d+)+)[^\r\n]{0,30}mysql", re.I),
        re.compile(r"mysql(?:\s+v)?(\d+(?:\.\d+)+)", re.I),
    ],
    "postgresql": [re.compile(r"postgresql(?:\s+v)?(\d+(?:\.\d+)+)", re.I)],
    "redis": [re.compile(r"redis(?:_version)?[:\s/_-]*v?(\d+(?:\.\d+)+)", re.I)],
    "php": [re.compile(r"php(?:/|\s+v?)(\d+(?:\.\d+)+)", re.I)],
    "openssl": [re.compile(r"openssl(?:\s+v)?(\d+(?:\.\d+)+[a-z]?)", re.I)],
    "bind": [re.compile(r"bind(?:\s+|/)(\d+(?:\.\d+)+)", re.I)],
    "dnsmasq": [re.compile(r"dnsmasq[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
    "lighttpd": [re.compile(r"lighttpd(?:/|\s+)(\d+(?:\.\d+)+)", re.I)],
    "vsftpd": [re.compile(r"vsftpd[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
    "proftpd": [re.compile(r"proftpd[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
    "postfix": [re.compile(r"postfix[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
    "exim": [re.compile(r"exim[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
    "dovecot": [re.compile(r"dovecot[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
    "dropbear": [re.compile(r"dropbear[^\d]{0,10}(\d+(?:\.\d+)+)", re.I)],
}

GENERIC_VERSION_RE = re.compile(r"(?<![0-9])(\d+(?:\.\d+)+(?:p\d+)?)(?![0-9])", re.I)


def _naive_utc(value: datetime | None = None) -> datetime:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def normalize_tech_key(value: Any, max_len: int = 120) -> str | None:
    text = str(value or "").strip().lower()
    if not text:
        return None
    text = re.sub(r"[^a-z0-9._+-]+", "_", text).strip("_")
    return text[:max_len] or None


def detect_distro(text: str | None) -> str | None:
    combined = str(text or "")
    if not combined:
        return None
    for tag, pattern in DISTRO_PATTERNS:
        if pattern.search(combined):
            return tag
    return None


def normalize_version(value: Any, *, max_len: int = 100) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    text = re.sub(r"^\d+:", "", text)
    match = re.search(r"\d+(?:\.\d+)+(?:p\d+)?", text, re.I)
    if not match:
        match = re.search(r"\d+p\d+", text, re.I)
    if not match:
        return None
    clean = match.group(0).lower().rstrip("._-")
    return clean[:max_len] or None


def extract_version(text: str | None, tech_key: str | None = None) -> str | None:
    combined = str(text or "")
    if not combined:
        return None
    key = normalize_tech_key(tech_key) or ""
    for pattern in VERSION_PATTERNS.get(key, []):
        match = pattern.search(combined)
        if match:
            normalized = normalize_version(match.group(1))
            if normalized:
                return normalized
    match = GENERIC_VERSION_RE.search(combined)
    if match:
        return normalize_version(match.group(1))
    return None


def _default_alias_objects() -> list[TechAlias]:
    return [
        TechAlias(
            tech_key=key,
            alias=alias,
            regex=regex,
            cpe_prefix=cpe_prefix,
            vendor=vendor,
            category=category,
            priority=priority,
            is_active=True,
        )
        for key, alias, regex, cpe_prefix, vendor, category, priority in DEFAULT_ALIASES
    ]


def seed_default_aliases(db: Session) -> int:
    existing = int(db.scalar(select(func.count(TechAlias.id))) or 0)
    if existing > 0:
        return 0
    created = 0
    for row in _default_alias_objects():
        db.add(row)
        created += 1
    db.flush()
    return created


def load_aliases(db: Session, *, seed_if_empty: bool = False) -> list[TechAlias]:
    rows = list(
        db.scalars(
            select(TechAlias)
            .where(TechAlias.is_active.is_(True))
            .order_by(TechAlias.priority.asc(), TechAlias.id.asc())
        ).all()
    )
    if rows:
        return rows
    if seed_if_empty:
        try:
            seed_default_aliases(db)
        except Exception:
            db.rollback()
            return _default_alias_objects()
        rows = list(
            db.scalars(
                select(TechAlias)
                .where(TechAlias.is_active.is_(True))
                .order_by(TechAlias.priority.asc(), TechAlias.id.asc())
            ).all()
        )
        if rows:
            return rows
    return _default_alias_objects()


def match_alias(
    aliases: list[TechAlias],
    *,
    daemon_name: str | None,
    service_name: str | None,
    banner: str | None,
) -> TechAlias | None:
    daemon = str(daemon_name or "").strip().lower()
    service = str(service_name or "").strip().lower()
    safe_banner = str(banner or "").strip().lower()
    combined = " ".join(part for part in (daemon, service, safe_banner) if part)
    if not combined:
        return None
    for row in aliases:
        regex = str(row.regex or "").strip()
        if regex:
            try:
                if re.search(regex, combined, re.I):
                    return row
            except re.error:
                continue
        alias = str(row.alias or "").strip().lower()
        if alias:
            if daemon == alias or service == alias:
                return row
            if re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", combined):
                return row
    return None


def ensure_technology_for_key(
    db: Session,
    tech_key: str,
    *,
    cpe_prefix: str | None = None,
    vendor: str | None = None,
    category: str | None = None,
    is_tracked: bool = True,
    dry_run: bool = False,
    cache: dict[str, Technology | None] | None = None,
) -> Technology | None:
    key = normalize_tech_key(tech_key)
    if not key:
        return None
    if cache is not None and key in cache:
        cached = cache[key]
        if cached is not None and not dry_run:
            if cpe_prefix and not cached.cpe_prefix:
                cached.cpe_prefix = cpe_prefix
            if vendor and not cached.vendor:
                cached.vendor = vendor
        return cached
    tech = db.scalar(
        select(Technology).where(
            or_(Technology.tech_key == key, func.lower(Technology.name) == key)
        ).order_by(Technology.id.asc())
    )
    if tech is not None:
        if not dry_run:
            changed = False
            if cpe_prefix and not tech.cpe_prefix:
                tech.cpe_prefix = cpe_prefix
                changed = True
            if not tech.tech_key:
                tech.tech_key = key
                changed = True
            if vendor and not tech.vendor:
                tech.vendor = vendor
                changed = True
            if changed:
                db.flush()
        if cache is not None:
            cache[key] = tech
        return tech
    if dry_run:
        if cache is not None:
            cache[key] = None
        return None
    cat = str(category or "other").strip().lower()
    if cat not in VALID_CATEGORIES:
        cat = "other"
    tech = Technology(
        name=key,
        tech_key=key,
        vendor=vendor or None,
        category=cat,
        cpe_prefix=cpe_prefix or None,
        is_tracked=bool(is_tracked),
    )
    db.add(tech)
    db.flush()
    if cache is not None:
        cache[key] = tech
    return tech


def build_cpe_alias_index(db: Session, *, seed_if_empty: bool = True) -> list[dict[str, Any]]:
    index: list[dict[str, Any]] = []
    for row in load_aliases(db, seed_if_empty=seed_if_empty):
        cpe_prefix = str(row.cpe_prefix or "").strip().lower()
        vendor = None
        product = None
        if cpe_prefix:
            parts = cpe_prefix.split(":")
            if len(parts) >= 5:
                vendor = None if parts[3] in ("", "*", "-") else parts[3].lower()
                product = None if parts[4] in ("", "*", "-") else parts[4].lower()
        index.append(
            {
                "tech_key": normalize_tech_key(row.tech_key),
                "cpe_prefix": cpe_prefix,
                "vendor": vendor,
                "product": product,
                "alias_vendor": row.vendor,
                "alias_category": row.category,
            }
        )
    return index


def resolve_cpe_technology(
    db: Session,
    *,
    vendor: str | None,
    product: str | None,
    cpe_uri: str | None = None,
    alias_index: list[dict[str, Any]] | None = None,
    tech_cache: dict[str, Technology | None] | None = None,
    dry_run: bool = False,
) -> Technology | None:
    product_norm = str(product or "").strip().lower()
    vendor_norm = str(vendor or "").strip().lower()
    uri_norm = str(cpe_uri or "").strip().lower()
    if not product_norm and not uri_norm:
        return None
    entries = alias_index if alias_index is not None else build_cpe_alias_index(db)
    for item in entries:
        prefix = str(item.get("cpe_prefix") or "")
        item_product = str(item.get("product") or "")
        item_vendor = str(item.get("vendor") or "")
        matched = False
        if prefix and uri_norm and (uri_norm.startswith(prefix) or ":".join(uri_norm.split(":")[:5]) == prefix):
            matched = True
        elif item_product and item_product == product_norm and (not item_vendor or item_vendor == vendor_norm):
            matched = True
        if not matched:
            continue
        return ensure_technology_for_key(
            db,
            str(item.get("tech_key") or ""),
            cpe_prefix=prefix or None,
            vendor=item.get("alias_vendor") or item.get("vendor"),
            category=item.get("alias_category"),
            dry_run=dry_run,
            cache=tech_cache,
        )
    if product_norm:
        tech = db.scalar(
            select(Technology)
            .where(or_(Technology.tech_key == product_norm, func.lower(Technology.name) == product_norm))
            .order_by(Technology.id.asc())
        )
        if tech is not None:
            return tech
    return None


def is_ignored_udp_port(port: Port | None) -> bool:
    if port is None:
        return False
    if str(port.protocol or "").lower() != "udp":
        return False
    if str(port.state or "").lower() != "open_filtered":
        return False
    return not str(port.daemon_name or "").strip()


def normalize_host_technologies(
    db: Session,
    host_id: int,
    *,
    dry_run: bool = False,
    aliases: list[TechAlias] | None = None,
    tech_cache: dict[str, Technology | None] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    host = db.get(Host, int(host_id))
    if host is None:
        return {"host_id": int(host_id), "error": "Host non trovato", "counts": {}}
    now_naive = _naive_utc(now)
    alias_rows = aliases if aliases is not None else load_aliases(db, seed_if_empty=not dry_run)
    cache = tech_cache if tech_cache is not None else {}
    ports = list(db.scalars(select(Port).where(Port.host_id == host.id)).all())
    diagnostics = analyze_host_ports(ports)
    existing_rows = list(
        db.scalars(select(HostTechnology).where(HostTechnology.host_id == host.id)).all()
    )
    counts = {
        "ports_scanned": 0,
        "normalized": 0,
        "skipped_filtered_udp": 0,
        "suspicious": 0,
        "unmatched": 0,
        "created": 0,
        "updated": 0,
    }
    for port, diag in zip(ports, diagnostics):
        counts["ports_scanned"] += 1
        if is_ignored_udp_port(port):
            counts["skipped_filtered_udp"] += 1
            if not dry_run:
                db.execute(
                    delete(HostTechnology).where(
                        HostTechnology.host_id == host.id,
                        HostTechnology.port_id == port.id,
                        HostTechnology.tech_key.is_not(None),
                    )
                )
            continue
        daemon = sanitize_label(port.daemon_name, 120) or ""
        service = sanitize_label(port.service_name, 120) or ""
        safe_banner = sanitize_banner(port.banner_raw) or ""
        alias = match_alias(
            alias_rows,
            daemon_name=daemon,
            service_name=service,
            banner=safe_banner,
        )
        port_rows = [row for row in existing_rows if row.port_id == port.id]
        if alias is None:
            counts["unmatched"] += 1
            if not dry_run:
                db.execute(
                    delete(HostTechnology).where(
                        HostTechnology.host_id == host.id,
                        HostTechnology.port_id == port.id,
                        HostTechnology.tech_key.is_not(None),
                    )
                )
            continue
        tech_key = normalize_tech_key(alias.tech_key)
        if not tech_key:
            continue
        combined = " ".join(part for part in (daemon, port.daemon_version or "", safe_banner) if part)
        raw_version = str(port.daemon_version or "").strip()
        version_norm = normalize_version(raw_version) if raw_version else None
        if not version_norm:
            version_norm = extract_version(combined, tech_key)
        distro_tag = detect_distro(combined)
        suspicious = bool(diag.get("has_warning"))
        confidence = "low" if suspicious else ("high" if version_norm else "medium")
        if suspicious:
            counts["suspicious"] += 1
        source = "banner" if safe_banner else "scanner_fingerprint"
        if dry_run:
            tech = ensure_technology_for_key(
                db,
                tech_key,
                cpe_prefix=alias.cpe_prefix,
                vendor=alias.vendor,
                category=alias.category,
                dry_run=True,
                cache=cache,
            )
            counts["normalized"] += 1
            continue
        tech = ensure_technology_for_key(
            db,
            tech_key,
            cpe_prefix=alias.cpe_prefix,
            vendor=alias.vendor,
            category=alias.category,
            dry_run=False,
            cache=cache,
        )
        if tech is None:
            continue
        row = next((r for r in port_rows if (r.tech_key or "") == tech_key), None)
        if row is None:
            row = next((r for r in port_rows if not r.tech_key), None)
        detected_version = version_norm
        if row is None:
            row = HostTechnology(
                host_id=host.id,
                port_id=port.id,
                port=port.port_number,
                proto=str(port.protocol or "")[:8] or None,
                technology_id=tech.id,
                tech_key=tech_key,
                detected_version=detected_version,
                version_norm=version_norm,
                distro_tag=distro_tag,
                source=source,
                confidence=confidence,
                first_seen_at=now_naive,
                last_seen_at=now_naive,
                last_seen=now_naive,
            )
            db.add(row)
            if row not in existing_rows:
                existing_rows.append(row)
            counts["created"] += 1
        else:
            row.port = port.port_number
            row.proto = str(port.protocol or "")[:8] or None
            row.technology_id = tech.id
            row.tech_key = tech_key
            row.detected_version = detected_version
            row.version_norm = version_norm
            row.distro_tag = distro_tag
            row.source = source
            row.confidence = confidence
            row.last_seen_at = now_naive
            row.last_seen = now_naive
            counts["updated"] += 1
        counts["normalized"] += 1
    if not dry_run:
        db.flush()
    return {"host_id": int(host.id), "counts": counts, "dry_run": bool(dry_run)}


def _coerce_version(value: Any) -> Version | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    text = text.lstrip("v")
    text = re.sub(r"^\d+:", "", text)
    text = re.sub(r"(\d)p(\d+)", r"\1.\2", text)
    match = re.search(r"\d+(?:\.\d+)*(?:[a-z]\d*)?", text)
    if not match:
        return None
    candidate = match.group(0)
    trailing = re.match(r"^(\d+(?:\.\d+)*)([a-z])$", candidate)
    if trailing:
        candidate = f"{trailing.group(1)}.{ord(trailing.group(2)) - 96}"
    candidate = candidate.replace("p", ".")
    try:
        return Version(candidate)
    except InvalidVersion:
        digits = re.sub(r"[^0-9.]", "", candidate)
        if not digits:
            return None
        try:
            return Version(digits)
        except InvalidVersion:
            return None


def version_in_affected_range(version: Any, affected: CveAffectedTechnology) -> bool:
    v_det = _coerce_version(version)
    if v_det is None:
        return False
    s_inc = _coerce_version(affected.version_start_including)
    s_exc = _coerce_version(affected.version_start_excluding)
    e_inc = _coerce_version(affected.version_end_including)
    e_exc = _coerce_version(affected.version_end_excluding)
    if s_inc is not None and v_det < s_inc:
        return False
    if s_exc is not None and v_det <= s_exc:
        return False
    if e_inc is not None and v_det > e_inc:
        return False
    if e_exc is not None and v_det >= e_exc:
        return False
    return True


def _is_exact_range(affected: CveAffectedTechnology) -> bool:
    if affected.version_start_including and affected.version_end_including:
        start = normalize_version(affected.version_start_including)
        end = normalize_version(affected.version_end_including)
        return bool(start and end and start == end and not affected.version_start_excluding and not affected.version_end_excluding)
    return False


def _affected_tech_ids(db: Session, ht: HostTechnology, tech_cache: dict[str, Technology | None]) -> list[int]:
    ids: set[int] = set()
    if ht.technology_id:
        ids.add(int(ht.technology_id))
    tech_key = normalize_tech_key(ht.tech_key)
    if tech_key:
        if tech_key in tech_cache:
            cached = tech_cache[tech_key]
            if cached is not None:
                ids.add(int(cached.id))
        else:
            tech = db.scalar(
                select(Technology).where(
                    or_(Technology.tech_key == tech_key, func.lower(Technology.name) == tech_key)
                ).order_by(Technology.id.asc())
            )
            tech_cache[tech_key] = tech
            if tech is not None:
                ids.add(int(tech.id))
    return sorted(ids)


def rebuild_host_cve_matches(
    db: Session,
    host_id: int,
    *,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    host = db.get(Host, int(host_id))
    if host is None:
        return {"host_id": int(host_id), "error": "Host non trovato", "counts": {}, "matches": []}
    now_naive = _naive_utc(now)
    ports = {
        int(port.id): port
        for port in db.scalars(select(Port).where(Port.host_id == host.id)).all()
    }
    diagnostics = analyze_host_ports(list(ports.values()))
    diag_by_port_id = {int(port.id): diag for port, diag in zip(ports.values(), diagnostics)}
    host_techs = list(
        db.scalars(
            select(HostTechnology).where(
                HostTechnology.host_id == host.id,
                HostTechnology.tech_key.is_not(None),
            )
        ).all()
    )
    tech_cache: dict[str, Technology | None] = {}
    counts = {
        "technologies": 0,
        "matches": 0,
        "matched": 0,
        "needs_review": 0,
        "unverified": 0,
        "kev": 0,
        "skipped_filtered_udp": 0,
    }
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int | None]] = set()
    for ht in host_techs:
        port = ports.get(int(ht.port_id)) if ht.port_id is not None else None
        if is_ignored_udp_port(port):
            counts["skipped_filtered_udp"] += 1
            continue
        if port is None and str(ht.proto or "").lower() == "udp" and ht.port is not None:
            port = next(
                (p for p in ports.values() if p.port_number == ht.port and str(p.protocol).lower() == "udp"),
                None,
            )
            if is_ignored_udp_port(port):
                counts["skipped_filtered_udp"] += 1
                continue
        tech_key = normalize_tech_key(ht.tech_key)
        if not tech_key:
            continue
        counts["technologies"] += 1
        tech_ids = _affected_tech_ids(db, ht, tech_cache)
        if not tech_ids:
            continue
        affected_rows = db.execute(
            select(CveAffectedTechnology, CveEntry)
            .join(CveEntry, CveEntry.cve_id == CveAffectedTechnology.cve_id)
            .where(
                CveAffectedTechnology.technology_id.in_(tech_ids),
                CveAffectedTechnology.is_vulnerable.is_(True),
            )
            .order_by(CveEntry.cve_id.asc())
        ).all()
        if not affected_rows:
            continue
        suspicious = str(ht.confidence or "").lower() == "low" or bool(
            port is not None and diag_by_port_id.get(int(port.id), {}).get("has_warning")
        )
        version_norm = normalize_version(ht.version_norm or ht.detected_version)
        distro_tag = (str(ht.distro_tag or "").strip().lower() or None)
        for affected, cve in affected_rows:
            if version_norm:
                if not version_in_affected_range(version_norm, affected):
                    continue
                if suspicious:
                    status = "unverified"
                    confidence = "low"
                    match_type = "unverified_fingerprint"
                elif distro_tag:
                    status = "needs_review"
                    confidence = "medium"
                    match_type = "backport_overlap"
                else:
                    status = "matched"
                    confidence = "high"
                    match_type = "exact_version" if _is_exact_range(affected) else "version_range"
            else:
                if not suspicious:
                    continue
                status = "unverified"
                confidence = "low"
                match_type = "unverified_fingerprint"
            dedupe_key = (str(cve.cve_id), tech_key, int(port.id) if port is not None else None)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            item = {
                "host_id": int(host.id),
                "cve_id": str(cve.cve_id),
                "tech_key": tech_key,
                "port_id": int(port.id) if port is not None else None,
                "port": int(port.port_number) if port is not None else ht.port,
                "proto": str(port.protocol)[:8] if port is not None else ht.proto,
                "version_norm": version_norm,
                "distro_tag": distro_tag,
                "match_type": match_type,
                "confidence": confidence,
                "is_kev": bool(cve.is_kev),
                "status": status,
                "matched_at": now_naive,
                "cve": cve,
                "host_technology": ht,
            }
            matches.append(item)
            counts["matches"] += 1
            counts[status] = int(counts.get(status, 0)) + 1
            if item["is_kev"]:
                counts["kev"] += 1

    if not dry_run:
        db.execute(delete(HostCveMatch).where(HostCveMatch.host_id == host.id))
        for item in matches:
            db.add(
                HostCveMatch(
                    host_id=item["host_id"],
                    cve_id=item["cve_id"],
                    tech_key=item["tech_key"],
                    port_id=item["port_id"],
                    port=item["port"],
                    proto=item["proto"],
                    version_norm=item["version_norm"],
                    distro_tag=item["distro_tag"],
                    match_type=item["match_type"],
                    confidence=item["confidence"],
                    is_kev=bool(item["is_kev"]),
                    status=item["status"],
                    matched_at=item["matched_at"],
                )
            )
        db.flush()
    return {"host_id": int(host.id), "counts": counts, "matches": matches, "dry_run": bool(dry_run)}
