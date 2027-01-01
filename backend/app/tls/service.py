# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Verifica TLS/SSL con SNI, bundle CA configurabile (PKI interna/air-gapped),
# calcolo stato/scadenza/mismatch e aggiornamento batch di host_tls_certificates.

from __future__ import annotations

import hashlib
import ipaddress
import math
import socket
import ssl
import warnings
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.maintenance import maintenance_context
from app.models.models import ActionLog, Host, HostTlsCertificate, Port
from app.tls.config import (
    tls_batch_size,
    tls_bundle_usable,
    tls_crit_days,
    tls_excluded_host_ids,
    tls_excluded_ports,
    tls_https_ports,
    tls_timeout_seconds,
    tls_warn_days,
    sanitize_tls_error,
)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TLS_STATUS_SEVERITY = {
    "ok": "info",
    "warning": "medium",
    "critical": "high",
    "expired": "critical",
    "error": "high",
}
TLS_ALERT_STATUSES = ("warning", "critical", "expired", "error")


class TlsCheckError(Exception):
    pass


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _cert_cn(name_field: Any) -> str | None:
    if not name_field:
        return None
    try:
        for rdn in name_field:
            for key, value in rdn:
                if key == "commonName" and value:
                    return str(value)[:255]
    except Exception:
        return None
    return None


def _cert_datetime(raw: Any) -> datetime | None:
    if not raw:
        return None
    try:
        timestamp = ssl.cert_time_to_seconds(str(raw))
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).replace(tzinfo=None)
    except Exception:
        return None


def _compute_status(
    *,
    not_after: datetime | None,
    days_remaining: int | None,
    is_hostname_match: bool,
    is_chain_valid: bool,
    now_naive: datetime,
) -> str:
    if not_after is None:
        return "error"
    if not_after <= now_naive:
        return "expired"
    if not is_hostname_match or not is_chain_valid:
        return "critical"
    if days_remaining is not None and days_remaining <= tls_crit_days():
        return "critical"
    if days_remaining is not None and days_remaining <= tls_warn_days():
        return "warning"
    return "ok"


def _build_verify_context() -> tuple[ssl.SSLContext, str | None]:
    bundle_path, warning = tls_bundle_usable()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    if bundle_path:
        try:
            context.load_verify_locations(cafile=bundle_path)
            return context, warning
        except Exception:
            warning = "TLS_CA_BUNDLE_PATH non caricabile; usato bundle di sistema"
    try:
        context.load_default_certs()
    except Exception:
        pass
    return context, warning


def _build_unverified_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _handshake(context: ssl.SSLContext, ip_address: str, port: int, server_name: str, timeout: float) -> dict[str, Any]:
    with socket.create_connection((ip_address, port), timeout=timeout) as raw_socket:
        raw_socket.settimeout(timeout)
        with context.wrap_socket(raw_socket, server_hostname=server_name) as tls_socket:
            cert_der = tls_socket.getpeercert(binary_form=True)
            cert_dict = tls_socket.getpeercert() or {}
            cipher = tls_socket.cipher()
            return {
                "der": cert_der,
                "dict": cert_dict,
                "cipher": cipher[0] if cipher else None,
                "tls_version": tls_socket.version(),
            }


def check_tls_endpoint(
    ip_address: str,
    port: int,
    hostname: str | None = None,
    *,
    timeout: float | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    timeout_value = timeout if timeout is not None else tls_timeout_seconds()
    now_utc = now or datetime.now(timezone.utc)
    now_naive = now_utc.astimezone(timezone.utc).replace(tzinfo=None)
    clean_hostname = (hostname or "").strip()
    server_name = clean_hostname or ip_address
    sni_host = (clean_hostname or ip_address or "")[:255]
    sni_arg = None if _is_ip_address(server_name) else server_name

    verify_context, bundle_warning = _build_verify_context()
    verified = True
    handshake_data: dict[str, Any] | None = None
    try:
        handshake_data = _handshake(
            verify_context, ip_address, int(port), sni_arg or ip_address, timeout_value
        )
    except ssl.SSLCertVerificationError:
        verified = False
    except (ssl.SSLError, OSError, TimeoutError, ValueError) as exc:
        if isinstance(exc, (socket.timeout, TimeoutError)):
            raise TlsCheckError("Timeout TLS") from exc
        raise TlsCheckError(sanitize_tls_error(exc)) from exc

    if handshake_data is None:
        try:
            handshake_data = _handshake(
                _build_unverified_context(),
                ip_address,
                int(port),
                sni_arg or ip_address,
                timeout_value,
            )
        except (ssl.SSLError, OSError, TimeoutError, ValueError) as exc:
            if isinstance(exc, (socket.timeout, TimeoutError)):
                raise TlsCheckError("Timeout TLS") from exc
            raise TlsCheckError(sanitize_tls_error(exc)) from exc

    cert_dict = handshake_data.get("dict") or {}
    cert_der = handshake_data.get("der") or b""
    subject_cn = _cert_cn(cert_dict.get("subject"))
    issuer_cn = _cert_cn(cert_dict.get("issuer"))
    is_self_signed = False
    not_before = _cert_datetime(cert_dict.get("notBefore"))
    not_after = _cert_datetime(cert_dict.get("notAfter"))
    match_payload: dict[str, Any] = {}

    if cert_der:
        try:
            parsed_cert = x509.load_der_x509_certificate(cert_der)
            subj_attrs = parsed_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            iss_attrs = parsed_cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            if subj_attrs:
                subject_cn = str(subj_attrs[0].value)[:255]
            if iss_attrs:
                issuer_cn = str(iss_attrs[0].value)[:255]
            is_self_signed = bool(parsed_cert.subject == parsed_cert.issuer)
            try:
                not_before_raw = getattr(parsed_cert, "not_valid_before_utc", None) or parsed_cert.not_valid_before
                not_after_raw = getattr(parsed_cert, "not_valid_after_utc", None) or parsed_cert.not_valid_after
                if not_before_raw.tzinfo is not None:
                    not_before_raw = not_before_raw.astimezone(timezone.utc).replace(tzinfo=None)
                if not_after_raw.tzinfo is not None:
                    not_after_raw = not_after_raw.astimezone(timezone.utc).replace(tzinfo=None)
                not_before = not_before_raw
                not_after = not_after_raw
            except Exception:
                pass
            san_entries: list[tuple[str, str]] = []
            try:
                san_ext = parsed_cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
                for dns_name in san_ext.get_values_for_type(x509.DNSName):
                    san_entries.append(("DNS", str(dns_name)))
                for ip_value in san_ext.get_values_for_type(x509.IPAddress):
                    san_entries.append(("IP Address", str(ip_value)))
            except Exception:
                san_entries = []
            subject_entries = ((("commonName", subject_cn),),) if subject_cn else ()
            match_payload = {"subject": subject_entries, "subjectAltName": san_entries}
        except Exception:
            if cert_dict:
                subject_list = cert_dict.get("subject") or []
                issuer_list = cert_dict.get("issuer") or []
                is_self_signed = bool(subject_list and subject_list == issuer_list)
                match_payload = cert_dict

    if not_after is not None:
        seconds_remaining = (not_after - now_naive).total_seconds()
        days_remaining = int(math.floor(seconds_remaining / 86400.0))
    else:
        days_remaining = None

    is_hostname_match = True
    if match_payload:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            try:
                ssl.match_hostname({"subject": match_payload.get("subject", ()), "subjectAltName": match_payload.get("subjectAltName", [])}, server_name)
                is_hostname_match = True
            except Exception:
                is_hostname_match = False
    else:
        is_hostname_match = False

    is_chain_valid = bool(verified)
    status = _compute_status(
        not_after=not_after,
        days_remaining=days_remaining,
        is_hostname_match=is_hostname_match,
        is_chain_valid=is_chain_valid,
        now_naive=now_naive,
    )
    serial_sha256 = hashlib.sha256(cert_der).hexdigest() if cert_der else None
    return {
        "sni_host": sni_host,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "serial_sha256": serial_sha256,
        "tls_version": str(handshake_data.get("tls_version") or "")[:32] or None,
        "cipher_suite": str(handshake_data.get("cipher") or "")[:128] or None,
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days_remaining,
        "is_self_signed": is_self_signed,
        "is_chain_valid": is_chain_valid,
        "is_hostname_match": is_hostname_match,
        "status": status,
        "last_error": bundle_warning,
        "checked_at": now_naive,
    }


def serialize_tls_certificate(row: HostTlsCertificate) -> dict[str, Any]:
    return {
        "id": row.id,
        "host_id": row.host_id,
        "port": int(row.port),
        "sni_host": row.sni_host,
        "subject_cn": row.subject_cn,
        "issuer_cn": row.issuer_cn,
        "serial_sha256": row.serial_sha256,
        "tls_version": row.tls_version,
        "cipher_suite": row.cipher_suite,
        "not_before": row.not_before,
        "not_after": row.not_after,
        "days_remaining": row.days_remaining,
        "is_self_signed": bool(row.is_self_signed),
        "is_chain_valid": bool(row.is_chain_valid),
        "is_hostname_match": bool(row.is_hostname_match),
        "status": row.status,
        "last_error": row.last_error,
        "checked_at": row.checked_at,
    }


def _https_port_filter(ports: set[int]):
    like_service = func.lower(func.coalesce(Port.service_name, ""))
    like_daemon = func.lower(func.coalesce(Port.daemon_name, ""))
    conditions = [
        Port.port_number.in_(sorted(ports)),
        like_service.like("%https%"),
        like_service.like("%ssl%"),
        like_service.like("%tls%"),
        like_daemon.like("%https%"),
        like_daemon.like("%ssl%"),
        like_daemon.like("%tls%"),
    ]
    return or_(*conditions)


def _fetch_candidates(
    db: Session,
    *,
    last_host_id: int,
    last_port_id: int,
    batch_size: int,
    host_id_filter: int | None,
) -> list[tuple[Host, Port]]:
    stmt = (
        select(Host, Port)
        .join(Port, Port.host_id == Host.id)
        .where(
            Port.protocol == "tcp",
            Port.state.in_(("open", "open_filtered")),
            _https_port_filter(tls_https_ports()),
        )
    )
    if host_id_filter is not None:
        stmt = stmt.where(Host.id == host_id_filter)
    if last_host_id > 0:
        stmt = stmt.where(
            or_(
                Host.id > last_host_id,
                and_(Host.id == last_host_id, Port.id > last_port_id),
            )
        )
    stmt = stmt.order_by(Host.id.asc(), Port.id.asc()).limit(batch_size)
    return [(host, port) for host, port in db.execute(stmt).all()]


def _add_tls_log(
    db: Session,
    *,
    action: str,
    description: str,
    metadata: dict[str, Any],
) -> None:
    db.add(
        ActionLog(
            user_id=None,
            username="tls-worker",
            action=action,
            entity_type="host",
            entity_id=str(metadata.get("host_id")),
            description=description[:500],
            metadata_json=metadata,
        )
    )


def run_tls_worker(
    db: Session,
    *,
    dry_run: bool = False,
    batch_size: int | None = None,
    max_batches: int | None = None,
    host_id: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_utc = now or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    batch = batch_size or tls_batch_size()
    batch = max(1, min(10000, int(batch)))
    excluded_hosts = tls_excluded_host_ids()
    excluded_ports = tls_excluded_ports()
    counts = {
        "candidates": 0,
        "checked": 0,
        "ok": 0,
        "warning": 0,
        "critical": 0,
        "expired": 0,
        "error": 0,
        "changed": 0,
        "alerts": 0,
        "alerts_suppressed": 0,
        "excluded": 0,
    }
    results: list[dict[str, Any]] = []
    last_host_id = 0
    last_port_id = 0
    batches = 0
    batch_warnings: list[str] = []
    _, bundle_warning = tls_bundle_usable()
    if bundle_warning:
        batch_warnings.append(bundle_warning)

    while True:
        if max_batches is not None and batches >= max_batches:
            break
        rows = _fetch_candidates(
            db,
            last_host_id=last_host_id,
            last_port_id=last_port_id,
            batch_size=batch,
            host_id_filter=host_id,
        )
        if not rows:
            break
        for host, port in rows:
            counts["candidates"] += 1
            last_host_id = int(host.id)
            last_port_id = int(port.id)
            clean_hostname = (host.hostname or "").strip()
            sni_host = (clean_hostname or host.ip_address or "")[:255]
            previous = db.scalar(
                select(HostTlsCertificate).where(
                    HostTlsCertificate.host_id == host.id,
                    HostTlsCertificate.port == int(port.port_number),
                    HostTlsCertificate.sni_host == sni_host,
                )
            )
            is_excluded = host.id in excluded_hosts or int(port.port_number) in excluded_ports
            maintenance = maintenance_context(db, host_id=host.id)
            maintenance_suppressed = bool(
                maintenance.get("in_maintenance") and maintenance.get("suppress_notifications")
            )
            alert_suppressed = is_excluded or maintenance_suppressed
            check_error: str | None = None
            result: dict[str, Any] | None = None
            try:
                result = check_tls_endpoint(
                    host.ip_address,
                    int(port.port_number),
                    clean_hostname or host.ip_address,
                    now=now_utc,
                )
            except Exception as exc:
                check_error = sanitize_tls_error(exc)
                result = {
                    "sni_host": sni_host,
                    "subject_cn": previous.subject_cn if previous else None,
                    "issuer_cn": previous.issuer_cn if previous else None,
                    "serial_sha256": previous.serial_sha256 if previous else None,
                    "tls_version": previous.tls_version if previous else None,
                    "cipher_suite": previous.cipher_suite if previous else None,
                    "not_before": previous.not_before if previous else None,
                    "not_after": previous.not_after if previous else None,
                    "days_remaining": previous.days_remaining if previous else None,
                    "is_self_signed": bool(previous.is_self_signed) if previous else False,
                    "is_chain_valid": bool(previous.is_chain_valid) if previous else False,
                    "is_hostname_match": bool(previous.is_hostname_match) if previous else False,
                    "status": "error",
                    "last_error": check_error,
                    "checked_at": now_utc.astimezone(timezone.utc).replace(tzinfo=None),
                }

            status_value = str(result.get("status") or "error")
            counts[status_value if status_value in counts else "error"] += 1
            counts["checked"] += 1
            if is_excluded:
                counts["excluded"] += 1

            previous_serial = str(previous.serial_sha256 or "") if previous is not None else ""
            previous_status = str(previous.status or "") if previous is not None else None
            previous_last_error = str(previous.last_error or "") if previous is not None else ""
            new_serial = str(result.get("serial_sha256") or "")
            serial_changed = bool(previous_serial and new_serial and previous_serial != new_serial)
            if serial_changed:
                counts["changed"] += 1

            if status_value in TLS_ALERT_STATUSES:
                if alert_suppressed:
                    counts["alerts_suppressed"] += 1
                else:
                    counts["alerts"] += 1

            if not dry_run:
                if previous is None:
                    previous = HostTlsCertificate(
                        host_id=host.id,
                        port=int(port.port_number),
                        sni_host=sni_host,
                    )
                    db.add(previous)
                previous.subject_cn = result.get("subject_cn")
                previous.issuer_cn = result.get("issuer_cn")
                previous.serial_sha256 = result.get("serial_sha256")
                previous.tls_version = result.get("tls_version")
                previous.cipher_suite = result.get("cipher_suite")
                previous.not_before = result.get("not_before")
                previous.not_after = result.get("not_after")
                previous.days_remaining = result.get("days_remaining")
                previous.is_self_signed = bool(result.get("is_self_signed"))
                previous.is_chain_valid = bool(result.get("is_chain_valid"))
                previous.is_hostname_match = bool(result.get("is_hostname_match"))
                previous.status = status_value
                previous.last_error = result.get("last_error")
                previous.checked_at = result.get("checked_at")
                db.flush()

                if serial_changed:
                    _add_tls_log(
                        db,
                        action="host.tls_certificate_changed",
                        description=(
                            f"Certificato TLS cambiato su {host.ip_address}:{int(port.port_number)}"
                        ),
                        metadata={
                            "host_id": host.id,
                            "port": int(port.port_number),
                            "sni_host": sni_host,
                            "old_serial_sha256": previous_serial,
                            "new_serial_sha256": new_serial,
                            "alert_suppressed": alert_suppressed,
                        },
                    )
                    from app.identity.service import record_identity_swap

                    record_identity_swap(
                        db,
                        host=host,
                        kind="cert",
                        old_value=previous_serial,
                        new_value=new_serial,
                        ip_address=host.ip_address,
                        source="tls_worker",
                        dry_run=False,
                        now=now_utc,
                    )
                if new_serial:
                    from app.identity.service import refresh_host_fingerprint

                    refresh_host_fingerprint(
                        db,
                        host,
                        tls_sha256=new_serial,
                        dry_run=False,
                        now=now_utc,
                    )
                previous_was_alert = previous_status in TLS_ALERT_STATUSES
                if status_value in TLS_ALERT_STATUSES and not alert_suppressed:
                    error_changed = bool(check_error and check_error != previous_last_error)
                    if previous_status is None or previous_status != status_value or error_changed:
                        _add_tls_log(
                            db,
                            action="host.tls_alert",
                            description=(
                                f"Alert TLS {status_value} su {host.ip_address}:{int(port.port_number)}"
                                + (f" ({result.get('days_remaining')} giorni residui)" if result.get("days_remaining") is not None else "")
                            ),
                            metadata={
                                "host_id": host.id,
                                "ip_address": host.ip_address,
                                "port": int(port.port_number),
                                "sni_host": sni_host,
                                "status": status_value,
                                "days_remaining": result.get("days_remaining"),
                                "not_after": result.get("not_after").isoformat() if isinstance(result.get("not_after"), datetime) else None,
                                "issuer_cn": result.get("issuer_cn"),
                                "subject_cn": result.get("subject_cn"),
                                "is_self_signed": bool(result.get("is_self_signed")),
                                "is_chain_valid": bool(result.get("is_chain_valid")),
                                "is_hostname_match": bool(result.get("is_hostname_match")),
                                "last_error": result.get("last_error"),
                                "alert_suppressed": False,
                            },
                        )
                elif status_value == "ok" and previous_status in TLS_ALERT_STATUSES and not alert_suppressed:
                    _add_tls_log(
                        db,
                        action="host.tls_recovered",
                        description=f"Certificato TLS tornato OK su {host.ip_address}:{int(port.port_number)}",
                        metadata={
                            "host_id": host.id,
                            "port": int(port.port_number),
                            "sni_host": sni_host,
                            "status": "ok",
                            "days_remaining": result.get("days_remaining"),
                        },
                    )

            if dry_run or len(results) < 200:
                results.append(
                    {
                        "host_id": host.id,
                        "ip_address": host.ip_address,
                        "port": int(port.port_number),
                        "sni_host": sni_host,
                        "status": status_value,
                        "days_remaining": result.get("days_remaining"),
                        "not_after": result.get("not_after").isoformat() if isinstance(result.get("not_after"), datetime) else None,
                        "issuer_cn": result.get("issuer_cn"),
                        "is_self_signed": bool(result.get("is_self_signed")),
                        "is_chain_valid": bool(result.get("is_chain_valid")),
                        "is_hostname_match": bool(result.get("is_hostname_match")),
                        "changed": serial_changed,
                        "alert_suppressed": alert_suppressed,
                        "last_error": result.get("last_error"),
                    }
                )

        if not dry_run:
            db.commit()
        batches += 1
        if len(rows) < batch:
            break

    if not dry_run:
        db.commit()
    return {
        "dry_run": bool(dry_run),
        "batches": batches,
        "counts": counts,
        "results": results,
        "warnings": batch_warnings,
        "checked_at": now_utc.astimezone(timezone.utc).isoformat(),
    }
