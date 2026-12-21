from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("nidan.agent.snmp")

_SNMP_GROUPS: list[tuple[str, str, bool]] = [
    ("system", "1.3.6.1.2.1.1", True),
    ("if", "1.3.6.1.2.1.2.2", False),
    ("ifx", "1.3.6.1.2.1.31.1.1", False),
    ("lldp", "1.0.8802.1.1.2.1.4.1.1", False),
    ("cdp", "1.3.6.1.4.1.9.9.23.1.2.1.1", False),
    ("arp", "1.3.6.1.2.1.4.22.1", False),
    ("fdb", "1.3.6.1.2.1.17.4.3.1", False),
]

_SYSTEM_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sys_descr",
    "1.3.6.1.2.1.1.2.0": "sys_object_id",
    "1.3.6.1.2.1.1.5.0": "sys_name",
    "1.3.6.1.2.1.1.6.0": "sys_location",
}
_IDENTITY_FIELDS = ("sys_descr", "sys_object_id", "sys_name", "sys_location")
_AUTH_ERROR_MARKERS = (
    "authentication failure",
    "authorizationerror",
    "unknown community",
    "no access",
    "access denied",
    "incorrect community",
    "authentication failure (incorrect password",
)
_TIMEOUT_MARKERS = ("timeout", "timed out", "no response", "request timed out")
_UNSUPPORTED_MARKERS = ("unknown object identifier", "no such object", "nosuchobject", "nosuchinstance")
_HEX_RE = re.compile(r"[^0-9a-f]")


def _sanitize_error(error: str | None, profile: dict[str, Any]) -> str | None:
    text = str(error or "").strip()
    if not text:
        return None
    for key in ("community", "auth_password", "priv_password"):
        secret = str(profile.get(key) or "")
        if secret:
            text = text.replace(secret, "***")
    return text[:300]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _empty_result(target: str, profile_name: str | None, status: str, error: str | None) -> dict[str, Any]:
    return {
        "status": status,
        "error": error,
        "observed_at": _now_iso(),
        "target": target,
        "profile_name": profile_name,
        "identity": {},
        "interfaces": [],
        "neighbors": [],
        "arp": [],
        "fdb": [],
    }


def _normalize_mac(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    hexchars = _HEX_RE.sub("", text)
    if len(hexchars) != 12:
        return None
    mac = ":".join(hexchars[i : i + 2] for i in range(0, 12, 2))
    if mac in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        return None
    return mac


def _to_int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(str(value).strip().split()[0])
    except (TypeError, ValueError, IndexError):
        return default


def _clean_value(value: str) -> str:
    text = value.strip()
    if text.startswith("="):
        text = text[1:].strip()
    upper = text.upper()
    for prefix in ("STRING:", "INTEGER:", "Gauge32:", "Counter32:", "Counter64:", "Timeticks:", "OID:", "IpAddress:"):
        if upper.startswith(prefix):
            text = text[len(prefix) :].strip()
            break
    if upper.startswith("HEX-STRING:"):
        text = text[len("HEX-STRING:") :].strip()
    return text.strip().strip('"').strip("'").strip()


def _parse_walk(output: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^(\.?[\d.]+)\s+(.*)$", stripped)
        if not match:
            continue
        oid = match.group(1).lstrip(".")
        value = _clean_value(match.group(2))
        values[oid] = value
    return values


def _suffix_parts(oid: str, prefix: str) -> tuple[int, ...] | None:
    clean_oid = oid.lstrip(".")
    clean_prefix = prefix.lstrip(".")
    if not clean_oid.startswith(clean_prefix + "."):
        return None
    tail = clean_oid[len(clean_prefix) + 1 :]
    parts: list[int] = []
    for item in tail.split("."):
        try:
            parts.append(int(item))
        except ValueError:
            return None
    return tuple(parts)


def _parse_interfaces(if_values: dict[str, str], ifx_values: dict[str, str]) -> list[dict[str, Any]]:
    entries: dict[int, dict[str, Any]] = {}
    if_prefix = "1.3.6.1.2.1.2.2.1"
    for oid, value in if_values.items():
        parts = _suffix_parts(oid, if_prefix)
        if not parts or len(parts) < 2:
            continue
        col, index = parts[0], parts[1]
        entry = entries.setdefault(index, {"index": index})
        if col == 2:
            entry["descr"] = value
        elif col == 3:
            entry["type"] = _to_int(value)
        elif col == 5:
            entry["speed"] = _to_int(value)
        elif col == 6:
            entry["phys_address"] = _normalize_mac(value) or value
        elif col == 8:
            entry["oper_status"] = _to_int(value)

    ifx_prefix = "1.3.6.1.2.1.31.1.1.1"
    for oid, value in ifx_values.items():
        parts = _suffix_parts(oid, ifx_prefix)
        if not parts or len(parts) < 2:
            continue
        col, index = parts[0], parts[1]
        entry = entries.setdefault(index, {"index": index})
        if col == 1:
            entry["name"] = value
        elif col == 15:
            entry["high_speed"] = _to_int(value)
    return [entries[key] for key in sorted(entries)]


def _parse_lldp(values: dict[str, str]) -> list[dict[str, Any]]:
    prefix = "1.0.8802.1.1.2.1.4.1.1"
    rows: dict[tuple[int, int], dict[str, Any]] = {}
    for oid, value in values.items():
        parts = _suffix_parts(oid, prefix)
        if not parts or len(parts) < 4:
            continue
        col, _time_mark, local_port, rem_index = parts[0], parts[1], parts[2], parts[3]
        key = (local_port, rem_index)
        row = rows.setdefault(key, {"protocol": "lldp", "local_if": str(local_port)})
        if col == 5:
            row["remote_chassis_id"] = value
        elif col == 7:
            row["remote_port"] = value
        elif col == 8 and "remote_port" not in row:
            row["remote_port"] = value
        elif col == 9:
            row["remote_sys_name"] = value
    return [
        row
        for row in rows.values()
        if row.get("remote_chassis_id") or row.get("remote_sys_name") or row.get("remote_port")
    ]


def _parse_cdp(values: dict[str, str]) -> list[dict[str, Any]]:
    prefix = "1.3.6.1.4.1.9.9.23.1.2.1.1"
    rows: dict[tuple[int, int], dict[str, Any]] = {}
    for oid, value in values.items():
        parts = _suffix_parts(oid, prefix)
        if not parts or len(parts) < 3:
            continue
        col, if_index, device_index = parts[0], parts[1], parts[2]
        key = (if_index, device_index)
        row = rows.setdefault(key, {"protocol": "cdp", "local_if": str(if_index)})
        if col == 6:
            row["remote_sys_name"] = value
        elif col == 7:
            row["remote_port"] = value
        elif col == 4:
            row["remote_chassis_id"] = value
    return [
        row
        for row in rows.values()
        if row.get("remote_chassis_id") or row.get("remote_sys_name") or row.get("remote_port")
    ]


def _parse_arp(values: dict[str, str]) -> list[dict[str, Any]]:
    prefix = "1.3.6.1.2.1.4.22.1"
    rows: dict[tuple[int, str], dict[str, Any]] = {}
    for oid, value in values.items():
        parts = _suffix_parts(oid, prefix)
        if not parts or len(parts) < 6:
            continue
        col = parts[0]
        if_index = parts[1]
        ip = ".".join(str(item) for item in parts[2:6])
        key = (if_index, ip)
        row = rows.setdefault(key, {"ip": ip, "mac": None, "interface": str(if_index)})
        if col == 2:
            row["mac"] = _normalize_mac(value) or value
        elif col == 3:
            # Alcuni agenti riportano l'IP come valore; l'indice resta la fonte primaria.
            if not row.get("ip"):
                row["ip"] = value
    return [row for row in rows.values() if row.get("ip") or row.get("mac")]


def _parse_fdb(values: dict[str, str]) -> list[dict[str, Any]]:
    prefix = "1.3.6.1.2.1.17.4.3.1"
    rows: dict[str, dict[str, Any]] = {}
    for oid, value in values.items():
        parts = _suffix_parts(oid, prefix)
        if not parts or len(parts) < 7:
            continue
        col = parts[0]
        mac_numbers = parts[1:7]
        mac = ":".join(f"{item & 0xff:02x}" for item in mac_numbers)
        row = rows.setdefault(mac, {"mac": mac, "port": None, "status": None})
        if col == 1:
            row["mac"] = _normalize_mac(value) or mac
        elif col == 2:
            row["port"] = str(_to_int(value, None) if _to_int(value, None) is not None else value)
        elif col == 3:
            row["status"] = value
    return [row for row in rows.values() if row.get("mac")]


def _profile_version(profile: dict[str, Any]) -> str:
    raw = str(profile.get("version") or "v2c").strip().lower()
    if raw in ("1", "v1"):
        return "1"
    if raw in ("2", "2c", "v2c"):
        return "2c"
    if raw in ("3", "v3"):
        return "3"
    return "2c"


def _write_snmp_conf(conf_path: Path, profile: dict[str, Any]) -> tuple[bool, str | None]:
    version = _profile_version(profile)
    lines = [f"defVersion {version}"]
    if version in ("1", "2c"):
        community = str(profile.get("community") or "").strip()
        if not community:
            return False, "Credenziali SNMP (community) non configurate"
        lines.append(f"defCommunity {community}")
    else:
        username = str(profile.get("username") or "").strip()
        if not username:
            return False, "Credenziali SNMP v3 (username) non configurate"
        security_level = str(profile.get("security_level") or "").strip() or "noAuthNoPriv"
        if security_level not in ("noAuthNoPriv", "authNoPriv", "authPriv"):
            security_level = "noAuthNoPriv"
        lines.append(f"defSecurityName {username}")
        lines.append(f"defSecurityLevel {security_level}")
        if security_level in ("authNoPriv", "authPriv"):
            auth_password = str(profile.get("auth_password") or "")
            if not auth_password:
                return False, "Credenziali SNMP v3 (auth_password) non configurate"
            auth_protocol = str(profile.get("auth_protocol") or "SHA").strip().upper()
            if auth_protocol not in ("MD5", "SHA", "SHA-1", "SHA1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"):
                auth_protocol = "SHA"
            lines.append(f"defAuthType {auth_protocol}")
            lines.append(f"defAuthPassphrase {auth_password}")
        if security_level == "authPriv":
            priv_password = str(profile.get("priv_password") or "")
            if not priv_password:
                return False, "Credenziali SNMP v3 (priv_password) non configurate"
            priv_protocol = str(profile.get("priv_protocol") or "AES").strip().upper()
            if priv_protocol not in ("DES", "AES", "AES128", "AES192", "AES256"):
                priv_protocol = "AES"
            lines.append(f"defPrivType {priv_protocol}")
            lines.append(f"defPrivPassphrase {priv_password}")
    conf_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(conf_path, 0o600)
    return True, None


def _classify_error(stderr: str, returncode: int) -> str:
    text = (stderr or "").lower()
    if any(marker in text for marker in _AUTH_ERROR_MARKERS):
        return "auth_failed"
    if any(marker in text for marker in _TIMEOUT_MARKERS):
        return "timeout"
    if returncode != 0:
        return "unsupported"
    return "ok"


def collect_snmp(
    target: str,
    profile: dict[str, Any] | None,
    *,
    timeout: float | None = None,
    retries: int | None = None,
) -> dict[str, Any]:
    """Raccoglie un set mirato di rami SNMP via Net-SNMP snmpbulkwalk.

    Restituisce sempre un blocco diagnostico senza credenziali. Status possibili:
    ok, auth_failed, timeout, unsupported.
    """
    profile = dict(profile or {})
    profile_name = str(profile.get("name") or "").strip() or None
    binary = shutil.which("snmpbulkwalk")
    if not binary:
        return _empty_result(target, profile_name, "unsupported", "snmpbulkwalk non disponibile")

    effective_timeout = max(0.2, float(timeout if timeout is not None else project_float(profile.get("timeout_seconds"), 2.0)))
    effective_retries = max(0, int(retries if retries is not None else project_int(profile.get("retries"), 1)))
    port = project_int(profile.get("port"), 161) or 161
    target_arg = f"{target}:{port}" if port != 161 else target

    temp_dir = Path(tempfile.mkdtemp(prefix="nidan-snmp-"))
    os.chmod(temp_dir, 0o700)
    try:
        conf_ok, conf_error = _write_snmp_conf(temp_dir / "snmp.conf", profile)
        if not conf_ok:
            return _empty_result(target, profile_name, "auth_failed", conf_error)

        env = dict(os.environ)
        env["SNMPCONFPATH"] = str(temp_dir)
        env["MIBS"] = ""
        env["MIBDIRS"] = ""
        env["LC_ALL"] = "C"

        walked: dict[str, dict[str, str]] = {}
        last_error: str | None = None
        last_status = "ok"
        for group_name, base_oid, required in _SNMP_GROUPS:
            cmd = [
                binary,
                "-On",
                "-Oqv",
                "-Ln",
                "-t",
                str(effective_timeout),
                "-r",
                str(effective_retries),
                target_arg,
                base_oid,
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(1.0, effective_timeout * (effective_retries + 1) + 1.5),
                    env=env,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                status = "timeout"
                error = "Timeout SNMP"
            except OSError as exc:
                return _empty_result(target, profile_name, "unsupported", _sanitize_error(str(exc), profile))
            else:
                stderr = (proc.stderr or "").strip()
                stdout = proc.stdout or ""
                status = _classify_error(stderr, proc.returncode)
                error = stderr or None
                if status == "ok" or (proc.returncode == 0 and stdout.strip()):
                    walked[group_name] = _parse_walk(stdout)
                    last_status = "ok"
                    continue
                if any(marker in (stderr or "").lower() for marker in _UNSUPPORTED_MARKERS):
                    walked[group_name] = {}
                    continue
                if proc.returncode == 0:
                    walked[group_name] = _parse_walk(stdout)
                    last_status = "ok"
                    continue
            last_status = status
            last_error = error
            if required or group_name == "system":
                return _empty_result(
                    target,
                    profile_name,
                    status,
                    _sanitize_error(error or status, profile),
                )

        system_values = walked.get("system", {})
        identity: dict[str, Any] = {}
        for oid, field_name in _SYSTEM_OIDS.items():
            if oid in system_values and system_values[oid] != "":
                identity[field_name] = system_values[oid]
        interfaces = _parse_interfaces(walked.get("if", {}), walked.get("ifx", {}))
        neighbors = _parse_lldp(walked.get("lldp", {})) + _parse_cdp(walked.get("cdp", {}))
        arp = _parse_arp(walked.get("arp", {}))
        fdb = _parse_fdb(walked.get("fdb", {}))
        if last_status != "ok" and not identity and not interfaces and not neighbors and not arp and not fdb:
            return _empty_result(
                target,
                profile_name,
                last_status,
                _sanitize_error(last_error or last_status, profile),
            )
        return {
            "status": "ok",
            "error": None,
            "observed_at": _now_iso(),
            "target": target,
            "profile_name": profile_name,
            "identity": identity,
            "interfaces": interfaces[:512],
            "neighbors": neighbors[:256],
            "arp": arp[:512],
            "fdb": fdb[:512],
        }
    finally:
        try:
            shutil.rmtree(temp_dir, ignore_errors=True)
        except Exception:
            pass


def project_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def project_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _merge_profile(meta: dict[str, Any], local_profiles: dict[str, dict[str, Any]]) -> dict[str, Any]:
    merged = dict(meta)
    name = str(meta.get("name") or "")
    local = local_profiles.get(name, {}) if isinstance(local_profiles, dict) else {}
    if isinstance(local, dict):
        for key in (
            "version",
            "security_level",
            "username",
            "auth_protocol",
            "priv_protocol",
            "community",
            "auth_password",
            "priv_password",
            "port",
            "timeout_seconds",
            "retries",
        ):
            if key in local and local.get(key) not in (None, ""):
                merged[key] = local[key]
    return merged


def enrich_hosts_with_snmp(
    hosts_data: list[dict[str, Any]],
    *,
    job: dict[str, Any],
    local_profiles: dict[str, dict[str, Any]] | None = None,
    budget_seconds: int = 30,
    max_workers: int = 4,
    max_targets: int = 256,
    rate_limit_seconds: float = 0.2,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    """Fase SNMP selettiva e disaccoppiata dalla finestra nmap."""
    profile_metas = job.get("snmp_profiles") if isinstance(job.get("snmp_profiles"), list) else []
    profiles = [
        _merge_profile(profile, local_profiles or {})
        for profile in profile_metas
        if isinstance(profile, dict) and profile.get("name")
    ]
    if not profiles or not hosts_data:
        return hosts_data

    host_map: dict[str, dict[str, Any]] = {}
    for item in hosts_data:
        ip = str(item.get("ip_address") or "").strip()
        if ip:
            host_map[ip] = item

    candidates: list[str] = []
    for raw_seed in job.get("snmp_seed_ips") or []:
        seed = str(raw_seed or "").strip()
        if not seed:
            continue
        if "/" in seed:
            try:
                network = ipaddress.ip_network(seed, strict=False)
            except ValueError:
                continue
            for ip in host_map:
                if ip in candidates:
                    continue
                try:
                    if ipaddress.ip_address(ip) in network:
                        candidates.append(ip)
                except ValueError:
                    continue
            continue
        if seed in host_map and seed not in candidates:
            candidates.append(seed)
    for item in hosts_data:
        ip = str(item.get("ip_address") or "").strip()
        if not ip or ip in candidates:
            continue
        for port in item.get("open_ports") or []:
            if not isinstance(port, dict):
                continue
            try:
                port_number = int(port.get("port_number") or 0)
            except (TypeError, ValueError):
                continue
            if str(port.get("protocol") or "").lower() == "udp" and port_number == 161:
                candidates.append(ip)
                break

    selected = candidates[: max(1, int(max_targets))]
    if not selected:
        return hosts_data

    deadline = time.monotonic() + max(2.0, float(budget_seconds))
    worker_count = max(1, min(int(max_workers), len(selected)))
    semaphore = threading.Semaphore(worker_count)
    rate_lock = threading.Lock()
    last_request_by_target: dict[str, float] = {}
    scan_id = job.get("id")

    def _wait_rate_limit(target: str) -> None:
        if rate_limit_seconds <= 0:
            return
        with rate_lock:
            last_at = last_request_by_target.get(target, 0.0)
            now = time.monotonic()
            wait = max(0.0, rate_limit_seconds - (now - last_at))
            last_request_by_target[target] = now + wait
        if wait > 0:
            time.sleep(min(wait, max(0.0, deadline - time.monotonic())))

    def _collect_target(target: str) -> dict[str, Any] | None:
        if stop_event is not None and stop_event.is_set():
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "status": "timeout",
                "error": "SNMP time budget exhausted",
                "observed_at": _now_iso(),
                "target": target,
                "profile_name": None,
                "identity": {},
                "interfaces": [],
                "neighbors": [],
                "arp": [],
                "fdb": [],
            }
        last_result: dict[str, Any] | None = None
        with semaphore:
            _wait_rate_limit(target)
            for profile in profiles:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or (stop_event is not None and stop_event.is_set()):
                    break
                timeout = min(
                    project_float(profile.get("timeout_seconds"), 2.0),
                    max(0.5, remaining),
                )
                result = collect_snmp(
                    target,
                    profile,
                    timeout=timeout,
                    retries=project_int(profile.get("retries"), 1),
                )
                last_result = result
                if result.get("status") == "ok":
                    break
        if last_result is not None:
            last_result["scan_id"] = scan_id
        return last_result

    try:
        target_iter = iter(selected)
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            pending: dict[Any, str] = {}

            def _submit_next() -> bool:
                try:
                    target = next(target_iter)
                except StopIteration:
                    return False
                pending[pool.submit(_collect_target, target)] = target
                return True

            for _ in range(worker_count):
                if not _submit_next():
                    break

            while pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                done, _ = wait(pending.keys(), timeout=remaining, return_when=FIRST_COMPLETED)
                if not done:
                    break
                for future in done:
                    target = pending.pop(future)
                    try:
                        result = future.result()
                    except Exception as exc:
                        logger.debug("SNMP errore su %s: %s", target, str(exc)[:200])
                        result = None
                    if result:
                        host_map[target]["snmp"] = result
                    if time.monotonic() < deadline:
                        _submit_next()
            for future in pending:
                future.cancel()
    except Exception as exc:
        logger.debug("Fase SNMP interrotta: %s", str(exc)[:200])
    return hosts_data
