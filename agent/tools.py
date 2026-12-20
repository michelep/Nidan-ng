from __future__ import annotations

import json
import logging
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("nidan.agent.tools")

_WHATWEB_SKIP_PLUGINS = {
    "country",
    "ip",
    "email",
    "title",
    "uncommonheaders",
    "redirectlocation",
    "meta-refresh-redirect",
    "cookies",
    "httpserver",
}


def _tool_version(command: list[str]) -> str | None:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
        lines = (proc.stdout or proc.stderr or "").strip().splitlines()
        if lines:
            return lines[0].strip()[:120]
    except Exception:
        pass
    return None


def detect_tools() -> dict[str, Any]:
    """Rileva la disponibilità di nmap, whatweb, nuclei e SNMP (snmpbulkwalk)."""
    result: dict[str, Any] = {"checked_at": datetime.now(timezone.utc).isoformat()}
    specs = {
        "nmap": ("nmap", ["--version"]),
        "whatweb": ("whatweb", ["--version"]),
        "nuclei": ("nuclei", ["-version"]),
        "snmp": ("snmpbulkwalk", ["-V"]),
    }
    for name, (binary, args) in specs.items():
        path = shutil.which(binary)
        available = bool(path)
        entry: dict[str, Any] = {
            "available": available,
            "path": path,
            "version": _tool_version([path, *args]) if path else None,
        }
        if name == "snmp":
            entry["binary"] = binary
        result[name] = entry
    return result


def tool_available(tools: dict[str, Any] | None, name: str) -> bool:
    if not isinstance(tools, dict):
        return False
    info = tools.get(name)
    if isinstance(info, dict):
        return bool(info.get("available"))
    return bool(info)


def extract_web_urls(ip_address: str, open_ports: list[dict[str, Any]]) -> list[str]:
    urls: set[str] = set()
    for obs in open_ports or []:
        try:
            port = int(obs.get("port_number") or 0)
        except (TypeError, ValueError):
            continue
        proto = str(obs.get("protocol") or "tcp").lower()
        if proto != "tcp" or port <= 0:
            continue
        service_name = str(obs.get("service_name") or "").lower()
        banner = str(obs.get("banner") or "").lower()
        is_web = (
            port in (80, 443, 8000, 8008, 8080, 8081, 8443, 8888)
            or "http" in service_name
            or "www" in service_name
            or "http" in banner
        )
        if not is_web:
            continue
        use_tls = (
            port in (443, 8443)
            or "https" in service_name
            or "ssl" in service_name
            or "tls" in service_name
        )
        scheme = "https" if use_tls else "http"
        urls.add(f"{scheme}://{ip_address}:{port}")
    return sorted(urls)


def nmap_scan_host(
    ip_address: str,
    tcp_ports: list[int],
    timeout: float = 2.0,
) -> list[dict[str, Any]] | None:
    """Esegue nmap -sV sulle porte TCP indicate. Ritorna None in caso di errore."""
    if not tcp_ports:
        return []
    valid_ports = sorted({int(p) for p in tcp_ports if 1 <= int(p) <= 65535})
    if not valid_ports:
        return []
    port_spec = ",".join(str(p) for p in valid_ports)
    cmd = [
        "nmap",
        "-oX",
        "-",
        "-Pn",
        "-sT",
        "-sV",
        "--version-light",
        "-T4",
        "--max-retries",
        "1",
        "-p",
        port_spec,
        ip_address,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(60.0, 20.0 + len(valid_ports) * 0.5),
            check=False,
        )
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        logger.warning("nmap timeout su %s", ip_address)
        return None
    except OSError as exc:
        logger.warning("nmap errore su %s: %s", ip_address, exc)
        return None

    if proc.returncode != 0 and not (proc.stdout or "").strip():
        logger.warning(
            "nmap fallito su %s (rc=%s): %s",
            ip_address,
            proc.returncode,
            (proc.stderr or "").strip()[:200],
        )
        return None

    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError as exc:
        logger.warning("nmap XML non valido per %s: %s", ip_address, exc)
        return None

    open_ports: list[dict[str, Any]] = []
    for port_el in root.findall(".//host/ports/port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue
        try:
            port_number = int(port_el.get("portid") or 0)
        except ValueError:
            continue
        protocol = (port_el.get("protocol") or "tcp").lower()
        service_el = port_el.find("service")
        service_name = None
        daemon_name = None
        daemon_version = None
        banner_parts: list[str] = []
        if service_el is not None:
            service_name = (service_el.get("name") or "").strip().lower() or None
            product = (service_el.get("product") or "").strip()
            version = (service_el.get("version") or "").strip()
            extrainfo = (service_el.get("extrainfo") or "").strip()
            tunnel = (service_el.get("tunnel") or "").strip().lower()
            if tunnel == "ssl" and service_name == "http":
                service_name = "https"
            daemon_name = product.lower() or None
            daemon_version = version or None
            if product:
                banner_parts.append(product)
            if version:
                banner_parts.append(version)
            if extrainfo:
                banner_parts.append(f"({extrainfo})")
        banner = " ".join(banner_parts).strip() or service_name
        open_ports.append(
            {
                "port_number": port_number,
                "protocol": protocol,
                "banner": banner,
                "service_name": service_name,
                "daemon_name": daemon_name,
                "daemon_version": daemon_version,
            }
        )
    open_ports.sort(key=lambda item: (item["protocol"], item["port_number"]))
    return open_ports


def _extract_versions(obj: Any) -> set[str]:
    versions: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if "version" in str(key).lower():
                if isinstance(value, list):
                    versions.update(str(item) for item in value if item is not None)
                elif value is not None:
                    versions.add(str(value))
            else:
                versions.update(_extract_versions(value))
    elif isinstance(obj, list):
        for item in obj:
            versions.update(_extract_versions(item))
    return versions


def _parse_whatweb_json(raw: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    raw = (raw or "").strip()
    if not raw:
        return entries
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            entries.extend(item for item in parsed if isinstance(item, dict))
        elif isinstance(parsed, dict):
            entries.append(parsed)
        return entries
    except json.JSONDecodeError:
        pass
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, list):
            entries.extend(item for item in obj if isinstance(item, dict))
        elif isinstance(obj, dict):
            entries.append(obj)
    return entries


def whatweb_scan_url(url: str) -> set[str]:
    tags: set[str] = set()
    cmd = ["whatweb", "--log-json=-", "--no-errors", "-q", url]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except FileNotFoundError:
        return tags
    except subprocess.TimeoutExpired:
        logger.debug("whatweb timeout su %s", url)
        return tags
    except OSError as exc:
        logger.debug("whatweb errore su %s: %s", url, exc)
        return tags

    for entry in _parse_whatweb_json(proc.stdout or ""):
        plugins = entry.get("plugins") or {}
        if not isinstance(plugins, dict):
            continue
        for plugin, data in plugins.items():
            name = str(plugin or "").strip().lower().replace(" ", "-")
            if not name or name in _WHATWEB_SKIP_PLUGINS:
                continue
            tags.add(f"tech:{name}")
            for version in sorted(_extract_versions(data)):
                clean = str(version).strip()
                if clean and len(clean) <= 40:
                    tags.add(f"tech:{name}:{clean}")
    return tags


def nuclei_scan_url(url: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    cmd = [
        "nuclei",
        "-jsonl",
        "-silent",
        "-no-color",
        "-timeout",
        "5",
        "-retries",
        "1",
        "-u",
        url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
    except FileNotFoundError:
        return findings
    except subprocess.TimeoutExpired:
        logger.warning("nuclei timeout su %s", url)
        return findings
    except OSError as exc:
        logger.debug("nuclei errore su %s: %s", url, exc)
        return findings

    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        template_id = str(obj.get("template-id") or obj.get("templateID") or "").strip()
        info = obj.get("info") or {}
        name = str(info.get("name") or template_id or "").strip()
        severity = str(info.get("severity") or "info").strip().lower()
        matched_at = str(
            obj.get("matched-at") or obj.get("matched_at") or obj.get("host") or ""
        ).strip()[:500]
        description = str(info.get("description") or "").strip()[:2000]
        findings.append(
            {
                "template_id": template_id,
                "name": name,
                "severity": severity,
                "matched_at": matched_at,
                "description": description,
            }
        )
    return findings
