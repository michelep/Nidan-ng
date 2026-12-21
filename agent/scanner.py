from __future__ import annotations

import ipaddress
import logging
import re
import socket
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from agent.tools import (
    extract_web_urls,
    nmap_scan_host,
    nuclei_scan_url,
    tool_available,
    whatweb_scan_url,
)

logger = logging.getLogger("nidan.agent.scanner")

DEFAULT_MAX_TARGETS = 4096
MAX_PORT_WORKERS = 64

HTTP_PORTS = frozenset({80, 591, 8000, 8008, 8080, 8081, 8888})

# DNS query per "." NS (root): ID, flags RD, 1 domanda, QNAME root, QTYPE NS, QCLASS IN
_DNS_PROBE = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"
# NTP v3 client request (mode 3)
_NTP_PROBE = b"\x1b" + b"\x00" * 47

_INVALID_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "fe:ff:ff:ff:ff:ff"})
_HEX_RE = re.compile(r"[^0-9a-f]")


def normalize_mac(value: str | None) -> str | None:
    """Normalizza i formati MAC più comuni in ``aa:bb:cc:dd:ee:ff`` (lowercase)."""
    if not value:
        return None
    hexchars = _HEX_RE.sub("", str(value).strip().lower())
    if len(hexchars) != 12:
        return None
    mac = ":".join(hexchars[i : i + 2] for i in range(0, 12, 2))
    if mac in _INVALID_MACS:
        return None
    return mac


def read_arp_table() -> dict[str, str]:
    """Legge la cache ARP/neighbor locale e restituisce {ip: mac} (best-effort).

    Il MAC è visibile solo per host sullo stesso segmento L2 dell'agente; per host
    instradati su altre subnet la tabella non conterrà la voce.
    """
    table: dict[str, str] = {}

    try:
        with open("/proc/net/arp", encoding="utf-8") as handle:
            lines = handle.readlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 4:
                mac = normalize_mac(parts[3])
                if mac:
                    table[parts[0]] = mac
    except OSError:
        pass
    if table:
        return table

    try:
        proc = subprocess.run(
            ["arp", "-an"], capture_output=True, text=True, timeout=5, check=False
        )
        for match in re.finditer(r"\(([^)]+)\)\s+at\s+([0-9a-fA-F:.-]{11,17})", proc.stdout):
            mac = normalize_mac(match.group(2))
            if mac:
                table[match.group(1)] = mac
    except (OSError, subprocess.SubprocessError):
        pass
    return table


class TargetError(ValueError):
    """Target non valido o espansione oltre il limite consentito."""


def _add_target(expanded: list[str], seen: set[str], value: str, max_targets: int) -> None:
    if value in seen:
        return
    if len(expanded) >= max_targets:
        raise TargetError(
            f"Limite massimo di {max_targets} target superato: restringere il CIDR o i range."
        )
    seen.add(value)
    expanded.append(value)


def _resolve_name(name: str) -> str | None:
    """Risolve un hostname nel primo indirizzo IP disponibile."""
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    for family, _, _, _, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            return str(sockaddr[0])
    return None


def expand_targets(
    raw_targets: str,
    max_targets: int = DEFAULT_MAX_TARGETS,
    resolve_names: bool = True,
) -> list[str]:
    """Espande CIDR, range/singoli IP o hostname separati da virgola o spazio.

    Supporta:
    - CIDR IPv4/IPv6 (con controllo del numero di host per evitare espansioni enormi);
    - range IPv4 nel formato ``10.0.0.1-10.0.0.20``;
    - singoli IP e hostname (risolti in IP se ``resolve_names`` è attivo).
    """
    expanded: list[str] = []
    seen: set[str] = set()

    tokens = [
        tok.strip()
        for tok in raw_targets.replace("\n", ",").replace(" ", ",").split(",")
        if tok.strip()
    ]

    for tok in tokens:
        try:
            if "/" in tok:
                net = ipaddress.ip_network(tok, strict=False)
                if net.num_addresses > max_targets + 2:
                    raise TargetError(
                        f"Il CIDR '{tok}' contiene {net.num_addresses} indirizzi, "
                        f"oltre il limite di {max_targets}."
                    )
                candidates = net.hosts() if net.num_addresses > 2 else [net.network_address]
                for host in candidates:
                    _add_target(expanded, seen, str(host), max_targets)
                continue

            # Riconosce un range IPv4 solo se ENTRAMBI gli estremi sono indirizzi IP validi,
            # così un hostname con trattino (es. "web-01") non viene interpretato come range.
            ip_range: tuple[ipaddress.IPv4Address, ipaddress.IPv4Address] | None = None
            if "-" in tok and tok.count(":") <= 1:
                start_s, end_s = tok.split("-", 1)
                try:
                    start_ip = ipaddress.ip_address(start_s.strip())
                    end_ip = ipaddress.ip_address(end_s.strip())
                    if isinstance(start_ip, ipaddress.IPv4Address) and isinstance(
                        end_ip, ipaddress.IPv4Address
                    ):
                        ip_range = (start_ip, end_ip)
                except ValueError:
                    ip_range = None

            if ip_range is not None:
                start_ip, end_ip = ip_range
                if int(start_ip) > int(end_ip):
                    raise TargetError(f"Range IP non valido: '{tok}'")
                span = int(end_ip) - int(start_ip) + 1
                if span > max_targets:
                    raise TargetError(
                        f"Il range '{tok}' contiene {span} indirizzi, oltre il limite di {max_targets}."
                    )
                for value in range(int(start_ip), int(end_ip) + 1):
                    _add_target(
                        expanded,
                        seen,
                        str(ipaddress.ip_address(value)),
                        max_targets,
                    )
                continue

            try:
                ip = ipaddress.ip_address(tok)
                _add_target(expanded, seen, str(ip), max_targets)
            except ValueError:
                resolved = _resolve_name(tok) if resolve_names else None
                if resolved is None:
                    raise TargetError(f"Target non valido o non risolvibile: '{tok}'")
                _add_target(expanded, seen, resolved, max_targets)
        except TargetError:
            raise
        except ValueError as exc:
            raise TargetError(f"Target non valido '{tok}': {exc}") from exc

    return expanded


def _resolve_hostname(ip: str) -> str | None:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except OSError:
        return None


_BINARY_BANNER_PREFIX = "[binary payload]"
_BINARY_HEX_BYTES = 64
_MAX_BANNER_CHARS = 500


def _looks_binary_bytes(raw: bytes) -> bool:
    if not raw:
        return False
    if b"\x00" in raw:
        return True
    try:
        text_value = raw.decode("utf-8")
    except UnicodeDecodeError:
        return True
    if "\ufffd" in text_value:
        return True
    for char in text_value:
        code = ord(char)
        if (code < 32 and char not in "\t\r\n") or code == 127:
            return True
    printable = sum(1 for char in text_value if char.isprintable() or char in "\t\r\n")
    return (printable / max(1, len(text_value))) < 0.85


def _clean_banner(raw: bytes) -> str | None:
    if not raw:
        return None
    if _looks_binary_bytes(raw):
        hex_part = " ".join(f"{byte:02x}" for byte in raw[:_BINARY_HEX_BYTES])
        suffix = " ..." if len(raw) > _BINARY_HEX_BYTES else ""
        return f"{_BINARY_BANNER_PREFIX} size={len(raw)} hex={hex_part}{suffix}".strip()
    try:
        text_value = raw.decode("utf-8")
    except UnicodeDecodeError:
        hex_part = " ".join(f"{byte:02x}" for byte in raw[:_BINARY_HEX_BYTES])
        suffix = " ..." if len(raw) > _BINARY_HEX_BYTES else ""
        return f"{_BINARY_BANNER_PREFIX} size={len(raw)} hex={hex_part}{suffix}".strip()
    cleaned = []
    for char in text_value.replace("\r", " ").replace("\n", " ").replace("\t", " "):
        if ord(char) < 32 or ord(char) == 127 or char == "\ufffd":
            continue
        if not char.isprintable() and char != " ":
            continue
        cleaned.append(char)
    text_value = " ".join("".join(cleaned).split()).strip()
    if not text_value:
        return None
    return text_value[:_MAX_BANNER_CHARS]


def scan_tcp_port(
    ip: str,
    port: int,
    timeout: float,
    host_header: str | None = None,
) -> tuple[bool, str | None]:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner: str | None = None
            try:
                if port in HTTP_PORTS:
                    host = host_header or ip
                    sock.sendall(
                        f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                    )
                data = sock.recv(1024)
                banner = _clean_banner(data)
            except OSError:
                banner = None
            return True, banner
    except OSError:
        return False, None


def _udp_probe(port: int) -> bytes:
    if port == 53:
        return _DNS_PROBE
    if port == 123:
        return _NTP_PROBE
    return b"\x00"


def scan_udp_port(ip: str, port: int, timeout: float) -> tuple[str, str | None]:
    try:
        version = ipaddress.ip_address(ip).version
    except ValueError:
        version = 4
    family = socket.AF_INET6 if version == 6 else socket.AF_INET

    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(_udp_probe(port), (ip, port))
            try:
                data, _ = sock.recvfrom(1024)
                return "open", _clean_banner(data)
            except socket.timeout:
                return "open_filtered", None
            except ConnectionRefusedError:
                return "closed", None
            except OSError:
                return "closed", None
    except OSError:
        return "closed", None


def _socket_scan(
    ip: str,
    tasks: list[tuple[str, int]],
    timeout: float,
    port_workers: int,
    host_header: str | None,
    stop_event: threading.Event | None,
) -> list[dict[str, Any]]:
    open_ports: list[dict[str, Any]] = []
    if not tasks:
        return open_ports
    with ThreadPoolExecutor(max_workers=max(1, min(port_workers, len(tasks)))) as pool:
        future_map: dict[Any, tuple[str, int]] = {}
        for proto, port in tasks:
            if proto == "tcp":
                fut = pool.submit(scan_tcp_port, ip, port, timeout, host_header)
            else:
                fut = pool.submit(scan_udp_port, ip, port, timeout)
            future_map[fut] = (proto, port)

        for fut in as_completed(future_map):
            if stop_event is not None and stop_event.is_set():
                for pending in future_map:
                    pending.cancel()
                break
            proto, port = future_map[fut]
            try:
                result = fut.result()
            except Exception as exc:  # pragma: no cover - difesa da errori imprevisti
                logger.debug("Porta %s/%s su %s: errore %s", proto, port, ip, exc)
                continue
            if proto == "tcp":
                is_open, banner = result
                if is_open:
                    open_ports.append(
                        {"port_number": port, "protocol": proto, "state": "open", "banner": banner}
                    )
            else:
                state, banner = result
                if state in ("open", "open_filtered"):
                    open_ports.append(
                        {"port_number": port, "protocol": proto, "state": state, "banner": banner}
                    )
    return open_ports


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for finding in findings:
        key = (
            str(finding.get("template_id") or ""),
            str(finding.get("matched_at") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def _scan_single_host(
    ip: str,
    tcp_ports: list[int],
    udp_ports: list[int],
    timeout: float,
    port_workers: int = 16,
    host_header: str | None = None,
    stop_event: threading.Event | None = None,
    use_nmap: bool = False,
    use_whatweb: bool = False,
    run_nuclei: bool = False,
) -> dict[str, Any]:
    hostname = _resolve_hostname(ip)
    open_ports: list[dict[str, Any]] = []

    nmap_done = False
    if use_nmap and tcp_ports:
        nmap_ports = nmap_scan_host(ip, tcp_ports, timeout=timeout)
        if nmap_ports is not None:
            open_ports.extend(nmap_ports)
            nmap_done = True
            logger.debug("nmap: %s porte su %s", len(nmap_ports), ip)
        else:
            logger.debug("nmap non utilizzabile su %s: fallback socket", ip)

    if not nmap_done and tcp_ports:
        open_ports.extend(
            _socket_scan(
                ip,
                [("tcp", p) for p in tcp_ports],
                timeout,
                port_workers,
                host_header,
                stop_event,
            )
        )
    if udp_ports:
        open_ports.extend(
            _socket_scan(
                ip,
                [("udp", p) for p in udp_ports],
                timeout,
                port_workers,
                host_header,
                stop_event,
            )
        )

    if not any(p.get("state", "open") == "open" for p in open_ports):
        open_ports = [p for p in open_ports if p.get("state") != "open_filtered"]
    open_ports.sort(key=lambda x: (x["protocol"], x["port_number"]))

    tags: list[str] = []
    web_urls = extract_web_urls(ip, open_ports)

    if use_whatweb and web_urls:
        for url in web_urls:
            try:
                tags.extend(whatweb_scan_url(url))
            except Exception as exc:
                logger.debug("whatweb errore su %s: %s", url, exc)

    result: dict[str, Any] = {
        "ip_address": ip,
        "hostname": hostname,
        "open_ports": open_ports,
        "tags": sorted(set(tags)),
        "nuclei_scanned": False,
        "nuclei_findings": [],
    }

    if run_nuclei:
        nuclei_urls = web_urls or [f"http://{ip}", f"https://{ip}"]
        findings: list[dict[str, Any]] = []
        for url in nuclei_urls:
            try:
                findings.extend(nuclei_scan_url(url))
            except Exception as exc:
                logger.debug("nuclei errore su %s: %s", url, exc)
        result["nuclei_scanned"] = True
        result["nuclei_findings"] = _dedupe_findings(findings)

    return result


def _normalize_ports(values: Any) -> list[int]:
    ports: list[int] = []
    for raw in values or []:
        try:
            port = int(raw)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports


def _ip_sort_key(value: str) -> tuple[int, int, str]:
    try:
        ip = ipaddress.ip_address(value)
        return (ip.version, int(ip), "")
    except ValueError:
        return (99, 0, value)


def run_scan_job(
    job: dict[str, Any],
    max_workers: int = 32,
    max_targets: int = DEFAULT_MAX_TARGETS,
    stop_event: threading.Event | None = None,
    tools: dict[str, Any] | None = None,
    vuln_targets: list[str] | None = None,
) -> list[dict[str, Any]]:
    raw_targets = str(job.get("targets") or "")
    targets = expand_targets(raw_targets, max_targets=max_targets)
    tcp_ports = _normalize_ports(job.get("tcp_ports"))
    udp_ports = _normalize_ports(job.get("udp_ports"))
    timeout = max(0.1, float(job.get("timeout") or 1.0))

    if not targets:
        logger.warning("Job senza target validi: nessuna scansione eseguita.")
        return []

    job_vuln_targets = job.get("vuln_targets") if vuln_targets is None else vuln_targets
    vuln_set = {str(ip).strip() for ip in (job_vuln_targets or []) if str(ip).strip()}
    use_nmap = tool_available(tools, "nmap")
    use_whatweb = tool_available(tools, "whatweb")
    use_nuclei = tool_available(tools, "nuclei")

    logger.info(
        "Scansione di %s target (tcp=%s porte, udp=%s porte, timeout=%.2fs, "
        "nmap=%s whatweb=%s nuclei=%s vuln_targets=%s)",
        len(targets),
        len(tcp_ports),
        len(udp_ports),
        timeout,
        use_nmap,
        use_whatweb,
        use_nuclei,
        len(vuln_set),
    )

    results: list[dict[str, Any]] = []
    host_workers = max(1, min(max_workers, len(targets)))
    port_workers = max(
        1, min(MAX_PORT_WORKERS, max_workers // host_workers if host_workers > 1 else max_workers)
    )

    def _run_host(ip: str) -> dict[str, Any]:
        return _scan_single_host(
            ip,
            tcp_ports,
            udp_ports,
            timeout,
            port_workers,
            None,
            stop_event,
            use_nmap=use_nmap,
            use_whatweb=use_whatweb,
            run_nuclei=use_nuclei and ip in vuln_set,
        )

    with ThreadPoolExecutor(max_workers=host_workers) as pool:
        futures = {pool.submit(_run_host, ip): ip for ip in targets}
        for fut in as_completed(futures):
            ip = futures[fut]
            if stop_event is not None and stop_event.is_set():
                for pending in futures:
                    pending.cancel()
                break
            try:
                results.append(fut.result())
            except Exception as exc:  # pragma: no cover - isolamento errori per host
                logger.warning("Scansione host %s fallita: %s", ip, exc)

    arp_table = read_arp_table()
    if arp_table:
        for item in results:
            item["mac_address"] = arp_table.get(str(item.get("ip_address")))
    else:
        for item in results:
            item.setdefault("mac_address", None)

    results.sort(key=lambda item: _ip_sort_key(str(item.get("ip_address", ""))))
    logger.info("Scansione completata: %s host con risultato.", len(results))
    return results
