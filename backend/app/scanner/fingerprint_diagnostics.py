# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Non-blocking diagnostics for suspicious or conflicting service fingerprints
# (e.g. public DNS fingerprints on hosts exposing embedded/OpenWrt services).

from __future__ import annotations

from typing import Any

EXPECTED_PORT_SERVICES: dict[int, set[str]] = {
    21: {"ftp"},
    22: {"ssh"},
    23: {"telnet"},
    25: {"smtp", "mail"},
    53: {"dns", "domain"},
    80: {"http", "www"},
    110: {"pop3"},
    123: {"ntp"},
    143: {"imap"},
    161: {"snmp"},
    443: {"https", "http", "ssl", "tls"},
    445: {"smb", "microsoft-ds"},
    830: {"netconf"},
    3306: {"mysql", "mariadb"},
    3389: {"rdp", "ms-wbt-server"},
    5432: {"postgresql"},
    6379: {"redis"},
}
SERVICE_TOKENS = {
    "http_server": ("nginx", "apache", "uhttpd", "httpd", "lighttpd", "caddy", "iis"),
    "ssh": ("openssh", "dropbear", "sshd"),
    "dns": ("dns", "named", "bind", "dnsmasq", "cloudflare", "unbound"),
}
EMBEDDED_TOKENS = ("openwrt", "uhttpd", "dropbear", "busybox")
PUBLIC_DNS_TOKENS = ("cloudflare", "public dns", "quad9", "8.8.8.8", "1.1.1.1", "google dns")


def _port_value(port: Any, name: str, default: Any = None) -> Any:
    if isinstance(port, dict):
        return port.get(name, default)
    return getattr(port, name, default)


def analyze_host_ports(ports: list[Any]) -> list[dict[str, Any]]:
    """Return one diagnostic dict per port (same order as input)."""
    normalized: list[dict[str, Any]] = []
    for port in ports:
        normalized.append(
            {
                "id": _port_value(port, "id"),
                "port_number": int(_port_value(port, "port_number", 0) or 0),
                "protocol": str(_port_value(port, "protocol", "") or "").lower(),
                "service_name": str(_port_value(port, "service_name", "") or "").strip().lower(),
                "daemon_name": str(_port_value(port, "daemon_name", "") or "").strip().lower(),
                "daemon_version": str(_port_value(port, "daemon_version", "") or "").strip().lower(),
                "banner_raw": str(_port_value(port, "banner_raw", "") or "").strip().lower(),
            }
        )
    host_context = " ".join(
        " ".join(
            [
                item["service_name"],
                item["daemon_name"],
                item["daemon_version"],
                item["banner_raw"],
            ]
        )
        for item in normalized
    )
    host_has_embedded = any(token in host_context for token in EMBEDDED_TOKENS)

    diagnostics: list[dict[str, Any]] = []
    for item in normalized:
        codes: list[str] = []
        port = item["port_number"]
        service = item["service_name"]
        daemon = item["daemon_name"]
        banner = item["banner_raw"]
        combined = " ".join([service, daemon, item["daemon_version"], banner])

        expected = EXPECTED_PORT_SERVICES.get(port)
        if expected:
            if service and not any(token in service for token in expected):
                codes.append("port_service_mismatch")
            if not service or service not in ("http", "https"):
                for token in SERVICE_TOKENS["http_server"]:
                    if token in combined:
                        codes.append("port_service_mismatch")
                        break
            if port not in (22,) and any(token in combined for token in SERVICE_TOKENS["ssh"]):
                codes.append("port_service_mismatch")

        if (
            port == 53
            and item["protocol"] in ("tcp", "udp")
            and any(token in combined for token in PUBLIC_DNS_TOKENS)
            and host_has_embedded
        ):
            codes.append("dns_proxy_possible")
            codes.append("host_fingerprint_conflict")

        if port == 53 and any(token in combined for token in SERVICE_TOKENS["http_server"]):
            if "port_service_mismatch" not in codes:
                codes.append("port_service_mismatch")

        # De-duplicate codes while preserving order
        unique_codes: list[str] = []
        for code in codes:
            if code not in unique_codes:
                unique_codes.append(code)
        diagnostics.append(
            {
                "has_warning": bool(unique_codes),
                "severity": "warning" if unique_codes else None,
                "codes": unique_codes,
            }
        )
    return diagnostics


def diagnostic_for_port(ports: list[Any], port: Any) -> dict[str, Any]:
    diagnostics = analyze_host_ports(ports)
    for index, candidate in enumerate(ports):
        if candidate is port or _port_value(candidate, "id") == _port_value(port, "id"):
            return diagnostics[index]
    return {"has_warning": False, "severity": None, "codes": []}
