# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Fingerprints banners and daemon versions into service and technology names using regex rules.

import re
from dataclasses import dataclass

from app.scanner.banner_sanitizer import BINARY_PREFIX, sanitize_banner


@dataclass
class FingerprintResult:
    service_name: str | None
    daemon_name: str | None
    daemon_version: str | None
    technology_name: str | None


FINGERPRINT_RULES: list[tuple[re.Pattern[str], str, str, str | None, str | None]] = [
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-](\S+)", re.I), "ssh", "openssh", None, "openssh"),
    (re.compile(r"Server:\s*nginx/?([\d.]+)?", re.I), "http", "nginx", None, "nginx"),
    (re.compile(r"Server:\s*Apache/?([\d.]+)?", re.I), "http", "apache_httpd", None, "apache_httpd"),
    (re.compile(r"220[- ].*Postfix", re.I), "smtp", "postfix", None, "postfix"),
    (re.compile(r"220[- ].*vsftpd\s+([\d.]+)", re.I), "ftp", "vsftpd", None, "vsftpd"),
    (re.compile(r"(\d+\.\d+\.\d+)-MariaDB", re.I), "mysql", "mariadb", None, "mariadb"),
    (re.compile(r"PostgreSQL", re.I), "postgresql", "postgresql", None, "postgresql"),
    (re.compile(r"redis_version:([\d.]+)", re.I), "redis", "redis", None, "redis"),
]


def fingerprint_banner(banner: str | None, port: int, protocol: str) -> FingerprintResult:
    default_service = {
        (22, "tcp"): "ssh",
        (53, "udp"): "dns",
        (53, "tcp"): "dns",
        (80, "tcp"): "http",
        (123, "udp"): "ntp",
        (161, "udp"): "snmp",
        (443, "tcp"): "https",
        (3306, "tcp"): "mysql",
        (5432, "tcp"): "postgresql",
        (6379, "tcp"): "redis",
    }.get((port, protocol))

    safe_banner = sanitize_banner(banner)
    if not safe_banner or safe_banner.startswith(BINARY_PREFIX):
        return FingerprintResult(default_service, None, None, None)

    for pattern, svc, daemon, fixed_ver, tech in FINGERPRINT_RULES:
        match = pattern.search(safe_banner)
        if match:
            version = fixed_ver
            if version is None and match.groups():
                version = match.group(1)
            return FingerprintResult(svc, daemon, version, tech)

    return FingerprintResult(default_service, None, None, None)
