# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Parses port specifications and resolves default ports and timeouts for scan modes.

def parse_ports_spec(spec: str) -> list[int]:
    """Converte stringhe tipo '22,80,1000-1010,8080' in lista ordinata di porte valide."""
    ports: set[int] = set()
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start_p, end_p = int(start_s.strip()), int(end_s.strip())
            if 1 <= start_p <= end_p <= 65535:
                ports.update(range(start_p, end_p + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def resolve_mode_defaults(scan_mode: str) -> tuple[list[int], list[int], float]:
    """Restituisce (tcp_ports, udp_ports, timeout) per la modalità richiesta."""
    if scan_mode == "quick":
        return [22, 80, 443, 3389, 8080], [53, 123], 0.5
    if scan_mode == "deep":
        return list(range(1, 1025)) + [3306, 5432, 6379, 8080, 8443, 9000], [53, 67, 69, 123, 161, 500, 1900, 5353], 1.2
    if scan_mode == "banner_only":
        return [21, 22, 25, 80, 110, 143, 443, 3306, 5432, 6379, 8080], [], 1.5
    # standard
    return [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443], [53, 123, 161], 0.8
