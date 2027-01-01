from __future__ import annotations

import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import httpx


def _check_ping(ip_address: str, timeout: float) -> tuple[bool, str]:
    if not ip_address:
        return False, "Indirizzo IP mancante"
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), ip_address],
            capture_output=True,
            text=True,
            timeout=timeout + 2.0,
            check=False,
        )
    except FileNotFoundError:
        return False, "Comando ping non disponibile"
    except subprocess.TimeoutExpired:
        return False, "Timeout ping"
    except OSError as exc:
        return False, f"Errore ping: {exc}"

    if proc.returncode == 0:
        return True, "Risposta ping ricevuta"
    output = (proc.stderr or proc.stdout or "Ping fallito").strip()
    return False, output[:300]


def _check_tcp(ip_address: str, port: int, timeout: float) -> tuple[bool, str]:
    if port is None or port < 1 or port > 65535:
        return False, "Porta TCP non valida"
    try:
        with socket.create_connection((ip_address, port), timeout=timeout):
            return True, f"Connessione TCP {ip_address}:{port} riuscita"
    except OSError as exc:
        return False, f"Connessione TCP fallita: {exc}"


def _check_http(
    ip_address: str,
    port: int | None,
    path: str | None,
    use_tls: bool,
    timeout: float,
) -> tuple[bool, str, int | None]:
    scheme = "https" if use_tls else "http"
    effective_port = port if port else (443 if use_tls else 80)
    clean_path = (path or "/").strip() or "/"
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path
    url = f"{scheme}://{ip_address}:{effective_port}{clean_path}"
    try:
        with httpx.Client(timeout=timeout, verify=False, follow_redirects=True) as client:
            response = client.get(url)
        ok = 200 <= response.status_code < 400
        return ok, f"HTTP {response.status_code} da {url}", response.status_code
    except httpx.HTTPError as exc:
        return False, f"Errore HTTP: {exc}"[:300], None


def run_monitor_check(monitor: dict[str, Any]) -> dict[str, Any]:
    monitor_type = str(monitor.get("monitor_type") or "").lower()
    ip_address = str(monitor.get("ip_address") or "")
    timeout = max(0.5, float(monitor.get("timeout_seconds") or 5.0))

    started = time.monotonic()
    ok = False
    detail = ""
    status_code: int | None = None
    try:
        if monitor_type == "ping":
            ok, detail = _check_ping(ip_address, timeout)
        elif monitor_type == "tcp":
            ok, detail = _check_tcp(ip_address, int(monitor.get("port") or 0), timeout)
        elif monitor_type == "http":
            ok, detail, status_code = _check_http(
                ip_address,
                int(monitor.get("port")) if monitor.get("port") else None,
                str(monitor.get("path") or "/"),
                bool(monitor.get("use_tls")),
                timeout,
            )
        else:
            detail = f"Tipo monitor non supportato: {monitor_type}"
    except Exception as exc:  # pragma: no cover
        ok = False
        detail = str(exc)[:300]

    latency_ms = int((time.monotonic() - started) * 1000)
    return {
        "ok": ok,
        "detail": detail,
        "latency_ms": latency_ms,
        "status_code": status_code,
    }


def run_monitors(monitors: list[dict[str, Any]], max_workers: int = 8) -> list[dict[str, Any]]:
    if not monitors:
        return []
    results: list[dict[str, Any]] = []
    workers = max(1, min(max_workers, len(monitors)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(run_monitor_check, monitor): monitor for monitor in monitors}
        for future in as_completed(future_map):
            monitor = future_map[future]
            monitor_id = int(monitor.get("id") or 0)
            try:
                result = future.result()
            except Exception as exc:
                result = {"ok": False, "detail": str(exc)[:300], "latency_ms": 0}
            results.append(
                {
                    "monitor_id": monitor_id,
                    "ok": bool(result.get("ok")),
                    "detail": result.get("detail"),
                    "latency_ms": result.get("latency_ms"),
                    "lease_token": monitor.get("lease_token"),
                }
            )
    return results
