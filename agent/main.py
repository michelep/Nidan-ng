from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
import time
from typing import Any

from agent.client import MasterApiClient
from agent.config import AgentConfig
from agent.monitor import run_monitors
from agent.scanner import run_scan_job
from agent.snmp import enrich_hosts_with_snmp
from agent.tools import detect_tools, tool_available

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("nidan.agent")

_STOP = False
_STOP_EVENT = threading.Event()


def _handle_signal(signum: int, _frame: Any) -> None:
    global _STOP
    logger.info("Ricevuto segnale %s: arresto dell'agente in corso...", signum)
    _STOP = True
    _STOP_EVENT.set()


def _safe_heartbeat(client: MasterApiClient, cfg: AgentConfig, status: str) -> None:
    try:
        client.send_heartbeat(status=status, version=cfg.version)
    except Exception as exc:
        logger.warning("Heartbeat (%s) fallito verso %s: %s", status, cfg.master_url, exc)


def _start_heartbeat_thread(
    client: MasterApiClient, cfg: AgentConfig, status: str
) -> tuple[threading.Event, threading.Thread]:
    stop = threading.Event()

    def _loop() -> None:
        while not stop.wait(max(1, cfg.heartbeat_interval)):
            _safe_heartbeat(client, cfg, status=status)

    thread = threading.Thread(target=_loop, name="nidan-heartbeat", daemon=True)
    thread.start()
    return stop, thread


def run_agent_loop(cfg: AgentConfig) -> None:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    client = MasterApiClient(
        master_url=cfg.master_url,
        token=cfg.token,
        verify_tls=cfg.verify_tls,
    )

    last_heartbeat_at = 0.0
    capabilities: dict[str, Any] = {}
    last_capabilities_check = 0.0
    capabilities_pending = True
    logger.info("Agente Nidan-ng avviato (master=%s, poll=%ss, heartbeat=%ss).", cfg.master_url, cfg.poll_interval, cfg.heartbeat_interval)

    def _submit_monitor_results_with_retry(results: list[dict[str, Any]]) -> None:
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                client.submit_monitor_results(results)
                return
            except Exception as exc:
                last_exc = exc
                logger.warning(
                    "Invio risultati monitor fallito (tentativo %s/2): %s",
                    attempt + 1,
                    exc,
                )
                if attempt == 0:
                    time.sleep(1.0)
        if last_exc is not None:
            raise last_exc

    try:
        while not _STOP:
            now = time.monotonic()
            if not capabilities or now - last_capabilities_check >= 86400:
                capabilities = detect_tools()
                last_capabilities_check = time.monotonic()
                capabilities_pending = True
                logger.info(
                    "Capacità tool rilevate: nmap=%s whatweb=%s nuclei=%s snmp=%s",
                    tool_available(capabilities, "nmap"),
                    tool_available(capabilities, "whatweb"),
                    tool_available(capabilities, "nuclei"),
                    tool_available(capabilities, "snmp"),
                )

            if capabilities_pending:
                try:
                    client.report_capabilities(capabilities)
                    capabilities_pending = False
                except Exception as exc:
                    logger.warning("Invio capacità al master fallito: %s", exc)

            if now - last_heartbeat_at >= cfg.heartbeat_interval:
                _safe_heartbeat(client, cfg, status="online")
                last_heartbeat_at = time.monotonic()

            try:
                job = client.poll_next_job()
                if job:
                    job_id = int(job["id"])
                    agent_name = str(job.get("agent_name") or "agent")
                    logger.info(
                        "Job #%s assegnato a '%s' (network_id=%s, mode=%s, targets=%s)",
                        job_id,
                        agent_name,
                        job.get("network_id"),
                        job.get("scan_mode"),
                        job.get("targets"),
                    )

                    _safe_heartbeat(client, cfg, status="busy")
                    last_heartbeat_at = time.monotonic()
                    hb_stop, hb_thread = _start_heartbeat_thread(client, cfg, status="busy")

                    try:
                        hosts_data = run_scan_job(
                            job,
                            max_workers=cfg.max_workers,
                            max_targets=cfg.max_targets,
                            stop_event=_STOP_EVENT,
                            tools=capabilities,
                            vuln_targets=job.get("vuln_targets"),
                        )
                        if cfg.snmp_enabled and tool_available(capabilities, "snmp"):
                            enrich_hosts_with_snmp(
                                hosts_data,
                                job=job,
                                local_profiles=cfg.snmp_profiles,
                                budget_seconds=cfg.snmp_budget_seconds,
                                max_workers=cfg.snmp_max_workers,
                                max_targets=cfg.snmp_max_targets,
                                rate_limit_seconds=cfg.snmp_rate_limit_seconds,
                                stop_event=_STOP_EVENT,
                            )
                        res = client.submit_results(
                            job_id=job_id,
                            status="completed",
                            hosts=hosts_data,
                        )
                        logger.info(
                            "Job #%s completato da '%s' e inviato al master (%s nodi).",
                            job_id,
                            res.get("agent_name") or agent_name,
                            len(hosts_data),
                        )
                    except Exception as exc:
                        logger.exception("Errore durante l'esecuzione del job #%s: %s", job_id, exc)
                        try:
                            client.submit_results(
                                job_id=job_id,
                                status="failed",
                                hosts=[],
                                error_message=str(exc)[:1000],
                            )
                        except Exception as sub_exc:
                            logger.error("Impossibile inviare stato 'failed' per job #%s: %s", job_id, sub_exc)
                    finally:
                        hb_stop.set()
                        hb_thread.join(timeout=2.0)
                        _safe_heartbeat(client, cfg, status="online")
                        last_heartbeat_at = time.monotonic()
            except Exception as exc:
                logger.warning("Errore durante il polling dei job dal master: %s", exc)

            try:
                monitors = client.poll_monitors()
                if monitors:
                    monitor_results = run_monitors(
                        monitors, max_workers=max(1, min(8, cfg.max_workers))
                    )
                    if monitor_results:
                        _submit_monitor_results_with_retry(monitor_results)
            except Exception as exc:
                logger.warning("Errore durante il polling dei monitor dal master: %s", exc)

            # Attesa a piccoli step per reagire subito a SIGINT/SIGTERM
            deadline = time.monotonic() + cfg.poll_interval
            while not _STOP and time.monotonic() < deadline:
                time.sleep(0.5)
    finally:
        client.close()
        logger.info("Agente arrestato.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Agente di scansione distribuito per Nidan-ng")
    parser.add_argument("--config", type=str, default=None, help="Percorso opzionale a un file JSON di configurazione")
    parser.add_argument("--master-url", type=str, default=None, help="Override URL base API del master (es. https://master/api/v1)")
    parser.add_argument("--token", type=str, default=None, help="Override token agente")
    parser.add_argument("--poll-interval", type=int, default=None, help="Intervallo polling job in secondi")
    parser.add_argument("--max-targets", type=int, default=None, help="Numero massimo di target espandibili per job")
    args = parser.parse_args()

    cfg = AgentConfig.load(config_path=args.config)
    if args.master_url or args.token or args.poll_interval or args.max_targets:
        cfg = AgentConfig(
            master_url=(args.master_url or cfg.master_url).rstrip("/"),
            token=(args.token or cfg.token).strip(),
            poll_interval=args.poll_interval or cfg.poll_interval,
            heartbeat_interval=cfg.heartbeat_interval,
            max_workers=cfg.max_workers,
            max_targets=args.max_targets or cfg.max_targets,
            verify_tls=cfg.verify_tls,
            version=cfg.version,
            snmp_enabled=cfg.snmp_enabled,
            snmp_budget_seconds=cfg.snmp_budget_seconds,
            snmp_max_workers=cfg.snmp_max_workers,
            snmp_max_targets=cfg.snmp_max_targets,
            snmp_rate_limit_seconds=cfg.snmp_rate_limit_seconds,
            snmp_profiles=cfg.snmp_profiles,
        )

    run_agent_loop(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
