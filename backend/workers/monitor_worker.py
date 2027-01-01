#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker CLI monitoraggio attivo: lease claim atomico, concorrenza bounded,
# dry-run read-only con conteggi due/lease e tempi batch.

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
os.chdir(BACKEND_DIR)

from app.core.logging_config import setup_logging  # noqa: E402
from app.core.worker_heartbeats import record_worker_heartbeat  # noqa: E402
from app.monitoring.worker import monitor_config, run_monitor_tick  # noqa: E402

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_MONITOR_LOCK_FILE", "/tmp/nidan-monitor.lock")
_STOP = False


def _handle_signal(signum, _frame) -> None:
    global _STOP
    _STOP = True


def _acquire_lock(path: str):
    lock_path = Path(path)
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "a+", encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Impossibile aprire lock file: {exc}") from exc
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    try:
        handle.seek(0)
        handle.truncate()
        handle.write(f"pid={os.getpid()} started_at={datetime.now(timezone.utc).isoformat()}\n")
        handle.flush()
    except OSError:
        pass
    return handle


def _release_lock(handle) -> None:
    if handle is None:
        return
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        handle.close()
    except OSError:
        pass


def _sanitize_error(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    text = re.sub(r"(?i)(password|passwd|secret|token|api[_-]?key)=([^\s&]+)", r"\1=***", text)
    return text[:500]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Worker monitoraggio attivo Nidan-ng")
    parser.add_argument("--dry-run", action="store_true", help="Selezione/lease read-only senza scrivere su DB")
    parser.add_argument("--json", action="store_true", help="Output JSON compatto")
    parser.add_argument("--batch-size", type=int, default=None, help="Dimensione batch monitor (1-5000)")
    parser.add_argument("--concurrency", type=int, default=None, help="Concorrenza check (1-128)")
    parser.add_argument("--loop", action="store_true", help="Esegue in loop continuo")
    parser.add_argument("--poll-seconds", type=int, default=None, help="Intervallo polling in modalita loop")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE, help="Percorso lock file")
    parser.add_argument("--lock-held", action="store_true", help="Uso interno: lock gia detenuto dal wrapper")
    return parser.parse_args()


def _print_human(result: dict) -> None:
    if result.get("dry_run"):
        print(
            f"[monitor] DRY-RUN due_total={result.get('due_total', 0)} "
            f"due_local={result.get('due_local', 0)} due_failover={result.get('due_failover', 0)} "
            f"would_claim={result.get('would_claim', 0)} active_leases={result.get('active_leases', 0)} "
            f"stale_leases={result.get('stale_leases', 0)} batch_size={result.get('batch_size', 0)} "
            f"concurrency={result.get('concurrency', 0)} duration_ms={result.get('duration_ms', 0)}"
        )
        return
    print(
        f"[monitor] RUN claimed={result.get('claimed', 0)} processed={result.get('processed', 0)} "
        f"errors={result.get('errors', 0)} failover={result.get('failover_count', 0)} "
        f"duration_ms={result.get('duration_ms', 0)}"
    )


def main() -> int:
    args = parse_args()
    cfg = monitor_config()
    if args.batch_size is not None and not (1 <= int(args.batch_size) <= 5000):
        print("[monitor] batch-size fuori intervallo (1-5000)", file=sys.stderr)
        return 1
    if args.concurrency is not None and not (1 <= int(args.concurrency) <= 128):
        print("[monitor] concurrency fuori intervallo (1-128)", file=sys.stderr)
        return 1
    if args.poll_seconds is not None and args.poll_seconds < 1:
        print("[monitor] poll-seconds deve essere almeno 1", file=sys.stderr)
        return 1
    lock_handle = None
    if not args.lock_held:
        try:
            lock_handle = _acquire_lock(args.lock_file)
        except RuntimeError as exc:
            print(f"[monitor] {exc}", file=sys.stderr)
            return 1
        if lock_handle is None:
            print(f"[monitor] worker gia in esecuzione (lock: {args.lock_file})", file=sys.stderr)
            return 2
    if not args.dry_run:
        setup_logging()
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    worker_id = f"monitor_cli:{os.getpid()}"
    exit_code = 0
    try:
        while not _STOP:
            result = run_monitor_tick(
                worker_id=worker_id,
                dry_run=bool(args.dry_run),
                batch_size=args.batch_size,
                concurrency=args.concurrency,
            )
            if not args.dry_run:
                record_worker_heartbeat(
                    "monitor_cli",
                    ok=not bool(result.get("errors")),
                    processed_count=int(result.get("processed") or 0),
                    duration_ms=int(result.get("duration_ms") or 0),
                    error=(f"{result.get('errors')} monitor errors" if result.get("errors") else None),
                )
            if args.json:
                print(json.dumps(result, default=str, ensure_ascii=False))
            else:
                _print_human(result)
            if not args.loop:
                break
            poll = max(1, int(args.poll_seconds or cfg["poll_seconds"]))
            deadline = time.monotonic() + poll
            while not _STOP and time.monotonic() < deadline:
                time.sleep(0.25)
    except Exception as exc:
        print(f"[monitor] errore: {_sanitize_error(exc)}", file=sys.stderr)
        exit_code = 1
    finally:
        _release_lock(lock_handle)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
