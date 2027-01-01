#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker CLI verifica TLS/SSL: lock anti-sovrapposizione, batch, dry-run senza scritture DB.

from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
os.chdir(BACKEND_DIR)

from app.core.database import SessionLocal  # noqa: E402
from app.tls.service import run_tls_worker  # noqa: E402

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_TLS_LOCK_FILE", "/tmp/nidan-tls.lock")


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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Worker verifica certificati TLS/SSL Nidan-ng")
    parser.add_argument("--dry-run", action="store_true", help="Esegue i check senza scrivere su DB/log")
    parser.add_argument("--json", action="store_true", help="Output JSON compatto")
    parser.add_argument("--host-id", type=int, default=None, help="Verifica solo l'host indicato")
    parser.add_argument("--batch-size", type=int, default=None, help="Dimensione batch candidati")
    parser.add_argument("--max-batches", type=int, default=None, help="Numero massimo di batch")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE, help="Percorso lock file")
    parser.add_argument("--lock-held", action="store_true", help="Uso interno: lock gia detenuto dal wrapper")
    return parser.parse_args()


def _print_human(result: dict) -> None:
    counts = result.get("counts") or {}
    print(
        f"[tls] {'DRY-RUN' if result.get('dry_run') else 'RUN'} "
        f"batches={result.get('batches')} candidates={counts.get('candidates', 0)} "
        f"ok={counts.get('ok', 0)} warning={counts.get('warning', 0)} critical={counts.get('critical', 0)} "
        f"expired={counts.get('expired', 0)} error={counts.get('error', 0)} changed={counts.get('changed', 0)} "
        f"alerts={counts.get('alerts', 0)} suppressed={counts.get('alerts_suppressed', 0)}"
    )
    for warning in result.get("warnings") or []:
        print(f"[tls] warning: {warning}", file=sys.stderr)
    for item in result.get("results") or []:
        line = (
            f"  - {item.get('ip_address')}:{item.get('port')} sni={item.get('sni_host') or '-'} "
            f"status={item.get('status')} days={item.get('days_remaining')}"
        )
        if item.get("changed"):
            line += " changed=1"
        if item.get("alert_suppressed"):
            line += " alert_suppressed=1"
        if item.get("last_error"):
            line += f" error={item.get('last_error')}"
        print(line)


def main() -> int:
    args = parse_args()
    if args.batch_size is not None and not (1 <= args.batch_size <= 10000):
        print("[tls] batch-size fuori intervallo (1-10000)", file=sys.stderr)
        return 1
    if args.max_batches is not None and args.max_batches < 1:
        print("[tls] max-batches deve essere almeno 1", file=sys.stderr)
        return 1

    lock_handle = None
    if not args.lock_held:
        try:
            lock_handle = _acquire_lock(args.lock_file)
        except RuntimeError as exc:
            print(f"[tls] {exc}", file=sys.stderr)
            return 1
        if lock_handle is None:
            print(f"[tls] worker gia in esecuzione (lock: {args.lock_file})", file=sys.stderr)
            return 2

    db = SessionLocal()
    try:
        result = run_tls_worker(
            db,
            dry_run=bool(args.dry_run),
            batch_size=args.batch_size,
            max_batches=args.max_batches,
            host_id=args.host_id,
        )
        if args.json:
            print(json.dumps(result, default=str, ensure_ascii=False))
        else:
            _print_human(result)
        return 0
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        print(f"[tls] errore worker: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    finally:
        db.close()
        _release_lock(lock_handle)


if __name__ == "__main__":
    sys.exit(main())
