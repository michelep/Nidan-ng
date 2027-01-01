#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker CLI riconciliazione identità host DHCP-aware: backfill fingerprint/storico IP,
# rilevamento candidati duplicati e swap, lock anti-sovrapposizione e dry-run.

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
from app.identity.service import run_reconcile_worker  # noqa: E402

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_IDENTITY_LOCK_FILE", "/tmp/nidan-identity.lock")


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
    parser = argparse.ArgumentParser(description="Worker riconciliazione identità host Nidan-ng")
    parser.add_argument("--dry-run", action="store_true", help="Calcola senza scrivere su DB/log")
    parser.add_argument("--json", action="store_true", help="Output JSON compatto")
    parser.add_argument("--host-id", type=int, default=None, help="Elabora solo l'host indicato")
    parser.add_argument("--batch-size", type=int, default=500, help="Dimensione batch host (1-5000)")
    parser.add_argument("--max-batches", type=int, default=None, help="Numero massimo di batch")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE, help="Percorso lock file")
    parser.add_argument("--lock-held", action="store_true", help="Uso interno: lock gia detenuto dal wrapper")
    return parser.parse_args()


def _print_human(result: dict) -> None:
    counts = result.get("counts") or {}
    print(
        f"[identity] {'DRY-RUN' if result.get('dry_run') else 'RUN'} "
        f"batches={result.get('batches')} hosts={counts.get('hosts_scanned', 0)} "
        f"fingerprints={counts.get('fingerprints_upserted', 0)}/{counts.get('fingerprints_processed', 0)} "
        f"history={counts.get('history_upserted', 0)}/{counts.get('history_processed', 0)} "
        f"swaps={counts.get('swaps_flagged', 0)} duplicates={counts.get('duplicates_found', 0)} "
        f"candidates={counts.get('candidates_created', 0)}/{counts.get('candidates_detected', 0)}"
    )


def main() -> int:
    args = parse_args()
    if not (1 <= int(args.batch_size) <= 5000):
        print("[identity] batch-size fuori intervallo (1-5000)", file=sys.stderr)
        return 1
    if args.max_batches is not None and args.max_batches < 1:
        print("[identity] max-batches deve essere almeno 1", file=sys.stderr)
        return 1
    lock_handle = None
    if not args.lock_held:
        try:
            lock_handle = _acquire_lock(args.lock_file)
        except RuntimeError as exc:
            print(f"[identity] {exc}", file=sys.stderr)
            return 1
        if lock_handle is None:
            print(f"[identity] worker gia in esecuzione (lock: {args.lock_file})", file=sys.stderr)
            return 2
    db = SessionLocal()
    try:
        result = run_reconcile_worker(
            db,
            dry_run=bool(args.dry_run),
            batch_size=int(args.batch_size),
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
        print(f"[identity] errore worker: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    finally:
        db.close()
        _release_lock(lock_handle)


if __name__ == "__main__":
    sys.exit(main())
