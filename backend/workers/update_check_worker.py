#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker CLI controllo aggiornamenti GitHub: lock, TTL cache, ETag/304, fallback tags e dry-run.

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
from app.updates.service import check_updates  # noqa: E402

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_UPDATE_CHECK_LOCK_FILE", "/tmp/nidan-update-check.lock")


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
    parser = argparse.ArgumentParser(description="Worker controllo aggiornamenti GitHub Nidan-ng")
    parser.add_argument("--dry-run", action="store_true", help="Esegue il check senza scrivere su DB/log")
    parser.add_argument("--force", action="store_true", help="Ignora TTL cache e forza il controllo")
    parser.add_argument("--json", action="store_true", help="Output JSON compatto")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE, help="Percorso lock file")
    parser.add_argument("--lock-held", action="store_true", help="Uso interno: lock gia detenuto dal wrapper")
    return parser.parse_args()


def _print_human(result: dict) -> None:
    print(
        f"[update] status={result.get('status')} current={result.get('current_version')} "
        f"latest={result.get('latest_version') or '-'} update_available={result.get('update_available')} "
        f"skipped_ttl={result.get('skipped_ttl')} not_modified={result.get('not_modified')} "
        f"fallback={result.get('fallback_used')} dry_run={result.get('dry_run')}"
    )
    if result.get("release_url"):
        print(f"[update] release: {result.get('release_url')}")
    if result.get("last_error"):
        print(f"[update] error: {result.get('last_error')}", file=sys.stderr)


def main() -> int:
    args = parse_args()
    lock_handle = None
    if not args.lock_held:
        try:
            lock_handle = _acquire_lock(args.lock_file)
        except RuntimeError as exc:
            print(f"[update] {exc}", file=sys.stderr)
            return 1
        if lock_handle is None:
            print(f"[update] worker gia in esecuzione (lock: {args.lock_file})", file=sys.stderr)
            return 2

    db = SessionLocal()
    try:
        result = check_updates(db, dry_run=bool(args.dry_run), force=bool(args.force))
        if args.json:
            print(json.dumps(result, default=str, ensure_ascii=False))
        else:
            _print_human(result)
        return 0 if str(result.get("status")) in ("ok", "disabled") else 1
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        print(f"[update] errore inatteso nel worker: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    finally:
        db.close()
        _release_lock(lock_handle)


if __name__ == "__main__":
    sys.exit(main())
