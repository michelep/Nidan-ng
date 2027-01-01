#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# CLI worker for data retention: processes enabled retention policies in small batches,
# supports --dry-run estimations and uses a non-blocking lock to avoid overlapping runs.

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
from app.retention.engine import (  # noqa: E402
    MAX_BATCH_SIZE,
    MIN_BATCH_SIZE,
    run_retention,
    sanitize_error_message,
)

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_RETENTION_LOCK_FILE", "/tmp/nidan-retention.lock")


def _acquire_lock(path: str):
    lock_path = Path(path)
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "a+", encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Impossibile aprire lock file: {sanitize_error_message(exc)}") from exc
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
    parser = argparse.ArgumentParser(
        description="Worker retention dati Nidan-ng (batch delete/rollup con lock)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Stima righe da eliminare/aggregare senza modificare dati",
    )
    parser.add_argument("--dataset", default=None, help="Esegue solo il dataset indicato")
    parser.add_argument("--policy-id", type=int, default=None, help="Esegue solo la policy indicata")
    parser.add_argument(
        "--batch-size",
        type=int,
        default=None,
        help=f"Dimensione batch override ({MIN_BATCH_SIZE}-{MAX_BATCH_SIZE})",
    )
    parser.add_argument(
        "--max-batches",
        type=int,
        default=None,
        help="Numero massimo di batch per dataset (default: nessun limite)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON compatto",
    )
    parser.add_argument(
        "--lock-file",
        default=DEFAULT_LOCK_FILE,
        help="Percorso lock file anti-sovrapposizione",
    )
    parser.add_argument(
        "--lock-held",
        action="store_true",
        help="Uso interno: il chiamante detiene gia il lock",
    )
    return parser.parse_args()


def _print_human(result: dict) -> None:
    mode = "DRY-RUN" if result.get("dry_run") else "RUN"
    print(
        f"[retention] {mode} #{result.get('run_id')} status={result.get('status')} "
        f"duration_ms={result.get('duration_ms')}"
    )
    for item in result.get("datasets", []):
        line = (
            f"  - {item.get('dataset_key')}: status={item.get('status')} "
            f"mode={item.get('mode')} batches={item.get('batches', 0)}"
        )
        if result.get("dry_run"):
            line += (
                f" estimated_rows={item.get('estimated_rows')}"
                f" estimated_rollup_buckets={item.get('estimated_rollup_buckets')}"
                f" estimated_rollup_delete_rows={item.get('estimated_rollup_delete_rows')}"
            )
        else:
            line += (
                f" deleted_rows={item.get('deleted_rows', 0)}"
                f" rolled_up_buckets={item.get('rolled_up_buckets', 0)}"
                f" rollup_deleted_rows={item.get('rollup_deleted_rows', 0)}"
            )
        if item.get("error"):
            line += f" error={item.get('error')}"
        print(line)
    telemetry = result.get("telemetry") if isinstance(result.get("telemetry"), dict) else {}
    if telemetry.get("overall_status"):
        print(
            f"[retention] telemetry: overall={telemetry.get('overall_status')} "
            f"database={(telemetry.get('database') or {}).get('status')} "
            f"disk={(telemetry.get('disk') or {}).get('status')}"
        )
    for message in result.get("warnings") or []:
        print(f"[retention] warning: {message}", file=sys.stderr)
    for message in result.get("notices") or []:
        print(f"[retention] notice: {message}", file=sys.stderr)
    if result.get("error_message"):
        print(f"[retention] error: {result.get('error_message')}", file=sys.stderr)


def main() -> int:
    args = parse_args()
    if args.batch_size is not None and not (MIN_BATCH_SIZE <= args.batch_size <= MAX_BATCH_SIZE):
        print(
            f"[retention] batch-size fuori intervallo ({MIN_BATCH_SIZE}-{MAX_BATCH_SIZE})",
            file=sys.stderr,
        )
        return 1
    if args.max_batches is not None and args.max_batches < 1:
        print("[retention] max-batches deve essere almeno 1", file=sys.stderr)
        return 1

    lock_handle = None
    if not args.lock_held:
        try:
            lock_handle = _acquire_lock(args.lock_file)
        except RuntimeError as exc:
            print(f"[retention] {exc}", file=sys.stderr)
            return 1
        if lock_handle is None:
            print(
                f"[retention] worker gia in esecuzione (lock: {args.lock_file})",
                file=sys.stderr,
            )
            return 2

    db = SessionLocal()
    try:
        result = run_retention(
            db,
            dry_run=bool(args.dry_run),
            policy_id=args.policy_id,
            dataset_key=args.dataset,
            batch_size_override=args.batch_size,
            max_batches=args.max_batches,
        )
        if args.json:
            print(json.dumps(result, default=str, ensure_ascii=False))
        else:
            _print_human(result)
        status = str(result.get("status") or "failed")
        if status == "ok":
            return 0
        if status == "partial":
            return 3
        return 1
    except Exception as exc:
        print(f"[retention] errore: {sanitize_error_message(exc)}", file=sys.stderr)
        return 1
    finally:
        try:
            db.rollback()
        except Exception:
            pass
        db.close()
        if lock_handle is not None:
            _release_lock(lock_handle)


if __name__ == "__main__":
    sys.exit(main())
