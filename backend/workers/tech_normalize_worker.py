#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker CLI normalizzazione tecnologie (banner/daemon -> tech_key/CPE/versione/distro)
# e rebuild matching CVE/KEV con lock, dry-run e batch.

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

from sqlalchemy import select  # noqa: E402

from app.core.database import SessionLocal  # noqa: E402
from app.enrichments.loader import run_enrichments_for_host  # noqa: E402
from app.models.models import Host, Technology  # noqa: E402
from app.tech.service import (  # noqa: E402
    load_aliases,
    normalize_host_technologies,
    rebuild_host_cve_matches,
)

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_TECH_LOCK_FILE", "/tmp/nidan-tech.lock")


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
    parser = argparse.ArgumentParser(description="Worker normalizzazione tecnologie e CVE matching Nidan-ng")
    parser.add_argument("--dry-run", action="store_true", help="Calcola senza scrivere su DB/log")
    parser.add_argument("--json", action="store_true", help="Output JSON compatto")
    parser.add_argument("--host-id", type=int, default=None, help="Elabora solo l'host indicato")
    parser.add_argument("--batch-size", type=int, default=250, help="Dimensione batch host (1-5000)")
    parser.add_argument("--max-batches", type=int, default=None, help="Numero massimo di batch")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE, help="Percorso lock file")
    parser.add_argument("--lock-held", action="store_true", help="Uso interno: lock gia detenuto dal wrapper")
    return parser.parse_args()


def _print_human(result: dict) -> None:
    counts = result.get("counts") or {}
    print(
        f"[tech] {'DRY-RUN' if result.get('dry_run') else 'RUN'} "
        f"batches={result.get('batches')} hosts={counts.get('hosts_scanned', 0)} "
        f"ports={counts.get('ports_scanned', 0)} normalized={counts.get('normalized', 0)} "
        f"suspicious={counts.get('suspicious', 0)} filtered_udp={counts.get('skipped_filtered_udp', 0)} "
        f"matches={counts.get('matches', 0)} matched={counts.get('matched', 0)} "
        f"needs_review={counts.get('needs_review', 0)} unverified={counts.get('unverified', 0)} kev={counts.get('kev', 0)}"
    )


def _merge_counts(target: dict, source: dict) -> None:
    for key, value in (source or {}).items():
        if isinstance(value, int):
            target[key] = int(target.get(key, 0)) + value


def main() -> int:
    args = parse_args()
    if not (1 <= int(args.batch_size) <= 5000):
        print("[tech] batch-size fuori intervallo (1-5000)", file=sys.stderr)
        return 1
    if args.max_batches is not None and args.max_batches < 1:
        print("[tech] max-batches deve essere almeno 1", file=sys.stderr)
        return 1
    lock_handle = None
    if not args.lock_held:
        try:
            lock_handle = _acquire_lock(args.lock_file)
        except RuntimeError as exc:
            print(f"[tech] {exc}", file=sys.stderr)
            return 1
        if lock_handle is None:
            print(f"[tech] worker gia in esecuzione (lock: {args.lock_file})", file=sys.stderr)
            return 2

    db = SessionLocal()
    try:
        aliases = load_aliases(db, seed_if_empty=not args.dry_run)
        tech_cache: dict[str, Technology | None] = {}
        counts: dict[str, int] = {
            "hosts_scanned": 0,
            "ports_scanned": 0,
            "normalized": 0,
            "skipped_filtered_udp": 0,
            "suspicious": 0,
            "unmatched": 0,
            "created": 0,
            "updated": 0,
            "matches": 0,
            "matched": 0,
            "needs_review": 0,
            "unverified": 0,
            "kev": 0,
        }
        batches = 0
        last_id = 0
        while True:
            if args.max_batches is not None and batches >= args.max_batches:
                break
            stmt = select(Host.id).where(Host.id > last_id).order_by(Host.id.asc()).limit(int(args.batch_size))
            if args.host_id is not None:
                stmt = select(Host.id).where(Host.id == int(args.host_id)).limit(1)
            host_ids = [int(value) for value in db.scalars(stmt).all()]
            if not host_ids:
                break
            for host_id in host_ids:
                last_id = host_id
                counts["hosts_scanned"] += 1
                norms = normalize_host_technologies(
                    db,
                    host_id,
                    dry_run=bool(args.dry_run),
                    aliases=aliases,
                    tech_cache=tech_cache,
                )
                _merge_counts(counts, norms.get("counts") or {})
                if args.dry_run:
                    match_result = rebuild_host_cve_matches(db, host_id, dry_run=True)
                    _merge_counts(counts, match_result.get("counts") or {})
                else:
                    results = run_enrichments_for_host(db, host_id)
                    cve_result = next(
                        (item for item in results if isinstance(item, dict) and item.get("plugin") == "cve_version_matcher"),
                        None,
                    )
                    if isinstance(cve_result, dict):
                        _merge_counts(counts, cve_result.get("counts") or {})
            batches += 1
            if not args.dry_run:
                db.commit()
            if args.host_id is not None or len(host_ids) < int(args.batch_size):
                break
        if not args.dry_run:
            db.commit()
        result = {
            "dry_run": bool(args.dry_run),
            "batches": batches,
            "counts": counts,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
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
        print(f"[tech] errore worker: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    finally:
        db.close()
        _release_lock(lock_handle)


if __name__ == "__main__":
    sys.exit(main())
