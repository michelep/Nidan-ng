#!/usr/bin/env python3
# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Worker CLI Daily Digest: lock anti-sovrapposizione, fuso orario utente, filtro ACL,
# idempotenza per (user_id, digest_date) e --dry-run con validazione SMTP senza invio.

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
from app.digest.service import (  # noqa: E402
    collect_digest_data,
    get_due_digest_recipients,
    process_user_digest,
    smtp_status,
)

DEFAULT_LOCK_FILE = os.environ.get("NIDAN_DIGEST_LOCK_FILE", "/tmp/nidan-digest.lock")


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
    parser = argparse.ArgumentParser(description="Worker Daily Digest Nidan-ng (lock + dry-run)")
    parser.add_argument("--dry-run", action="store_true", help="Valida SMTP e stima i destinatari senza inviare")
    parser.add_argument("--json", action="store_true", help="Output JSON compatto")
    parser.add_argument("--user-id", type=int, default=None, help="Processa solo l'utente indicato")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE, help="Percorso lock anti-sovrapposizione")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    lock_handle = None
    try:
        lock_handle = _acquire_lock(args.lock_file)
    except RuntimeError as exc:
        print(f"[digest] {exc}", file=sys.stderr)
        return 1
    if lock_handle is None:
        print(f"[digest] worker gia in esecuzione (lock: {args.lock_file})", file=sys.stderr)
        return 2

    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        smtp = smtp_status()
        due = get_due_digest_recipients(db, now_utc=now, user_id=args.user_id)

        if args.dry_run:
            preview = []
            for item in due:
                pref = item["preference"]
                user = item["user"]
                digest = collect_digest_data(db, user, pref, now_utc=now)
                preview.append(
                    {
                        "user_id": user.id,
                        "username": user.username,
                        "digest_date": item["local_date"].isoformat(),
                        "local_time": item["local_time"],
                        "empty": bool(digest["empty"]),
                        "would_skip": bool(digest["empty"] and pref.skip_if_empty),
                        "counts": digest["counts"],
                    }
                )
            result = {
                "dry_run": True,
                "smtp": smtp,
                "due_users": preview,
                "due_count": len(preview),
            }
            if args.json:
                print(json.dumps(result, default=str, ensure_ascii=False))
            else:
                print(
                    f"[digest] DRY-RUN smtp_configured={smtp['configured']} due={len(preview)}"
                    + (f" smtp_errors={','.join(smtp['errors'])}" if smtp["errors"] else "")
                )
                for row in preview:
                    print(
                        f"  - {row['username']} ({row['digest_date']}): "
                        f"events={row['counts']['events_total']} actionable={row['counts']['actionable_unacked']} "
                        f"kev={row['counts']['kev_total']} maint={row['counts']['maintenance_total']} "
                        f"would_skip={row['would_skip']}"
                    )
            return 0 if smtp["configured"] else 1

        if not smtp["configured"]:
            result = {
                "dry_run": False,
                "smtp": smtp,
                "results": [],
                "error": "Configurazione SMTP non valida",
            }
            if args.json:
                print(json.dumps(result, ensure_ascii=False))
            else:
                print(
                    "[digest] configurazione SMTP non valida: " + ", ".join(smtp["errors"]),
                    file=sys.stderr,
                )
            return 1

        results = []
        for item in due:
            try:
                outcome = process_user_digest(
                    db,
                    item["preference"],
                    item["user"],
                    item["local_date"],
                    now_utc=now,
                )
                results.append(outcome)
            except Exception as exc:
                db.rollback()
                results.append(
                    {
                        "status": "failed",
                        "user_id": item["user"].id,
                        "username": item["user"].username,
                        "digest_date": item["local_date"].isoformat(),
                        "error": "Errore elaborazione digest",
                    }
                )
        sent = sum(1 for item in results if item.get("status") == "sent")
        skipped = sum(1 for item in results if item.get("status") == "skipped")
        failed = sum(1 for item in results if item.get("status") == "failed")
        status = "ok" if failed == 0 else ("partial" if (sent + skipped) > 0 else "failed")
        payload = {
            "dry_run": False,
            "status": status,
            "sent": sent,
            "skipped": skipped,
            "failed": failed,
            "results": results,
        }
        if args.json:
            print(json.dumps(payload, default=str, ensure_ascii=False))
        else:
            print(f"[digest] status={status} sent={sent} skipped={skipped} failed={failed}")
            for item in results:
                line = f"  - digest_date={item.get('digest_date')} status={item.get('status')}"
                if item.get("username"):
                    line = f"  - {item.get('username')} " + line.lstrip("- ")
                if item.get("error"):
                    line += f" error={item.get('error')}"
                print(line)
        if status == "ok":
            return 0
        if status == "partial":
            return 3
        return 1
    except Exception:
        db.rollback()
        print(f"[digest] errore inatteso nel worker: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    finally:
        db.close()
        _release_lock(lock_handle)


if __name__ == "__main__":
    sys.exit(main())
