# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Database installation and upgrade CLI: initializes schema, applies pending migrations and
# manages admin bootstrap/password reset with audit logging.

"""
Script di inizializzazione e aggiornamento del database per Nidan-ng.

Cosa fa questo codice:
- Rileva se il database è già installato (presenza della tabella `users`).
  - Prima installazione: crea tutte le tabelle (script `.sql` o metadati ORM).
  - Installazione esistente: crea eventuali nuove tabelle e applica le migrazioni
    strutturali incrementali presenti in `sql/migrations`, tracciate su `schema_migrations`.
- Con `--reset-database` elimina tutte le tabelle/dati e ricostruisce un database pulito
  (richiede conferma interattiva oppure `--yes`).
- Garantisce l'esistenza dell'utente amministratore iniziale (`admin`), del gruppo `Admins`,
  delle regole ACL complete su `Admins` e dell'appartenenza dell'admin al gruppo.
- Registra l'operazione nell'audit log (`ActionLog`) e restituisce codici d'uscita chiari.
"""

import argparse
import os
import sys
from pathlib import Path
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.acl import ensure_admins_group_full_acl
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import hash_password
import app.models.models  # noqa: F401 - registra tutti i modelli ORM su Base.metadata
from app.models.models import ActionLog, User, UserGroupMember


def _strip_sql_comments(raw_sql: str) -> str:
    """Rimuove commenti /* ... */ e commenti riga -- ... senza toccare le stringhe."""
    out: list[str] = []
    i = 0
    n = len(raw_sql)
    in_single = False
    in_double = False
    in_backtick = False

    while i < n:
        ch = raw_sql[i]
        nxt = raw_sql[i + 1] if i + 1 < n else ""

        if in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if in_backtick:
            out.append(ch)
            if ch == "`":
                in_backtick = False
            i += 1
            continue

        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "`":
            in_backtick = True
            out.append(ch)
            i += 1
            continue

        # Commento a blocchi /* ... */
        if ch == "/" and nxt == "*":
            end_idx = raw_sql.find("*/", i + 2)
            i = (end_idx + 2) if end_idx != -1 else n
            continue

        # Commento a fine riga -- ... o # ...
        if (ch == "-" and nxt == "-") or ch == "#":
            nl_idx = raw_sql.find("\n", i)
            i = (nl_idx + 1) if nl_idx != -1 else n
            out.append("\n")
            continue

        out.append(ch)
        i += 1

    return "".join(out)


DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parent / "sql" / "migrations"
DEFAULT_ADMIN_PASSWORD = "CambiamiSubito123!"
MIN_ADMIN_PASSWORD_LENGTH = 8


def _split_sql_statements(raw_sql: str) -> list[str]:
    no_comments = _strip_sql_comments(raw_sql)

    lines: list[str] = []
    for line in no_comments.splitlines():
        if line.strip().upper().startswith("DELIMITER"):
            continue
        lines.append(line)

    return [stmt.strip() for stmt in "\n".join(lines).split(";") if stmt.strip()]


def _execute_sql_text(conn, raw_sql: str) -> None:
    for stmt in _split_sql_statements(raw_sql):
        conn.execute(text(stmt))


def apply_sql_file(sql_path: Path) -> None:
    if not sql_path.exists():
        raise FileNotFoundError(f"File SQL non trovato: {sql_path}")

    raw_sql = sql_path.read_text(encoding="utf-8")
    with engine.begin() as conn:
        _execute_sql_text(conn, raw_sql)


def ensure_tables(sql_file: str | None) -> None:
    if sql_file:
        apply_sql_file(Path(sql_file))
    else:
        Base.metadata.create_all(bind=engine)


def reset_database() -> None:
    """Elimina tutte le tabelle presenti nel database per ricostruirlo da zero."""
    tables = sorted(get_existing_tables())
    if not tables:
        print("[Nidan-ng Install] Nessuna tabella da eliminare: database già vuoto.")
        return

    mysql_like = engine.dialect.name in ("mysql", "mariadb")
    with engine.connect() as conn:
        try:
            if mysql_like:
                conn.execute(text("SET FOREIGN_KEY_CHECKS = 0"))
                conn.commit()
            for table in tables:
                conn.execute(text(f"DROP TABLE IF EXISTS `{table}`"))
                conn.commit()
        finally:
            if mysql_like:
                conn.execute(text("SET FOREIGN_KEY_CHECKS = 1"))
                conn.commit()

    print(f"[Nidan-ng Install] Eliminate {len(tables)} tabelle: il database è stato svuotato.")


# ============================================================================
# Rilevamento installazione e migrazioni strutturali
# ============================================================================

def get_existing_tables() -> set[str]:
    return set(inspect(engine).get_table_names())


def is_database_installed() -> bool:
    """Considera installato un database che contiene già la tabella core `users`."""
    return "users" in get_existing_tables()


def ensure_migrations_table() -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version    VARCHAR(128) NOT NULL,
                    applied_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                    PRIMARY KEY (version)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """
            )
        )


def get_applied_migrations() -> set[str]:
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT version FROM schema_migrations")).all()
    return {str(row[0]) for row in rows}


def discover_migrations(migrations_dir: Path) -> list[tuple[str, Path]]:
    if not migrations_dir.exists() or not migrations_dir.is_dir():
        return []
    files = sorted(p for p in migrations_dir.iterdir() if p.is_file() and p.suffix.lower() == ".sql")
    return [(p.stem, p) for p in files]


def mark_migrations_applied(migrations_dir: Path) -> list[str]:
    """Registra le migrazioni come applicate senza eseguirle (baseline installazione pulita)."""
    migrations = discover_migrations(migrations_dir)
    if not migrations:
        return []
    ensure_migrations_table()
    with engine.begin() as conn:
        for version, _ in migrations:
            conn.execute(
                text("INSERT IGNORE INTO schema_migrations (version) VALUES (:version)"),
                {"version": version},
            )
    return [version for version, _ in migrations]


def apply_pending_migrations(migrations_dir: Path) -> list[str]:
    """Applica in ordine le migrazioni non ancora registrate e le traccia su `schema_migrations`."""
    ensure_migrations_table()
    applied = get_applied_migrations()
    pending = [(version, path) for version, path in discover_migrations(migrations_dir) if version not in applied]

    if not pending:
        print("[Nidan-ng Install] Nessuna migrazione strutturale in sospeso.")
        return []

    applied_versions: list[str] = []
    for version, path in pending:
        raw_sql = path.read_text(encoding="utf-8")
        with engine.begin() as conn:
            _execute_sql_text(conn, raw_sql)
            conn.execute(
                text("INSERT INTO schema_migrations (version) VALUES (:version)"),
                {"version": version},
            )
        applied_versions.append(version)
        print(f"[Nidan-ng Install] Migrazione applicata: {version}")

    return applied_versions



def ensure_default_admin(
    db: Session,
    username: str,
    password: str,
    email: str,
    role: str = "admin",
    reset_password: bool = False,
) -> tuple[User, bool]:
    clean_user = username.strip()
    clean_email = email.strip().lower()

    existing = db.scalar(select(User).where((User.username == clean_user) | (User.email == clean_email)))
    created = False
    password_reset = bool(existing is not None and reset_password)

    if existing:
        updated = False
        if reset_password:
            existing.password_hash = hash_password(password)
            existing.auth_provider = "local"
            existing.is_active = True
            updated = True
        if role and existing.role != role:
            existing.role = role
            updated = True
        if not existing.is_active:
            existing.is_active = True
            updated = True
        if updated:
            db.flush()
        target_user = existing
    else:
        target_user = User(
            username=clean_user,
            email=clean_email,
            auth_provider="local",
            password_hash=hash_password(password),
            role=role,
            is_active=True,
        )
        db.add(target_user)
        db.flush()
        created = True

    admin_group = ensure_admins_group_full_acl(db)

    membership = db.scalar(
        select(UserGroupMember).where(
            UserGroupMember.group_id == admin_group.id,
            UserGroupMember.member_type == "user",
            UserGroupMember.user_id == target_user.id,
        )
    )
    if not membership:
        db.add(
            UserGroupMember(
                group_id=admin_group.id,
                member_type="user",
                user_id=target_user.id,
                role_in_group="admin",
            )
        )

    db.add(
        ActionLog(
            user_id=target_user.id,
            username=target_user.username,
            action="system.install",
            entity_type="user",
            entity_id=str(target_user.id),
            description=f"Bootstrap utente '{target_user.username}' e gruppo 'Admins' (created={created}, password_reset={password_reset})",
        )
    )
    db.commit()
    db.refresh(target_user)
    return target_user, created


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inizializza il database Nidan-ng (tabelle, gruppo Admins/ACL e utente admin di default)"
    )
    parser.add_argument(
        "--sql-file",
        type=str,
        default=None,
        help="Percorso opzionale a uno script .sql (es. ../schema_nidan.sql); se omesso usa SQLAlchemy metadata",
    )
    parser.add_argument(
        "--migrations-dir",
        type=str,
        default=str(DEFAULT_MIGRATIONS_DIR),
        help="Directory contenente le migrazioni SQL incrementali (default: sql/migrations)",
    )
    parser.add_argument(
        "--skip-migrations",
        action="store_true",
        help="Non applicare le migrazioni strutturali su un database già installato",
    )
    parser.add_argument(
        "--reset-database",
        action="store_true",
        help="ATTENZIONE: elimina tutte le tabelle e i dati e ricrea il database da zero",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Conferma automaticamente operazioni distruttive (richiesto con --reset-database in modalità non interattiva)",
    )
    parser.add_argument(
        "--admin-user",
        type=str,
        default=os.getenv("NIDAN_ADMIN_USER", "admin"),
        help="Username dell'utente admin di default (default: admin)",
    )
    parser.add_argument(
        "--admin-password",
        type=str,
        default=os.getenv("NIDAN_ADMIN_PASSWORD"),
        help=(
            "Password dell'utente admin. Obbligatoria con --reset-password "
            "(oppure impostare NIDAN_ADMIN_PASSWORD); se omessa in fase di creazione "
            "usa la password di default bootstrap"
        ),
    )
    parser.add_argument(
        "--admin-email",
        type=str,
        default=os.getenv("NIDAN_ADMIN_EMAIL", "admin@nidan.local"),
        help="Email dell'utente admin",
    )
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="Reimposta la password se l'utente admin esiste già",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    migrations_dir = Path(args.migrations_dir)
    print(f"[Nidan-ng Install] Connessione DB: {settings.DATABASE_URL}")

    admin_password = args.admin_password
    if args.reset_password and not admin_password:
        print(
            "[Nidan-ng Install] --reset-password richiede --admin-password oppure la variabile NIDAN_ADMIN_PASSWORD.",
            file=sys.stderr,
        )
        return 1
    if admin_password is None:
        admin_password = DEFAULT_ADMIN_PASSWORD
    if len(admin_password) < MIN_ADMIN_PASSWORD_LENGTH:
        print(
            f"[Nidan-ng Install] La password admin deve contenere almeno {MIN_ADMIN_PASSWORD_LENGTH} caratteri.",
            file=sys.stderr,
        )
        return 1

    try:
        if args.reset_database:
            if not args.yes:
                if not sys.stdin.isatty():
                    print(
                        "[Nidan-ng Install] Reset richiesto senza conferma: usare --yes in modalità non interattiva.",
                        file=sys.stderr,
                    )
                    return 1
                print("[Nidan-ng Install] ATTENZIONE: questa operazione eliminerà TUTTI i dati del database.")
                answer = input("Digitare 'RESET' per confermare (qualsiasi altra cosa annulla): ").strip()
                if answer != "RESET":
                    print("[Nidan-ng Install] Reset annullato.", file=sys.stderr)
                    return 1
            reset_database()

        installed = is_database_installed()
        if installed:
            print("[Nidan-ng Install] Database già installato: applico gli aggiornamenti di struttura.")
        else:
            print("[Nidan-ng Install] Database non inizializzato: creazione struttura completa.")

        # Le istruzioni del file SQL / create_all sono idempotenti: creano solo ciò che manca.
        ensure_tables(args.sql_file)

        if args.skip_migrations:
            print("[Nidan-ng Install] Migrazioni strutturali saltate (--skip-migrations).")
        elif not installed:
            # Struttura già completa dallo schema/metadata: registra le migrazioni come baseline
            # senza eseguirle (evita ADD COLUMN duplicati su installazioni pulite).
            versions = mark_migrations_applied(migrations_dir)
            print(f"[Nidan-ng Install] Migrazioni registrate come baseline ({len(versions)}).")
        else:
            applied = apply_pending_migrations(migrations_dir)
            if applied:
                print(f"[Nidan-ng Install] Applicate {len(applied)} migrazioni strutturali.")
            else:
                print("[Nidan-ng Install] Struttura aggiornata: nessuna migrazione in sospeso.")

        db = SessionLocal()
        try:
            user, created = ensure_default_admin(
                db=db,
                username=args.admin_user,
                password=admin_password,
                email=args.admin_email,
                role="admin",
                reset_password=args.reset_password,
            )
            if created:
                print(f"[Nidan-ng Install] Utente '{user.username}' (id={user.id}, role={user.role}) creato e aggiunto a 'Admins'.")
            else:
                print(f"[Nidan-ng Install] Utente '{user.username}' (id={user.id}, role={user.role}) verificato in 'Admins'.")
                if args.reset_password:
                    print(f"[Nidan-ng Install] Password dell'utente '{user.username}' reimpostata.")
        finally:
            db.close()
    except SQLAlchemyError as exc:
        print(f"[Nidan-ng Install] Errore database: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[Nidan-ng Install] Errore: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
