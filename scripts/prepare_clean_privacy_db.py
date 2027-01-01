"""Offline preparation of a fresh KITPro database with one existing account.

This tool never changes its source database. Run it only against an isolated,
consistent copy after creating and verifying an encrypted pre-reset backup.
It creates a new directory, database, official registry, and allowlisted account.
The later service swap is a separate, authorized operation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

from backend import crypto, db, registry_updates
from backend.main import migrate_and_seed

USER_COLUMNS = {"id", "username", "salt", "password_hash", "created_at"}
PRESERVED_SETTINGS = {"appearance", "reminder_days"}
RESET_TABLES = {
    "activity",
    "automation_jobs",
    "automation_schedules",
    "breach_account_links",
    "breach_events",
    "breach_incidents",
    "breach_metadata_cache",
    "breach_remediation_steps",
    "campaigns",
    "custom_exposures",
    "delivery_events",
    "discovery_scan_findings",
    "discovery_session_items",
    "discovery_sessions",
    "domain_events",
    "exposure_events",
    "exposures",
    "followup_events",
    "integration_secrets",
    "mailboxes",
    "manual_steps",
    "notifications",
    "online_accounts",
    "organizations",
    "privacy_relationships",
    "profiles",
    "recommendation_states",
    "registry_imports",
    "registry_snapshots",
    "reminders",
    "requests",
    "responses",
    "sessions",
    "workflow_progress",
}
OTHER_TABLES = {
    "users",
    "settings",
    "brokers",
    "schema_migrations",
    "encryption_state",
    "registry_update_state",
}


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    }


def _verify_backup(path: Path, expected_sha256: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Verified encrypted backup file is required")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("Full backup SHA-256 is required")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        if source.read(9) != b"KITPROBK1":
            raise ValueError("Backup is not a KITPro encrypted backup")
        source.seek(0)
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != expected_sha256:
        raise ValueError("Encrypted backup checksum mismatch")


def _source_account(
    source_db: Path, username: str
) -> tuple[tuple, dict[str, str], dict[str, int], int]:
    if source_db.is_symlink() or not source_db.is_file():
        raise ValueError("Source must be an isolated regular SQLite copy")
    conn = sqlite3.connect(source_db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("Source database integrity check failed")
        tables = _tables(conn)
        if tables - (RESET_TABLES | OTHER_TABLES):
            raise ValueError("Source contains unreviewed tables")
        if not {"users", "encryption_state", "schema_migrations"} <= tables:
            raise ValueError("Source lacks required authentication or key metadata")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        if columns != USER_COLUMNS:
            raise ValueError("User schema requires review before account transfer")
        verifier = conn.execute(
            "SELECT verifier FROM encryption_state WHERE id=1"
        ).fetchone()
        if (
            not verifier
            or crypto.decrypt_with_key(verifier[0], crypto.key()) != crypto.VERIFIER
        ):
            raise ValueError("Source encryption key verification failed")
        accounts = conn.execute(
            "SELECT id,username,salt,password_hash,created_at FROM users"
        ).fetchall()
        if len(accounts) != 1 or accounts[0][1] != username:
            raise ValueError("Exactly one matching account is required")
        if not isinstance(accounts[0][2], bytes) or not isinstance(
            accounts[0][3], bytes
        ):
            raise TypeError("Password verifier data is invalid")
        settings = (
            dict(conn.execute("SELECT key,value FROM settings").fetchall())
            if "settings" in tables
            else {}
        )
        approved = {}
        if settings.get("appearance") in {"light", "dark", "system"}:
            approved["appearance"] = settings["appearance"]
        if (
            settings.get("reminder_days", "").isdigit()
            and 1 <= int(settings["reminder_days"]) <= 365
        ):
            approved["reminder_days"] = settings["reminder_days"]
        counts = {
            table: conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            for table in sorted(tables)
        }
        schema = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[
            0
        ]
        return accounts[0], approved, counts, int(schema or 0)
    finally:
        conn.close()


def prepare(
    source_db: Path,
    backup: Path,
    backup_sha256: str,
    target_dir: Path,
    username: str,
    execute: bool = False,
) -> dict:
    """Validate prerequisites and optionally prepare a new database; no swap."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,60}", username):
        raise ValueError("Invalid account selector")
    if target_dir.exists() or target_dir.is_symlink():
        raise ValueError("Target directory must not exist")
    if (
        not target_dir.parent.is_dir()
        or target_dir.resolve() == source_db.resolve().parent
    ):
        raise ValueError("Target must be a new, separate directory")
    if source_db.resolve() == backup.resolve():
        raise ValueError("Source and encrypted backup must be separate files")
    _verify_backup(backup, backup_sha256)
    account, preferences, counts, schema = _source_account(source_db, username)
    summary = {
        "source_schema": schema,
        "source_table_counts": counts,
        "preserved_account_count": 1,
        "preserved_preference_keys": sorted(preferences),
        "target_registry_version": registry_updates.bundled_candidate().revision,
        "target_registry_organizations": len(
            registry_updates.bundled_candidate().brokers
        ),
        "prepared": False,
    }
    if not execute:
        return summary
    inherited_outbound = sorted(
        key
        for key, value in os.environ.items()
        if value and key.startswith(("KITPRO_SMTP_", "KITPRO_IMAP_", "KITPRO_HIBP_"))
    )
    if inherited_outbound:
        raise ValueError(
            "Prepare with outbound integration environment variables unset: "
            + ", ".join(inherited_outbound)
        )
    target_dir.mkdir(mode=0o700)
    old_dir, old_file = db.DATA_DIR, db.DB_FILE
    try:
        db.DATA_DIR, db.DB_FILE = target_dir, target_dir / "privacy.sqlite3"
        migrate_and_seed()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO users(id,username,salt,password_hash,created_at) VALUES (?,?,?,?,?)",
                account,
            )
            for key, value in preferences.items():
                conn.execute(
                    "INSERT INTO settings(key,value) VALUES (?,?)", (key, value)
                )
            conn.execute(
                "INSERT INTO settings(key,value) VALUES ('automation_paused','1')"
            )
        with db.transaction() as conn:
            if any(
                conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
                for table in RESET_TABLES
            ):
                raise RuntimeError("Fresh database contains historical user data")
            official = conn.execute(
                "SELECT COUNT(*) FROM brokers WHERE official_registry=1 AND active=1"
            ).fetchone()[0]
            if official != summary["target_registry_organizations"]:
                raise RuntimeError("Bundled registry seed count mismatch")
            if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] != 1:
                raise RuntimeError("Account transfer count mismatch")
            if conn.execute(
                "SELECT update_enabled FROM registry_update_state WHERE id=1"
            ).fetchone()[0]:
                raise RuntimeError("Automatic registry updates unexpectedly enabled")
            if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("New database integrity check failed")
        summary["prepared"] = True
        return summary
    except Exception:
        # Only the newly created, exclusive target is removed. Source and backup are untouched.
        import shutil

        shutil.rmtree(target_dir)
        raise
    finally:
        db.DATA_DIR, db.DB_FILE = old_dir, old_file


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-db", type=Path, required=True)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--backup-sha256", required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Create a new database; never swaps the service",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            prepare(
                args.source_db,
                args.backup,
                args.backup_sha256,
                args.target_dir,
                args.username,
                args.execute,
            ),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
