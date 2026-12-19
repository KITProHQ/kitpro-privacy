"""Authenticated encrypted SQLite backup, verification, and restore. Stop the service for restore."""

import argparse
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend import crypto, db

MAGIC = b"KITPROBK1"


def backup_bytes() -> bytes:
    """Create an encrypted, integrity-checked SQLite backup payload in memory."""
    db.migrate()
    fd, name = tempfile.mkstemp(prefix=".kitpro-backup-", dir=db.DATA_DIR)
    os.close(fd)
    try:
        with (
            sqlite3.connect(db.DB_FILE) as source,
            sqlite3.connect(name) as destination,
        ):
            source.backup(destination)
        nonce = os.urandom(12)
        return (
            MAGIC
            + nonce
            + AESGCM(crypto.key()).encrypt(nonce, Path(name).read_bytes(), MAGIC)
        )
    finally:
        Path(name).unlink(missing_ok=True)


def backup(output: str):
    ciphertext = backup_bytes()
    if output == "-":
        sys.stdout.buffer.write(ciphertext)
    else:
        target_path = Path(output)
        if target_path.is_symlink():
            raise ValueError("Refusing to write backup through a symlink")
        fd = os.open(
            output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "wb") as target:
            target.write(ciphertext)


def _read_source(source: str) -> bytes:
    if source == "-":
        return sys.stdin.buffer.read()
    src = Path(source)
    if src.is_symlink():
        raise ValueError("Refusing to read backup from a symlink")
    return src.read_bytes()


def _decrypt_and_validate(raw: bytes) -> tuple[bytes, int]:
    """Decrypt a backup payload and validate SQLite integrity + encryption verifier."""
    if not raw.startswith(MAGIC):
        raise ValueError("Not a KITPro encrypted backup")
    min_len = len(MAGIC) + 12 + 16
    if len(raw) < min_len:
        raise ValueError("Encrypted backup is truncated")
    nonce = raw[len(MAGIC) : len(MAGIC) + 12]
    plain = AESGCM(crypto.key()).decrypt(nonce, raw[len(MAGIC) + 12 :], MAGIC)
    db.DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".kitpro-verify-", dir=db.DATA_DIR)
    os.chmod(name, 0o600)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(plain)
        with sqlite3.connect(name) as candidate:
            if candidate.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Backup failed SQLite integrity check")
            verifier = candidate.execute(
                "SELECT verifier FROM encryption_state WHERE id=1"
            ).fetchone()
            if (
                not verifier
                or crypto.decrypt_with_key(verifier[0], crypto.key()) != crypto.VERIFIER
            ):
                raise RuntimeError("Backup key verification failed")
            schema = candidate.execute(
                "SELECT COALESCE(MAX(version),0) FROM schema_migrations"
            ).fetchone()[0]
        return plain, int(schema)
    finally:
        Path(name).unlink(missing_ok=True)


def verify(source: str) -> dict:
    """Verify backup format, active key decryption, and SQLite integrity without mutating DB."""
    raw = _read_source(source)
    plain, schema_version = _decrypt_and_validate(raw)
    return {
        "ok": True,
        "schema_version": schema_version,
        "decrypted_bytes": len(plain),
    }


def _next_pre_restore_path() -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = db.DATA_DIR / f"{db.DB_FILE.name}.pre-restore-{stamp}"
    if not base.exists():
        return base
    idx = 1
    while True:
        candidate = db.DATA_DIR / f"{db.DB_FILE.name}.pre-restore-{stamp}.{idx}"
        if not candidate.exists():
            return candidate
        idx += 1


def restore(source: str, *, replace: bool) -> Path | None:
    raw = _read_source(source)
    plain, _ = _decrypt_and_validate(raw)
    if db.DB_FILE.exists() and not replace:
        raise FileExistsError(
            "Database exists; --replace requires an offline application"
        )
    if any(Path(str(db.DB_FILE) + suffix).exists() for suffix in ("-wal", "-shm")):
        raise RuntimeError(
            "SQLite sidecar files exist; stop the application and checkpoint first"
        )
    fd, name = tempfile.mkstemp(prefix=".kitpro-restore-", dir=db.DATA_DIR)
    prior_snapshot: Path | None = None
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(plain)
        if db.DB_FILE.exists():
            prior_snapshot = _next_pre_restore_path()
            os.replace(db.DB_FILE, prior_snapshot)
            os.chmod(prior_snapshot, 0o600)
        os.replace(name, db.DB_FILE)
        os.chmod(db.DB_FILE, 0o600)
        return prior_snapshot
    finally:
        Path(name).unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "restore", "verify"))
    parser.add_argument("path", help="File path, or '-' for stdout/stdin")
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Preserve prior database as a timestamped .pre-restore-* snapshot",
    )
    args = parser.parse_args()
    if args.action == "backup":
        backup(args.path)
    elif args.action == "verify":
        info = verify(args.path)
        print(
            f"Verified backup: schema={info['schema_version']}, bytes={info['decrypted_bytes']}"
        )
    else:
        preserved = restore(args.path, replace=args.replace)
        if preserved:
            print(f"Preserved prior database at {preserved}")
