"""Synthetic, offline account-preserving fresh database preparation."""

import base64
import hashlib
import sqlite3

import pytest

from backend import crypto, db
from backend.main import migrate_and_seed, password_hash
from scripts.backup import backup_bytes
from scripts.prepare_clean_privacy_db import prepare


@pytest.fixture
def synthetic_source(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.delenv("KITPRO_DISABLE_BUNDLED_REGISTRY", raising=False)
    source_dir = tmp_path / "source"
    monkeypatch.setattr(db, "DATA_DIR", source_dir)
    monkeypatch.setattr(db, "DB_FILE", source_dir / "privacy.sqlite3")
    migrate_and_seed()
    salt = bytes(range(16))
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO users(id,username,salt,password_hash,created_at) VALUES (?,?,?,?,?)",
            (
                7,
                "founder",
                salt,
                password_hash("SyntheticPassphrase123!", salt),
                "2026-01-01",
            ),
        )
        conn.execute(
            "INSERT INTO profiles(name,email,place,created_at) VALUES (?,?,?,?)",
            (
                crypto.encrypt("Fictional Person"),
                crypto.encrypt("fictional@example.invalid"),
                "california",
                "2026-01-01",
            ),
        )
        conn.execute(
            "INSERT INTO sessions VALUES ('synthetic-token',7,'synthetic-csrf','2099-01-01')"
        )
        conn.execute("INSERT INTO settings VALUES ('appearance','dark')")
        conn.execute("INSERT INTO settings VALUES ('automation_paused','0')")
        db.set_integration_secret(conn, "hibp_api_key", "synthetic-only", "2026-01-01")
    backup = tmp_path / "before-reset.enc"
    backup.write_bytes(backup_bytes())
    return (
        source_dir / "privacy.sqlite3",
        backup,
        hashlib.sha256(backup.read_bytes()).hexdigest(),
    )


def test_account_preserved_and_history_reset(synthetic_source, tmp_path):
    source, backup, digest = synthetic_source
    target = tmp_path / "fresh"
    dry = prepare(source, backup, digest, target, "founder")
    assert not target.exists()
    assert dry["source_table_counts"]["profiles"] == 1
    assert dry["source_table_counts"]["integration_secrets"] == 1
    result = prepare(source, backup, digest, target, "founder", execute=True)
    assert result["prepared"] is True
    with sqlite3.connect(target / "privacy.sqlite3") as conn:
        user = conn.execute(
            "SELECT id,username,salt,password_hash FROM users"
        ).fetchone()
        assert user[:2] == (7, "founder")
        assert password_hash("SyntheticPassphrase123!", user[2]) == user[3]
        for table in (
            "profiles",
            "sessions",
            "integration_secrets",
            "automation_jobs",
            "automation_schedules",
            "requests",
            "exposures",
        ):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert (
            conn.execute(
                "SELECT value FROM settings WHERE key='appearance'"
            ).fetchone()[0]
            == "dark"
        )
        assert (
            conn.execute(
                "SELECT value FROM settings WHERE key='automation_paused'"
            ).fetchone()[0]
            == "1"
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM brokers WHERE official_registry=1"
            ).fetchone()[0]
            == 316
        )
        assert (
            conn.execute(
                "SELECT update_enabled FROM registry_update_state WHERE id=1"
            ).fetchone()[0]
            == 0
        )
    with sqlite3.connect(source) as conn:
        assert conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] == 1


def test_missing_backup_fails_closed(synthetic_source, tmp_path):
    source, backup, digest = synthetic_source
    backup.unlink()
    target = tmp_path / "fresh"
    with pytest.raises(ValueError, match="backup"):
        prepare(source, backup, digest, target, "founder", execute=True)
    assert not target.exists()


def test_multiple_accounts_require_review(synthetic_source, tmp_path):
    source, backup, digest = synthetic_source
    with sqlite3.connect(source) as conn:
        conn.execute(
            "INSERT INTO users(username,salt,password_hash,created_at) VALUES (?,?,?,?)",
            ("other", bytes(range(16)), bytes(64), "2026-01-01"),
        )
    with pytest.raises(ValueError, match="Exactly one"):
        prepare(source, backup, digest, tmp_path / "fresh", "founder", execute=True)


def test_wrong_key_rejected(synthetic_source, tmp_path, monkeypatch):
    source, backup, digest = synthetic_source
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32, 64))).decode()
    )
    with pytest.raises(RuntimeError, match="decrypted|key"):
        prepare(source, backup, digest, tmp_path / "fresh", "founder", execute=True)


def test_inherited_mail_credentials_rejected(synthetic_source, tmp_path, monkeypatch):
    source, backup, digest = synthetic_source
    monkeypatch.setenv("KITPRO_SMTP_PASSWORD", "synthetic-only")
    target = tmp_path / "fresh"
    with pytest.raises(ValueError, match="KITPRO_SMTP_PASSWORD"):
        prepare(source, backup, digest, target, "founder", execute=True)
    assert not target.exists()
