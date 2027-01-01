"""Phase 3 security, key rotation, session, backup, and retention tests."""

from __future__ import annotations

import base64
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend import db
from backend.main import migrate_and_seed
from scripts.backup import backup, restore
from tests.integration.test_workflows import (
    LocalClient,
    account,
    profile,
    seed_synthetic_brokers,
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setenv(
        "KITPRO_SETUP_TOKEN", "synthetic-setup-token-that-is-long-enough"
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    monkeypatch.setenv("KITPRO_DISABLE_BUNDLED_REGISTRY", "1")
    migrate_and_seed()
    seed_synthetic_brokers()
    return LocalClient()


def test_setup_token_validation_and_single_account(client, monkeypatch):
    monkeypatch.setenv("KITPRO_SETUP_TOKEN", "short")
    assert (
        client.post(
            "/api/v1/auth/setup",
            json={
                "username": "operator",
                "password": "SyntheticPassword123!",
                "setup_token": "short",
            },
        ).status_code
        == 503
    )
    monkeypatch.setenv(
        "KITPRO_SETUP_TOKEN", "synthetic-setup-token-that-is-long-enough"
    )
    assert (
        client.post(
            "/api/v1/auth/setup",
            json={
                "username": "operator",
                "password": "SyntheticPassword123!",
                "setup_token": "wrong-token-value-12345678901234567890",
            },
        ).status_code
        == 403
    )
    headers = account(client)
    assert headers["X-CSRF-Token"]
    assert (
        client.post(
            "/api/v1/auth/setup",
            json={
                "username": "second-user",
                "password": "SyntheticPassword123!",
                "setup_token": "synthetic-setup-token-that-is-long-enough",
            },
        ).status_code
        == 409
    )


def test_password_change_revokes_other_sessions(client):
    h1 = account(client)
    client2 = LocalClient()
    login2 = client2.post(
        "/api/v1/auth/login",
        json={"username": "tester", "password": "SyntheticPassphrase123!"},
    )
    assert login2.status_code == 200
    assert (
        client.post(
            "/api/v1/auth/password",
            headers=h1,
            json={
                "current_password": "SyntheticPassphrase123!",
                "new_password": "NewSyntheticPassword456!",
            },
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me", headers=h1).status_code == 200
    assert client2.get("/api/v1/auth/me").status_code == 401
    with db.transaction() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1


def test_key_rotation_sidecar_guard_and_old_key_rejected(client, monkeypatch):
    headers = account(client)
    profile(client, headers)
    new_key = bytes(reversed(range(32)))
    wal = Path(str(db.DB_FILE) + "-wal")
    wal.write_bytes(b"synthetic-wal")
    with pytest.raises(RuntimeError, match="sidecar"):
        db.rotate_key(new_key)
    wal.unlink()
    db.rotate_key(new_key)
    with pytest.raises(RuntimeError, match="cannot be decrypted"):
        migrate_and_seed()
    monkeypatch.setenv("KITPRO_DATA_KEY", base64.urlsafe_b64encode(new_key).decode())
    migrate_and_seed()
    assert (
        client.get("/api/v1/profiles", headers=headers).json()[0]["name"]
        == "Synthetic Example"
    )


def test_backup_restore_wrong_key_and_wal_guard(client, tmp_path, monkeypatch):
    from scripts.backup import verify

    headers = account(client)
    profile(client, headers)
    archive = tmp_path / "synthetic.kppbackup"
    backup(str(archive))
    info = verify(str(archive))
    assert info["ok"] is True and info["schema_version"] == 17

    # Ciphertext bit-flip rejected by AES-256-GCM
    corrupt = tmp_path / "corrupt.kppbackup"
    data = bytearray(archive.read_bytes())
    data[-5] ^= 0xFF
    corrupt.write_bytes(bytes(data))
    with pytest.raises(Exception):
        verify(str(corrupt))

    # Truncated archive rejected
    trunc = tmp_path / "trunc.kppbackup"
    trunc.write_bytes(archive.read_bytes()[:15])
    with pytest.raises(ValueError, match="truncated"):
        verify(str(trunc))

    # Header/magic tampering rejected
    bad_magic = tmp_path / "bad_magic.kppbackup"
    bad_magic.write_bytes(b"BADMAGIC1" + archive.read_bytes()[9:])
    with pytest.raises(ValueError, match="Not a KITPro"):
        verify(str(bad_magic))

    # Symlink refusal on read and write
    sym_in = tmp_path / "sym_in.kppbackup"
    sym_in.symlink_to(archive)
    with pytest.raises(ValueError, match="symlink"):
        verify(str(sym_in))
    sym_out = tmp_path / "sym_out.kppbackup"
    sym_out.symlink_to(tmp_path / "target.kppbackup")
    with pytest.raises(ValueError, match="symlink"):
        backup(str(sym_out))

    # Sidecar guard & wrong-key rejection
    wal = Path(str(db.DB_FILE) + "-wal")
    wal.write_bytes(b"synthetic-wal")
    with pytest.raises(RuntimeError, match="sidecar"):
        restore(str(archive), replace=True)
    wal.unlink()
    wrong_key = base64.urlsafe_b64encode(bytes(reversed(range(32)))).decode()
    monkeypatch.setenv("KITPRO_DATA_KEY", wrong_key)
    with pytest.raises(Exception):
        restore(str(archive), replace=True)


def test_purge_history_and_profile_force_delete(client):
    headers = account(client)
    person = profile(client, headers)
    brokers = [
        b
        for b in client.get("/api/v1/brokers?place=california", headers=headers).json()
        if b["email"] and not b["id"].startswith("app-")
    ][:2]
    r_old_closed = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": brokers[0]["id"]},
    ).json()
    r_active = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": brokers[1]["id"]},
    ).json()
    client.post(f"/api/v1/requests/{r_old_closed['id']}/approve", headers=headers)
    client.post(
        f"/api/v1/requests/{r_old_closed['id']}/mark-sent",
        headers=headers,
        json={"evidence": "Synthetic sent"},
    )
    client.post(
        f"/api/v1/requests/{r_old_closed['id']}/verify",
        headers=headers,
        json={"result": "confirmed", "evidence": "Synthetic confirmed"},
    )
    old_date = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    with db.transaction() as conn:
        conn.execute(
            "UPDATE requests SET created_at=? WHERE id IN (?,?)",
            (old_date, r_old_closed["id"], r_active["id"]),
        )
    assert (
        client.post(
            "/api/v1/settings/purge",
            headers=headers,
            json={"older_than_days": 30, "confirm": False},
        ).status_code
        == 422
    )
    purged = client.post(
        "/api/v1/settings/purge",
        headers=headers,
        json={"older_than_days": 30, "confirm": True},
    )
    assert purged.status_code == 200 and purged.json()["deleted"] == 1
    remaining = client.get("/api/v1/requests", headers=headers).json()
    assert [r["id"] for r in remaining] == [r_active["id"]]
    assert (
        client.delete(f"/api/v1/profiles/{person['id']}", headers=headers).status_code
        == 409
    )
    assert (
        client.delete(
            f"/api/v1/profiles/{person['id']}?force=true", headers=headers
        ).status_code
        == 200
    )
    with sqlite3.connect(db.DB_FILE) as conn:
        assert conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0
