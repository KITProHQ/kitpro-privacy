"""Phase 2 security and workflow regression coverage with synthetic records."""

import base64
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from backend import db
from backend.main import migrate_and_seed
from scripts.backup import backup, restore
from tests.integration.test_workflows import (
    LocalClient,
    account,
    broker,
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


def test_encryption_key_boundary_and_profile_delete(client, monkeypatch):
    headers = account(client)
    person = profile(client, headers)
    with sqlite3.connect(db.DB_FILE) as conn:
        raw = conn.execute(
            "SELECT name,email FROM profiles WHERE id=?", (person["id"],)
        ).fetchone()
        assert all(
            isinstance(value, bytes)
            and b"Synthetic" not in value
            and b"synthetic@" not in value
            for value in raw
        )
    assert (
        client.get("/api/v1/profiles", headers=headers).json()[0]["name"]
        == "Synthetic Example"
    )
    wrong = base64.urlsafe_b64encode(bytes(reversed(range(32)))).decode()
    monkeypatch.setenv("KITPRO_DATA_KEY", wrong)
    with pytest.raises(Exception):
        migrate_and_seed()
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    assert (
        client.delete(f"/api/v1/profiles/{person['id']}", headers=headers).status_code
        == 200
    )
    with sqlite3.connect(db.DB_FILE) as conn:
        assert conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] == 0


def test_registry_preview_apply_rollback_preserves_history(client):
    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    request = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    ).json()
    candidate = {
        "source_name": "Synthetic local fixture",
        "source_url": "https://example.test/registry",
        "revision": "fixture-2",
        "brokers": [
            {
                "id": company["id"],
                "name": company["name"],
                "email": company["email"],
                "website": "https://example.test/changed",
                "source": "Synthetic fixture",
            }
        ],
    }
    preview = client.post("/api/v1/registry/preview", headers=headers, json=candidate)
    assert preview.status_code == 200, preview.text
    staged = preview.json()
    assert staged["counts"]["updated"] == 1
    path = f"/api/v1/registry/imports/{staged['import_id']}"
    assert (
        client.post(
            path + "/apply", headers=headers, json={"digest": "0" * 64}
        ).status_code
        == 409
    )
    assert (
        client.post(
            path + "/apply", headers=headers, json={"digest": staged["digest"]}
        ).status_code
        == 200
    )
    detail = client.get(f"/api/v1/brokers/{company['id']}", headers=headers).json()
    assert detail["website"] == "https://example.test/changed"
    assert detail["requests"][0]["ref"] == request["ref"]
    assert client.post(path + "/rollback", headers=headers).status_code == 200
    restored = client.get(f"/api/v1/brokers/{company['id']}", headers=headers).json()
    assert restored["website"] == company["website"]
    assert restored["requests"][0]["ref"] == request["ref"]


def test_manual_form_and_persistent_reminders(client):
    headers = account(client)
    person = profile(client, headers)
    staged = client.post(
        "/api/v1/registry/preview",
        headers=headers,
        json={
            "source_name": "Synthetic local fixture",
            "revision": "form-1",
            "brokers": [
                {
                    "id": "synthetic-form",
                    "name": "Synthetic Form Broker",
                    "delete_url": "https://example.test/optout",
                    "source": "Synthetic fixture",
                }
            ],
        },
    ).json()
    assert (
        client.post(
            f"/api/v1/registry/imports/{staged['import_id']}/apply",
            headers=headers,
            json={"digest": staged["digest"]},
        ).status_code
        == 200
    )
    form = {"id": "synthetic-form"}
    request = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": form["id"]},
    )
    assert request.status_code == 200, request.text
    request = request.json()
    assert request["method"] == "manual_form"
    path = f"/api/v1/requests/{request['id']}"
    assert (
        client.post(
            path + "/manual-step",
            headers=headers,
            json={"step": "opened", "evidence": "Synthetic visit"},
        ).status_code
        == 409
    )
    assert client.post(path + "/approve", headers=headers).status_code == 200
    assert client.post(path + "/send", headers=headers).status_code == 409
    assert (
        client.post(
            path + "/manual-step",
            headers=headers,
            json={
                "step": "verification_requested",
                "evidence": "Synthetic verification notice",
            },
        ).status_code
        == 200
    )
    assert (
        client.post(
            path + "/manual-step",
            headers=headers,
            json={"step": "submitted", "evidence": "Synthetic local form receipt"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            path + "/manual-step",
            headers=headers,
            json={"step": "submitted", "evidence": "Duplicate"},
        ).status_code
        == 409
    )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE requests SET due_at=? WHERE id=?",
            (
                (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                request["id"],
            ),
        )
    assert client.post("/api/v1/reminders/scan", headers=headers).json()["created"] == 1
    assert client.post("/api/v1/reminders/scan", headers=headers).json()["created"] == 0
    migrate_and_seed()  # Simulate process startup against the same database.
    reminders = client.get("/api/v1/reminders", headers=headers).json()
    assert len(reminders) == 1
    draft = client.post(path + "/follow-up", headers=headers)
    assert draft.status_code == 200, draft.text
    assert (
        client.post(path + "/follow-up", headers=headers).json()["id"]
        == draft.json()["id"]
    )
    assert (
        client.put(
            f"/api/v1/follow-ups/{draft.json()['id']}",
            headers=headers,
            json={"subject": "Synthetic reminder", "body": "Synthetic follow-up body"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/follow-ups/{draft.json()['id']}/mark-sent",
            headers=headers,
            json={"evidence": "Synthetic manual note"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/follow-ups/{draft.json()['id']}/mark-sent",
            headers=headers,
            json={"evidence": "Duplicate"},
        ).status_code
        == 409
    )
    assert (
        client.get("/api/v1/follow-ups/history", headers=headers).json()[0]["status"]
        == "sent"
    )
    with sqlite3.connect(db.DB_FILE) as conn:
        assert (
            b"Synthetic follow-up body"
            not in conn.execute(
                "SELECT body FROM followup_events WHERE id=?", (draft.json()["id"],)
            ).fetchone()[0]
        )


def test_key_rotation_preserves_data(client, monkeypatch):
    headers = account(client)
    profile(client, headers)
    new_key = bytes(reversed(range(32)))
    db.rotate_key(new_key)
    monkeypatch.setenv("KITPRO_DATA_KEY", base64.urlsafe_b64encode(new_key).decode())
    migrate_and_seed()
    assert (
        client.get("/api/v1/profiles", headers=headers).json()[0]["email"]
        == "synthetic@example.com"
    )


def test_encrypted_backup_restore_and_tamper_detection(client, tmp_path):
    headers = account(client)
    profile(client, headers)
    archive = tmp_path / "synthetic.kppbackup"
    backup(str(archive))
    assert b"synthetic@example.com" not in archive.read_bytes()
    corrupted = tmp_path / "corrupt.kppbackup"
    raw = bytearray(archive.read_bytes())
    raw[-1] ^= 1
    corrupted.write_bytes(raw)
    with pytest.raises(Exception):
        restore(str(corrupted), replace=True)
    restore(str(archive), replace=True)
    assert list(tmp_path.glob("privacy.sqlite3.pre-restore-*"))
    assert (
        client.get("/api/v1/profiles", headers=headers).json()[0]["name"]
        == "Synthetic Example"
    )


def test_untrusted_mail_parser_skips_html_attachments_and_malformed():
    from email.message import EmailMessage

    from backend.mail_import import plain_message

    msg = EmailMessage()
    msg["Subject"] = "Synthetic reply"
    msg.set_content("A synthetic response")
    msg.add_attachment(
        b"SECRET ATTACHMENT",
        maintype="application",
        subtype="octet-stream",
        filename="test.bin",
    )
    parsed = plain_message(msg.as_bytes(), "localhost", b"1")
    assert parsed and "SECRET ATTACHMENT" not in parsed[2]
    html = EmailMessage()
    html.set_content("<script>bad()</script>", subtype="html")
    assert plain_message(html.as_bytes(), "localhost", b"2") is None
    assert plain_message(b"x" * 120_001, "localhost", b"3") is None


def test_smtp_failure_is_uncertain_and_cannot_retransmit(client, monkeypatch):
    from backend import main

    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    request = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    ).json()
    path = f"/api/v1/requests/{request['id']}"
    assert (
        client.put(
            path + "/draft",
            headers=headers,
            json={"subject": "Bad\nHeader", "body": "Synthetic"},
        ).status_code
        == 422
    )
    client.post(path + "/approve", headers=headers)
    for key, value in {
        "KITPRO_SMTP_HOST": "localhost",
        "KITPRO_SMTP_USER": "synthetic",
        "KITPRO_SMTP_PASSWORD": "synthetic",
        "KITPRO_SMTP_FROM": "synthetic@example.test",
    }.items():
        monkeypatch.setenv(key, value)

    class FailingSMTP:
        def __init__(self, *args, **kwargs):
            raise OSError("synthetic connection failure")

    monkeypatch.setattr(
        main,
        "_qualification_state",
        lambda *a: {"smtp_qualified": True, "imap_qualified": True},
    )
    assert (
        client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"acknowledge": True, "delivery_enabled": True},
        ).status_code
        == 200
    )
    monkeypatch.setattr(main.smtplib, "SMTP", FailingSMTP)
    assert client.post(path + "/send", headers=headers).status_code == 502
    assert client.get(path, headers=headers).json()["status"] == "delivery_uncertain"
    assert client.post(path + "/send", headers=headers).status_code == 409


def test_imap_auth_failure_and_secret_file_error(client, monkeypatch):
    import imaplib

    from backend import main

    headers = account(client)
    for key, value in {
        "KITPRO_IMAP_HOST": "localhost",
        "KITPRO_IMAP_USER": "synthetic",
        "KITPRO_IMAP_PASSWORD": "synthetic",
    }.items():
        monkeypatch.setenv(key, value)

    class FailingIMAP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, *args):
            raise imaplib.IMAP4.error("synthetic auth failure")

    monkeypatch.setattr(
        main,
        "_qualification_state",
        lambda *a: {"smtp_qualified": True, "imap_qualified": True},
    )
    assert (
        client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"acknowledge": True, "imap_enabled": True},
        ).status_code
        == 200
    )
    monkeypatch.setattr(main.imaplib, "IMAP4_SSL", FailingIMAP)
    assert client.post("/api/v1/inbox/import", headers=headers).status_code == 502
    assert client.get("/api/v1/inbox", headers=headers).json() == []
    monkeypatch.setenv(
        "KITPRO_IMAP_PASSWORD_FILE", "/tmp/nonexistent-kitpro-synthetic-secret"
    )
    assert client.post("/api/v1/inbox/import", headers=headers).status_code == 503


def test_legacy_plaintext_migration_is_transactional(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    with sqlite3.connect(db.DB_FILE) as conn:
        conn.execute(
            "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        conn.executescript(db.MIGRATIONS[0])
        conn.execute("INSERT INTO schema_migrations VALUES (1,'synthetic')")
        conn.execute(
            "INSERT INTO profiles(name,email,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?)",
            (
                "Synthetic Legacy",
                "legacy@example.test",
                "california",
                0,
                1,
                "synthetic",
            ),
        )
    db.migrate()
    with sqlite3.connect(db.DB_FILE) as conn:
        name, email = conn.execute("SELECT name,email FROM profiles").fetchone()
        assert name.startswith(b"KITPROE1") and email.startswith(b"KITPROE1")
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 17
        )
    with db.transaction() as conn:
        assert (
            conn.execute("SELECT name FROM profiles").fetchone()["name"]
            == "Synthetic Legacy"
        )
