"""Integration tests for Phase 8 integrated mailbox setup, diagnostics, inbox sync, and follow-up SMTP delivery."""

from __future__ import annotations

import base64
import sqlite3
from email.message import EmailMessage

from backend import crypto, db
from tests.integration.mail_servers import IsolatedServer, generate_tls_bundle
from tests.integration.test_mail_protocols import _add_imap_message, env_client  # noqa: F401
from tests.integration.test_workflows import account, broker, profile


def test_provider_catalog_oauth_rejection_ssrf_and_encrypted_credentials(
    env_client,  # noqa: F811
    monkeypatch,
):
    client, _tmp_path = env_client
    headers = account(client)

    providers = client.get("/api/v1/mailbox/providers", headers=headers).json()
    ids = {p["id"]: p for p in providers["providers"]}
    assert set(ids.keys()) == {
        "gmail",
        "google_workspace",
        "outlook",
        "microsoft_365",
        "yahoo",
        "icloud",
        "proton_bridge",
        "custom",
    }
    assert ids["outlook"]["support"] == "oauth_required"
    assert ids["microsoft_365"]["support"] == "oauth_required"

    # Outlook / M365 Basic Auth must be rejected with 422.
    assert (
        client.put(
            "/api/v1/mailbox",
            headers=headers,
            json={
                "provider": "outlook",
                "mailbox_email": "user@example.com",
                "smtp_host": "smtp-mail.outlook.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_user": "user@example.com",
                "smtp_password": "not-allowed-password",
            },
        ).status_code
        == 422
    )

    # Loopback / private mail hosts must be blocked without KITPRO_ALLOW_LOCAL_MAIL_HOSTS.
    assert (
        client.put(
            "/api/v1/mailbox",
            headers=headers,
            json={
                "provider": "custom",
                "mailbox_email": "privacy@example.com",
                "smtp_host": "127.0.0.1",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_user": "privacy@example.com",
                "smtp_password": "SyntheticSecretPassword123",
            },
        ).status_code
        == 422
    )

    # Allow 127.0.0.1 for local isolated testing and save encrypted mailbox.
    monkeypatch.setenv("KITPRO_ALLOW_LOCAL_MAIL_HOSTS", "127.0.0.1")
    saved = client.put(
        "/api/v1/mailbox",
        headers=headers,
        json={
            "provider": "custom",
            "mailbox_email": "privacy@example.com",
            "smtp_host": "127.0.0.1",
            "smtp_port": 587,
            "smtp_security": "starttls",
            "smtp_user": "privacy@example.com",
            "smtp_password": "SyntheticSecretPassword123",
            "imap_host": "127.0.0.1",
            "imap_port": 993,
            "imap_security": "ssl",
        },
    )
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["source"] == "database"
    assert body["smtp_password_set"] is True
    assert "smtp_password" not in body
    assert "imap_password" not in body
    assert "SyntheticSecretPassword123" not in saved.text

    # Raw SQLite bytes must not contain plaintext password or email.
    with sqlite3.connect(db.DB_FILE) as conn:
        raw_email, raw_pwd = conn.execute(
            "SELECT mailbox_email, smtp_password FROM mailboxes WHERE id=1"
        ).fetchone()
        assert isinstance(raw_email, bytes) and b"privacy@example.com" not in raw_email
        assert (
            isinstance(raw_pwd, bytes) and b"SyntheticSecretPassword123" not in raw_pwd
        )

    # Key rotation re-encrypts mailbox credentials cleanly.
    new_key = bytes(reversed(range(32)))
    db.rotate_key(new_key)
    monkeypatch.setenv("KITPRO_DATA_KEY", base64.urlsafe_b64encode(new_key).decode())
    assert (
        client.get("/api/v1/mailbox", headers=headers).json()["mailbox_email"]
        == "privacy@example.com"
    )

    # Delete mailbox disables mail delivery and removes DB credentials.
    assert client.delete("/api/v1/mailbox", headers=headers).status_code == 200
    assert client.get("/api/v1/mailbox", headers=headers).json()["source"] == "none"


def test_connection_diagnostics_and_end_to_end_db_mailbox_correspondence(
    env_client,  # noqa: F811
    monkeypatch,
):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    smtp_out = tmp_path / "smtp_out"
    imap_dir = tmp_path / "imap_box"
    smtp = IsolatedServer(
        "smtp",
        certs["server_cert"],
        certs["server_key"],
        "privacy-box@example.com",
        "SyntheticBridgePass123",
        smtp_out,
    )
    imap = IsolatedServer(
        "imap",
        certs["server_cert"],
        certs["server_key"],
        "privacy-box@example.com",
        "SyntheticBridgePass123",
        imap_dir,
    )
    try:
        monkeypatch.setenv("KITPRO_ALLOW_LOCAL_MAIL_HOSTS", "localhost")
        monkeypatch.setenv("KITPRO_MAIL_CA_FILE", str(certs["ca_cert"]))

        headers = account(client)
        person = profile(client, headers)
        company = broker(client, headers)

        assert (
            client.put(
                "/api/v1/mailbox",
                headers=headers,
                json={
                    "provider": "custom",
                    "mailbox_email": "privacy-box@example.com",
                    "smtp_host": "localhost",
                    "smtp_port": smtp.port,
                    "smtp_security": "starttls",
                    "smtp_user": "privacy-box@example.com",
                    "smtp_password": "SyntheticBridgePass123",
                    "imap_host": "localhost",
                    "imap_port": imap.port,
                    "imap_security": "ssl",
                },
            ).status_code
            == 200
        )

        # Default SMTP connection test sends 0 emails.
        t_smtp = client.post(
            "/api/v1/mailbox/test-smtp", headers=headers, json={"send_self_test": False}
        )
        assert t_smtp.status_code == 200 and t_smtp.json()["ok"] is True, t_smtp.json()
        assert t_smtp.json()["self_test_sent"] is False
        assert list(smtp_out.glob("*.json")) == []

        # Self-test requires explicit confirmation.
        assert (
            client.post(
                "/api/v1/mailbox/test-smtp",
                headers=headers,
                json={"send_self_test": True, "confirm_self_test": False},
            ).status_code
            == 422
        )
        t_self = client.post(
            "/api/v1/mailbox/test-smtp",
            headers=headers,
            json={"send_self_test": True, "confirm_self_test": True},
        )
        assert t_self.status_code == 200 and t_self.json()["self_test_sent"] is True
        assert len(list(smtp_out.glob("*.json"))) == 1

        # IMAP connection test succeeds read-only.
        t_imap = client.post("/api/v1/mailbox/test-imap", headers=headers)
        assert t_imap.status_code == 200 and t_imap.json()["ok"] is True

        # Enable mail delivery & IMAP after acknowledging risks.
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={
                    "acknowledge": True,
                    "delivery_enabled": True,
                    "imap_enabled": True,
                },
            ).status_code
            == 200
        )

        # Draft, approve, and send initial request using DB mailbox.
        req = client.post(
            "/api/v1/requests",
            headers=headers,
            json={"profile_id": person["id"], "broker_id": company["id"]},
        ).json()
        assert (
            client.post(
                f"/api/v1/requests/{req['id']}/approve", headers=headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/requests/{req['id']}/send", headers=headers
            ).status_code
            == 200
        )
        assert len(list(smtp_out.glob("*.json"))) == 2

        # Add matching reply and unmatched message to IMAP server, then sync.
        m1 = EmailMessage()
        m1["Subject"] = f"Re: {req['ref']}"
        m1["From"] = "privacy@example.test"
        m1["Message-ID"] = "<reply-db-1@example.test>"
        m1.set_content("Please verify your identity before we proceed.")
        _add_imap_message(imap_dir, 101, m1)

        m2 = EmailMessage()
        m2["Subject"] = "Unmatched newsletter"
        m2["From"] = "news@example.test"
        m2["Message-ID"] = "<unmatched@example.test>"
        m2.set_content("Hello")
        _add_imap_message(imap_dir, 102, m2)

        sync_res = client.post("/api/v1/inbox/import", headers=headers)
        assert sync_res.status_code == 200
        assert sync_res.json()["imported"] == 1
        assert sync_res.json()["skipped_unmatched"] == 1

        # Draft, approve, and send follow-up via SMTP.
        fu = client.post(
            f"/api/v1/requests/{req['id']}/follow-up", headers=headers
        ).json()
        assert (
            client.post(
                f"/api/v1/follow-ups/{fu['id']}/approve", headers=headers
            ).status_code
            == 200
        )
        fu_send = client.post(f"/api/v1/follow-ups/{fu['id']}/send", headers=headers)
        assert fu_send.status_code == 200 and fu_send.json()["status"] == "sent"
        assert len(list(smtp_out.glob("*.json"))) == 3

        detail = client.get(f"/api/v1/requests/{req['id']}", headers=headers).json()
        assert len(detail["responses"]) == 1
        assert len(detail["followups"]) == 1
        assert detail["followups"][0]["status"] == "sent"
    finally:
        smtp.close()
        imap.close()


def test_followup_quota_rejection_suspends_delivery_and_persists_across_reconfig(
    env_client,  # noqa: F811
    monkeypatch,
):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    smtp_quota = IsolatedServer(
        "smtp",
        certs["server_cert"],
        certs["server_key"],
        "privacy-box@example.com",
        "SyntheticBridgePass123",
        tmp_path / "smtp_quota",
        fail_mode="quota_reject",
    )
    try:
        monkeypatch.setenv("KITPRO_ALLOW_LOCAL_MAIL_HOSTS", "localhost")
        monkeypatch.setenv("KITPRO_MAIL_CA_FILE", str(certs["ca_cert"]))
        headers = account(client)
        person = profile(client, headers)
        company = broker(client, headers)

        assert (
            client.put(
                "/api/v1/mailbox",
                headers=headers,
                json={
                    "provider": "custom",
                    "mailbox_email": "privacy-box@example.com",
                    "smtp_host": "localhost",
                    "smtp_port": smtp_quota.port,
                    "smtp_security": "starttls",
                    "smtp_user": "privacy-box@example.com",
                    "smtp_password": "SyntheticBridgePass123",
                },
            ).status_code
            == 200
        )
        assert (
            client.post("/api/v1/mailbox/test-smtp", headers=headers, json={}).json()[
                "ok"
            ]
            is True
        )
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={"acknowledge": True, "delivery_enabled": True},
            ).status_code
            == 200
        )

        req = client.post(
            "/api/v1/requests",
            headers=headers,
            json={"profile_id": person["id"], "broker_id": company["id"]},
        ).json()
        assert (
            client.post(
                f"/api/v1/requests/{req['id']}/approve", headers=headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/requests/{req['id']}/mark-sent",
                headers=headers,
                json={"evidence": "Synthetic manual send"},
            ).status_code
            == 200
        )
        fu = client.post(
            f"/api/v1/requests/{req['id']}/follow-up", headers=headers
        ).json()
        assert (
            client.post(
                f"/api/v1/follow-ups/{fu['id']}/approve", headers=headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/follow-ups/{fu['id']}/send", headers=headers
            ).status_code
            == 502
        )

        safety = client.get("/api/v1/mail/safety", headers=headers).json()
        assert safety["suspended"] is True
        assert safety["unresolved_uncertain_count"] == 1

        # Rotating/replacing credentials does NOT clear suspension.
        assert (
            client.put(
                "/api/v1/mailbox",
                headers=headers,
                json={
                    "provider": "custom",
                    "mailbox_email": "privacy-box@example.com",
                    "smtp_host": "localhost",
                    "smtp_port": smtp_quota.port,
                    "smtp_security": "starttls",
                    "smtp_user": "privacy-box@example.com",
                    "smtp_password": "RotatedBridgePass456",
                },
            ).status_code
            == 200
        )
        assert (
            client.get("/api/v1/mail/safety", headers=headers).json()["suspended"]
            is True
        )

        # Resolving follow-up uncertain state allows resuming delivery.
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={"resume_delivery": True},
            ).status_code
            == 409
        )
        assert (
            client.post(
                f"/api/v1/follow-ups/{fu['id']}/resolve-uncertain",
                headers=headers,
                json={"outcome": "not_sent", "evidence": "550 quota error"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={"resume_delivery": True},
            ).status_code
            == 200
        )
    finally:
        smtp_quota.close()


def test_v9_to_v10_migration_preserves_data(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")

    db.migrate()
    secret = crypto.key()
    with sqlite3.connect(db.DB_FILE) as conn:
        conn.execute("DROP TABLE mailboxes")
        conn.execute("DELETE FROM schema_migrations WHERE version >= 10")
        conn.execute(
            "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                crypto.encrypt_with_key("Ada V9", secret),
                crypto.encrypt_with_key("adav9@example.com", secret),
                crypto.encrypt_with_key("", secret),
                crypto.encrypt_with_key("Oakland", secret),
                crypto.encrypt_with_key("CA", secret),
                crypto.encrypt_with_key("US", secret),
                "california",
                0,
                1,
                "2026-12-01T00:00:00Z",
            ),
        )
        conn.commit()
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 9
        )

    db.migrate()
    with db.transaction() as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 16
        )
        rows = db.rows(conn, "SELECT name,email FROM profiles")
        assert len(rows) == 1 and rows[0]["name"] == "Ada V9"
        assert (
            conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='mailboxes'"
            ).fetchone()
            is not None
        )
