"""Integration tests for Phase 6 email safety, suspension, onboarding, and v7->v8 migration."""

from __future__ import annotations

import base64
import sqlite3

from backend import crypto, db
from tests.integration.mail_servers import IsolatedServer, generate_tls_bundle
from tests.integration.test_mail_protocols import env_client  # noqa: F401
from tests.integration.test_workflows import account, broker, profile


def _draft_and_approve(client, headers, person, company):
    req = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": company["id"]},
    ).json()
    assert (
        client.post(
            f"/api/v1/requests/{req['id']}/approve",
            headers=headers,
            json={"acknowledged_disclosure": True},
        ).status_code
        == 200
    )
    return req


def test_mail_disabled_by_default_even_with_env_configured(env_client, monkeypatch):  # noqa: F811
    client, _tmp_path = env_client
    headers = account(client)
    person = profile(client, headers)
    company = broker(client, headers)
    req = _draft_and_approve(client, headers, person, company)

    for k, v in {
        "KITPRO_SMTP_HOST": "127.0.0.1",
        "KITPRO_SMTP_PORT": "587",
        "KITPRO_SMTP_USER": "privacy-test",
        "KITPRO_SMTP_PASSWORD": "SyntheticSmtpPass123",
        "KITPRO_SMTP_FROM": "privacy@example.test",
        "KITPRO_IMAP_HOST": "127.0.0.1",
        "KITPRO_IMAP_PORT": "993",
        "KITPRO_IMAP_USER": "imap-test",
        "KITPRO_IMAP_PASSWORD": "SyntheticImapPass123",
    }.items():
        monkeypatch.setenv(k, v)

    safety = client.get("/api/v1/mail/safety", headers=headers).json()
    assert safety["smtp_configured"] is True
    assert safety["imap_configured"] is True
    assert safety["delivery_enabled"] is False
    assert safety["imap_enabled"] is False

    # Neither SMTP send nor IMAP import can run silently.
    assert (
        client.post(f"/api/v1/requests/{req['id']}/send", headers=headers).status_code
        == 409
    )
    assert client.post("/api/v1/inbox/import", headers=headers).status_code == 409

    # Enabling without acknowledging risks is rejected.
    assert (
        client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"delivery_enabled": True, "acknowledge": False},
        ).status_code
        == 409
    )
    # .eml export remains available without enabling SMTP.
    assert (
        client.get(f"/api/v1/requests/{req['id']}/export", headers=headers).status_code
        == 200
    )


def test_provider_quota_rejection_suspends_delivery_and_requires_resolution(
    env_client,  # noqa: F811
    monkeypatch,
):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    smtp_quota = IsolatedServer(
        "smtp",
        certs["server_cert"],
        certs["server_key"],
        "privacy-test",
        "SyntheticSmtpPass123",
        tmp_path / "smtp_quota",
        fail_mode="quota_reject",
    )
    try:
        headers = account(client)
        person = profile(client, headers)
        brokers = [
            b
            for b in client.get(
                "/api/v1/brokers?place=california", headers=headers
            ).json()
            if b["email"]
        ][:2]
        req1 = _draft_and_approve(client, headers, person, brokers[0])
        req2 = _draft_and_approve(client, headers, person, brokers[1])

        for k, v in {
            "KITPRO_SMTP_HOST": "127.0.0.1",
            "KITPRO_SMTP_PORT": str(smtp_quota.port),
            "KITPRO_SMTP_USER": "privacy-test",
            "KITPRO_SMTP_PASSWORD": "SyntheticSmtpPass123",
            "KITPRO_SMTP_FROM": "privacy@example.test",
            "KITPRO_MAIL_CA_FILE": str(certs["ca_cert"]),
            "KITPRO_ALLOW_LOCAL_MAIL_HOSTS": "127.0.0.1",
        }.items():
            monkeypatch.setenv(k, v)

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

        # 550 5.4.5 triggers delivery_uncertain + automatic suspension.
        res1 = client.post(f"/api/v1/requests/{req1['id']}/send", headers=headers)
        assert res1.status_code == 502
        assert (
            client.get(f"/api/v1/requests/{req1['id']}", headers=headers).json()[
                "status"
            ]
            == "delivery_uncertain"
        )

        safety = client.get("/api/v1/mail/safety", headers=headers).json()
        assert safety["suspended"] is True
        assert safety["unresolved_uncertain_count"] == 1
        assert len(safety["recent_deliveries"]) == 1
        assert safety["recent_deliveries"][0]["outcome"] == "provider_rejected"
        assert safety["recent_deliveries"][0]["smtp_code"] == 550

        # Subsequent send is blocked with 409 while suspended.
        assert (
            client.post(
                f"/api/v1/requests/{req2['id']}/send", headers=headers
            ).status_code
            == 409
        )

        # Resuming while delivery_uncertain exists is blocked.
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={"resume_delivery": True},
            ).status_code
            == 409
        )

        # Resolve req1, then resume delivery, then verify kill-switch disables immediately.
        assert (
            client.post(
                f"/api/v1/requests/{req1['id']}/resolve-uncertain",
                headers=headers,
                json={
                    "outcome": "not_sent",
                    "evidence": "Provider returned 550 5.4.5 quota error",
                },
            ).status_code
            == 200
        )
        resumed = client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"resume_delivery": True},
        )
        assert resumed.status_code == 200
        assert resumed.json()["suspended"] is False

        # Kill switch disables delivery immediately.
        killed = client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"delivery_enabled": False},
        )
        assert killed.status_code == 200
        assert killed.json()["delivery_enabled"] is False
        assert (
            client.post(
                f"/api/v1/requests/{req2['id']}/send", headers=headers
            ).status_code
            == 409
        )
    finally:
        smtp_quota.close()


def test_onboarding_and_checklist_persistence(env_client):  # noqa: F811
    client, _tmp_path = env_client
    headers = account(client)

    initial = client.get("/api/v1/onboarding", headers=headers).json()
    assert initial["acknowledged_at"] == ""
    assert initial["dismissed"] is False
    assert initial["checklist"]["responsible_use_acknowledged"] is False
    assert initial["checklist"]["profile_created"] is False

    ack = client.put(
        "/api/v1/onboarding",
        headers=headers,
        json={"acknowledge_responsible_use": True, "help_reviewed": True},
    ).json()
    assert ack["acknowledged_at"] != ""
    assert ack["help_reviewed_at"] != ""
    assert ack["checklist"]["responsible_use_acknowledged"] is True
    assert ack["checklist"]["mail_safety_or_help_reviewed"] is True

    person = profile(client, headers)
    company = broker(client, headers)
    _draft_and_approve(client, headers, person, company)

    progressed = client.put(
        "/api/v1/onboarding", headers=headers, json={"dismissed": True}
    ).json()
    assert progressed["dismissed"] is True
    assert progressed["checklist"]["profile_created"] is True
    assert progressed["checklist"]["drafts_prepared"] is True
    assert progressed["checklist"]["request_approved"] is True


def test_v7_to_v8_migration_preserves_data(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")

    db.migrate()
    secret = crypto.key()
    with sqlite3.connect(db.DB_FILE) as conn:
        # Roll back v8 artifacts manually to simulate an existing v7 database.
        conn.execute("DROP TABLE delivery_events")
        conn.execute("DELETE FROM schema_migrations WHERE version >= 8")
        conn.execute(
            "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                crypto.encrypt_with_key("Ada Synthetic", secret),
                crypto.encrypt_with_key("ada@example.com", secret),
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
            == 7
        )

    db.migrate()
    with db.transaction() as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 16
        )
        rows = db.rows(conn, "SELECT name,email FROM profiles")
        assert len(rows) == 1
        assert rows[0]["name"] == "Ada Synthetic"
        assert rows[0]["email"] == "ada@example.com"
        assert (
            conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='delivery_events'"
            ).fetchone()
            is not None
        )
