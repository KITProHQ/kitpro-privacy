"""Mail protocol qualification against separate, isolated SMTP & IMAP servers."""

from __future__ import annotations

import base64
import json
from email.message import EmailMessage
from pathlib import Path

import pytest

from backend import db
from backend.main import migrate_and_seed
from tests.integration.mail_servers import IsolatedServer, generate_tls_bundle
from tests.integration.test_workflows import (
    LocalClient,
    account,
    broker,
    profile,
    seed_synthetic_brokers,
)


@pytest.fixture
def env_client(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setenv(
        "KITPRO_SETUP_TOKEN", "synthetic-setup-token-that-is-long-enough"
    )
    data_dir = tmp_path / "data"
    monkeypatch.setattr(db, "DATA_DIR", data_dir)
    monkeypatch.setattr(db, "DB_FILE", data_dir / "privacy.sqlite3")
    monkeypatch.setenv("KITPRO_DISABLE_BUNDLED_REGISTRY", "1")
    migrate_and_seed()
    seed_synthetic_brokers()
    return LocalClient(), tmp_path


def _add_imap_message(mailbox_dir: Path, uid: int, msg: EmailMessage) -> Path:
    path = mailbox_dir / f"{uid:04d}.json"
    path.write_text(
        json.dumps(
            {
                "uid": uid,
                "seen": False,
                "raw_b64": base64.b64encode(msg.as_bytes()).decode("ascii"),
            }
        ),
        encoding="utf-8",
    )
    return path


def _draft_and_approve(client: LocalClient, headers: dict, person: dict, company: dict):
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
    return req


def test_smtp_starttls_auth_and_delivery_to_isolated_server(env_client, monkeypatch):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    smtp_out = tmp_path / "smtp_out"
    smtp = IsolatedServer(
        "smtp",
        certs["server_cert"],
        certs["server_key"],
        "privacy-test",
        "SyntheticSmtpPass123",
        smtp_out,
    )
    try:
        headers = account(client)
        person = profile(client, headers)
        company = broker(client, headers)
        req = _draft_and_approve(client, headers, person, company)
        for k, v in {
            "KITPRO_SMTP_HOST": "127.0.0.1",
            "KITPRO_SMTP_PORT": str(smtp.port),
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
        res = client.post(f"/api/v1/requests/{req['id']}/send", headers=headers)
        assert res.status_code == 200, res.text
        assert res.json()["status"] == "sent"
        delivered = list(smtp_out.glob("*.json"))
        assert len(delivered) == 1
        payload = json.loads(delivered[0].read_text(encoding="utf-8"))
        assert company["email"] in payload["rcpt_to"][0]
        assert req["ref"] in payload["raw"]
        detail = client.get(f"/api/v1/requests/{req['id']}", headers=headers).json()
        assert detail["status"] == "sent"
        assert detail["evidence"] == "SMTP accepted message"
    finally:
        smtp.close()


def test_smtp_auth_failure_and_untrusted_tls_fail_closed(env_client, monkeypatch):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    smtp_bad_auth = IsolatedServer(
        "smtp",
        certs["server_cert"],
        certs["server_key"],
        "privacy-test",
        "ExpectedDifferentPass",
        tmp_path / "smtp_bad_auth",
    )
    smtp_untrusted = IsolatedServer(
        "smtp",
        certs["untrusted_cert"],
        certs["untrusted_key"],
        "privacy-test",
        "SyntheticSmtpPass123",
        tmp_path / "smtp_untrusted",
    )
    try:
        headers = account(client)
        person = profile(client, headers)
        brokers = client.get("/api/v1/brokers?place=california", headers=headers).json()
        email_brokers = [b for b in brokers if b["email"]][:2]
        assert len(email_brokers) == 2

        req1 = _draft_and_approve(client, headers, person, email_brokers[0])
        for k, v in {
            "KITPRO_SMTP_HOST": "127.0.0.1",
            "KITPRO_SMTP_PORT": str(smtp_bad_auth.port),
            "KITPRO_SMTP_USER": "privacy-test",
            "KITPRO_SMTP_PASSWORD": "WrongPassword",
            "KITPRO_SMTP_FROM": "privacy@example.test",
            "KITPRO_MAIL_CA_FILE": str(certs["ca_cert"]),
        }.items():
            monkeypatch.setenv(k, v)
        from backend import main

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
        assert (
            client.post(
                f"/api/v1/requests/{req1['id']}/send", headers=headers
            ).status_code
            == 502
        )
        assert (
            client.get(f"/api/v1/requests/{req1['id']}", headers=headers).json()[
                "status"
            ]
            == "delivery_uncertain"
        )
        assert (
            client.post(
                f"/api/v1/requests/{req1['id']}/send", headers=headers
            ).status_code
            == 409
        )

        req2 = _draft_and_approve(client, headers, person, email_brokers[1])
        # Resolving req1 and resuming delivery is required before another SMTP attempt.
        assert (
            client.post(
                f"/api/v1/requests/{req1['id']}/resolve-uncertain",
                headers=headers,
                json={"outcome": "not_sent", "evidence": "Auth rejected before DATA"},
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
        monkeypatch.setenv("KITPRO_SMTP_PORT", str(smtp_untrusted.port))
        monkeypatch.setenv("KITPRO_SMTP_PASSWORD", "SyntheticSmtpPass123")
        assert (
            client.post(
                f"/api/v1/requests/{req2['id']}/send", headers=headers
            ).status_code
            == 502
        )
        assert (
            client.get(f"/api/v1/requests/{req2['id']}", headers=headers).json()[
                "status"
            ]
            == "delivery_uncertain"
        )
        assert list((tmp_path / "smtp_untrusted").glob("*.json")) == []
    finally:
        smtp_bad_auth.close()
        smtp_untrusted.close()


def test_smtp_mid_delivery_drop_and_operator_recovery(env_client, monkeypatch):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    smtp_drop = IsolatedServer(
        "smtp",
        certs["server_cert"],
        certs["server_key"],
        "privacy-test",
        "SyntheticSmtpPass123",
        tmp_path / "smtp_drop",
        fail_mode="mid_data",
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
            "KITPRO_SMTP_PORT": str(smtp_drop.port),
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
        assert (
            client.post(
                f"/api/v1/requests/{req1['id']}/send", headers=headers
            ).status_code
            == 502
        )
        # Delivery is now suspended while req1 is delivery_uncertain.
        assert (
            client.post(
                f"/api/v1/requests/{req2['id']}/send", headers=headers
            ).status_code
            == 409
        )

        # Recover req1 as NOT sent -> returns to draft and requires explicit re-approval
        r_not_sent = client.post(
            f"/api/v1/requests/{req1['id']}/resolve-uncertain",
            headers=headers,
            json={"outcome": "not_sent", "evidence": "Provider sent folder empty"},
        )
        assert r_not_sent.status_code == 200
        assert r_not_sent.json()["status"] == "draft"
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={"resume_delivery": True},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/requests/{req1['id']}/send", headers=headers
            ).status_code
            == 409
        )
        assert (
            client.post(
                f"/api/v1/requests/{req2['id']}/send", headers=headers
            ).status_code
            == 502
        )

        # Recover req2 as sent -> moves to sent with due_at and encrypted evidence
        r_sent = client.post(
            f"/api/v1/requests/{req2['id']}/resolve-uncertain",
            headers=headers,
            json={"outcome": "sent", "evidence": "Confirmed in provider Sent folder"},
        )
        assert r_sent.status_code == 200
        assert r_sent.json()["status"] == "sent"
        detail2 = client.get(f"/api/v1/requests/{req2['id']}", headers=headers).json()
        assert detail2["status"] == "sent" and detail2["due_at"] is not None
        assert (
            client.post(
                f"/api/v1/requests/{req2['id']}/resolve-uncertain",
                headers=headers,
                json={"outcome": "not_sent", "evidence": "Already resolved"},
            ).status_code
            == 409
        )
    finally:
        smtp_drop.close()


def test_imap_tls_import_association_dedup_and_safety(env_client, monkeypatch):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    mailbox_dir = tmp_path / "imap_box"
    mailbox_dir.mkdir()
    imap_log = tmp_path / "imap.log"
    imap = IsolatedServer(
        "imap",
        certs["server_cert"],
        certs["server_key"],
        "imap-test",
        "SyntheticImapPass123",
        mailbox_dir,
        log_file=imap_log,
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
        client.post(
            f"/api/v1/requests/{req1['id']}/mark-sent",
            headers=headers,
            json={"evidence": "Sent 1"},
        )
        client.post(
            f"/api/v1/requests/{req2['id']}/mark-sent",
            headers=headers,
            json={"evidence": "Sent 2"},
        )

        # 1. Valid plain-text reply with Message-ID + attachment (attachment must be ignored)
        m1 = EmailMessage()
        m1["Subject"] = f"Re: {req1['ref']}"
        m1["From"] = "privacy@broker1.example.test"
        m1["Message-ID"] = "<reply-1@broker1.example.test>"
        m1.set_content("We have deleted your personal information.")
        m1.add_attachment(
            b"UNTRUSTED_ATTACHMENT",
            maintype="application",
            subtype="octet-stream",
            filename="evil.bin",
        )
        p1 = _add_imap_message(mailbox_dir, 101, m1)

        # 2. Valid plain-text reply WITHOUT Message-ID (must dedup via UID fallback)
        m2 = EmailMessage()
        m2["Subject"] = "Broker 2 update"
        m2["From"] = "privacy@broker2.example.test"
        m2.set_content(f"Regarding {req2['ref']}: please verify your identity.")
        _add_imap_message(mailbox_dir, 102, m2)

        # 3. Ambiguous message referencing BOTH requests -> must be skipped
        m3 = EmailMessage()
        m3["Subject"] = "Ambiguous"
        m3["From"] = "other@example.test"
        m3["Message-ID"] = "<ambig@example.test>"
        m3.set_content(f"{req1['ref']} and {req2['ref']}")
        _add_imap_message(mailbox_dir, 103, m3)

        # 4. HTML-only message -> must be skipped
        m4 = EmailMessage()
        m4["Subject"] = f"Re: {req1['ref']}"
        m4["From"] = "html@example.test"
        m4["Message-ID"] = "<html@example.test>"
        m4.set_content("<script>alert(1)</script>", subtype="html")
        _add_imap_message(mailbox_dir, 104, m4)

        # 5. Unmatched ref -> must be skipped
        m5 = EmailMessage()
        m5["Subject"] = "Unrelated KPP-NOTFOUND"
        m5["From"] = "spam@example.test"
        m5["Message-ID"] = "<spam@example.test>"
        m5.set_content("Hello")
        _add_imap_message(mailbox_dir, 105, m5)

        for k, v in {
            "KITPRO_IMAP_HOST": "127.0.0.1",
            "KITPRO_IMAP_PORT": str(imap.port),
            "KITPRO_IMAP_USER": "imap-test",
            "KITPRO_IMAP_PASSWORD": "SyntheticImapPass123",
            "KITPRO_MAIL_CA_FILE": str(certs["ca_cert"]),
            "KITPRO_ALLOW_LOCAL_MAIL_HOSTS": "127.0.0.1",
        }.items():
            monkeypatch.setenv(k, v)

        assert (
            client.post("/api/v1/mailbox/test-imap", headers=headers).json()["ok"]
            is True
        )
        assert (
            client.post(
                "/api/v1/settings/mail-safety",
                headers=headers,
                json={"acknowledge": True, "imap_enabled": True},
            ).status_code
            == 200
        )
        res1 = client.post("/api/v1/inbox/import", headers=headers)
        assert res1.status_code == 200, res1.text
        assert res1.json()["imported"] == 2

        # Duplicate prevention: second run must import 0 even for message without Message-ID
        res2 = client.post("/api/v1/inbox/import", headers=headers)
        assert res2.status_code == 200
        assert res2.json()["imported"] == 0

        inbox = client.get("/api/v1/inbox", headers=headers).json()
        assert len(inbox) == 2
        bodies = {item["ref"]: item["body"] for item in inbox}
        assert "UNTRUSTED_ATTACHMENT" not in bodies[req1["ref"]]
        assert "deleted your personal information" in bodies[req1["ref"]]
        assert "verify your identity" in bodies[req2["ref"]]

        # Verify BODY.PEEK[] left message unseen on the IMAP server
        assert json.loads(p1.read_text(encoding="utf-8"))["seen"] is False
        assert "BODY.PEEK[]" in imap_log.read_text(encoding="utf-8")
    finally:
        imap.close()


def test_imap_auth_and_tls_failures_fail_closed(env_client, monkeypatch):
    client, tmp_path = env_client
    certs = generate_tls_bundle(tmp_path / "tls")
    imap_untrusted = IsolatedServer(
        "imap",
        certs["untrusted_cert"],
        certs["untrusted_key"],
        "imap-test",
        "SyntheticImapPass123",
        tmp_path / "imap_untrusted",
    )
    try:
        headers = account(client)
        for k, v in {
            "KITPRO_IMAP_HOST": "127.0.0.1",
            "KITPRO_IMAP_PORT": str(imap_untrusted.port),
            "KITPRO_IMAP_USER": "imap-test",
            "KITPRO_IMAP_PASSWORD": "SyntheticImapPass123",
            "KITPRO_MAIL_CA_FILE": str(certs["ca_cert"]),
        }.items():
            monkeypatch.setenv(k, v)
        from backend import main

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
        assert client.post("/api/v1/inbox/import", headers=headers).status_code == 502
        assert client.get("/api/v1/inbox", headers=headers).json() == []
    finally:
        imap_untrusted.close()
