"""Phase 12 release-candidate refinement regression tests."""

from __future__ import annotations

import imaplib
import smtplib
import socket
import ssl

from backend import mailbox
from tests.integration.test_workflows import (
    account,
    broker,
    client,  # noqa: F401
    profile,
)


def test_provider_catalog_guides_and_gmail_instructions(client):  # noqa: F811
    headers = account(client)
    res = client.get("/api/v1/mailbox/providers", headers=headers)
    assert res.status_code == 200
    providers = {p["id"]: p for p in res.json()["providers"]}
    assert set(providers) >= {
        "gmail",
        "google_workspace",
        "outlook",
        "microsoft_365",
        "yahoo",
        "icloud",
        "proton_bridge",
        "custom",
    }
    gmail = providers["gmail"]
    joined_steps = " ".join(gmail["steps"])
    assert "2-Step Verification" in joined_steps
    assert "KITPro Privacy" in joined_steps
    assert "16-character App Password" in joined_steps
    assert "smtp.gmail.com" in joined_steps
    assert "imap.gmail.com" in joined_steps
    assert any(
        "myaccount.google.com/apppasswords" in lk["url"] for lk in gmail["links"]
    )
    assert gmail["safety_note"]


def test_stage_by_stage_diagnostics_never_fabricate_or_leak_secrets(monkeypatch):
    secret_pw = "SuperSecretAppPass!1234"
    ssl_ctx = ssl.create_default_context()
    cfg = {
        "provider": "gmail",
        "mailbox_email": "u@gmail.com",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "smtp_user": "u@gmail.com",
        "smtp_password": secret_pw,
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "imap_user": "u@gmail.com",
        "imap_password": secret_pw,
    }
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 587))
        ],
    )

    # 1. Connect timeout -> dns=passed, connect=failed, tls/cert/auth=skipped
    class TimeoutSMTP:
        def __init__(self, *a, **kw):
            raise TimeoutError("timed out")

    monkeypatch.setattr(mailbox, "_PinnedSMTP", TimeoutSMTP)
    r_conn = mailbox.test_smtp_connection(cfg, ssl_ctx)
    assert r_conn["ok"] is False
    assert r_conn["failure_stage"] == "connect"
    st_map = {s["key"]: s["status"] for s in r_conn["stages"]}
    assert st_map == {
        "dns": "passed",
        "connect": "failed",
        "tls": "skipped",
        "cert": "skipped",
        "auth": "skipped",
    }
    assert r_conn["troubleshooting"]

    # 2. Cert verification failure -> dns/connect=passed, cert=failed, auth=skipped
    class CertFailSMTP:
        esmtp_features = {}

        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            pass

        def starttls(self, context=None):
            raise ssl.SSLCertVerificationError("hostname mismatch")

    monkeypatch.setattr(mailbox, "_PinnedSMTP", CertFailSMTP)
    r_cert = mailbox.test_smtp_connection(cfg, ssl_ctx)
    assert r_cert["failure_stage"] == "cert"
    st_cert = {s["key"]: s["status"] for s in r_cert["stages"]}
    assert st_cert["dns"] == "passed"
    assert st_cert["connect"] == "passed"
    assert st_cert["cert"] == "failed"
    assert st_cert["auth"] == "skipped"

    # 3. Gmail auth failure -> actionable App Password tips, zero password leakage
    class AuthFailSMTP(CertFailSMTP):
        def starttls(self, context=None):
            pass

        def login(self, user, pw):
            raise smtplib.SMTPAuthenticationError(535, b"Invalid " + pw.encode())

    monkeypatch.setattr(mailbox, "_PinnedSMTP", AuthFailSMTP)
    r_auth = mailbox.test_smtp_connection(cfg, ssl_ctx)
    assert r_auth["failure_stage"] == "auth"
    assert secret_pw not in str(r_auth)
    assert any("KITPro Privacy" in t for t in r_auth["troubleshooting"])

    # 4. Self-test recipient rejection -> failure_stage=rejection
    class RejectSMTP(AuthFailSMTP):
        def login(self, user, pw):
            pass

        def send_message(self, msg):
            raise smtplib.SMTPRecipientsRefused(
                {"u@gmail.com": (550, b"5.7.1 Rejected")}
            )

    monkeypatch.setattr(mailbox, "_PinnedSMTP", RejectSMTP)
    r_rej = mailbox.test_smtp_connection(cfg, ssl_ctx, send_self_test=True)
    assert r_rej["ok"] is False
    assert r_rej["failure_stage"] == "rejection"

    # 5. IMAP auth failure -> cert/tls passed, auth failed, mailbox skipped
    class AuthFailIMAP:
        capabilities = [b"IMAP4rev1"]

        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, user, pw):
            raise imaplib.IMAP4.error(f"bad pass {pw}")

    monkeypatch.setattr(mailbox, "_PinnedIMAPSSL", AuthFailIMAP)
    i_auth = mailbox.test_imap_connection(cfg, ssl_ctx)
    assert i_auth["failure_stage"] == "auth"
    assert secret_pw not in str(i_auth)
    assert {s["key"]: s["status"] for s in i_auth["stages"]}["mailbox"] == "skipped"


def test_qualification_gate_and_material_change_invalidation(client, monkeypatch):  # noqa: F811
    headers = account(client)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 587))
        ],
    )

    class OkSMTP:
        esmtp_features = {"auth": "PLAIN"}

        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, pw):
            pass

    class OkIMAP:
        capabilities = [b"IMAP4rev1"]

        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, user, pw):
            pass

        def select(self, folder, readonly=True):
            return ("OK", [b"1"])

    monkeypatch.setattr(mailbox, "_PinnedSMTP", OkSMTP)
    monkeypatch.setattr(mailbox, "_PinnedIMAPSSL", OkIMAP)

    # Save mailbox -> unqualified until tested
    save = client.put(
        "/api/v1/mailbox",
        headers=headers,
        json={
            "provider": "gmail",
            "mailbox_email": "synth@gmail.com",
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_security": "starttls",
            "smtp_user": "synth@gmail.com",
            "smtp_password": "abcd efgh ijkl mnop",
            "imap_host": "imap.gmail.com",
            "imap_port": 993,
            "imap_security": "ssl",
            "imap_user": "synth@gmail.com",
            "imap_password": "abcd efgh ijkl mnop",
        },
    )
    assert save.status_code == 200
    assert save.json()["smtp_qualified"] is False
    assert save.json()["imap_qualified"] is False

    # Cannot enable before passing connection tests
    assert (
        client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"acknowledge": True, "delivery_enabled": True},
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/v1/settings/mail-safety",
            headers=headers,
            json={"acknowledge": True, "imap_enabled": True},
        ).status_code
        == 409
    )

    # Pass both tests -> can enable
    assert (
        client.post("/api/v1/mailbox/test-smtp", headers=headers, json={}).json()["ok"]
        is True
    )
    assert (
        client.post("/api/v1/mailbox/test-imap", headers=headers).json()["ok"] is True
    )
    en = client.post(
        "/api/v1/settings/mail-safety",
        headers=headers,
        json={"acknowledge": True, "delivery_enabled": True, "imap_enabled": True},
    )
    assert en.status_code == 200
    assert en.json()["smtp_qualified"] is True
    assert en.json()["delivery_enabled"] is True
    assert en.json()["imap_enabled"] is True

    # Materially changing SMTP password invalidates SMTP qualification & disables delivery
    upd = client.put(
        "/api/v1/mailbox",
        headers=headers,
        json={
            "provider": "gmail",
            "mailbox_email": "synth@gmail.com",
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_security": "starttls",
            "smtp_user": "synth@gmail.com",
            "smtp_password": "new-app-password-1234",
            "imap_host": "imap.gmail.com",
            "imap_port": 993,
            "imap_security": "ssl",
            "imap_user": "synth@gmail.com",
        },
    )
    assert upd.status_code == 200
    assert upd.json()["smtp_qualified"] is False
    assert upd.json()["imap_qualified"] is True
    safety = client.get("/api/v1/mail/safety", headers=headers).json()
    assert safety["delivery_enabled"] is False
    assert safety["imap_enabled"] is True


def test_privacy_journey_derivation_skip_and_optional_steps(client):  # noqa: F811
    headers = account(client)
    init = client.get("/api/v1/onboarding", headers=headers).json()
    assert len(init["journey"]) == 12
    assert init["journey_summary"]["required_total"] == 3
    assert init["journey_summary"]["next_step_id"] == "responsible_use"

    # Cannot skip required responsible_use
    assert (
        client.put(
            "/api/v1/onboarding",
            headers=headers,
            json={"skip_step": "responsible_use"},
        ).status_code
        == 422
    )

    # Skip optional mailbox step, acknowledge responsible use, create profile & exposure
    s1 = client.put(
        "/api/v1/onboarding",
        headers=headers,
        json={"acknowledge_responsible_use": True, "skip_step": "mailbox"},
    ).json()
    by_id = {s["id"]: s for s in s1["journey"]}
    assert by_id["responsible_use"]["status"] == "completed"
    assert by_id["mailbox"]["status"] == "skipped"
    assert s1["journey_summary"]["next_step_id"] == "profile"

    person = profile(client, headers)
    comp = broker(client, headers)
    client.post(
        "/api/v1/exposures",
        headers=headers,
        json={
            "profile_id": person["id"],
            "broker_id": comp["id"],
            "status": "possible_match",
            "source_url": "https://example.com/profile",
        },
    )
    prog = client.get("/api/v1/onboarding", headers=headers).json()
    assert prog["journey_summary"]["required_completed"] == 3
    # Unskipping mailbox restores it to pending
    unskip = client.put(
        "/api/v1/onboarding",
        headers=headers,
        json={"unskip_step": "mailbox"},
    ).json()
    assert {s["id"]: s for s in unskip["journey"]}["mailbox"]["status"] == "pending"
