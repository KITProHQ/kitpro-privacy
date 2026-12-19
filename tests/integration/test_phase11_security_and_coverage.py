"""Phase 11 security-critical and branch-coverage integration tests."""

from __future__ import annotations

import base64
import http.server
import json
import os
import runpy
import shutil
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from backend import adapters, breaches, db, discovery, mailbox
from tests.integration.test_workflows import (
    account,
    client,  # noqa: F401
    profile,
)

ROOT = Path(__file__).resolve().parents[2]


def test_cli_init_env_backup_verify_restore_and_rotate_key(client, tmp_path):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)

    # 1. scripts/init_env.py in isolated tmp_path copy
    iso_root = tmp_path / "iso"
    (iso_root / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "init_env.py", iso_root / "scripts" / "init_env.py")
    (iso_root / ".env.example").write_text("KITPRO_PORT=8787\n", encoding="utf-8")
    runpy.run_path(str(iso_root / "scripts" / "init_env.py"), run_name="__main__")
    env_file = iso_root / ".env"
    assert env_file.exists()
    assert (env_file.stat().st_mode & 0o777) == 0o600
    assert "KITPRO_DATA_KEY=" in env_file.read_text()
    # Second run refuses to overwrite existing .env (O_EXCL)
    with pytest.raises(FileExistsError):
        runpy.run_path(str(iso_root / "scripts" / "init_env.py"), run_name="__main__")

    # 2. scripts/backup.py CLI: backup, verify, restore --replace
    bak = tmp_path / "cli.kppbackup"
    env = {
        **os.environ,
        "KITPRO_DATA_DIR": str(db.DATA_DIR),
        "KITPRO_DATA_KEY": os.environ["KITPRO_DATA_KEY"],
    }
    b_res = subprocess.run(
        [sys.executable, "-m", "scripts.backup", "backup", str(bak)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert bak.exists() and b_res.returncode == 0

    v_res = subprocess.run(
        [sys.executable, "-m", "scripts.backup", "verify", str(bak)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Verified backup: schema=16" in v_res.stdout

    r_res = subprocess.run(
        [sys.executable, "-m", "scripts.backup", "restore", str(bak), "--replace"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Preserved prior database at" in r_res.stdout

    # 3. scripts/rotate_key.py CLI (must differ from initial test_workflows key)
    new_key = base64.urlsafe_b64encode(bytes(reversed(range(32)))).decode("ascii")
    new_key_file = tmp_path / "new.key"
    new_key_file.write_text(new_key, encoding="ascii")
    rot = subprocess.run(
        [sys.executable, "-m", "scripts.rotate_key", str(new_key_file)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Database re-encrypted" in rot.stdout
    # Fail on second run with old key env
    bad_rot = subprocess.run(
        [sys.executable, "-m", "scripts.rotate_key", str(new_key_file)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert bad_rot.returncode == 1
    assert "Key rotation failed" in bad_rot.stderr
    # Verify data decrypts with new key
    os.environ["KITPRO_DATA_KEY"] = new_key
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT name FROM profiles WHERE id=?", (person["id"],)
        ).fetchone()
        assert row["name"] == person["name"]


def test_mailbox_ssrf_validation_and_connection_errors(monkeypatch):
    # Provider catalog & invalid inputs
    assert "gmail" in mailbox.PROVIDERS_BY_ID
    assert mailbox.PROVIDERS_BY_ID["gmail"]["id"] == "gmail"
    assert mailbox.PROVIDERS_BY_ID["custom"]["id"] == "custom"

    with pytest.raises(ValueError, match="hostname"):
        mailbox.validate_mail_host("", 587)
    with pytest.raises(ValueError, match="Port"):
        mailbox.validate_mail_host("smtp.gmail.com", 70000)

    # SSRF blocks loopback/private without KITPRO_ALLOW_LOCAL_MAIL_HOSTS
    monkeypatch.delenv("KITPRO_ALLOW_LOCAL_MAIL_HOSTS", raising=False)
    with pytest.raises(ValueError, match="restricted"):
        mailbox.validate_mail_host("127.0.0.1", 587)

    # Connection error paths against closed local port when explicitly allowed
    monkeypatch.setenv("KITPRO_ALLOW_LOCAL_MAIL_HOSTS", "127.0.0.1")
    cfg = {
        "mailbox_email": "test@example.com",
        "smtp_host": "127.0.0.1",
        "smtp_port": 1,
        "smtp_security": "starttls",
        "smtp_user": "test@example.com",
        "smtp_password": "secret",
        "imap_host": "127.0.0.1",
        "imap_port": 1,
        "imap_security": "ssl",
        "imap_user": "test@example.com",
        "imap_password": "secret",
    }
    ssl_ctx = ssl.create_default_context()
    smtp_res = mailbox.test_smtp_connection(cfg, ssl_ctx)
    assert smtp_res["ok"] is False
    imap_res = mailbox.test_imap_connection(cfg, ssl_ctx)
    assert imap_res["ok"] is False


def test_breaches_discovery_and_adapters_negative_branches(monkeypatch):
    # Breaches negative branches
    with pytest.raises(ValueError, match="External check preview supports"):
        breaches.preview_breach_check({"id": 1, "name": "A", "email": "a@b.c"}, "other")
    with pytest.raises(ValueError, match="primary email"):
        breaches.preview_breach_check(
            {"id": 1, "name": "A", "email": ""}, "xposedornot"
        )
    with pytest.raises(ValueError, match="not configured"):
        breaches.execute_breach_check(
            {"id": 1, "name": "A", "email": "a@b.c"}, "hibp", hibp_key=""
        )

    # XposedOrNot {"Error": "Not found"} and >1 MiB safety cap
    class _BreachEdgeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if "oversize" in self.path:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"x" * (1024 * 1024 + 50))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"Error": "Not found"}).encode())

        def log_message(self, format, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _BreachEdgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
        not_found = breaches.execute_breach_check(
            {"id": 1, "name": "A", "email": "none@example.com"}, "xposedornot"
        )
        assert not_found["incidents"] == []
        with pytest.raises(ValueError, match="1 MiB"):
            breaches.execute_breach_check(
                {"id": 1, "name": "A", "email": "oversize@example.com"}, "xposedornot"
            )
    finally:
        server.shutdown()
        server.server_close()

    # Discovery minimize_profile & non-HTTPS rejection
    minimized, fields = discovery.minimize_profile(
        {
            "name": "Alex",
            "email": "a@b.c",
            "city": "LA",
            "region": "CA",
            "country": "US",
        },
        ["city"],
    )
    assert set(fields) == {"name", "email", "city"}
    assert minimized["city"] == "LA" and minimized["region"] == ""
    with pytest.raises(ValueError, match="https://"):
        discovery.resolve_and_validate_ssrf_target("http://example.org/lookup")

    # Adapters non-HTTPS official_source_url & disallowed host
    bad_url_adapter = adapters.DiscoveryAdapter(
        id="bad2",
        version="1.0.0",
        name="Bad2",
        description="Bad2",
        capabilities=("public_lookup",),
        official_source_url="http://example.org",
        required_fields=("name",),
        allowed_domains=("example.org",),
    )
    with pytest.raises(ValueError, match="https://"):
        adapters.qualify_adapter(bad_url_adapter, {})
    good_adapter = adapters.get_adapter("example_people_search_reference")
    with pytest.raises(ValueError, match="allowed_domains"):
        adapters.qualify_adapter(
            good_adapter, {"target_url": "https://other.invalid/x"}
        )


def test_api_approval_invalidation_safety_gates_and_404_branches(client):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)
    brokers = client.get(
        f"/api/v1/brokers?place=california&verification=verified&profile_id={person['id']}",
        headers=headers,
    ).json()
    broker_id = brokers[0]["id"]

    # 404 branches
    assert client.get("/api/v1/requests/99999", headers=headers).status_code == 404
    assert client.get("/api/v1/exposures/99999", headers=headers).status_code == 404
    assert client.delete("/api/v1/breaches/99999", headers=headers).status_code == 404
    assert client.delete("/api/v1/accounts/99999", headers=headers).status_code == 404

    # Approval invalidation when draft body/subject is edited
    req = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": broker_id},
    ).json()
    assert (
        client.post(
            f"/api/v1/requests/{req['id']}/approve", headers=headers
        ).status_code
        == 200
    )
    assert (
        client.get(f"/api/v1/requests/{req['id']}", headers=headers).json()["status"]
        == "approved"
    )
    edited = client.put(
        f"/api/v1/requests/{req['id']}/draft",
        headers=headers,
        json={"subject": "Edited Subject", "body": "Edited Body"},
    )
    assert edited.status_code == 200
    assert (
        client.get(f"/api/v1/requests/{req['id']}", headers=headers).json()["status"]
        == "draft"
    )

    # Re-approve, mark sent, record response & correct classification
    client.post(f"/api/v1/requests/{req['id']}/approve", headers=headers)
    client.post(
        f"/api/v1/requests/{req['id']}/mark-sent",
        headers=headers,
        json={"evidence": "Synthetic manual send"},
    )
    resp = client.post(
        "/api/v1/inbox",
        headers=headers,
        json={
            "request_id": req["id"],
            "sender": "privacy@broker.example",
            "body": "We received your request.",
        },
    )
    assert resp.status_code == 200
    resp_id = resp.json()["id"]
    corr = client.put(
        f"/api/v1/inbox/{resp_id}/classification",
        headers=headers,
        json={"classification": "done"},
    )
    assert corr.status_code == 200

    # Mail safety kill-switch & resume blocked when delivery_uncertain exists
    with db.transaction() as conn:
        conn.execute(
            "UPDATE requests SET status='delivery_uncertain' WHERE id=?", (req["id"],)
        )
        conn.execute(
            "INSERT INTO settings(key,value) VALUES ('mail_suspended','true') "
            "ON CONFLICT(key) DO UPDATE SET value='true'"
        )
    blocked_resume = client.post(
        "/api/v1/settings/mail-safety",
        headers=headers,
        json={"resume_delivery": True},
    )
    assert blocked_resume.status_code == 409

    # Resolving delivery_uncertain allows resuming
    assert (
        client.post(
            f"/api/v1/requests/{req['id']}/resolve-uncertain",
            headers=headers,
            json={"outcome": "sent", "evidence": "Confirmed delivered"},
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

    # Invalid JSON registry preview rejected cleanly (422)
    bad_reg = client.post(
        "/api/v1/registry/preview",
        headers=headers,
        json={"source": "custom", "brokers": "not-a-list"},
    )
    assert bad_reg.status_code == 422


def test_mailbox_security_paths_and_error_handling(tmp_path, monkeypatch):
    import imaplib
    import smtplib
    import socket
    import ssl
    from contextlib import nullcontext

    from backend import db, mailbox

    secret_pw = "SuperSecretMailboxPass!999"

    # 1. validate_mail_host rejects URLs, control chars, DNS failures, and empty results
    for bad_host in ("https://mail.example", "bad/host", "user@host", "bad\nhost"):
        with pytest.raises(ValueError, match="plain host"):
            mailbox.validate_mail_host(bad_host, 587)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(socket.gaierror("NXDOMAIN")),
    )
    with pytest.raises(ValueError, match="could not be resolved"):
        mailbox.validate_mail_host("nonexistent.invalid", 587)

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [])
    with pytest.raises(ValueError, match="no addresses"):
        mailbox.validate_mail_host("empty.invalid", 587)

    # Public IPv6 + IPv4 resolution pins IPv4
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:2800:220:1::1", 587, 0, 0),
            ),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 587)),
        ],
    )
    clean, pinned, port = mailbox.validate_mail_host("MAIL.EXAMPLE.COM.", 587)
    assert (clean, pinned, port) == ("mail.example.com", "93.184.216.34", 587)

    # 2. open_smtp and open_imap reject plaintext / unsupported security modes
    ssl_ctx = ssl.create_default_context()
    base_cfg = {
        "mailbox_email": "u@mail.example.com",
        "smtp_host": "mail.example.com",
        "smtp_port": 465,
        "smtp_security": "none",
        "smtp_user": "u@mail.example.com",
        "smtp_password": secret_pw,
        "imap_host": "mail.example.com",
        "imap_port": 993,
        "imap_security": "plain",
        "imap_user": "u@mail.example.com",
        "imap_password": secret_pw,
    }
    with pytest.raises(ValueError, match="TLS is required"):
        with mailbox.open_smtp(base_cfg, ssl_ctx):
            pass
    with pytest.raises(ValueError, match="TLS is required"):
        with mailbox.open_imap(base_cfg, ssl_ctx):
            pass

    # 3. Exercise _PinnedSMTPSSL and _PinnedIMAP(starttls) via mocked classes
    class FakeSMTPSSL:
        esmtp_features = {"auth": "PLAIN"}

        def __init__(self, orig_host, pinned_ip, port, ctx, timeout=15):
            assert pinned_ip == "93.184.216.34"
            self.logged_in = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def login(self, user, pw):
            self.logged_in = True

        def send_message(self, msg):
            self.sent = msg

    monkeypatch.setattr(mailbox, "_PinnedSMTPSSL", FakeSMTPSSL)
    with mailbox.open_smtp({**base_cfg, "smtp_security": "ssl"}, ssl_ctx) as s:
        assert s.logged_in is True
    diag_ssl = mailbox.test_smtp_connection(
        {**base_cfg, "smtp_security": "ssl"}, ssl_ctx, send_self_test=True
    )
    assert diag_ssl["ok"] is True
    assert diag_ssl["self_test_sent"] is True

    class FakeIMAP:
        capabilities = [b"IMAP4rev1"]

        def __init__(self, orig_host, pinned_ip, port, timeout=15):
            assert pinned_ip == "93.184.216.34"
            self.started_tls = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, ssl_context=None):
            self.started_tls = True

        def login(self, user, pw):
            pass

        def select(self, folder, readonly=True):
            return ("NO", [b"Denied"])

    monkeypatch.setattr(mailbox, "_PinnedIMAP", FakeIMAP)
    with mailbox.open_imap({**base_cfg, "imap_security": "starttls"}, ssl_ctx) as box:
        assert box.started_tls is True
    diag_inbox_fail = mailbox.test_imap_connection(
        {**base_cfg, "imap_security": "starttls"}, ssl_ctx
    )
    assert diag_inbox_fail["ok"] is False
    assert "read-only" in diag_inbox_fail["detail"]

    # 4. SMTP/IMAP auth, TLS, and ValueError failures never leak password
    class AuthFailSMTP(FakeSMTPSSL):
        def login(self, user, pw):
            raise smtplib.SMTPAuthenticationError(
                535, b"5.7.8 Auth failed " + pw.encode()
            )

    monkeypatch.setattr(mailbox, "_PinnedSMTPSSL", AuthFailSMTP)
    r1 = mailbox.test_smtp_connection({**base_cfg, "smtp_security": "ssl"}, ssl_ctx)
    assert r1["ok"] is False and r1["auth_ok"] is False
    assert secret_pw not in r1["detail"]

    class SSLFailSMTP(FakeSMTPSSL):
        def __init__(self, orig_host, pinned_ip, port, ctx, timeout=15):
            raise ssl.SSLError("hostname mismatch")

    monkeypatch.setattr(mailbox, "_PinnedSMTPSSL", SSLFailSMTP)
    r2 = mailbox.test_smtp_connection({**base_cfg, "smtp_security": "ssl"}, ssl_ctx)
    assert r2["ok"] is False and r2["tls_ok"] is False

    r3 = mailbox.test_smtp_connection({**base_cfg, "smtp_security": "none"}, ssl_ctx)
    assert r3["ok"] is False and "TLS is required" in r3["detail"]

    class AuthFailIMAP(FakeIMAP):
        def login(self, user, pw):
            raise imaplib.IMAP4.error(f"LOGIN failed {pw}")

    monkeypatch.setattr(mailbox, "_PinnedIMAP", AuthFailIMAP)
    i1 = mailbox.test_imap_connection(
        {**base_cfg, "imap_security": "starttls"}, ssl_ctx
    )
    assert i1["ok"] is False and i1["auth_ok"] is False
    assert secret_pw not in i1["detail"]

    class SSLFailIMAP(FakeIMAP):
        def starttls(self, ssl_context=None):
            raise ssl.SSLError("cert invalid")

    monkeypatch.setattr(mailbox, "_PinnedIMAP", SSLFailIMAP)
    i2 = mailbox.test_imap_connection(
        {**base_cfg, "imap_security": "starttls"}, ssl_ctx
    )
    assert i2["ok"] is False and i2["tls_ok"] is False

    i3 = mailbox.test_imap_connection({**base_cfg, "imap_security": "plain"}, ssl_ctx)
    assert i3["ok"] is False and "TLS is required" in i3["detail"]

    # 5. resolve_runtime_mail_config handles missing secret file (OSError) and env fallback
    import base64

    monkeypatch.setenv("KITPRO_DATA_DIR", str(tmp_path))
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(b"k" * 32).decode("ascii")
    )
    db.migrate()
    with db.transaction() as conn:
        monkeypatch.setenv("KITPRO_SMTP_PASSWORD_FILE", str(tmp_path / "missing.txt"))
        cfg_missing = mailbox.resolve_runtime_mail_config(conn)
        assert cfg_missing["smtp_configured"] is False

        monkeypatch.delenv("KITPRO_SMTP_PASSWORD_FILE", raising=False)
        monkeypatch.setenv("KITPRO_SMTP_HOST", "smtp.example.com")
        monkeypatch.setenv("KITPRO_SMTP_USER", "u@example.com")
        monkeypatch.setenv("KITPRO_SMTP_PASSWORD", secret_pw)
        monkeypatch.setenv("KITPRO_SMTP_FROM", "u@example.com")
        cfg_env = mailbox.resolve_runtime_mail_config(conn)
        assert cfg_env["source"] == "environment"
        assert cfg_env["smtp_configured"] is True
        assert nullcontext() is not None


def test_csv_formula_sanitization_and_csrf_rejection(client):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)

    # Constant-time CSRF check rejects missing or mismatched tokens with 403
    bad_csrf = client.post(
        "/api/v1/accounts",
        headers={"X-CSRF-Token": "wrong-token"},
        json={
            "profile_id": person["id"],
            "service_name": "Example",
            "website": "https://example.com",
            "identifier": "synth@example.com",
        },
    )
    assert bad_csrf.status_code == 403

    # CSV formula injection prefixes (=, +, -, @) are neutralized with leading apostrophe
    payloads = [
        "=CMD()",
        "+SUM(1,2)",
        "-1+1",
        "@SUM(A1)",
    ]
    for idx, svc in enumerate(payloads):
        res = client.post(
            "/api/v1/accounts",
            headers=headers,
            json={
                "profile_id": person["id"],
                "service_name": svc,
                "website": f"https://example{idx}.com",
                "identifier": "synth@example.com",
            },
        )
        assert res.status_code == 200, res.text

    csv_resp = client.get("/api/v1/reports/exposure/export?format=csv")
    assert csv_resp.status_code == 200
    body = csv_resp.text
    for svc in payloads:
        assert f"'{svc}" in body or f"\"'{svc}" in body
