"""Integration tests for Phase 10 parity, operational backup/restore, security & branch coverage."""

from __future__ import annotations

import http.server
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend import adapters, breaches, db, discovery, main, reminders
from scripts import backup as backup_mod
from tests.integration.test_workflows import (
    account,
    client,  # noqa: F401
    profile,
)


def test_backup_verify_and_repeated_restore_snapshots(client, tmp_path):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)

    bak1 = tmp_path / "b1.kppbackup"
    backup_mod.backup(str(bak1))
    info = backup_mod.verify(str(bak1))
    assert info["ok"] is True
    assert info["schema_version"] == 16
    assert info["decrypted_bytes"] > 0

    # Mutate live DB after backup
    client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "profile_id": person["id"],
            "service_name": "Post-Backup Service",
            "identifier": "later@example.com",
        },
    )

    # Restore without --replace fails safely
    with pytest.raises(FileExistsError):
        backup_mod.restore(str(bak1), replace=False)

    # WAL sidecar refuses restore
    wal = Path(str(db.DB_FILE) + "-wal")
    wal.write_bytes(b"synthetic")
    with pytest.raises(RuntimeError, match="sidecar"):
        backup_mod.restore(str(bak1), replace=True)
    wal.unlink()

    # Repeated restore --replace creates distinct timestamped .pre-restore-* snapshots
    snap1 = backup_mod.restore(str(bak1), replace=True)
    snap2 = backup_mod.restore(str(bak1), replace=True)
    assert snap1 is not None and snap1.exists()
    assert snap2 is not None and snap2.exists()
    assert snap1 != snap2
    assert ".pre-restore-" in snap1.name

    # Bad magic & corrupted backup fail verification
    bad_magic = tmp_path / "bad.kppbackup"
    bad_magic.write_bytes(b"NOTKITPRO")
    with pytest.raises(ValueError, match="Not a KITPro"):
        backup_mod.verify(str(bad_magic))

    corrupt = tmp_path / "corrupt.kppbackup"
    raw = bytearray(bak1.read_bytes())
    raw[-1] ^= 0xFF
    corrupt.write_bytes(bytes(raw))
    with pytest.raises(Exception):
        backup_mod.verify(str(corrupt))


def test_settings_backup_download_and_diagnostics(client, tmp_path):  # noqa: F811
    # Unauthenticated rejected
    assert client.post("/api/v1/settings/backup").status_code == 401
    headers = account(client)
    profile(client, headers)

    # Missing CSRF rejected
    assert client.post("/api/v1/settings/backup", headers={}).status_code == 403

    # Diagnostics in GET /settings
    s = client.get("/api/v1/settings", headers=headers)
    assert s.status_code == 200
    body = s.json()
    assert body["schema_version"] == 16
    assert body["counts"]["brokers"] == 242  # Synthetic test contacts.
    assert body["counts"]["profiles"] == 1

    # Authenticated backup download passes backup.verify()
    dl = client.post("/api/v1/settings/backup", headers=headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/octet-stream"
    out = tmp_path / "downloaded.kppbackup"
    out.write_bytes(dl.content)
    verified = backup_mod.verify(str(out))
    assert verified["ok"] is True and verified["schema_version"] == 16


def test_auth_csrf_rate_limit_and_session_security(client):  # noqa: F811
    headers = account(client)

    # Wrong password on change-password fails
    bad_pw = client.post(
        "/api/v1/auth/password",
        headers=headers,
        json={
            "current_password": "WrongPassword123!",
            "new_password": "NewSyntheticPass123!",
        },
    )
    assert bad_pw.status_code == 403

    # Invalid CSRF token rejected
    assert (
        client.post(
            "/api/v1/profiles",
            headers={"X-CSRF-Token": "invalid-csrf"},
            json={
                "name": "No CSRF",
                "email": "nocsrf@example.com",
                "place": "california",
            },
        ).status_code
        == 403
    )

    # Logout invalidates session
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/v1/profiles").status_code == 401

    # Rate-limit login after repeated failures (clear RATE afterwards so later tests stay isolated)
    try:
        for _ in range(8):
            res = client.post(
                "/api/v1/auth/login",
                json={"username": "synthetic-user", "password": "WrongPassword!"},
            )
        assert res.status_code in (401, 429)
        limited = client.post(
            "/api/v1/auth/login",
            json={"username": "synthetic-user", "password": "WrongPassword!"},
        )
        assert limited.status_code == 429
    finally:
        main.RATE.clear()


def test_breaches_adapters_discovery_and_reminders_branches(client, monkeypatch):  # noqa: F811
    # Category normalization & remediation branches
    cats = breaches.normalize_categories(
        [
            "Full names",
            "Telephone numbers",
            "Geographic locations",
            "Employers",
            "Relatives",
            "Social media profiles",
            "Custom field",
            "",
        ]
    )
    assert set(cats) == {
        "name",
        "phone",
        "address",
        "employment",
        "family",
        "username",
        "other",
    }
    assert "multi-factor" in breaches.remediation_guidance_for(["email"])
    assert "SIM-swap" in breaches.remediation_guidance_for(["phone"])
    assert "Privacy Discovery" in breaches.remediation_guidance_for(["address"])
    assert "official breach notice" in breaches.remediation_guidance_for(["other"])

    # Mock HTTP error codes from breach provider (404, 401, 429, 500, array fallback)
    class _EdgeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if "notfound" in self.path:
                self.send_response(404)
                self.end_headers()
            elif "unauth" in self.path:
                self.send_response(401)
                self.end_headers()
            elif "ratelimit" in self.path:
                self.send_response(429)
                self.end_headers()
            elif "servererr" in self.path:
                self.send_response(500)
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"breaches": [["FallbackLeak"]]}).encode())

        def log_message(self, format, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _EdgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")

        res_404 = breaches.execute_breach_check(
            {"id": 1, "name": "A", "email": "notfound@example.com"}, "xposedornot"
        )
        assert res_404["incidents"] == []

        res_fallback = breaches.execute_breach_check(
            {"id": 1, "name": "A", "email": "ok@example.com"}, "xposedornot"
        )
        assert res_fallback["incidents"][0]["breach_name"] == "FallbackLeak"

        with pytest.raises(ValueError, match="authentication"):
            breaches.execute_breach_check(
                {"id": 1, "name": "A", "email": "unauth@example.com"},
                "hibp",
                hibp_key="bad-key",
            )
        with pytest.raises(ValueError, match="rate limit"):
            breaches.execute_breach_check(
                {"id": 1, "name": "A", "email": "ratelimit@example.com"}, "xposedornot"
            )
        with pytest.raises(ValueError, match="HTTP 500"):
            breaches.execute_breach_check(
                {"id": 1, "name": "A", "email": "servererr@example.com"}, "xposedornot"
            )
    finally:
        server.shutdown()
        server.server_close()

    # Adapter edge cases
    with pytest.raises(KeyError):
        adapters.get_adapter("nonexistent")
    with pytest.raises(ValueError, match="2-64"):
        adapters.build_username_discovery_preview("!")
    bad_adapter = adapters.DiscoveryAdapter(
        id="bad",
        version="1.0.0",
        name="Bad",
        description="Bad",
        capabilities=("public_lookup",),
        official_source_url="http://insecure.example",
        required_fields=("name",),
        allowed_domains=(),
    )
    with pytest.raises(ValueError, match="allowed domain"):
        adapters.qualify_adapter(bad_adapter, {})

    # Discovery URL & SSRF edge cases (control chars, embedded credentials, IPv6-mapped private)
    with pytest.raises(ValueError):
        discovery.validate_external_url("https://example.com/\npath")
    with pytest.raises(ValueError):
        discovery.validate_external_url("https://user:pass@example.com/")
    assert discovery._is_restricted_ip("::ffff:127.0.0.1") is True
    assert discovery._is_restricted_ip("10.0.0.1") is True

    # Reminders scan(), list_all(), dismiss() lifecycle
    headers = account(client)
    person = profile(client, headers)
    brokers = client.get(
        f"/api/v1/brokers?place=california&verification=verified&profile_id={person['id']}",
        headers=headers,
    ).json()
    req = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": brokers[0]["id"]},
    ).json()
    client.post(f"/api/v1/requests/{req['id']}/approve", headers=headers)
    client.post(
        f"/api/v1/requests/{req['id']}/mark-sent",
        headers=headers,
        json={"evidence": "Synthetic send"},
    )
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    with db.transaction() as conn:
        conn.execute("UPDATE requests SET due_at=? WHERE id=?", (past, req["id"]))
    assert reminders.scan() >= 1
    all_rem = reminders.list_all()
    assert len(all_rem) >= 1
    assert reminders.dismiss(all_rem[0]["id"]) == 1
