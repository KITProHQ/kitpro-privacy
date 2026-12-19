"""Integration tests for Phase 9 privacy intelligence: breaches, accounts, adapters, reports, and v9->v11 migration."""

from __future__ import annotations

import base64
import http.server
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import pytest

from backend import adapters, crypto, db, reminders
from scripts import backup as backup_mod
from tests.integration.test_workflows import (
    account,
    client,  # noqa: F401
    profile,
)


class _MockBreachHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/v1/check-email/"):
            payload = {
                "ExposedBreaches": {
                    "breaches_details": [
                        {
                            "breach": "SyntheticXON",
                            "domain": "xon-example.invalid",
                            "xposed_date": "2024-05-01",
                            "xposed_data": "Email addresses;Usernames",
                            "details": "Synthetic XposedOrNot fixture incident.",
                            "verified": True,
                        }
                    ]
                }
            }
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/v3/breachedaccount/"):
            if self.headers.get("hibp-api-key") != "test-hibp-secret-key-999":
                self.send_response(401)
                self.end_headers()
                return
            payload = [
                {
                    "Name": "SyntheticHIBP",
                    "Domain": "hibp-example.invalid",
                    "BreachDate": "2025-01-15",
                    "DataClasses": ["Email addresses", "Phone numbers", "Names"],
                    "Description": "Synthetic HIBP fixture incident.",
                    "IsVerified": True,
                }
            ]
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return


def test_unauthenticated_phase9_endpoints_rejected(client):  # noqa: F811
    for method, path in [
        ("GET", "/api/v1/breaches"),
        ("GET", "/api/v1/integrations/hibp-key"),
        ("GET", "/api/v1/accounts"),
        ("GET", "/api/v1/accounts/closure-guides"),
        ("GET", "/api/v1/discovery/adapters"),
        ("GET", "/api/v1/action-center"),
        ("GET", "/api/v1/reports/exposure"),
        ("GET", "/api/v1/reports/exposure/export"),
    ]:
        assert client.request(method, path).status_code == 401


def test_breach_monitoring_manual_and_approved_fixtures(client, monkeypatch):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)

    # 1. Manual breach recording (no external API required)
    manual = client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "Manual Notice Corp",
            "breach_domain": "notice.example",
            "breach_date": "2025-02-01",
            "data_classes": ["Email addresses", "Physical addresses"],
            "description": "Synthetic vendor letter.",
            "status": "open",
        },
    )
    assert manual.status_code == 200
    b_id = manual.json()["id"]
    assert set(manual.json()["data_classes"]) == {"email", "address"}

    # Update status to resolved
    upd = client.put(
        f"/api/v1/breaches/{b_id}",
        headers=headers,
        json={"status": "resolved", "remediation_notes": "Rotated password + MFA"},
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "resolved"
    assert upd.json()["resolved_at"]

    # 2. External check requires explicit disclosure approval (422 otherwise)
    denied = client.post(
        "/api/v1/breaches/check-execute",
        headers=headers,
        json={
            "profile_id": person["id"],
            "source": "xposedornot",
            "approved_disclosure": False,
        },
    )
    assert denied.status_code == 422

    # 3. Preview & execute against local isolated HTTP fixture
    server = http.server.HTTPServer(("127.0.0.1", 0), _MockBreachHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")

        prev_xon = client.post(
            "/api/v1/breaches/check-preview",
            headers=headers,
            json={"profile_id": person["id"], "source": "xposedornot"},
        )
        assert prev_xon.status_code == 200
        assert prev_xon.json()["ready"] is True
        assert prev_xon.json()["disclosed_values"]["email"] == person["email"]

        exec_xon = client.post(
            "/api/v1/breaches/check-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "source": "xposedornot",
                "approved_disclosure": True,
            },
        )
        assert exec_xon.status_code == 200
        assert exec_xon.json()["incidents_found"] == 1

        # HIBP preview is blocked until key is configured
        prev_hibp_no_key = client.post(
            "/api/v1/breaches/check-preview",
            headers=headers,
            json={"profile_id": person["id"], "source": "hibp"},
        )
        assert prev_hibp_no_key.status_code == 200
        assert prev_hibp_no_key.json()["ready"] is False

        # Save encrypted HIBP API key (never returned in GET)
        put_key = client.put(
            "/api/v1/integrations/hibp-key",
            headers=headers,
            json={"api_key": "test-hibp-secret-key-999"},
        )
        assert put_key.status_code == 200
        get_key = client.get("/api/v1/integrations/hibp-key", headers=headers)
        assert get_key.status_code == 200
        assert get_key.json() == {"configured": True, "source": "db"}
        assert "test-hibp-secret-key-999" not in get_key.text

        exec_hibp = client.post(
            "/api/v1/breaches/check-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "source": "hibp",
                "approved_disclosure": True,
            },
        )
        assert exec_hibp.status_code == 200
        assert exec_hibp.json()["incidents_found"] == 1
    finally:
        server.shutdown()
        server.server_close()

    # SSRF protection blocks private IPs when test override is absent
    monkeypatch.delenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", raising=False)
    monkeypatch.setenv("KITPRO_BREACH_API_BASE_URL", "https://127.0.0.1:9999")
    ssrf = client.post(
        "/api/v1/breaches/check-execute",
        headers=headers,
        json={
            "profile_id": person["id"],
            "source": "xposedornot",
            "approved_disclosure": True,
        },
    )
    assert ssrf.status_code == 422


def test_online_accounts_encryption_and_closure_guides(client):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)

    guides = client.get("/api/v1/accounts/closure-guides", headers=headers)
    assert guides.status_code == 200
    assert len(guides.json()["guides"]) >= 5
    assert "Closing" in guides.json()["distinction_notice"]

    created = client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "profile_id": person["id"],
            "service_name": "Synthetic Cloud",
            "website": "https://cloud.example.org",
            "identifier": "secret-alias@example.org",
            "created_date": "2020-04",
            "activity_status": "closure_requested",
            "privacy_reviewed": True,
            "export_available": True,
            "closure_url": "https://cloud.example.org/delete",
            "deletion_status": "requested",
            "notes": "Private deletion ticket #441",
            "recheck_days": 14,
        },
    )
    assert created.status_code == 200
    acc_id = created.json()["id"]

    # Confirm sensitive identifier & notes are encrypted in SQLite
    raw = (
        sqlite3.connect(db.DB_FILE)
        .execute("SELECT identifier, notes FROM online_accounts WHERE id=?", (acc_id,))
        .fetchone()
    )
    assert isinstance(raw[0], bytes)
    assert b"secret-alias@example.org" not in raw[0]
    assert b"Private deletion ticket" not in raw[1]

    # Confirm decryption works through API
    listed = client.get("/api/v1/accounts", headers=headers).json()
    assert len(listed) == 1
    assert listed[0]["identifier"] == "secret-alias@example.org"
    assert listed[0]["notes"] == "Private deletion ticket #441"


def test_community_adapters_and_username_preview(client):  # noqa: F811
    headers = account(client)

    reg = client.get("/api/v1/discovery/adapters", headers=headers)
    assert reg.status_code == 200
    ids = {a["id"] for a in reg.json()["adapters"]}
    assert "public_username_preview" in ids
    assert "example_people_search_reference" in ids

    # Domain allowlist rejects untrusted domains
    ref_adapter = adapters.get_adapter("example_people_search_reference")
    with pytest.raises(ValueError, match="allowed_domains"):
        adapters.validate_adapter_url(ref_adapter, "https://evil.invalid/lookup")

    # Fixture qualification helper
    qual = adapters.qualify_adapter(
        ref_adapter,
        {
            "target_url": "https://lookup.example.org/search",
            "disclosed_fields": ["name", "region"],
        },
    )
    assert qual["qualified"] is True
    with pytest.raises(ValueError, match="undeclared"):
        adapters.qualify_adapter(
            ref_adapter,
            {
                "target_url": "https://lookup.example.org/search",
                "disclosed_fields": ["email"],
            },
        )

    # Username preview sends zero network requests
    prev = client.post(
        "/api/v1/discovery/username-preview",
        headers=headers,
        json={"username": "synthetic-user"},
    )
    assert prev.status_code == 200
    assert prev.json()["network_requests_sent"] == 0
    assert len(prev.json()["targets"]) >= 3


def test_reappearance_dashboard_action_center_and_reports(client):  # noqa: F811
    headers = account(client)
    person = profile(client, headers)
    brokers = client.get("/api/v1/brokers?place=california", headers=headers).json()
    broker_id = brokers[0]["id"]

    # Record exposure with explicit exposed_categories
    exp = client.post(
        "/api/v1/exposures",
        headers=headers,
        json={
            "profile_id": person["id"],
            "broker_id": broker_id,
            "status": "confirmed_exposure",
            "source_url": "https://broker.example/listing/1",
            "evidence_notes": "Synthetic listing",
            "exposed_categories": ["name", "phone", "address"],
            "recheck_days": 30,
        },
    )
    assert exp.status_code == 200
    exp_id = exp.json()["id"]

    # Verify as reappeared -> increments removal_attempts
    ver = client.post(
        f"/api/v1/exposures/{exp_id}/verify",
        headers=headers,
        json={
            "outcome": "reappeared",
            "notes": "Listing reappeared in synthetic check",
            "recheck_days": 14,
        },
    )
    assert ver.status_code == 200
    detail = client.get(f"/api/v1/exposures/{exp_id}", headers=headers).json()
    assert detail["status"] == "reappeared"
    assert detail["removal_attempts"] == 1

    # Add manual breach + account
    client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "Dashboard Breach",
            "data_classes": ["email", "phone"],
            "status": "open",
        },
    )
    client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "profile_id": person["id"],
            "service_name": "Dashboard Account",
            "identifier": "dash-alias@example.org",
            "activity_status": "closure_requested",
        },
    )

    # Dashboard outcomes & observed categories reflect real DB rows
    dash = client.get("/api/v1/dashboard", headers=headers).json()
    assert dash["outcomes"]["reappeared_exposures"] == 1
    assert dash["outcomes"]["open_breaches"] == 1
    assert dash["outcomes"]["tracked_accounts"] == 1
    cats = {c["category"]: c for c in dash["observed_categories"]}
    assert cats["phone"]["exposure_count"] == 1
    assert cats["phone"]["breach_count"] == 1
    assert cats["phone"]["total"] == 2
    assert cats["employment"]["total"] == 0
    assert dash["action_center"]["total"] >= 2

    # Exposure reports: redacted by default, 422 without confirm_sensitive
    rep = client.get("/api/v1/reports/exposure", headers=headers)
    assert rep.status_code == 200
    assert len(rep.json()["reappearances"]) == 1

    redacted_json = client.get(
        "/api/v1/reports/exposure/export?format=json", headers=headers
    )
    assert redacted_json.status_code == 200
    assert redacted_json.json()["redacted"] is True
    assert "dash-alias@example.org" not in redacted_json.text

    unconfirmed = client.get(
        "/api/v1/reports/exposure/export?format=json&include_sensitive=true",
        headers=headers,
    )
    assert unconfirmed.status_code == 422

    confirmed = client.get(
        "/api/v1/reports/exposure/export?format=json&include_sensitive=true&confirm_sensitive=true",
        headers=headers,
    )
    assert confirmed.status_code == 200
    assert "dash-alias@example.org" in confirmed.text

    redacted_csv = client.get(
        "/api/v1/reports/exposure/export?format=csv", headers=headers
    )
    assert redacted_csv.status_code == 200
    assert "record_type,subject,status,categories,updated_at" in redacted_csv.text


def test_consolidated_v9_to_v11_migration_key_rotation_and_reminders(
    client,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    # Force DB back to schema v9 (Phase 7) to test consolidated v9 -> v10 -> v11 migration
    headers = account(client)
    person = profile(client, headers)

    with db.transaction() as conn:
        conn.execute("DROP TABLE IF EXISTS breach_events")
        conn.execute("DROP TABLE IF EXISTS breach_account_links")
        conn.execute("DROP TABLE IF EXISTS breach_remediation_steps")
        conn.execute("DROP TABLE IF EXISTS breach_metadata_cache")
        conn.execute("DROP TABLE IF EXISTS breach_incidents")
        conn.execute("DROP TABLE IF EXISTS online_accounts")
        conn.execute("DROP TABLE IF EXISTS integration_secrets")
        conn.execute("DROP TABLE IF EXISTS mailboxes")
        conn.execute("DELETE FROM schema_migrations WHERE version > 9")

    # Run consolidated migration
    db.migrate()
    with db.transaction() as conn:
        ver = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
        assert ver == 16
        # Existing profile preserved
        assert (
            conn.execute(
                "SELECT name FROM profiles WHERE id=?", (person["id"],)
            ).fetchone()[0]
            == person["name"]
        )

    # Insert data into all 3 new encrypted tables + verify reminders
    past_due = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    with db.transaction() as conn:
        db.set_integration_secret(conn, "hibp_api_key", "rotatable-hibp-key", past_due)
        conn.execute(
            "INSERT INTO breach_incidents(profile_id,source,breach_name,data_classes_json,description,remediation_notes,status,is_verified,discovered_at,resolved_at,recheck_due_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                person["id"],
                "manual",
                "Rotate Breach",
                '["email"]',
                crypto.encrypt("Secret description"),
                crypto.encrypt("Secret notes"),
                "open",
                1,
                past_due,
                "",
                past_due,
                past_due,
            ),
        )
        conn.execute(
            "INSERT INTO online_accounts(profile_id,service_name,website,identifier,created_date,activity_status,privacy_reviewed,export_available,closure_url,deletion_status,notes,recheck_due_at,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                person["id"],
                "Rotate Service",
                "https://rotate.example",
                crypto.encrypt("rotate-alias@example"),
                "2022-01",
                "active",
                0,
                0,
                "",
                "none",
                crypto.encrypt("Rotate account note"),
                past_due,
                past_due,
                past_due,
            ),
        )
        assert len(reminders.due_breach_reviews(conn, person["id"])) == 1
        assert len(reminders.due_account_reviews(conn, person["id"])) == 1

    # Key rotation re-encrypts all new Phase 9 tables
    new_key = bytes(reversed(range(32)))
    db.rotate_key(new_key)
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(new_key).decode("ascii")
    )

    with db.transaction() as conn:
        assert db.get_integration_secret(conn, "hibp_api_key") == "rotatable-hibp-key"
        br = conn.execute(
            "SELECT description, remediation_notes FROM breach_incidents WHERE breach_name='Rotate Breach'"
        ).fetchone()
        assert br["description"] == "Secret description"
        oa = conn.execute(
            "SELECT identifier, notes FROM online_accounts WHERE service_name='Rotate Service'"
        ).fetchone()
        assert oa["identifier"] == "rotate-alias@example"

    # Encrypted backup & restore roundtrip
    backup_file = tmp_path / "phase9.kppbackup"
    backup_mod.backup(backup_file)
    assert backup_file.exists()
