"""Integration tests for Phase 17: Breach Intelligence, Personalized Remediation & Schema v16."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend import breach_intelligence, crypto, db, scheduler
from scripts import backup as backup_mod
from tests.integration.test_workflows import account, client, profile  # noqa: F401


def _start_breach_fixture_server(state: dict):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            state["paths"].append(self.path)
            state["headers"].append(dict(self.headers))
            if state.get("rate_limit_catalog") and (
                self.path.startswith("/api/v3/breach/") or self.path == "/v1/breaches"
            ):
                self.send_response(429)
                self.send_header("Retry-After", "45")
                self.end_headers()
                return

            if self.path.startswith("/v1/check-email/"):
                body = json.dumps(state["xon_email_payload"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/api/v3/breachedaccount/"):
                body = json.dumps(state["hibp_email_payload"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/api/v3/breach/"):
                name = self.path.split("/api/v3/breach/", 1)[1]
                entry = state.get("hibp_catalog", {}).get(name)
                if not entry:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(entry).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/v1/breaches":
                body = json.dumps(
                    {"exposedBreaches": state.get("xon_catalog", [])}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def test_breach_intelligence_pure_contract_and_non_goals():
    cap = breach_intelligence.contract_capabilities()
    assert cap["contract_version"] == "breach-intelligence.v1"
    assert "never_retrieves_compromised_passwords" in cap["non_goals"]

    text, links = breach_intelligence.sanitize_description(
        'In 2024, Example suffered a breach. See <a href="https://example.com/notice">Official Notice</a> '
        'and ignore <a href="javascript:alert(1)">bad</a>.'
    )
    assert "Example suffered a breach" in text
    assert links == [{"label": "Official Notice", "url": "https://example.com/notice"}]

    weak = breach_intelligence.classify_credential_exposure(
        ["Emails", "Passwords"], "plaintext"
    )
    assert weak["status"] == "plaintext_or_weak"

    hashed = breach_intelligence.classify_credential_exposure(
        ["Emails", "Passwords"], "hardtocrack"
    )
    assert hashed["status"] == "hashed_or_encrypted"

    none_pw = breach_intelligence.classify_credential_exposure(
        ["Email addresses", "Phone numbers"], ""
    )
    assert none_pw["status"] == "no_passwords_reported"

    unknown_pw = breach_intelligence.classify_credential_exposure([], "")
    assert unknown_pw["status"] == "unknown"

    k1 = breach_intelligence.normalize_overlap_key("Adobe", "adobe.com", "2013-10-04")
    k2 = breach_intelligence.normalize_overlap_key(
        "AdobeSystems", "www.adobe.com", "2013"
    )
    assert k1 == k2 == "domain:adobe.com|2013"


def test_zero_pii_enrichment_caching_overlaps_and_deduplication(
    client,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
    scheduler.clear_rate_limits_for_tests()
    monkeypatch.setenv("KITPRO_AUTOMATION_PACE_SECONDS", "0")

    state = {
        "paths": [],
        "headers": [],
        "xon_email_payload": {
            "breaches": [["ExampleCloud", "PartialService"]],
        },
        "hibp_email_payload": [
            {
                "Name": "ExampleCloudInc",
                "Title": "Example Cloud",
                "Domain": "examplecloud.test",
                "BreachDate": "2024-03-10",
                "AddedDate": "2024-03-15T00:00:00Z",
                "PwnCount": 42000,
                "Description": 'Example Cloud disclosed an incident at <a href="https://examplecloud.test/security-notice">Security Notice</a>.',
                "DataClasses": ["Email addresses", "Passwords", "Phone numbers"],
                "IsVerified": True,
            }
        ],
        "hibp_catalog": {
            "ExampleCloud": {
                "Name": "ExampleCloud",
                "Title": "Example Cloud",
                "Domain": "examplecloud.test",
                "BreachDate": "2024-03-10",
                "AddedDate": "2024-03-15T00:00:00Z",
                "PwnCount": 42000,
                "Description": 'Official disclosure: <a href="https://examplecloud.test/security-notice">Advisory</a>.',
                "DataClasses": ["Email addresses", "Passwords", "Phone numbers"],
                "IsVerified": True,
            }
        },
        "xon_catalog": [
            {
                "breachID": "PartialService",
                "domain": "partial.test",
                "breachedDate": "2023-07-01",
                "addedDate": "2023-08-01",
                "exposedData": "Email addresses;Usernames",
                "exposedRecords": 1500,
                "passwordRisk": "",
                "exposureDescription": "PartialService forum metadata.",
                "referenceURL": "https://partial.test/breach-info",
            }
        ],
    }
    srv = _start_breach_fixture_server(state)
    try:
        monkeypatch.setenv(
            "KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{srv.server_port}"
        )
        headers = account(client)
        person = profile(client, headers)

        # Configure HIBP key
        assert (
            client.put(
                "/api/v1/integrations/hibp-key",
                headers=headers,
                json={"api_key": "synthetic-hibp-key"},
            ).status_code
            == 200
        )

        # Run XposedOrNot check (returns simplified index-only names)
        res_xon = client.post(
            "/api/v1/breaches/check-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "source": "xposedornot",
                "approved_disclosure": True,
            },
        )
        assert res_xon.status_code == 200
        assert res_xon.json()["new_incidents"] == 2

        # Run queued background enrichment job
        assert scheduler.process_one_job() is True

        # Verify zero-PII: catalog requests never contained the user's email address
        catalog_paths = [
            p
            for p in state["paths"]
            if p.startswith("/api/v3/breach/") or p == "/v1/breaches"
        ]
        assert len(catalog_paths) >= 2
        for cp in catalog_paths:
            assert person["email"] not in cp

        # Run HIBP check (reports same incident under ExampleCloudInc on examplecloud.test in 2024)
        res_hibp = client.post(
            "/api/v1/breaches/check-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "source": "hibp",
                "approved_disclosure": True,
            },
        )
        assert res_hibp.status_code == 200
        assert res_hibp.json()["new_incidents"] == 1

        breaches_list = client.get(
            f"/api/v1/breaches?profile_id={person['id']}", headers=headers
        ).json()
        assert len(breaches_list) == 3  # Separate provenance preserved

        xon_cloud = next(b for b in breaches_list if b["breach_name"] == "ExampleCloud")
        assert xon_cloud["enrichment_status"] == "enriched"
        assert xon_cloud["credential_exposure"] == "passwords_reported"
        assert xon_cloud["overlap_count"] == 1
        assert xon_cloud["remediation_summary"]["total"] >= 5

        # Mark ExampleCloud resolved and verify re-running XposedOrNot preserves resolved status
        upd = client.put(
            f"/api/v1/breaches/{xon_cloud['id']}",
            headers=headers,
            json={
                "status": "resolved",
                "verification_status": "user_confirmed_affected",
            },
        )
        assert upd.status_code == 200
        assert upd.json()["status"] == "resolved"

        recheck = client.post(
            "/api/v1/breaches/check-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "source": "xposedornot",
                "approved_disclosure": True,
            },
        )
        assert recheck.status_code == 200
        assert recheck.json()["new_incidents"] == 0

        after_recheck = client.get(
            f"/api/v1/breaches/{xon_cloud['id']}", headers=headers
        ).json()
        assert after_recheck["status"] == "resolved"
        assert after_recheck["verification_status"] == "user_confirmed_affected"
    finally:
        srv.shutdown()


def test_remediation_checklist_account_links_recommendations_and_reports(
    client,  # noqa: F811
):
    headers = account(client)
    person = profile(client, headers)

    # Create an existing Online Account with matching domain
    acc = client.post(
        "/api/v1/accounts",
        headers=headers,
        json={
            "profile_id": person["id"],
            "service_name": "GitHub",
            "website": "https://github.com",
            "identifier": person["email"],
            "activity_status": "active",
        },
    ).json()

    # Record a manual breach for github.com with passwords
    br = client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "GitHub Token Notice",
            "affected_service": "GitHub",
            "breach_domain": "github.com",
            "breach_date": "2025-01-10",
            "raw_data_classes": ["Email addresses", "Passwords", "Auth tokens"],
            "credential_exposure": "passwords_reported",
            "description": "Manual notice recorded by user.",
        },
    ).json()

    detail = client.get(f"/api/v1/breaches/{br['id']}", headers=headers).json()
    assert len(detail["remediation_steps"]) >= 6
    assert any(
        lnk["account_id"] == acc["id"] and lnk["link_status"] == "suggested"
        for lnk in detail["account_links"]
    )
    assert len(detail["official_resources"]) >= 1

    # Confirm account link
    linked = client.post(
        f"/api/v1/breaches/{br['id']}/account-links",
        headers=headers,
        json={"account_id": acc["id"], "link_status": "confirmed"},
    )
    assert linked.status_code == 200
    assert linked.json()["linked_accounts_count"] == 1

    # Verify Online Accounts shows linked_breach_count
    accounts_list = client.get(
        f"/api/v1/accounts?profile_id={person['id']}", headers=headers
    ).json()
    assert accounts_list[0]["linked_breach_count"] == 1
    assert accounts_list[0]["open_linked_breach_count"] == 1

    # Complete, defer (past due), and skip steps
    steps = detail["remediation_steps"]
    s0, s1, s2 = steps[0], steps[1], steps[2]
    r_comp = client.put(
        f"/api/v1/breaches/{br['id']}/steps/{s0['id']}",
        headers=headers,
        json={"status": "completed", "notes": "Rotated via password manager"},
    )
    assert r_comp.status_code == 200
    assert r_comp.json()["status"] == "in_progress"
    comp_step = next(
        s for s in r_comp.json()["remediation_steps"] if s["id"] == s0["id"]
    )
    assert comp_step["completion_basis"] == "user_reported"
    assert comp_step["notes"] == "Rotated via password manager"

    past_due = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    r_def = client.put(
        f"/api/v1/breaches/{br['id']}/steps/{s1['id']}",
        headers=headers,
        json={"status": "deferred", "deferred_until": past_due},
    )
    assert r_def.status_code == 200

    r_skip = client.put(
        f"/api/v1/breaches/{br['id']}/steps/{s2['id']}",
        headers=headers,
        json={"status": "skipped"},
    )
    assert r_skip.status_code == 200

    # Create a new account directly from another breach
    br2 = client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "RetailCo 2025",
            "breach_domain": "retailco.example",
            "breach_date": "2025-02-01",
            "raw_data_classes": ["Email addresses"],
            "credential_exposure": "no_passwords_reported",
        },
    ).json()
    created_acc = client.post(
        f"/api/v1/breaches/{br2['id']}/create-account",
        headers=headers,
        json={"service_name": "RetailCo", "website": "https://retailco.example"},
    )
    assert created_acc.status_code == 200
    assert created_acc.json()["linked_accounts_count"] == 1

    # Unified recommendations include credential breach + due deferred remediation step
    ac = client.get(
        f"/api/v1/action-center?profile_id={person['id']}", headers=headers
    ).json()
    ids = {item["id"] for item in ac["items"]}
    assert f"breach-{br['id']}" in ids
    assert "due-remediation-steps" in ids
    breach_action = next(
        item for item in ac["items"] if item["id"] == f"breach-{br['id']}"
    )
    assert breach_action["priority"] == "high"
    assert "reason" in breach_action

    # Exposure report redaction hides profile names & private notes by default
    rep_redacted = client.get(
        "/api/v1/reports/exposure/export?format=json", headers=headers
    ).json()
    assert rep_redacted["redacted"] is True
    assert rep_redacted["breaches"][0]["profile_name"].startswith("Profile #")
    assert "Rotated via password manager" not in json.dumps(rep_redacted)


def test_enrichment_rate_limit_zero_pii_notifications_and_security(
    client,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
    scheduler.clear_rate_limits_for_tests()
    monkeypatch.setenv("KITPRO_AUTOMATION_PACE_SECONDS", "0")

    state = {
        "paths": [],
        "headers": [],
        "rate_limit_catalog": True,
        "xon_email_payload": {"breaches": [["RateLimitedSite"]]},
        "hibp_email_payload": [],
    }
    srv = _start_breach_fixture_server(state)
    try:
        monkeypatch.setenv(
            "KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{srv.server_port}"
        )
        headers = account(client)
        person = profile(client, headers)

        res = client.post(
            "/api/v1/breaches/check-execute",
            headers=headers,
            json={
                "profile_id": person["id"],
                "source": "xposedornot",
                "approved_disclosure": True,
            },
        )
        assert res.status_code == 200
        assert scheduler.process_one_job() is True

        jobs = client.get("/api/v1/automation/jobs", headers=headers).json()
        enr_job = next(j for j in jobs if j["job_type"] == "breach_enrichment")
        assert enr_job["status"] == "rate_limited"
        assert enr_job["error_class"] == "rate_limited"
    finally:
        srv.shutdown()

    # Verify encrypted fields in SQLite, key rotation, wrong-key failure, and backup/restore
    br = client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "CryptoTestBreach",
            "breach_domain": "cryptotest.example",
            "description": "Secret breach description",
        },
    ).json()
    with sqlite3.connect(db.DB_FILE) as raw:
        exp_blob, desc_blob = raw.execute(
            "SELECT explanation_summary, description FROM breach_incidents WHERE id=?",
            (br["id"],),
        ).fetchone()
        assert isinstance(exp_blob, bytes) and exp_blob.startswith(crypto.MAGIC)
        assert isinstance(desc_blob, bytes) and desc_blob.startswith(crypto.MAGIC)

    bak = tmp_path / "phase17.kppbackup"
    backup_mod.backup(str(bak))
    v = backup_mod.verify(str(bak))
    assert v["ok"] is True and v["schema_version"] == 16

    # Key rotation covers v15 encrypted tables
    import base64
    import os

    raw_new_key = os.urandom(32)
    db.rotate_key(raw_new_key)
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(raw_new_key).decode("ascii")
    )
    assert (
        client.get(f"/api/v1/breaches/{br['id']}", headers=headers).json()[
            "description"
        ]
        == "Secret breach description"
    )

    # Wrong key fails migration/open
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    )
    with pytest.raises(RuntimeError, match="cannot be decrypted"):
        db.migrate()


def test_email_in_breach_name_zero_pii_guard_and_v14_hydration(client, monkeypatch):  # noqa: F811
    monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
    scheduler.clear_rate_limits_for_tests()
    state = {
        "paths": [],
        "headers": [],
        "xon_email_payload": {},
        "hibp_email_payload": [],
        "hibp_catalog": {},
        "xon_catalog": [],
    }
    srv = _start_breach_fixture_server(state)
    try:
        monkeypatch.setenv(
            "KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{srv.server_port}"
        )
        headers = account(client)
        person = profile(client, headers)

        # Simulate a pre-existing v14 breach_incidents row (no remediation steps yet)
        with db.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO breach_incidents(profile_id,source,breach_name,breach_domain,breach_date,data_classes_json,description,remediation_notes,status,is_verified,discovered_at,resolved_at,recheck_due_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    person["id"],
                    "xposedornot",
                    "LegacyV14Breach",
                    "legacy.test",
                    "2022-05-01",
                    json.dumps(["email", "phone"]),
                    crypto.encrypt("Legacy v14 description"),
                    crypto.encrypt("Legacy v14 notes"),
                    "in_progress",
                    1,
                    "2026-12-01T00:00:00+00:00",
                    "",
                    "",
                    "2026-12-01T00:00:00+00:00",
                ),
            )
            legacy_id = int(cur.lastrowid)

        # Inspecting the migrated v14 record locally hydrates checklist & explanation without network
        det = client.get(f"/api/v1/breaches/{legacy_id}", headers=headers)
        assert det.status_code == 200
        body = det.json()
        assert body["status"] == "in_progress"
        assert body["description"] == "Legacy v14 description"
        assert body["remediation_notes"] == "Legacy v14 notes"
        assert len(body["remediation_steps"]) >= 3
        assert "LegacyV14Breach" in body["explanation_summary"]
        assert state["paths"] == []

        # Manual breach whose name contains '@' must NEVER be sent to external catalog
        pii_br = client.post(
            "/api/v1/breaches",
            headers=headers,
            json={
                "profile_id": person["id"],
                "breach_name": "Notice for leak@example.com",
            },
        ).json()
        enr = client.post(f"/api/v1/breaches/{pii_br['id']}/enrich", headers=headers)
        assert enr.status_code == 200
        assert state["paths"] == []
    finally:
        srv.shutdown()
