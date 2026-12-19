"""Integration tests for Phase 18: Context-Aware Privacy Intelligence, Relationships, Events & Schema v16."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend import (
    adapters,
    breach_intelligence,
    crypto,
    db,
    events,
    privacy_intelligence,
    scheduler,
)
from scripts import backup as backup_mod
from tests.integration.test_workflows import account, client, profile  # noqa: F401


def _start_phase18_mock_server(state: dict):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            state["paths"].append(self.path)
            p = self.path
            if p.startswith("/devto/users/by_username"):
                data = {
                    "username": "ada-synth",
                    "name": "Ada Synthetic",
                    "location": "Portland, OR",
                }
            elif p.startswith("/wikimedia/users"):
                data = {
                    "query": {
                        "users": [
                            {
                                "userid": 42,
                                "name": "ada-synth",
                                "editcount": 15,
                                "registration": "2022-01-01T00:00:00Z",
                            }
                        ]
                    }
                }
            elif p.startswith("/v1/check-email/"):
                data = state.get("xon_email_payload", {"Error": "Not found"})
            elif p == "/v1/breaches":
                data = {"exposedBreaches": state.get("xon_catalog", [])}
            elif p.startswith("/api/v3/breach/"):
                self.send_response(404)
                self.end_headers()
                return
            else:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(data).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_organization_classification_catalog_guard_and_contracts():
    p_contract = privacy_intelligence.contract_descriptor()
    assert p_contract["contract_version"] == "privacy-intelligence.v1"
    assert "breach-intelligence.v1" in p_contract["compatible_contracts"]
    assert (
        breach_intelligence.contract_capabilities()["contract_version"]
        == "breach-intelligence.v1"
    )

    # Data broker / aggregator does NOT imply user account
    pdl = privacy_intelligence.classify_organization(
        "People Data Labs", "peopledatalabs.com", "B2B contact aggregator"
    )
    assert pdl["organization_type"] == "data_aggregator"
    assert pdl["implies_user_account"] is False
    assert pdl["recommended_pathway"] == "privacy_discovery"

    pdl_steps = breach_intelligence.generate_remediation_checklist(
        {
            "breach_name": "PeopleDataLabs",
            "affected_service": "People Data Labs",
            "breach_domain": "peopledatalabs.com",
            "organization_type": pdl["organization_type"],
            "credential_exposure": "no_passwords_reported",
            "data_classes": ["email", "phone"],
        }
    )
    assert any(s["step_key"] == "broker_exposure_assessment" for s in pdl_steps)
    assert not any(s["step_key"] == "change_password" for s in pdl_steps)

    # Credential collection routes to password reuse audit, not single service login
    col = privacy_intelligence.classify_organization("Collection #1", "", "Combo list")
    assert col["organization_type"] == "credential_collection"
    assert col["implies_user_account"] is False
    col_steps = breach_intelligence.generate_remediation_checklist(
        {
            "breach_name": "Collection #1",
            "organization_type": "credential_collection",
            "credential_exposure": "plaintext_or_weak",
        }
    )
    assert any(s["step_key"] == "review_password_reuse" for s in col_steps)
    assert not any(s["step_key"] == "change_password" for s in col_steps)

    # Catalog identifier validation blocks manual prose and emails
    assert privacy_intelligence.validate_catalog_identifier("Adobe", "hibp") == "Adobe"
    assert (
        privacy_intelligence.validate_catalog_identifier("My Private Note", "manual")
        == ""
    )
    assert (
        privacy_intelligence.validate_catalog_identifier(
            "user@example.com", "xposedornot"
        )
        == ""
    )
    assert (
        privacy_intelligence.validate_catalog_identifier(
            "arbitrary spaces here", "xposedornot"
        )
        == ""
    )


def test_full_phase18_synthetic_lifecycle_and_security(client, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
    scheduler.clear_rate_limits_for_tests()
    monkeypatch.setenv("KITPRO_AUTOMATION_PACE_SECONDS", "0")

    state = {
        "paths": [],
        "xon_email_payload": {
            "ExposedBreaches": {
                "breaches_details": [
                    {
                        "breach": "Acxiom",
                        "domain": "acxiom.com",
                        "xposed_date": "2024",
                        "xposed_data": "Email addresses;Physical addresses",
                        "password_risk": "",
                        "details": "Marketing data broker dataset.",
                        "verified": True,
                    }
                ]
            }
        },
        "xon_catalog": [],
    }
    srv = _start_phase18_mock_server(state)
    try:
        monkeypatch.setenv(
            "KITPRO_ADAPTER_API_BASE_URL", f"http://127.0.0.1:{srv.server_port}"
        )
        monkeypatch.setenv(
            "KITPRO_BREACH_API_BASE_URL", f"http://127.0.0.1:{srv.server_port}"
        )

        headers = account(client)
        person = profile(client, headers)

        # 1. Automated discovery adapters (including new devto & wikimedia)
        matrix = client.get(
            "/api/v1/discovery/capability-matrix", headers=headers
        ).json()
        adapter_ids = {a["id"] for a in matrix["automated_adapters"]}
        assert {"devto_public_profile", "wikimedia_public_profile"}.issubset(
            adapter_ids
        )
        assert matrix["broker_directory_total"] == 242  # Synthetic test contacts.

        devto = adapters.execute_adapter_check(
            "devto_public_profile", person, "ada-synth"
        )
        assert devto["outcome"] == "candidate_found"
        assert "name" in devto["exposed_categories"]
        wiki = adapters.execute_adapter_check(
            "wikimedia_public_profile", person, "ada-synth"
        )
        assert wiki["outcome"] == "candidate_found"
        assert wiki["extracted_fields"]["editcount"] == 15

        # 2. Manual breach with arbitrary text must NEVER leak to /api/v3/breach/
        manual_br = client.post(
            "/api/v1/breaches",
            headers=headers,
            json={
                "profile_id": person["id"],
                "breach_name": "Personal Secret Notice About Home Address",
                "description": "Private note",
            },
        ).json()
        client.post(f"/api/v1/breaches/{manual_br['id']}/enrich", headers=headers)
        assert not any("/api/v3/breach/" in p for p in state["paths"])

        # 3. Broker-associated breach check -> organization classification -> broker discovery session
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
        breaches_list = client.get(
            f"/api/v1/breaches?profile_id={person['id']}", headers=headers
        ).json()
        acxiom_br = next(b for b in breaches_list if b["breach_name"] == "Acxiom")
        assert acxiom_br["organization_type"] in ("data_broker", "data_aggregator")
        assert acxiom_br["implies_user_account"] == 0

        # Ensure at least one matched broker exists (using a bundled broker domain)
        with db.transaction() as conn:
            sample_broker = conn.execute(
                "SELECT id, name, website FROM brokers WHERE active=1 AND website!='' LIMIT 1"
            ).fetchone()
            assert sample_broker is not None
            conn.execute(
                "INSERT OR IGNORE INTO privacy_relationships(profile_id,source_type,source_id,target_type,target_id,relationship_type,status,confidence,provenance,explanation,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    person["id"],
                    "breach_incident",
                    str(acxiom_br["id"]),
                    "broker",
                    sample_broker["id"],
                    "matches_broker",
                    "suggested",
                    "likely",
                    "test",
                    "Test broker match",
                    "2026-12-18T00:00:00Z",
                    "2026-12-18T00:00:00Z",
                ),
            )

        disc_start = client.post(
            f"/api/v1/breaches/{acxiom_br['id']}/start-broker-discovery",
            headers=headers,
        )
        assert disc_start.status_code == 200
        assert disc_start.json()["session_id"] > 0

        # 4. Relationships & cross-profile isolation
        rels = client.get(
            f"/api/v1/relationships?profile_id={person['id']}", headers=headers
        ).json()
        assert len(rels["relationships"]) >= 1
        rel_id = rels["relationships"][0]["id"]
        upd_rel = client.post(
            f"/api/v1/relationships/{rel_id}/status",
            headers=headers,
            json={"status": "confirmed"},
        )
        assert upd_rel.status_code == 200 and upd_rel.json()["status"] == "confirmed"

        # 5. Action Center lifecycle: Complete, Defer, Dismiss, Reopen & History
        ac_before = client.get(
            f"/api/v1/action-center?profile_id={person['id']}", headers=headers
        ).json()
        assert ac_before["total"] >= 1
        first_rec = ac_before["items"][0]
        assert "what_to_do" in first_rec and "outcome_note" in first_rec

        client.post(
            f"/api/v1/action-center/{first_rec['id']}/state",
            headers=headers,
            json={
                "status": "dismissed",
                "dismiss_reason": "Already handled offline",
                "profile_id": person["id"],
            },
        )
        ac_after = client.get(
            f"/api/v1/action-center?profile_id={person['id']}", headers=headers
        ).json()
        assert not any(i["id"] == first_rec["id"] for i in ac_after["items"])
        ac_hist = client.get(
            f"/api/v1/action-center?profile_id={person['id']}&include_resolved=true",
            headers=headers,
        ).json()
        hist_item = next(i for i in ac_hist["items"] if i["id"] == first_rec["id"])
        assert hist_item["status"] == "dismissed"
        assert hist_item["dismiss_reason"] == "Already handled offline"

        # 6. Domain event idempotency & dashboard/report metrics
        with db.transaction() as conn:
            ev1 = events.emit_event(
                conn,
                "test_event",
                profile_id=person["id"],
                summary="Zero PII",
                dedup_suffix="k1",
            )
            ev2 = events.emit_event(
                conn,
                "test_event",
                profile_id=person["id"],
                summary="Zero PII",
                dedup_suffix="k1",
            )
            assert ev1 is not None and ev2 is None

        dash = client.get("/api/v1/dashboard", headers=headers).json()
        assert "unknown_credential_breaches" in dash["outcomes"]
        assert "request_budget" in dash["outcomes"]
        rep = client.get("/api/v1/reports/exposure", headers=headers).json()
        assert "discovery_coverage" in rep and "unknown_credential_breaches" in rep

        # 7. Encrypted v16 fields, key rotation, and backup/verify
        with sqlite3.connect(db.DB_FILE) as raw:
            reason_blob = raw.execute(
                "SELECT dismiss_reason FROM recommendation_states WHERE rec_key=?",
                (first_rec["id"],),
            ).fetchone()[0]
            assert isinstance(reason_blob, bytes) and reason_blob.startswith(
                crypto.MAGIC
            )

        bak = tmp_path / "phase18.kppbackup"
        backup_mod.backup(str(bak))
        v = backup_mod.verify(str(bak))
        assert v["ok"] is True and v["schema_version"] == 16

        raw_new_key = os.urandom(32)
        db.rotate_key(raw_new_key)
        monkeypatch.setenv(
            "KITPRO_DATA_KEY", base64.urlsafe_b64encode(raw_new_key).decode("ascii")
        )
        ac_hist2 = client.get(
            f"/api/v1/action-center?profile_id={person['id']}&include_resolved=true",
            headers=headers,
        ).json()
        assert (
            next(i for i in ac_hist2["items"] if i["id"] == first_rec["id"])[
                "dismiss_reason"
            ]
            == "Already handled offline"
        )

        monkeypatch.setenv(
            "KITPRO_DATA_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        )
        with pytest.raises(RuntimeError, match="cannot be decrypted"):
            db.migrate()
    finally:
        srv.shutdown()


def test_phase18_1_budget_aliases_isolation_invalidation_recovery_and_migration(
    client,  # noqa: F811
    monkeypatch,
    tmp_path,
):
    headers = account(client)
    person = profile(client, headers)

    # 1. Organization alias merging across distinct historical breach names (without merging incidents)
    b1 = client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "Example Corp 2019",
            "affected_service": "Example Corp",
            "breach_domain": "examplecorp.org",
            "description": "Online store",
        },
    ).json()
    b2 = client.post(
        "/api/v1/breaches",
        headers=headers,
        json={
            "profile_id": person["id"],
            "breach_name": "Example Corp 2024",
            "affected_service": "Example Corp",
            "breach_domain": "examplecorp.org",
            "description": "Online store",
        },
    ).json()
    assert b1["id"] != b2["id"]
    with db.transaction() as conn:
        org = conn.execute(
            "SELECT * FROM organizations WHERE org_key=?", (b1["organization_key"],)
        ).fetchone()
        assert org is not None
        aliases = json.loads(org["aliases_json"])
        assert "Example Corp 2019" in aliases and "Example Corp 2024" in aliases

    # 2. Cross-profile relationship & Action Center recommendation_states isolation + 404 check
    person2 = client.post(
        "/api/v1/profiles",
        headers=headers,
        json={
            "name": "Second Synthetic",
            "email": "second.synth@example.com",
            "place": person["place"],
            "authorized": True,
        },
    ).json()
    bad_state = client.post(
        "/api/v1/action-center/due-rechecks/state",
        headers=headers,
        json={"status": "dismissed", "profile_id": 999999},
    )
    assert bad_state.status_code == 404

    client.post(
        "/api/v1/action-center/due-rechecks/state",
        headers=headers,
        json={
            "status": "dismissed",
            "dismiss_reason": "Profile 1 only",
            "profile_id": person["id"],
        },
    )
    with db.transaction() as conn:
        bid = conn.execute("SELECT id FROM brokers WHERE active=1 LIMIT 1").fetchone()[
            0
        ]
        conn.execute(
            "INSERT INTO exposures(profile_id,broker_id,status,recheck_due_at,updated_at) "
            "VALUES (?,?,?,?,?)",
            (
                person2["id"],
                bid,
                "verified_removal",
                "2020-01-01T00:00:00+00:00",
                "2026-01-01T00:00:00+00:00",
            ),
        )
    ac_p2 = client.get(
        f"/api/v1/action-center?profile_id={person2['id']}", headers=headers
    ).json()
    assert any(i["id"] == "due-rechecks" for i in ac_p2["items"])
    rels_p2 = client.get(
        f"/api/v1/relationships?profile_id={person2['id']}", headers=headers
    ).json()
    assert all(r["profile_id"] == person2["id"] for r in rels_p2["relationships"])

    # 3. Material profile email change invalidates recurring breach_monitor schedule
    with db.transaction() as conn:
        bm_plan = scheduler.build_breach_monitor_plan(conn, person["id"], "xposedornot")
    sched_res = client.post(
        "/api/v1/automation/schedules",
        headers=headers,
        json={
            "profile_id": person["id"],
            "schedule_type": "breach_monitor",
            "cadence_hours": 168,
            "source": "xposedornot",
            "approved_plan_digest": bm_plan["plan_digest"],
        },
    )
    assert sched_res.status_code == 200
    sched_id = sched_res.json()["id"]
    upd_prof = client.put(
        f"/api/v1/profiles/{person['id']}",
        headers=headers,
        json={
            "name": person["name"],
            "email": "changed.ada@example.com",
            "place": person["place"],
            "authorized": True,
        },
    )
    assert upd_prof.status_code == 200
    with db.transaction() as conn:
        srow = conn.execute(
            "SELECT enabled, last_status FROM automation_schedules WHERE id=?",
            (sched_id,),
        ).fetchone()
        assert srow["enabled"] == 0 and srow["last_status"] == "reauth_required"

    # 4. Hourly global request budget exhaustion transitions job to rate_limited (not failed)
    monkeypatch.setenv("KITPRO_MAX_REQUESTS_PER_HOUR", "10")
    monkeypatch.setenv("KITPRO_PROVIDER_MIN_INTERVAL_SECONDS", "0")
    scheduler.clear_rate_limits_for_tests()
    try:
        for _ in range(10):
            scheduler._pace_provider("github")  # consume the 10 allowed requests
        with db.transaction() as conn:
            plan = scheduler.build_auto_discovery_plan(
                conn, person["id"], adapter_ids=["gravatar_email_hash"]
            )
            assert len(plan["planned_items"]) >= 1
            job_row = scheduler.enqueue_auto_discovery_scan(
                conn,
                person["id"],
                ["gravatar_email_hash"],
                None,
                None,
                plan["plan_digest"],
            )
            job_id = job_row["id"]
        assert scheduler.process_one_job() is True
        with db.transaction() as conn:
            jrow = conn.execute(
                "SELECT status, error_class FROM automation_jobs WHERE id=?",
                (job_id,),
            ).fetchone()
            assert jrow["status"] == "rate_limited"
            assert jrow["error_class"] == "rate_limited"
            # 5. Restart recovery resets interrupted 'running' jobs back to 'queued'
            conn.execute(
                "UPDATE automation_jobs SET status='running' WHERE id=?", (job_id,)
            )
        recovered = scheduler.recover_interrupted_jobs()
        assert recovered >= 1
        with db.transaction() as conn:
            jrow2 = conn.execute(
                "SELECT status FROM automation_jobs WHERE id=?", (job_id,)
            ).fetchone()
            assert jrow2["status"] == "interrupted"
    finally:
        scheduler.clear_rate_limits_for_tests()

    # 6. Schema v15 -> v16 migration preserves existing breach_incidents & remediation steps
    mig_db = tmp_path / "v15_mig.db"
    orig_db = db.DB_FILE
    monkeypatch.setattr(db, "DB_FILE", str(mig_db))
    try:
        db.migrate()
        with db.transaction() as conn:
            # Downgrade simulation: remove v16 migration marker and insert a minimal v15-like incident
            conn.execute("DELETE FROM schema_migrations WHERE version>=16")
            pid = conn.execute(
                "INSERT INTO profiles(name,email,place,authorized,created_at) VALUES (?,?,?,?,?)",
                (
                    "V15 User",
                    "v15@example.com",
                    person["place"],
                    1,
                    "2026-01-01",
                ),
            ).lastrowid
            bid = conn.execute(
                "INSERT INTO breach_incidents(profile_id,source,breach_name,status,discovered_at,updated_at) VALUES (?,?,?,?,?,?)",
                (pid, "xposedornot", "V15 Breach", "open", "2026-01-01", "2026-01-01"),
            ).lastrowid
            conn.execute(
                "INSERT INTO breach_remediation_steps(breach_id,step_key,title,description,category,priority,status,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    bid,
                    "pwd",
                    "Change password",
                    "Desc",
                    "password",
                    "high",
                    "done",
                    "2026-01-01",
                ),
            )
        db.migrate()
        with db.transaction() as conn:
            assert (
                conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
                == 16
            )
            inc = conn.execute(
                "SELECT * FROM breach_incidents WHERE id=?", (bid,)
            ).fetchone()
            step = conn.execute(
                "SELECT * FROM breach_remediation_steps WHERE breach_id=?", (bid,)
            ).fetchone()
            assert inc is not None and inc["breach_name"] == "V15 Breach"
            assert step is not None and step["status"] == "done"
    finally:
        monkeypatch.setattr(db, "DB_FILE", orig_db)


def test_reusable_contract_normalization_and_matrix_fields(client):  # noqa: F811
    assert (
        privacy_intelligence.normalize_domain("https://WWW.Example.COM/path")
        == "example.com"
    )
    assert (
        "normalize_domain" in privacy_intelligence.contract_descriptor()["capabilities"]
    )
    grav = adapters.get_adapter("gravatar_email_hash")
    assert grav is not None
    assert grav.result_semantics == "email_hash_profile"

    with db.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO brokers(id, name, website, email, rights_url, delete_url, export_url, active, updated_at) VALUES (?,?,?,?,?,?,?,1,?)",
            (
                "custom-email-only",
                "Custom Email Broker",
                "https://custom-email-broker.example",
                "privacy@custom-email-broker.example",
                "",
                "",
                "",
                "2026-01-01T00:00:00Z",
            ),
        )
        matrix = adapters.build_discovery_capability_matrix(conn)
        assert matrix["broker_capability_counts"]["official_lookup"] >= 1
        assert matrix["broker_capability_counts"]["public_lookup"] == 0
