"""Integration tests for Phase 16: Automated Discovery, Scheduler, Intelligence, and Schema v14."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from backend import crypto, db, discovery, engine, intelligence, scheduler
from tests.integration.test_workflows import account, client  # noqa: F401


@pytest.fixture(autouse=True)
def phase16_env(monkeypatch):
    monkeypatch.setenv("KITPRO_DISABLE_SCHEDULER", "1")
    monkeypatch.setenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "127.0.0.1")
    monkeypatch.setenv("KITPRO_AUTOMATION_PACE_SECONDS", "0.02")
    scheduler.clear_rate_limits_for_tests()


def _start_mock_server():
    calls: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            calls.append(self.path)
            if self.path.startswith("/github/users/alex-synth"):
                body = json.dumps(
                    {
                        "login": "alex-synth",
                        "name": "Alex Synthetic",
                        "location": "Austin, TX",
                        "company": "Synthetic Labs",
                        "bio": "Open source privacy tester",
                        "public_repos": 4,
                        "html_url": "https://github.com/alex-synth",
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/gitlab/users?username=alex-synth"):
                body = json.dumps(
                    [
                        {
                            "username": "alex-synth",
                            "name": "Alex Synthetic",
                            "web_url": "https://gitlab.com/alex-synth",
                            "state": "active",
                        }
                    ]
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/hackernews/user/alex-synth.json"):
                body = json.dumps(
                    {"id": "alex-synth", "karma": 42, "about": "Privacy researcher"}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/keybase/user/lookup.json?usernames=alex-synth"):
                body = json.dumps(
                    {
                        "them": [
                            {
                                "basics": {"username": "alex-synth"},
                                "profile": {
                                    "full_name": "Alex Synthetic",
                                    "location": "Austin",
                                },
                            }
                        ]
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/npm/search"):
                body = json.dumps(
                    {
                        "total": 1,
                        "objects": [{"package": {"name": "synth-privacy-pkg"}}],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/gravatar/"):
                expected_hash = hashlib.sha256(b"alex@synthetic.example").hexdigest()
                if expected_hash in self.path:
                    body = json.dumps(
                        {
                            "entry": [
                                {
                                    "displayName": "Alex Synthetic",
                                    "currentLocation": "Austin, TX",
                                    "profileUrl": f"https://gravatar.com/{expected_hash}",
                                    "accounts": [{"shortname": "github"}],
                                }
                            ]
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

            if self.path.startswith("/v1/check-email/"):
                body = json.dumps(
                    {
                        "ExposedBreaches": {
                            "breaches_details": [
                                {
                                    "breach": "SyntheticBreach2025",
                                    "domain": "synth-breach.example",
                                    "xposed_date": "2025",
                                    "xposed_data": "Email addresses; Usernames",
                                    "details": "Synthetic breach fixture",
                                    "verified": True,
                                }
                            ]
                        }
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/reddit/user/ratelimit-user/"):
                self.send_response(429)
                self.send_header("Retry-After", "12")
                self.end_headers()
                self.wfile.write(b'{"error": 429}')
                return

            if self.path.startswith("/reddit/user/blocked-user/"):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"Verify you are human - CAPTCHA required")
                return

            self.send_response(404)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    return server, base_url, calls


def test_broker_url_normalization_improves_public_lookup_classification():
    assert engine.bundled_brokers() == {}
    broker = {
        "id": "example-directory",
        "name": "Example Directory",
        "website": "example.invalid",
    }
    classified = discovery.classify_broker_discovery(broker)
    assert classified["discovery_capability"] in {
        "public_lookup",
        "official_lookup",
        "manual_investigation",
        "no_public_lookup",
    }


class _Authed:
    def __init__(self, c, headers):
        self._c = c
        self._h = headers

    def get(self, path, **kw):
        return self._c.get(path, headers=self._h, **kw)

    def post(self, path, **kw):
        return self._c.post(path, headers=self._h, **kw)

    def put(self, path, **kw):
        return self._c.put(path, headers=self._h, **kw)

    def delete(self, path, **kw):
        return self._c.delete(path, headers=self._h, **kw)


def test_automated_discovery_scan_findings_decisions_and_encryption(
    client,  # noqa: F811
    monkeypatch,
):
    c = _Authed(client, account(client))
    client = c
    server, base_url, calls = _start_mock_server()
    try:
        monkeypatch.setenv("KITPRO_ADAPTER_API_BASE_URL", base_url)
        monkeypatch.setenv("KITPRO_BREACH_API_BASE_URL", base_url)

        prof_res = client.post(
            "/api/v1/profiles",
            json={
                "name": "Alex Synthetic",
                "email": "alex@synthetic.example",
                "place": "california",
                "household_group": "Self",
                "usernames": "alex-synth",
                "monitoring_cadence_days": 14,
            },
        )
        assert prof_res.status_code == 200
        pid = prof_res.json()["id"]
        assert prof_res.json()["household_group"] == "Self"
        assert prof_res.json()["usernames"] == "alex-synth"

        plan_res = client.post(
            "/api/v1/discovery/auto-scan/plan",
            json={
                "profile_id": pid,
                "adapter_ids": [
                    "github_public_profile",
                    "gitlab_public_profile",
                    "hackernews_public_profile",
                    "keybase_public_profile",
                    "gravatar_email_hash",
                    "npm_public_profile",
                ],
                "breach_sources": ["xposedornot"],
            },
        )
        assert plan_res.status_code == 200
        plan = plan_res.json()
        assert plan["planned_count"] == 7
        assert len(plan["plan_digest"]) == 64

        # Gravatar plan item must disclose email_sha256, never plaintext email
        grav = [
            it
            for it in plan["planned_items"]
            if it.get("adapter_id") == "gravatar_email_hash"
        ][0]
        assert grav["disclosed_fields"] == ["email_sha256"]
        assert "alex@synthetic.example" not in json.dumps(grav["disclosed_values"])

        # Mismatched digest rejected (immutable plan binding)
        bad_start = client.post(
            "/api/v1/discovery/auto-scan/start",
            json={
                "profile_id": pid,
                "adapter_ids": ["github_public_profile"],
                "breach_sources": [],
                "approved_plan_digest": "0" * 64,
            },
        )
        assert bad_start.status_code == 409

        start_res = client.post(
            "/api/v1/discovery/auto-scan/start",
            json={
                "profile_id": pid,
                "adapter_ids": [
                    "github_public_profile",
                    "gitlab_public_profile",
                    "hackernews_public_profile",
                    "keybase_public_profile",
                    "gravatar_email_hash",
                    "npm_public_profile",
                ],
                "breach_sources": ["xposedornot"],
                "approved_plan_digest": plan["plan_digest"],
            },
        )
        assert start_res.status_code == 200
        job_id = start_res.json()["id"]

        # Duplicate identical scan rejected while queued
        dup_res = client.post(
            "/api/v1/discovery/auto-scan/start",
            json={
                "profile_id": pid,
                "adapter_ids": [
                    "github_public_profile",
                    "gitlab_public_profile",
                    "hackernews_public_profile",
                    "keybase_public_profile",
                    "gravatar_email_hash",
                    "npm_public_profile",
                ],
                "breach_sources": ["xposedornot"],
                "approved_plan_digest": plan["plan_digest"],
            },
        )
        assert dup_res.status_code == 409

        assert scheduler.process_one_job() is True

        job = client.get(f"/api/v1/automation/jobs/{job_id}").json()
        assert job["status"] == "completed"
        assert job["completed_items"] == 7
        assert job["findings_count"] == 7

        # Candidate findings require human review (zero auto-confirmation)
        findings = client.get(
            f"/api/v1/discovery/findings?profile_id={pid}&status=candidate"
        ).json()
        assert len(findings) == 6
        assert all(f["status"] == "candidate" for f in findings)

        # Confirm one as custom exposure, one as online account, dismiss one
        d1 = client.post(
            f"/api/v1/discovery/findings/{findings[0]['id']}/decision",
            json={"decision": "confirm_exposure"},
        )
        assert d1.status_code == 200
        assert d1.json()["status"] == "converted_to_exposure"

        d2 = client.post(
            f"/api/v1/discovery/findings/{findings[1]['id']}/decision",
            json={"decision": "track_account"},
        )
        assert d2.status_code == 200
        assert d2.json()["status"] == "converted_to_account"

        d3 = client.post(
            f"/api/v1/discovery/findings/{findings[2]['id']}/decision",
            json={"decision": "dismiss"},
        )
        assert d3.status_code == 200
        assert d3.json()["status"] == "dismissed"

        # Notification Center received completion & breach alerts with zero PII in plaintext title
        notifs = client.get("/api/v1/notifications").json()
        assert notifs["unread_count"] >= 2
        assert all("Alex Synthetic" not in n["title"] for n in notifs["items"])
        assert all("alex@synthetic.example" not in n["title"] for n in notifs["items"])

        # Verify raw SQLite bytes are encrypted (not plaintext)
        raw_conn = sqlite3.connect(db.DB_FILE)
        raw_usernames = raw_conn.execute(
            "SELECT usernames FROM profiles WHERE id=?", (pid,)
        ).fetchone()[0]
        raw_payload = raw_conn.execute(
            "SELECT payload_json FROM automation_jobs WHERE id=?", (job_id,)
        ).fetchone()[0]
        raw_finding_url = raw_conn.execute(
            "SELECT source_url FROM discovery_scan_findings WHERE id=?",
            (findings[0]["id"],),
        ).fetchone()[0]
        raw_conn.close()
        assert isinstance(raw_usernames, bytes) and raw_usernames.startswith(
            crypto.MAGIC
        )
        assert isinstance(raw_payload, bytes) and raw_payload.startswith(crypto.MAGIC)
        assert isinstance(raw_finding_url, bytes) and raw_finding_url.startswith(
            crypto.MAGIC
        )
        assert b"alex-synth" not in raw_usernames
        assert b"alex-synth" not in raw_payload

        # Key rotation covers all Phase 16 tables cleanly
        new_key_bytes = os.urandom(32)
        db.rotate_key(new_key_bytes)
        monkeypatch.setenv(
            "KITPRO_DATA_KEY", base64.urlsafe_b64encode(new_key_bytes).decode("ascii")
        )
        assert client.get("/api/v1/profiles").json()[0]["usernames"] == "alex-synth"
    finally:
        server.shutdown()


def test_rate_limit_captcha_pause_cancel_and_restart_recovery(
    client,  # noqa: F811
    monkeypatch,
):
    client = _Authed(client, account(client))
    server, base_url, calls = _start_mock_server()
    try:
        monkeypatch.setenv("KITPRO_ADAPTER_API_BASE_URL", base_url)

        # 1. Retry-After 429 pauses provider cleanly without retry hammering
        p_rl = client.post(
            "/api/v1/profiles",
            json={
                "name": "Rate Limit Synth",
                "email": "rl@synthetic.example",
                "place": "california",
                "usernames": "ratelimit-user",
            },
        ).json()
        plan_rl = client.post(
            "/api/v1/discovery/auto-scan/plan",
            json={"profile_id": p_rl["id"], "adapter_ids": ["reddit_public_profile"]},
        ).json()
        job_rl = client.post(
            "/api/v1/discovery/auto-scan/start",
            json={
                "profile_id": p_rl["id"],
                "adapter_ids": ["reddit_public_profile"],
                "approved_plan_digest": plan_rl["plan_digest"],
            },
        ).json()
        assert scheduler.process_one_job() is True
        after_rl = client.get(f"/api/v1/automation/jobs/{job_rl['id']}").json()
        assert after_rl["status"] == "rate_limited"
        assert after_rl["error_class"] == "rate_limited"
        assert "Retry-After 12s" in after_rl["error_detail"]
        assert (
            sum(1 for c in calls if "ratelimit-user" in c) == 1
        )  # Never hammered on 429

        # Cancel rate-limited job and clear cooldown for next check
        client.post(
            f"/api/v1/automation/jobs/{job_rl['id']}/action",
            json={"action": "cancel"},
        )
        scheduler.clear_rate_limits_for_tests()

        # 2. HTTP 403 / CAPTCHA stops without bypassing
        p_blk = client.post(
            "/api/v1/profiles",
            json={
                "name": "Blocked Synth",
                "email": "blk@synthetic.example",
                "place": "california",
                "usernames": "blocked-user",
            },
        ).json()
        plan_blk = client.post(
            "/api/v1/discovery/auto-scan/plan",
            json={"profile_id": p_blk["id"], "adapter_ids": ["reddit_public_profile"]},
        ).json()
        job_blk = client.post(
            "/api/v1/discovery/auto-scan/start",
            json={
                "profile_id": p_blk["id"],
                "adapter_ids": ["reddit_public_profile"],
                "approved_plan_digest": plan_blk["plan_digest"],
            },
        ).json()
        assert scheduler.process_one_job() is True
        after_blk = client.get(f"/api/v1/automation/jobs/{job_blk['id']}").json()
        assert after_blk["status"] == "completed"
        assert after_blk["error_class"] == "access_blocked"
        assert after_blk["findings_count"] == 0

        # 3. Emergency Pause & Restart Recovery
        stop_res = client.post("/api/v1/automation/emergency-stop")
        assert stop_res.json()["paused"] is True
        assert scheduler.process_one_job() is False
        client.post("/api/v1/automation/resume")

        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO automation_jobs(job_type,profile_id,status,priority,payload_json,plan_digest,total_items,completed_items,findings_count,error_class,error_detail,attempts,max_attempts,next_run_at,started_at,finished_at,created_at,updated_at) "
                "VALUES ('exposure_recheck',?,'running',5,?,'',1,0,0,'','',1,2,'',?,'',?,?)",
                (
                    p_blk["id"],
                    crypto.encrypt("{}"),
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:00:00Z",
                ),
            )
        recovered = scheduler.recover_interrupted_jobs()
        assert recovered == 1
        interrupted = client.get("/api/v1/automation/jobs?status=interrupted").json()
        assert len(interrupted) == 1
    finally:
        server.shutdown()


def test_custom_exposures_schedules_and_response_intelligence(
    client,  # noqa: F811
    monkeypatch,
):
    client = _Authed(client, account(client))
    server, base_url, _calls = _start_mock_server()
    try:
        monkeypatch.setenv("KITPRO_BREACH_API_BASE_URL", base_url)
        prof = client.post(
            "/api/v1/profiles",
            json={
                "name": "Jordan Synthetic",
                "email": "alex@synthetic.example",
                "place": "california",
                "city": "San Diego",
            },
        ).json()

        # Custom Exposure Source CRUD + Draft + .eml export
        ce = client.post(
            "/api/v1/custom-exposures",
            json={
                "profile_id": prof["id"],
                "site_name": "Niche Directory Example",
                "source_url": "https://directory.example.org/jordan",
                "contact_email": "privacy@directory.example.org",
                "exposed_categories": ["name", "address"],
                "notes": "Listed name and city",
                "prepare_draft": True,
            },
        )
        assert ce.status_code == 200
        ce_data = ce.json()
        assert ce_data["status"] == "draft_prepared"
        assert "Jordan Synthetic" in ce_data["draft_body"]
        assert (
            "California" in ce_data["draft_body"]
            or "california" in ce_data["draft_body"].lower()
        )

        eml = client.get(f"/api/v1/custom-exposures/{ce_data['id']}/export-eml")
        assert eml.status_code == 200
        assert "Subject:" in eml.text
        assert "privacy@directory.example.org" in eml.text

        # Recurring schedule requires explicit preview + approved_plan_digest
        bad_sched = client.post(
            "/api/v1/automation/schedules",
            json={
                "profile_id": prof["id"],
                "schedule_type": "breach_monitor",
                "cadence_hours": 24,
                "source": "xposedornot",
            },
        )
        assert bad_sched.status_code == 409

        preview_sched = client.post(
            "/api/v1/automation/schedules/preview",
            json={
                "profile_id": prof["id"],
                "schedule_type": "breach_monitor",
                "cadence_hours": 24,
                "source": "xposedornot",
            },
        )
        assert preview_sched.status_code == 200
        sched_digest = preview_sched.json()["plan_digest"]

        sched = client.post(
            "/api/v1/automation/schedules",
            json={
                "profile_id": prof["id"],
                "schedule_type": "breach_monitor",
                "cadence_hours": 24,
                "source": "xposedornot",
                "approved_plan_digest": sched_digest,
            },
        )
        assert sched.status_code == 200
        sid = sched.json()["id"]
        run_now = client.post(f"/api/v1/automation/schedules/{sid}/run-now")
        assert run_now.status_code == 200
        assert scheduler.process_one_job() is True
        breaches_list = client.get(f"/api/v1/breaches?profile_id={prof['id']}").json()
        assert len(breaches_list) == 1
        assert breaches_list[0]["breach_name"] == "SyntheticBreach2025"
        assert breaches_list[0]["discovered_at"] != ""
        assert breaches_list[0]["resolved_at"] == ""

        # Material change to profile email invalidates recurring schedule & blocks run-now
        upd = client.put(
            f"/api/v1/profiles/{prof['id']}",
            json={
                "name": "Jordan Synthetic",
                "email": "jordan-new@synthetic.example",
                "place": "california",
                "city": "San Diego",
            },
        )
        assert upd.status_code == 200
        reauth_run = client.post(f"/api/v1/automation/schedules/{sid}/run-now")
        assert reauth_run.status_code == 409
        scheds_after = client.get(
            f"/api/v1/automation/schedules?profile_id={prof['id']}"
        ).json()
        assert scheds_after[0]["enabled"] == 0
        assert scheds_after[0]["last_status"] == "reauth_required"
        assert not any("jordan-new" in c for c in _calls)

        # Deterministic Response Intelligence + auto-prepare-followup (never sent)
        intel = intelligence.analyze_broker_response(
            "Ticket #KPP-8821: Please confirm your email within 15 business days or upload government ID at https://untrusted.example/verify",
            "wants_id",
            "Test Broker",
        )
        assert "KPP-8821" in intel["case_references"]
        assert "15 business days" in intel["mentioned_deadlines"]
        assert intel["untrusted_links_count"] == 1
        assert intel["suggested_draft_kind"] == "wants_id"
        assert "government-issued ID" in intel["verification_requirements"][0]
    finally:
        server.shutdown()
