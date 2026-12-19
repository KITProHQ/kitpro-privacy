"""Integration tests for profile-driven Exposure Discovery Sessions & schema v13."""

from __future__ import annotations

import base64
import sqlite3

from backend import crypto, db, discovery
from tests.integration.test_workflows import (
    account,
    broker,
    client,  # noqa: F401
    profile,
)


def test_discovery_session_plan_lifecycle_outcomes_and_campaign(
    client,  # noqa: F811
    monkeypatch,
):
    headers = account(client)
    person = profile(client, headers)
    comp = broker(client, headers)

    # 1. Investigating 1 broker does NOT mark workflow 'discovery' as completed
    client.post(
        "/api/v1/exposures",
        headers=headers,
        json={
            "profile_id": person["id"],
            "broker_id": comp["id"],
            "status": "no_public_match",
            "source_url": "https://example.com/none",
        },
    )
    wf1 = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={person['id']}",
        headers=headers,
    ).json()
    assert {s["id"]: s["status"] for s in wf1["steps"]}["discovery"] != "completed"

    # 2. Plan excludes previously investigated broker by default; revisit includes it
    plan_excl = client.post(
        "/api/v1/discovery/sessions/plan",
        headers=headers,
        json={
            "profile_id": person["id"],
            "capabilities": [
                "public_lookup",
                "official_lookup",
                "manual_investigation",
            ],
            "preset": "first_10",
            "include_revisit": False,
        },
    ).json()
    assert plan_excl["excluded_already_investigated"] >= 1
    assert all(it["broker_id"] != comp["id"] for it in plan_excl["items"])

    plan_revisit = client.post(
        "/api/v1/discovery/sessions/plan",
        headers=headers,
        json={
            "profile_id": person["id"],
            "capabilities": [
                "public_lookup",
                "official_lookup",
                "manual_investigation",
            ],
            "preset": "custom",
            "limit": 5,
            "include_revisit": True,
        },
    ).json()
    assert len(plan_revisit["items"]) == 5

    # 3. Create session with 2 specific eligible brokers for this profile
    eligible = [
        b["id"]
        for b in client.get(
            "/api/v1/brokers?place=california&verified=true", headers=headers
        ).json()
        if b.get("email") and b["id"] != comp["id"]
    ]
    b_ids = eligible[:2]
    sess = client.post(
        "/api/v1/discovery/sessions",
        headers=headers,
        json={"profile_id": person["id"], "broker_ids": b_ids},
    )
    assert sess.status_code == 200, sess.text
    sdata = sess.json()
    sid = sdata["id"]
    assert sdata["status"] == "active"
    assert sdata["counts"]["total"] == 2
    item1_id = sdata["items"][0]["id"]
    item2_id = sdata["items"][1]["id"]

    # Workflow shows action_required while active session has pending items
    wf_active = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={person['id']}",
        headers=headers,
    ).json()
    assert {s["id"]: s["status"] for s in wf_active["steps"]}[
        "discovery"
    ] == "action_required"

    # 4. Preview & explicit authorization gate (422 without approved_disclosure=True)
    prev = client.get(
        f"/api/v1/discovery/sessions/{sid}/items/{item1_id}/preview",
        headers=headers,
    )
    assert prev.status_code == 200
    assert "name" in prev.json()["disclosed_values"]

    unauth = client.post(
        f"/api/v1/discovery/sessions/{sid}/items/{item1_id}/act",
        headers=headers,
        json={
            "mode": "execute_lookup",
            "approved_disclosure": False,
            "target_url": "https://example.com/lookup",
        },
    )
    assert unauth.status_code == 422

    # 5. Controlled lookup maps network/5xx errors to lookup_failed and matches to possible_match
    monkeypatch.setattr(discovery, "validate_ssrf_target", lambda url: url)
    monkeypatch.setattr(
        discovery,
        "execute_controlled_lookup",
        lambda url, prof, fields=None: {
            "status": "possible_match",
            "http_status": 200,
            "summary": "Possible listing found (needs manual confirmation)",
        },
    )
    pv_item1 = client.get(
        f"/api/v1/discovery/sessions/{sid}/items/{item1_id}/preview",
        headers=headers,
    ).json()
    target1 = pv_item1["target_url"] or "https://example.com/lookup"
    d_item1 = pv_item1["disclosure_digest"]
    if not pv_item1["target_url"]:
        # Broker has no default lookup_url; compute preview-bound digest via lookup-preview for custom URL
        d_item1 = client.post(
            "/api/v1/discovery/lookup-preview",
            headers=headers,
            json={
                "profile_id": person["id"],
                "broker_id": item1_id and sess.json()["items"][0]["broker_id"],
                "target_url": target1,
            },
        ).json()["disclosure_digest"]
    r_match = client.post(
        f"/api/v1/discovery/sessions/{sid}/items/{item1_id}/act",
        headers=headers,
        json={
            "mode": "execute_lookup",
            "approved_disclosure": True,
            "disclosure_digest": d_item1,
            "target_url": target1,
        },
    )
    assert r_match.status_code == 200
    # Never auto-confirmed!
    assert r_match.json()["items"][0]["status"] == "possible_match"
    assert r_match.json()["items"][0]["exposure_status"] == "possible_match"

    # 6. Pause, resume, skip, revisit, and record lookup_failed
    paused = client.post(
        f"/api/v1/discovery/sessions/{sid}/status",
        headers=headers,
        json={"action": "pause"},
    ).json()
    assert paused["status"] == "paused"
    resumed = client.post(
        f"/api/v1/discovery/sessions/{sid}/status",
        headers=headers,
        json={"action": "resume"},
    ).json()
    assert resumed["status"] == "active"

    skipped = client.post(
        f"/api/v1/discovery/sessions/{sid}/items/{item2_id}/act",
        headers=headers,
        json={"mode": "skip"},
    ).json()
    assert skipped["status"] == "completed"
    assert skipped["counts"]["skipped"] == 1

    revisited = client.post(
        f"/api/v1/discovery/sessions/{sid}/items/{item2_id}/act",
        headers=headers,
        json={"mode": "revisit"},
    ).json()
    assert revisited["status"] == "active"
    assert revisited["counts"]["pending"] == 1

    failed_rec = client.post(
        f"/api/v1/discovery/sessions/{sid}/items/{item2_id}/act",
        headers=headers,
        json={
            "mode": "record_outcome",
            "outcome": "lookup_failed",
            "source_url": "https://example.com/err",
            "notes": "Synthetic 503 error note",
        },
    ).json()
    assert failed_rec["status"] == "completed"
    assert failed_rec["counts"]["lookup_failed"] == 1
    assert failed_rec["counts"]["failed"] == 1
    assert failed_rec["counts"]["investigated"] == 1
    assert failed_rec["coverage_note"]

    # Encrypted result_note at rest in SQLite
    with sqlite3.connect(db.DB_FILE) as raw_conn:
        raw_note = raw_conn.execute(
            "SELECT result_note FROM discovery_session_items WHERE id=?", (item2_id,)
        ).fetchone()[0]
        assert isinstance(raw_note, (bytes, memoryview))
        assert b"Synthetic 503 error note" not in bytes(raw_note)

    # Completed discovery session with at least one investigated outcome marks workflow 'discovery' completed
    wf_done = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={person['id']}",
        headers=headers,
    ).json()
    assert {s["id"]: s["status"] for s in wf_done["steps"]}["discovery"] == "completed"

    # A session with only skipped / failed / unavailable items does NOT mark 'discovery' completed
    person2 = client.post(
        "/api/v1/profiles",
        headers=headers,
        json={
            "name": "Session Two",
            "email": "session2@example.com",
            "place": "california",
            "authorized": True,
        },
    ).json()
    s_uninv = client.post(
        "/api/v1/discovery/sessions",
        headers=headers,
        json={"profile_id": person2["id"], "broker_ids": b_ids},
    ).json()
    u1 = s_uninv["items"][0]["id"]
    u2 = s_uninv["items"][1]["id"]
    # Missing/stale disclosure_digest on execute_lookup must fail closed (409)
    assert (
        client.post(
            f"/api/v1/discovery/sessions/{s_uninv['id']}/items/{u1}/act",
            headers=headers,
            json={
                "mode": "execute_lookup",
                "approved_disclosure": True,
                "target_url": "https://example.com/search",
            },
        ).status_code
        == 409
    )
    client.post(
        f"/api/v1/discovery/sessions/{s_uninv['id']}/items/{u1}/act",
        headers=headers,
        json={"mode": "skip"},
    )
    fin_uninv = client.post(
        f"/api/v1/discovery/sessions/{s_uninv['id']}/items/{u2}/act",
        headers=headers,
        json={
            "mode": "record_outcome",
            "outcome": "lookup_failed",
            "notes": "Timeout",
        },
    ).json()
    assert fin_uninv["status"] == "completed"
    assert fin_uninv["counts"]["investigated"] == 0
    assert fin_uninv["counts"]["skipped"] == 1
    assert fin_uninv["counts"]["failed"] == 1
    wf_uninv = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={person2['id']}",
        headers=headers,
    ).json()
    assert {s["id"]: s["status"] for s in wf_uninv["steps"]}["discovery"] != "completed"

    # 7. Campaign creation blocked (409) until a match is confirmed; succeeds once confirmed
    assert (
        client.post(
            f"/api/v1/discovery/sessions/{sid}/create-campaign",
            headers=headers,
            json={},
        ).status_code
        == 409
    )
    exp_id = failed_rec["items"][0]["exposure_id"]
    client.post(
        f"/api/v1/exposures/{exp_id}/confirm-match",
        headers=headers,
        json={"confirm": True, "notes": "Verified synthetic match"},
    )
    camp = client.post(
        f"/api/v1/discovery/sessions/{sid}/create-campaign",
        headers=headers,
        json={"name": "Confirmed Session Campaign"},
    )
    assert camp.status_code == 200, camp.text
    assert camp.json()["name"] == "Confirmed Session Campaign"

    # Cancel session
    cancelled = client.post(
        f"/api/v1/discovery/sessions/{sid}/status",
        headers=headers,
        json={"action": "cancel"},
    ).json()
    assert cancelled["status"] == "cancelled"


def test_v12_to_v13_migration_preserves_data(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")

    db.migrate()
    secret = crypto.key()
    with sqlite3.connect(db.DB_FILE) as conn:
        conn.execute("DROP TABLE discovery_session_items")
        conn.execute("DROP TABLE discovery_sessions")
        conn.execute("DELETE FROM schema_migrations WHERE version >= 13")
        conn.execute(
            "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                crypto.encrypt_with_key("Ada v12", secret),
                crypto.encrypt_with_key("adav12@example.com", secret),
                crypto.encrypt_with_key("", secret),
                crypto.encrypt_with_key("", secret),
                crypto.encrypt_with_key("", secret),
                crypto.encrypt_with_key("", secret),
                "california",
                0,
                0,
                "2026-12-18T00:00:00Z",
            ),
        )
        conn.commit()

    db.migrate()
    with db.connect() as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 16
        )
        assert conn.execute("SELECT name FROM profiles").fetchone()["name"] == "Ada v12"
        assert (
            conn.execute("SELECT COUNT(*) FROM discovery_sessions").fetchone()[0] == 0
        )
