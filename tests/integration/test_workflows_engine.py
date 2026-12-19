"""Integration tests for the reusable profile-driven workflow engine & schema v12."""

from __future__ import annotations

import base64
import sqlite3

from backend import crypto, db
from tests.integration.test_workflows import (
    account,
    broker,
    client,  # noqa: F401
    profile,
)


def test_profile_isolated_workflows_states_and_actions(client):  # noqa: F811
    headers = account(client)
    p1 = profile(client, headers)
    p2 = client.post(
        "/api/v1/profiles",
        headers=headers,
        json={
            "name": "Second Synthetic",
            "email": "second@example.com",
            "place": p1["place"],
        },
    ).json()
    comp = broker(client, headers)

    # 1. List workflows returns all 8 definitions
    listed = client.get(f"/api/v1/workflows?profile_id={p1['id']}", headers=headers)
    assert listed.status_code == 200
    wf_ids = {w["id"] for w in listed.json()["workflows"]}
    assert wf_ids == {
        "privacy_journey",
        "mailbox_setup",
        "privacy_discovery",
        "removal_campaigns",
        "breach_monitoring",
        "account_inventory",
        "correspondence_verification",
        "backups_recovery",
    }

    # 2. action_required when responsible_use is not acknowledged or possible_match exists
    j1_init = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={p1['id']}", headers=headers
    ).json()
    s_map = {s["id"]: s for s in j1_init["steps"]}
    assert s_map["responsible_use"]["status"] == "action_required"
    assert s_map["profile"]["status"] == "completed"

    # Acknowledge responsible use globally -> reflected for both profiles automatically
    client.put(
        "/api/v1/onboarding",
        headers=headers,
        json={"acknowledge_responsible_use": True},
    )

    # Create possible_match exposure ONLY for p1 -> p1 exposure_review=action_required, p2 stays pending
    client.post(
        "/api/v1/exposures",
        headers=headers,
        json={
            "profile_id": p1["id"],
            "broker_id": comp["id"],
            "status": "possible_match",
            "source_url": "https://example.com/match",
        },
    )
    j1_after = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={p1['id']}", headers=headers
    ).json()
    j2_after = client.get(
        f"/api/v1/workflows/privacy_journey?profile_id={p2['id']}", headers=headers
    ).json()
    assert {s["id"]: s for s in j1_after["steps"]}["discovery"]["status"] == "pending"
    assert {s["id"]: s for s in j1_after["steps"]}["exposure_review"][
        "status"
    ] == "action_required"
    assert {s["id"]: s for s in j2_after["steps"]}["discovery"]["status"] == "pending"
    assert {s["id"]: s for s in j2_after["steps"]}["exposure_review"][
        "status"
    ] == "pending"

    # 3. Lifecycle: start, next, prev, goto, pause, resume, skip, unskip, restart, exit
    started = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "start"},
    ).json()
    assert started["progress_status"] == "active"

    goto_res = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "goto", "step_id": "campaigns"},
    ).json()
    assert goto_res["current_step_id"] == "campaigns"
    assert {s["id"]: s for s in goto_res["steps"]}["campaigns"][
        "status"
    ] == "in_progress"

    nxt = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "next"},
    ).json()
    assert nxt["current_step_id"] == "approval_delivery"

    prv = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "prev"},
    ).json()
    assert prv["current_step_id"] == "campaigns"

    paused = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "pause"},
    ).json()
    assert paused["progress_status"] == "paused"

    resumed = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "resume"},
    ).json()
    assert resumed["progress_status"] == "active"

    # Required step cannot be skipped
    assert (
        client.post(
            "/api/v1/workflows/privacy_journey/progress",
            headers=headers,
            json={
                "profile_id": p2["id"],
                "action": "skip",
                "step_id": "responsible_use",
            },
        ).status_code
        == 422
    )

    # Skipped optional step is marked skipped (never completed!) and can be revisited
    skipped = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "skip", "step_id": "accounts"},
    ).json()
    assert {s["id"]: s for s in skipped["steps"]}["accounts"]["status"] == "skipped"
    assert skipped["counts"]["skipped"] == 1

    unskipped = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "unskip", "step_id": "accounts"},
    ).json()
    assert {s["id"]: s for s in unskipped["steps"]}["accounts"][
        "status"
    ] == "in_progress"

    # Restart resets walkthrough state WITHOUT deleting application data
    restarted = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "restart"},
    ).json()
    assert restarted["restarted_at"] != ""
    assert restarted["current_step_id"] == "responsible_use"
    assert len(client.get("/api/v1/profiles", headers=headers).json()) == 2

    exited = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "exit"},
    ).json()
    assert exited["progress_status"] == "exited"

    reopened = client.post(
        "/api/v1/workflows/privacy_journey/progress",
        headers=headers,
        json={"profile_id": p2["id"], "action": "reopen"},
    ).json()
    assert reopened["progress_status"] == "active"

    # Unknown workflow / profile return 404
    assert client.get("/api/v1/workflows/nope", headers=headers).status_code == 404
    assert (
        client.get(
            "/api/v1/workflows/privacy_journey?profile_id=99999", headers=headers
        ).status_code
        == 404
    )


def test_v11_to_v12_migration_preserves_data(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")

    db.migrate()
    secret = crypto.key()
    with sqlite3.connect(db.DB_FILE) as conn:
        conn.execute("DROP TABLE workflow_progress")
        conn.execute("DELETE FROM schema_migrations WHERE version >= 12")
        conn.execute(
            "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                crypto.encrypt_with_key("Ada Synthetic", secret),
                crypto.encrypt_with_key("ada@example.com", secret),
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
        assert (
            conn.execute("SELECT name FROM profiles").fetchone()["name"]
            == "Ada Synthetic"
        )
        assert conn.execute("SELECT COUNT(*) FROM workflow_progress").fetchone()[0] == 0
