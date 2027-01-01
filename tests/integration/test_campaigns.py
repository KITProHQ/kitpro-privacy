"""Removal campaign, contact verification metadata, and v7 migration tests."""

from __future__ import annotations

import base64
import sqlite3

import pytest

from backend import db
from backend.main import migrate_and_seed
from tests.integration.test_workflows import (
    LocalClient,
    account,
    profile,
    seed_synthetic_brokers,
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setenv(
        "KITPRO_SETUP_TOKEN", "synthetic-setup-token-that-is-long-enough"
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    monkeypatch.setenv("KITPRO_DISABLE_BUNDLED_REGISTRY", "1")
    migrate_and_seed()
    seed_synthetic_brokers()
    return LocalClient()


def test_broker_filtering_provenance_and_profile_duplicate_annotation(client):
    headers = account(client)
    person = profile(client, headers)

    verified = client.get(
        f"/api/v1/brokers?place=california&method=email&verification=verified&profile_id={person['id']}",
        headers=headers,
    ).json()
    assert len(verified) > 100
    assert all(
        b["opt_out_method"] == "email"
        and b["contact_quality"] != "unverified"
        and b["default_selectable"] is True
        and b["existing_request_id"] is None
        and b["jurisdiction_eligible"] is True
        for b in verified
    )

    unverified = client.get(
        "/api/v1/brokers?verification=unverified", headers=headers
    ).json()
    assert len(unverified) > 100
    assert all(
        b["contact_quality"] == "unverified"
        and b["contact_warning"]
        and b["default_selectable"] is False
        for b in unverified
    )

    manual_only = client.get(
        "/api/v1/brokers?place=california&method=manual_form", headers=headers
    ).json()
    assert len(manual_only) >= 1  # Synthetic form-only contact.
    assert all(b["opt_out_method"] == "manual_form" for b in manual_only)


def test_campaign_drafts_safeguards_individual_approval_and_progress(client):
    headers = account(client)
    person = profile(client, headers)

    verified = client.get(
        f"/api/v1/brokers?place=california&method=email&verification=verified&profile_id={person['id']}",
        headers=headers,
    ).json()
    unverified = client.get(
        "/api/v1/brokers?place=california&method=email&verification=unverified",
        headers=headers,
    ).json()
    apps = client.get("/api/v1/brokers?method=platform_blocked", headers=headers).json()
    assert len(verified) >= 3 and len(unverified) >= 1 and len(apps) >= 1

    # Seed one pre-existing request to test duplicate skipping
    existing_req = client.post(
        "/api/v1/requests",
        headers=headers,
        json={"profile_id": person["id"], "broker_id": verified[0]["id"]},
    ).json()

    # Create campaign with duplicate, unverified, platform_blocked, and 2 valid verified brokers
    res = client.post(
        "/api/v1/campaigns",
        headers=headers,
        json={
            "name": "California Q4 Sweep",
            "profile_id": person["id"],
            "notes": "Synthetic private notes",
            "broker_ids": [
                verified[0]["id"],
                verified[1]["id"],
                verified[2]["id"],
                verified[1]["id"],  # repeated in payload
                unverified[0]["id"],
                apps[0]["id"],
            ],
            "include_unverified": False,
            "acknowledge_unknown_exposure": True,
        },
    )
    assert res.status_code == 200, res.text
    created = res.json()
    assert created["created_count"] == 2
    reasons = {item["broker_id"]: item["reason"] for item in created["skipped"]}
    assert reasons[verified[0]["id"]] == "duplicate_request"
    assert reasons[unverified[0]["id"]] == "unverified_contact"
    assert reasons[apps[0]["id"]] == "platform_blocked"

    # Campaign name and notes are encrypted at rest
    with sqlite3.connect(db.DB_FILE) as conn:
        raw_name, raw_notes = conn.execute(
            "SELECT name, notes FROM campaigns WHERE id=?", (created["id"],)
        ).fetchone()
        assert isinstance(raw_name, bytes) and b"California Q4 Sweep" not in raw_name
        assert isinstance(raw_notes, bytes) and b"Synthetic private" not in raw_notes

    detail = client.get(f"/api/v1/campaigns/{created['id']}", headers=headers).json()
    assert detail["name"] == "California Q4 Sweep"
    assert detail["progress"]["total"] == 2
    assert detail["progress"]["draft"] == 2
    assert detail["progress"]["approved"] == 0
    assert all(r["status"] == "draft" for r in detail["requests"])

    # Approving one request leaves the second in draft (no bulk approval)
    first_req_id = detail["requests"][0]["id"]
    second_req_id = detail["requests"][1]["id"]
    assert (
        client.post(
            f"/api/v1/requests/{first_req_id}/approve", headers=headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/requests/{first_req_id}/mark-sent",
            headers=headers,
            json={"evidence": "Synthetic manual send"},
        ).status_code
        == 200
    )

    detail_after = client.get(
        f"/api/v1/campaigns/{created['id']}", headers=headers
    ).json()
    assert detail_after["progress"]["sent"] == 1
    assert detail_after["progress"]["draft"] == 1
    assert (
        client.get(f"/api/v1/requests/{second_req_id}", headers=headers).json()[
            "status"
        ]
        == "draft"
    )

    # Explicit opt-in allows unverified broker into campaign with prominent warning
    added = client.post(
        f"/api/v1/campaigns/{created['id']}/add-brokers",
        headers=headers,
        json={
            "broker_ids": [unverified[0]["id"]],
            "include_unverified": True,
            "acknowledge_unknown_exposure": True,
        },
    ).json()
    assert added["created_count"] == 1
    detail_unv = client.get(
        f"/api/v1/campaigns/{created['id']}", headers=headers
    ).json()
    assert detail_unv["progress"]["unverified_count"] == 1
    unv_req = [
        r for r in detail_unv["requests"] if r["broker_id"] == unverified[0]["id"]
    ][0]
    assert unv_req["contact_quality"] == "unverified" and unv_req["contact_warning"]

    # Broker list reflects existing request for profile
    annotated = client.get(
        f"/api/v1/brokers?place=california&profile_id={person['id']}",
        headers=headers,
    ).json()
    by_id = {b["id"]: b for b in annotated}
    assert by_id[verified[0]["id"]]["existing_request_ref"] == existing_req["ref"]
    assert by_id[verified[1]["id"]]["existing_request_status"] == "sent"

    # Key rotation re-encrypts campaigns and deleting campaign preserves request history
    new_key = bytes(reversed(range(32)))
    db.rotate_key(new_key)
    import os

    os.environ["KITPRO_DATA_KEY"] = base64.urlsafe_b64encode(new_key).decode()
    assert (
        client.get(f"/api/v1/campaigns/{created['id']}", headers=headers).json()["name"]
        == "California Q4 Sweep"
    )
    assert (
        client.delete(f"/api/v1/campaigns/{created['id']}", headers=headers).status_code
        == 200
    )
    assert (
        client.get(f"/api/v1/requests/{first_req_id}", headers=headers).json()[
            "campaign_id"
        ]
        is None
    )


def test_phase3_v6_to_v7_upgrade_preserves_encrypted_data(tmp_path, monkeypatch):
    key_b64 = base64.urlsafe_b64encode(bytes(range(32))).decode()
    monkeypatch.setenv("KITPRO_DATA_KEY", key_b64)
    monkeypatch.setenv(
        "KITPRO_SETUP_TOKEN", "synthetic-setup-token-that-is-long-enough"
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    migrate_and_seed()
    c = LocalClient()
    headers = account(c)
    person = profile(c, headers)

    # Downgrade schema_migrations back to v6 and drop v7 objects to simulate Phase 3 DB
    with sqlite3.connect(db.DB_FILE) as conn:
        conn.execute("DROP INDEX IF EXISTS ix_requests_campaign")
        conn.execute("ALTER TABLE requests DROP COLUMN campaign_id")
        conn.execute("DROP TABLE campaigns")
        conn.execute("DELETE FROM schema_migrations WHERE version >= 7")
        conn.commit()

    migrate_and_seed()
    with sqlite3.connect(db.DB_FILE) as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 17
        )
    assert (
        c.get("/api/v1/profiles", headers=headers).json()[0]["name"] == person["name"]
    )
    assert c.get("/api/v1/campaigns", headers=headers).json() == []
