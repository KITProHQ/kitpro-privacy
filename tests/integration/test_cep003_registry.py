"""CEP-003 registry provenance, signed update, and history-preservation checks."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend import db, discovery, registry_delivery, registry_updates
from backend.main import migrate_and_seed
from scripts import build_broker_registry


def test_bundled_registry_is_independently_attributed_and_deduplicated():
    candidate = registry_updates.bundled_candidate()
    assert candidate.revision == "2026-12-23.1"
    assert len(candidate.brokers) == 316
    assert len({b.id for b in candidate.brokers}) == 316
    assert len({b.metadata["legal_name"].casefold() for b in candidate.brokers}) == 316
    assert all(
        b.metadata["redistribution_class"] == "attribution_required"
        for b in candidate.brokers
    )
    assert all(
        b.metadata["automated_broker_lookup"] is False for b in candidate.brokers
    )
    assert all(
        "OptOutRights" in b.metadata["primary_source_url"] for b in candidate.brokers
    )
    assert sum(b.metadata["verification_tier"] == "A" for b in candidate.brokers) == 227
    assert sum(bool(b.email) for b in candidate.brokers) == 203
    assert sum(bool(b.rights_url) for b in candidate.brokers) == 69
    for item in candidate.brokers:
        classified = discovery.classify_broker_discovery(
            {
                **item.model_dump(),
                "official_registry": 1,
                "registry_metadata_json": json.dumps(item.metadata),
            }
        )
        assert classified["discovery_capability"] == "manual_investigation"


def test_source_snapshot_pins_reject_unreviewed_changes(tmp_path):
    source, reference = tmp_path / "source.csv", tmp_path / "reference.csv"
    reference_2026 = tmp_path / "reference-2026.csv"
    source.write_text("Name,Website\nSynthetic,https://example.invalid\n")
    reference.write_text("not an official snapshot")
    reference_2026.write_text("not an official snapshot")
    with pytest.raises(ValueError, match="hash changed"):
        build_broker_registry.build(source, reference, reference_2026)


def test_registry_metadata_rejects_script_links():
    with pytest.raises(ValueError, match="HTTPS"):
        registry_updates.CandidateBroker.model_validate(
            {
                "id": "synthetic-broker",
                "name": "Synthetic Broker",
                "metadata": {"primary_source_url": "javascript:alert(1)"},
            }
        )


def test_schema17_seed_preserves_existing_local_record(tmp_path, monkeypatch):
    monkeypatch.delenv("KITPRO_DISABLE_BUNDLED_REGISTRY", raising=False)
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    migrate_and_seed()
    with db.transaction() as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM brokers WHERE official_registry=1"
            ).fetchone()[0]
            == 316
        )
        conn.execute(
            "INSERT INTO brokers(id,name,updated_at) VALUES ('local-synthetic','Local Synthetic','2026-01-01')"
        )
    migrate_and_seed()
    with db.transaction() as conn:
        assert conn.execute("SELECT COUNT(*) FROM brokers").fetchone()[0] == 317
        assert (
            conn.execute(
                "SELECT official_registry FROM brokers WHERE id='local-synthetic'"
            ).fetchone()[0]
            == 0
        )


def test_schema16_upgrade_preserves_profile_request_and_exposure(tmp_path, monkeypatch):
    """A synthetic pre-registry schema retains historical relationships at v17."""
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.delenv("KITPRO_DISABLE_BUNDLED_REGISTRY", raising=False)
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    db.migrate()
    with db.transaction() as conn:
        profile_id = conn.execute(
            "INSERT INTO profiles(name,email,place,created_at) VALUES (?,?,?,?)",
            (
                db.crypto.encrypt("Synthetic Migrant"),
                db.crypto.encrypt("migrant@example.invalid"),
                "california",
                "2026-01-01",
            ),
        ).lastrowid
        conn.execute(
            "INSERT INTO brokers(id,name,updated_at) VALUES ('legacy-local','Legacy Local','2026-01-01')"
        )
        conn.execute(
            "INSERT INTO requests(ref,profile_id,broker_id,recipient,subject,body,status,created_at,approved_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                "SYN-MIGRATION",
                profile_id,
                "legacy-local",
                "privacy@example.invalid",
                db.crypto.encrypt("Synthetic subject"),
                db.crypto.encrypt("Synthetic body"),
                "approved",
                "2026-01-01",
                "2026-01-01",
            ),
        )
        conn.execute(
            "INSERT INTO exposures(profile_id,broker_id,status,updated_at) VALUES (?,?,?,?)",
            (profile_id, "legacy-local", "confirmed_exposure", "2026-01-01"),
        )
        conn.execute("DROP TABLE registry_update_state")
        conn.execute("ALTER TABLE brokers DROP COLUMN registry_metadata_json")
        conn.execute("ALTER TABLE brokers DROP COLUMN official_registry")
        conn.execute("DELETE FROM schema_migrations WHERE version=17")
    migrate_and_seed()
    with db.transaction() as conn:
        assert (
            conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            == 17
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM brokers WHERE official_registry=1"
            ).fetchone()[0]
            == 316
        )
        assert (
            conn.execute(
                "SELECT official_registry FROM brokers WHERE id='legacy-local'"
            ).fetchone()[0]
            == 0
        )
        assert (
            db.crypto.decode(
                conn.execute(
                    "SELECT name FROM profiles WHERE id=?", (profile_id,)
                ).fetchone()[0]
            )
            == "Synthetic Migrant"
        )
        assert (
            conn.execute(
                "SELECT status FROM requests WHERE ref='SYN-MIGRATION'"
            ).fetchone()[0]
            == "approved"
        )
        assert (
            conn.execute(
                "SELECT status FROM exposures WHERE profile_id=? AND broker_id='legacy-local'",
                (profile_id,),
            ).fetchone()[0]
            == "confirmed_exposure"
        )


def _root_and_key():
    private = Ed25519PrivateKey.generate()
    public = base64.b64encode(
        private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    ).decode()
    return {
        "schema": "broker-registry-root.v1",
        "root_version": 1,
        "threshold": 1,
        "keys": [{"id": "test-1", "public_key": public}],
    }, private


def _manifest(private, payload, version: str, sequence: int):
    body = json.dumps(payload, sort_keys=True).encode()
    signed = {
        "schema": "broker-registry-manifest.v1",
        "version": version,
        "sequence": sequence,
        "issued_at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        "registry_url": "https://updates.example.invalid/registry.json",
        "sha256": hashlib.sha256(body).hexdigest(),
        "size": len(body),
    }
    envelope = {
        "signed": signed,
        "signatures": [
            {
                "key_id": "test-1",
                "sig": base64.b64encode(
                    private.sign(registry_delivery.canonical(signed))
                ).decode(),
            }
        ],
    }
    return envelope, body


def _candidate(version, ids):
    return {
        "schema": "broker-registry.v1",
        "source_name": "KITPro synthetic signed registry",
        "source_url": "https://example.invalid/source",
        "revision": version,
        "brokers": [
            {
                "id": broker_id,
                "name": f"Synthetic {broker_id}",
                "website": f"https://{broker_id}.example.invalid/",
                "email": f"privacy@{broker_id}.example.invalid",
                "metadata": {
                    "schema": "broker-registry.v1",
                    "legal_name": f"Synthetic {broker_id}",
                    "domain": f"{broker_id}.example.invalid",
                    "redistribution_class": "attribution_required",
                },
            }
            for broker_id in ids
        ],
    }


def test_signed_manifest_tamper_expiry_replay_and_root_rotation():
    root, private = _root_and_key()
    envelope, _ = _manifest(private, _candidate("v1", ["synthetic-a"]), "v1", 1)
    assert registry_delivery.verify_envelope(envelope, root)["sequence"] == 1
    with pytest.raises(ValueError, match="rollback"):
        registry_delivery.verify_envelope(envelope, root, floor=1)
    forged = json.loads(json.dumps(envelope))
    forged["signed"]["size"] += 1
    with pytest.raises(ValueError, match="signatures"):
        registry_delivery.verify_envelope(forged, root)
    expired = json.loads(json.dumps(envelope))
    expired["signed"]["expires_at"] = (
        datetime.now(UTC) - timedelta(days=1)
    ).isoformat()
    with pytest.raises(ValueError, match="not currently valid"):
        registry_delivery.verify_envelope(expired, root)
    new_root, new_private = _root_and_key()
    new_root["root_version"] = 2
    rotation = {
        "signed": new_root,
        "signatures": [
            {
                "key_id": "test-1",
                "sig": base64.b64encode(
                    private.sign(registry_delivery.canonical(new_root))
                ).decode(),
            },
            {
                "key_id": "test-1",
                "sig": base64.b64encode(
                    new_private.sign(registry_delivery.canonical(new_root))
                ).decode(),
            },
        ],
    }
    # The same key ID cannot stand for both old and new keys.
    with pytest.raises(ValueError, match="New trust root"):
        registry_delivery.verify_root_rotation(rotation, root)
    new_root["keys"][0]["id"] = "test-2"
    rotation["signatures"][1]["key_id"] = "test-2"
    rotation["signatures"][0]["sig"] = base64.b64encode(
        private.sign(registry_delivery.canonical(new_root))
    ).decode()
    rotation["signatures"][1]["sig"] = base64.b64encode(
        new_private.sign(registry_delivery.canonical(new_root))
    ).decode()
    assert registry_delivery.verify_root_rotation(rotation, root)["root_version"] == 2


def test_signed_update_preserves_local_record_and_rollback(tmp_path, monkeypatch):
    # This tests signed registry state, not HTTP account setup. A direct synthetic
    # profile avoids coupling the update regression to the ASGI test client.
    monkeypatch.setenv(
        "KITPRO_DATA_KEY", base64.urlsafe_b64encode(bytes(range(32))).decode()
    )
    monkeypatch.setenv("KITPRO_DISABLE_BUNDLED_REGISTRY", "1")
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_FILE", tmp_path / "privacy.sqlite3")
    migrate_and_seed()
    with db.transaction() as conn:
        person_id = conn.execute(
            "INSERT INTO profiles(name,email,place,created_at) VALUES (?,?,?,?)",
            (
                db.crypto.encrypt("Synthetic Example"),
                db.crypto.encrypt("synthetic@example.invalid"),
                "california",
                "2026-01-01",
            ),
        ).lastrowid
        conn.execute(
            "INSERT INTO brokers(id,name,updated_at) VALUES ('local-extra','Local Extra','2026-01-01')"
        )
    root, private = _root_and_key()
    root_file = tmp_path / "root.json"
    root_file.write_text(json.dumps(root))
    monkeypatch.setenv("KITPRO_REGISTRY_TRUST_ROOT_FILE", str(root_file))
    monkeypatch.setenv(
        "KITPRO_REGISTRY_UPDATE_URL", "https://updates.example.invalid/manifest.json"
    )
    payload = _candidate("v1", ["synthetic-a", "synthetic-b"])
    envelope, body = _manifest(private, payload, "v1", 1)
    objects = {
        "https://updates.example.invalid/manifest.json": json.dumps(envelope).encode(),
        "https://updates.example.invalid/registry.json": body,
    }
    monkeypatch.setattr(
        registry_delivery, "fetch_bytes", lambda url, limit: objects[url]
    )
    assert registry_delivery.check_and_apply(force=True)["changed"] == 2
    with db.transaction() as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM brokers WHERE official_registry=1 AND active=1"
            ).fetchone()[0]
            == 2
        )
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO requests(ref,profile_id,broker_id,recipient,subject,body,status,created_at,approved_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                "TEST-001",
                person_id,
                "synthetic-a",
                "privacy@synthetic-a.example.invalid",
                "Synthetic request",
                "Synthetic body",
                "approved",
                "2026-01-01",
                "2026-01-01",
            ),
        )
    payload = _candidate("v2", ["synthetic-a"])
    payload["brokers"][0]["email"] = "privacy2@synthetic-a.example.invalid"
    envelope, body = _manifest(private, payload, "v2", 2)
    objects["https://updates.example.invalid/manifest.json"] = json.dumps(
        envelope
    ).encode()
    objects["https://updates.example.invalid/registry.json"] = body + b"tampered"
    with pytest.raises(ValueError, match="payload integrity"):
        registry_delivery.check_and_apply(force=True)
    with db.transaction() as conn:
        state = conn.execute(
            "SELECT current_version,sequence FROM registry_update_state WHERE id=1"
        ).fetchone()
        assert (state[0], state[1]) == ("v1", 1)
    objects["https://updates.example.invalid/registry.json"] = body

    def unavailable(url, limit):
        raise OSError("Synthetic update endpoint offline")

    monkeypatch.setattr(registry_delivery, "fetch_bytes", unavailable)
    with pytest.raises(OSError, match="offline"):
        registry_delivery.check_and_apply(force=True)
    with db.transaction() as conn:
        state = conn.execute(
            "SELECT current_version,sequence FROM registry_update_state WHERE id=1"
        ).fetchone()
        assert (state[0], state[1]) == ("v1", 1)
    monkeypatch.setattr(
        registry_delivery, "fetch_bytes", lambda url, limit: objects[url]
    )
    assert registry_delivery.check_and_apply(force=True)["changed"] == 2
    with db.transaction() as conn:
        assert (
            conn.execute("SELECT status FROM requests WHERE ref='TEST-001'").fetchone()[
                0
            ]
            == "draft"
        )
        assert (
            conn.execute(
                "SELECT active FROM brokers WHERE id='synthetic-b'"
            ).fetchone()[0]
            == 0
        )
        assert (
            conn.execute("SELECT name FROM brokers WHERE id='local-extra'").fetchone()[
                0
            ]
            == "Local Extra"
        )
    with pytest.raises(ValueError, match="rollback"):
        registry_delivery.check_and_apply(force=True)
    assert registry_delivery.rollback_latest()["restored"] == 2
    with db.transaction() as conn:
        assert (
            conn.execute(
                "SELECT active FROM brokers WHERE id='synthetic-b'"
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute("SELECT email FROM brokers WHERE id='synthetic-a'").fetchone()[
                0
            ]
            == "privacy@synthetic-a.example.invalid"
        )
        assert (
            conn.execute("SELECT name FROM brokers WHERE id='local-extra'").fetchone()[
                0
            ]
            == "Local Extra"
        )
