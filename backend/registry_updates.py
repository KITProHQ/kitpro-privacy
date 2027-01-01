"""Validated, reviewable broker imports with provenance and safe rollback."""

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from . import db, engine

FIELDS = (
    "name",
    "email",
    "website",
    "rights_url",
    "source",
    "coverage",
    "source_revision",
    "source_url",
    "request_subject",
    "delete_url",
    "export_url",
    "active",
    "import_id",
    "registry_metadata_json",
    "official_registry",
)

REGISTRY_PATH = (
    Path(__file__).resolve().parents[1] / "registry/kitpro-broker-registry-v1.json"
)


def stamp():
    return datetime.now(timezone.utc).isoformat()


def clean_url(value: str) -> str:
    if not value:
        return ""
    if (
        "://" not in value
        and "." in value
        and not any(char.isspace() for char in value)
    ):
        value = "https://" + value
    parsed = urlsplit(value)
    if (
        parsed.scheme not in ("https", "http")
        or not parsed.netloc
        or parsed.username
        or parsed.password
    ):
        raise ValueError("Use a public HTTP(S) URL without credentials")
    if any(ord(char) < 32 for char in value):
        raise ValueError("URL contains control characters")
    return value


class CandidateBroker(BaseModel):
    id: str = Field(min_length=2, max_length=120, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=2, max_length=200)
    email: str = Field(default="", max_length=300)
    website: str = Field(default="", max_length=300)
    rights_url: str = Field(default="", max_length=300)
    source: str = Field(default="", max_length=200)
    coverage: list[str] = Field(default_factory=list, max_length=100)
    request_subject: str = Field(default="", max_length=150)
    delete_url: str = Field(default="", max_length=300)
    export_url: str = Field(default="", max_length=300)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", "email", "source", "request_subject")
    @classmethod
    def no_controls(cls, value):
        if any(ord(char) < 32 for char in value):
            raise ValueError("Control characters are not allowed")
        return value.strip()

    @field_validator("email")
    @classmethod
    def email_format(cls, value):
        if value and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("Invalid broker email")
        return value

    @field_validator("website", "rights_url", "delete_url", "export_url")
    @classmethod
    def url_format(cls, value):
        return clean_url(value)

    @field_validator("coverage")
    @classmethod
    def known_places(cls, value):
        if any(place not in engine.laws.PLACES for place in value):
            raise ValueError("Unknown jurisdiction in coverage")
        return sorted(set(value))

    @field_validator("metadata")
    @classmethod
    def safe_metadata(cls, value):
        if len(json.dumps(value, ensure_ascii=False)) > 8192:
            raise ValueError("Broker metadata exceeds size limit")
        for key in ("primary_source_url", "official_reference_url"):
            if key in value and value[key]:
                if (
                    not isinstance(value[key], str)
                    or urlsplit(value[key]).scheme != "https"
                ):
                    raise ValueError("Source references must be HTTPS URLs")
                clean_url(value[key])
        return value


class RegistryCandidate(BaseModel):
    source_name: str = Field(min_length=3, max_length=200)
    source_url: str = Field(default="", max_length=300)
    revision: str = Field(min_length=1, max_length=120)
    brokers: list[CandidateBroker] = Field(min_length=0, max_length=5000)

    @field_validator("source_name", "revision")
    @classmethod
    def clean_label(cls, value):
        if any(ord(char) < 32 for char in value):
            raise ValueError("Control characters are not allowed")
        return value.strip()

    @field_validator("source_url")
    @classmethod
    def source_url_format(cls, value):
        return clean_url(value)


def bundled_url(value: str) -> str:
    try:
        return clean_url(value)
    except ValueError:
        for part in re.split(r"[;,\s]+", value):
            try:
                return clean_url(part)
            except ValueError:
                continue
    return ""


def bundled_candidate():
    payload = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    if payload.get("schema") != "broker-registry.v1":
        raise ValueError("Unsupported bundled registry schema")
    return RegistryCandidate.model_validate(payload)


def is_bundled_import(import_id: int, expected_digest: str) -> bool:
    """Recognize only the exact candidate shipped with this application build."""
    bundle_digest = digest(normalized(bundled_candidate()))
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT digest FROM registry_imports WHERE id=?", (import_id,)
        ).fetchone()
    return bool(row and row["digest"] == expected_digest == bundle_digest)


def normalized(candidate: RegistryCandidate):
    ids = [item.id for item in candidate.brokers]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate broker IDs in candidate")
    return candidate.model_dump(mode="json")


def digest(payload: Any):
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def base_digest(conn):
    current = db.rows(
        conn, "SELECT id,updated_at,active,import_id FROM brokers ORDER BY id"
    )
    return digest(current)


def broker_fields(item: dict, candidate: dict, import_id: int, official: bool = False):
    return {
        "name": item["name"],
        "email": item["email"],
        "website": item["website"],
        "rights_url": item["rights_url"],
        "source": item["source"] or candidate["source_name"],
        "coverage": json.dumps(item["coverage"]),
        "source_revision": candidate["revision"],
        "source_url": candidate["source_url"],
        "request_subject": item["request_subject"],
        "delete_url": item["delete_url"],
        "export_url": item["export_url"],
        "active": 1,
        "import_id": import_id,
        "registry_metadata_json": json.dumps(item.get("metadata", {}), sort_keys=True),
        "official_registry": int(official),
    }


def preview(candidate: RegistryCandidate, official: bool = False):
    payload = normalized(candidate)
    with db.transaction() as conn:
        existing = {row["id"]: row for row in db.rows(conn, "SELECT * FROM brokers")}
        names: dict[str, list[str]] = {}
        for row in existing.values():
            names.setdefault(engine.registry.name_key(row["name"]), []).append(
                row["id"]
            )
        changes = []
        duplicates = []
        for item in payload["brokers"]:
            prior = existing.get(item["id"])
            desired = broker_fields(item, payload, 0, official)
            compare = {
                key: value for key, value in desired.items() if key != "import_id"
            }
            kind = (
                "new"
                if not prior
                else "unchanged"
                if all(prior[key] == value for key, value in compare.items())
                else "updated"
            )
            changes.append({"id": item["id"], "name": item["name"], "change": kind})
            match = [
                other
                for other in names.get(engine.registry.name_key(item["name"]), [])
                if other != item["id"]
            ]
            if match:
                duplicates.append({"id": item["id"], "similar_ids": match[:10]})
            names.setdefault(engine.registry.name_key(item["name"]), []).append(
                item["id"]
            )
        item_digest = digest(payload)
        cur = conn.execute(
            "INSERT INTO registry_imports(source_name,source_url,revision,digest,base_digest,payload_json,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
            (
                payload["source_name"],
                payload["source_url"],
                payload["revision"],
                item_digest,
                base_digest(conn),
                json.dumps(payload, sort_keys=True),
                "preview",
                stamp(),
            ),
        )
        return {
            "import_id": cur.lastrowid,
            "digest": item_digest,
            "changes": changes,
            "duplicates": duplicates,
            "counts": {
                kind: sum(1 for item in changes if item["change"] == kind)
                for kind in ("new", "updated", "unchanged")
            },
            "source_name": payload["source_name"],
            "revision": payload["revision"],
        }


def apply(
    import_id: int,
    expected_digest: str,
    accept_duplicates: bool,
    official: bool = False,
    signed_sequence: int | None = None,
    signed_version: str = "",
):
    with db.transaction() as conn:
        conn.execute("BEGIN IMMEDIATE")
        staged = conn.execute(
            "SELECT * FROM registry_imports WHERE id=?", (import_id,)
        ).fetchone()
        if not staged or staged["status"] != "preview":
            raise ValueError("Import is not awaiting approval")
        if staged["digest"] != expected_digest or staged["base_digest"] != base_digest(
            conn
        ):
            raise ValueError("Registry changed since preview; create a new preview")
        payload = json.loads(staged["payload_json"])
        candidate = RegistryCandidate.model_validate(payload)
        normalized(candidate)
        current_names = {
            row["id"]: engine.registry.name_key(row["name"])
            for row in db.rows(conn, "SELECT id,name FROM brokers")
        }
        proposed_names = {
            item["id"]: engine.registry.name_key(item["name"])
            for item in payload["brokers"]
        }
        for broker_id, name in proposed_names.items():
            if not accept_duplicates and any(
                other_id != broker_id and other_name == name
                for other_id, other_name in {**current_names, **proposed_names}.items()
            ):
                raise ValueError("Similar broker names require explicit review")
        changed = 0
        for item in payload["brokers"]:
            prior_row = conn.execute(
                "SELECT * FROM brokers WHERE id=?", (item["id"],)
            ).fetchone()
            if prior_row and prior_row["official_registry"] and not official:
                raise ValueError(
                    "Local import cannot replace an official registry record"
                )
            desired = broker_fields(item, payload, import_id, official)
            if prior_row and all(
                prior_row[key] == desired[key] for key in desired if key != "import_id"
            ):
                continue
            if prior_row and any(
                prior_row[key] != desired[key]
                for key in (
                    "email",
                    "website",
                    "rights_url",
                    "delete_url",
                    "export_url",
                )
            ):
                conn.execute(
                    "UPDATE requests SET status='draft',approved_at=NULL WHERE broker_id=? AND status='approved'",
                    (item["id"],),
                )
                conn.execute(
                    "UPDATE followup_events SET status='draft',approved_at=NULL WHERE request_id IN (SELECT id FROM requests WHERE broker_id=?) AND status='approved'",
                    (item["id"],),
                )
            prior = dict(prior_row) if prior_row else None
            conn.execute(
                "INSERT INTO registry_snapshots VALUES (?,?,?)",
                (import_id, item["id"], json.dumps(prior) if prior else None),
            )
            if prior:
                assignments = ",".join(f"{key}=?" for key in desired)
                conn.execute(
                    f"UPDATE brokers SET {assignments},updated_at=? WHERE id=?",
                    (*desired.values(), stamp(), item["id"]),
                )
            else:
                columns = ("id", *desired.keys(), "updated_at")
                conn.execute(
                    f"INSERT INTO brokers({','.join(columns)}) VALUES ({','.join('?' for _ in columns)})",
                    (item["id"], *desired.values(), stamp()),
                )
            changed += 1
        if official:
            proposed_ids = set(proposed_names)
            for prior_row in conn.execute(
                "SELECT * FROM brokers WHERE official_registry=1 AND active=1"
            ).fetchall():
                if prior_row["id"] in proposed_ids:
                    continue
                conn.execute(
                    "UPDATE requests SET status='draft',approved_at=NULL WHERE broker_id=? AND status='approved'",
                    (prior_row["id"],),
                )
                conn.execute(
                    "UPDATE followup_events SET status='draft',approved_at=NULL WHERE request_id IN (SELECT id FROM requests WHERE broker_id=?) AND status='approved'",
                    (prior_row["id"],),
                )
                conn.execute(
                    "INSERT INTO registry_snapshots VALUES (?,?,?)",
                    (import_id, prior_row["id"], json.dumps(dict(prior_row))),
                )
                conn.execute(
                    "UPDATE brokers SET active=0,updated_at=?,import_id=? WHERE id=?",
                    (stamp(), import_id, prior_row["id"]),
                )
                changed += 1
        conn.execute(
            "UPDATE registry_imports SET status='applied',applied_at=? WHERE id=?",
            (stamp(), import_id),
        )
        if signed_sequence is not None:
            if not official or not signed_version:
                raise ValueError("Signed state requires an official registry update")
            updated = conn.execute(
                "UPDATE registry_update_state SET current_version=?,available_version=?,sequence=?,last_import_id=?,last_checked_at=?,last_success_at=?,last_error='' WHERE id=1 AND sequence<?",
                (
                    signed_version,
                    signed_version,
                    signed_sequence,
                    import_id,
                    stamp(),
                    stamp(),
                    signed_sequence,
                ),
            )
            if updated.rowcount != 1:
                raise ValueError("Signed registry sequence already applied")
        return {"changed": changed, "import_id": import_id}


def rollback(import_id: int, official_state: bool = False):
    with db.transaction() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM registry_imports WHERE id=?", (import_id,)
        ).fetchone()
        latest = conn.execute(
            "SELECT MAX(id) FROM registry_imports WHERE status='applied'"
        ).fetchone()[0]
        if not row or row["status"] != "applied" or import_id != latest:
            raise ValueError("Only the latest applied import can be rolled back")
        restored = 0
        for snap in db.rows(
            conn, "SELECT * FROM registry_snapshots WHERE import_id=?", (import_id,)
        ):
            prior = json.loads(snap["prior_json"]) if snap["prior_json"] else None
            if prior:
                keys = [key for key in prior if key != "id"]
                conn.execute(
                    f"UPDATE brokers SET {','.join(f'{key}=?' for key in keys)} WHERE id=?",
                    (*[prior[key] for key in keys], snap["broker_id"]),
                )
            else:
                has_history = conn.execute(
                    "SELECT 1 FROM requests WHERE broker_id=?", (snap["broker_id"],)
                ).fetchone()
                if has_history:
                    conn.execute(
                        "UPDATE brokers SET active=0 WHERE id=?", (snap["broker_id"],)
                    )
                else:
                    conn.execute("DELETE FROM brokers WHERE id=?", (snap["broker_id"],))
            restored += 1
        conn.execute(
            "UPDATE registry_imports SET status='rolled_back' WHERE id=?", (import_id,)
        )
        if official_state:
            updated = conn.execute(
                "UPDATE registry_update_state SET current_version='local-rollback',last_import_id=NULL,last_error='Local rollback; signed sequence floor retained' WHERE id=1 AND last_import_id=?",
                (import_id,),
            )
            if updated.rowcount != 1:
                raise ValueError("Official registry state changed before rollback")
        return {"restored": restored, "import_id": import_id}


def history():
    with db.transaction() as conn:
        return db.rows(
            conn,
            "SELECT id,source_name,source_url,revision,digest,status,created_at,applied_at FROM registry_imports ORDER BY id DESC LIMIT 50",
        )
