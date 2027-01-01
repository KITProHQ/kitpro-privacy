"""Data-only signed registry update candidate; disabled until a production trust root is approved.

The updater sends no profile data. Manifests and registry JSON are fetched over
pinned-IP HTTPS with no redirects. Private signing keys never enter the app.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import db, discovery, registry_updates

MAX_MANIFEST_BYTES = 32_768
MAX_REGISTRY_BYTES = 3_000_000


def canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Signed timestamp must include timezone")
    return result.astimezone(timezone.utc)


def _threshold(root: dict) -> int:
    threshold = root.get("threshold", 1)
    if (
        not isinstance(threshold, int)
        or threshold < 1
        or threshold > len(root.get("keys", []))
    ):
        raise ValueError("Invalid trust-root threshold")
    return threshold


def _valid_signers(envelope: dict, root: dict) -> set[str]:
    keys = {item["id"]: item["public_key"] for item in root.get("keys", [])}
    valid: set[str] = set()
    for signature in envelope.get("signatures", []):
        key_id = signature.get("key_id")
        if key_id in valid or key_id not in keys:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(
                base64.b64decode(keys[key_id], validate=True)
            ).verify(
                base64.b64decode(signature["sig"], validate=True),
                canonical(envelope["signed"]),
            )
        except (ValueError, KeyError, TypeError, InvalidSignature):
            continue
        valid.add(key_id)
    return valid


def verify_root_rotation(envelope: dict, current_root: dict) -> dict:
    proposed = envelope.get("signed")
    if (
        not isinstance(proposed, dict)
        or proposed.get("schema") != "broker-registry-root.v1"
    ):
        raise ValueError("Unsupported proposed trust root")
    if proposed.get("root_version") != current_root.get("root_version", 0) + 1:
        raise ValueError("Trust-root version must increase by one")
    prior_keys = {
        item["id"]: item["public_key"] for item in current_root.get("keys", [])
    }
    new_keys = {item["id"]: item["public_key"] for item in proposed.get("keys", [])}
    if any(
        prior_keys[key_id] != value
        for key_id, value in new_keys.items()
        if key_id in prior_keys
    ):
        raise ValueError("New trust root reuses a key ID for different key material")
    if len(_valid_signers(envelope, current_root)) < _threshold(current_root):
        raise ValueError("Current trust root did not authorize rotation")
    if len(_valid_signers(envelope, proposed)) < _threshold(proposed):
        raise ValueError("New trust root did not authorize rotation")
    return proposed


def verify_envelope(
    envelope: dict, root: dict, floor: int = 0, now: datetime | None = None
) -> dict:
    if not isinstance(envelope, dict) or not isinstance(envelope.get("signed"), dict):
        raise ValueError("Malformed signed envelope")
    signed = envelope["signed"]
    if signed.get("schema") != "broker-registry-manifest.v1":
        raise ValueError("Unsupported registry manifest schema")
    sequence = signed.get("sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence <= floor:
        raise ValueError("Registry manifest replay or rollback")
    now = now or datetime.now(timezone.utc)
    if _time(signed["issued_at"]) > now or _time(signed["expires_at"]) <= now:
        raise ValueError("Registry manifest not currently valid")
    if (
        not isinstance(signed.get("size"), int)
        or not 0 < signed["size"] <= MAX_REGISTRY_BYTES
    ):
        raise ValueError("Registry download size out of bounds")
    if not isinstance(signed.get("sha256"), str) or len(signed["sha256"]) != 64:
        raise ValueError("Registry digest invalid")
    if not isinstance(signed.get("version"), str) or len(signed["version"]) > 120:
        raise ValueError("Registry version invalid")
    url = signed.get("registry_url", "")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError("Registry URL must be HTTPS without credentials")
    if len(_valid_signers(envelope, root)) < _threshold(root):
        raise ValueError("Registry manifest signatures do not meet trusted threshold")
    return signed


def fetch_bytes(url: str, limit: int) -> bytes:
    parsed, pinned_ip, port = discovery.resolve_and_validate_ssrf_target(url)
    if parsed.scheme != "https":
        raise ValueError("Registry transport requires HTTPS")
    conn = discovery._PinnedHTTPSConnection(
        parsed.hostname or "",
        pinned_ip,
        port,
        timeout=8,
        context=ssl.create_default_context(),
    )
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": parsed.netloc,
                "Accept": "application/json",
                "User-Agent": "KITPro-Registry-Update/0.1",
                "Connection": "close",
            },
        )
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(
                f"Registry endpoint returned HTTP {response.status}; redirects are not followed"
            )
        if int(response.getheader("Content-Length") or "0") > limit:
            raise ValueError("Registry response exceeds size limit")
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError("Registry response exceeds size limit")
        return body
    finally:
        conn.close()


def trust_root() -> dict:
    path = os.getenv("KITPRO_REGISTRY_TRUST_ROOT_FILE", "")
    if not path:
        raise ValueError(
            "Official registry updates require an approved external trust root"
        )
    p = Path(path)
    if not p.is_absolute() or not p.is_file():
        raise ValueError("Trust-root file must be an existing absolute path")
    root = json.loads(p.read_text())
    if root.get("schema") != "broker-registry-root.v1":
        raise ValueError("Unsupported registry trust root")
    return root


def status() -> dict:
    with db.transaction() as conn:
        row = db.rows(conn, "SELECT * FROM registry_update_state WHERE id=1")[0]
    return {
        **row,
        "configured": bool(
            os.getenv("KITPRO_REGISTRY_TRUST_ROOT_FILE")
            and os.getenv("KITPRO_REGISTRY_UPDATE_URL")
        ),
    }


def configure(enabled: bool, cadence_hours: int) -> dict:
    if not 6 <= cadence_hours <= 720:
        raise ValueError("Registry update cadence must be 6–720 hours")
    if enabled:
        trust_root()
        if not os.getenv("KITPRO_REGISTRY_UPDATE_URL", ""):
            raise ValueError("Official registry update endpoint is not configured")
    with db.transaction() as conn:
        conn.execute(
            "UPDATE registry_update_state SET update_enabled=?,cadence_hours=? WHERE id=1",
            (int(enabled), cadence_hours),
        )
    return status()


def check_and_apply(force: bool = False) -> dict:
    state = status()
    if not state["update_enabled"] and not force:
        return {"status": "disabled"}
    endpoint = os.getenv("KITPRO_REGISTRY_UPDATE_URL", "")
    if not endpoint:
        raise ValueError("Official registry update endpoint is not configured")
    root = trust_root()
    try:
        envelope = json.loads(fetch_bytes(endpoint, MAX_MANIFEST_BYTES))
        signed = verify_envelope(envelope, root, int(state["sequence"]))
        if urlsplit(signed["registry_url"]).netloc != urlsplit(endpoint).netloc:
            raise ValueError("Registry target must use the manifest origin")
        body = fetch_bytes(signed["registry_url"], MAX_REGISTRY_BYTES)
        if (
            len(body) != signed["size"]
            or hashlib.sha256(body).hexdigest() != signed["sha256"]
        ):
            raise ValueError("Registry payload integrity check failed")
        payload = json.loads(body)
        if (
            payload.get("schema") != "broker-registry.v1"
            or payload.get("revision") != signed["version"]
        ):
            raise ValueError("Registry schema or version mismatch")
        candidate = registry_updates.RegistryCandidate.model_validate(payload)
        if any(
            url and urlsplit(url).scheme != "https"
            for broker in candidate.brokers
            for url in (
                broker.website,
                broker.rights_url,
                broker.delete_url,
                broker.export_url,
            )
        ):
            raise ValueError("Official registry URLs must use HTTPS")
        if any(
            b.metadata.get("redistribution_class")
            not in {"redistribution_qualified", "attribution_required"}
            for b in candidate.brokers
        ):
            raise ValueError("Registry contains unqualified redistribution status")
        domains = [b.metadata.get("domain") for b in candidate.brokers]
        legal_names = [
            b.metadata.get("legal_name", "").casefold().strip()
            for b in candidate.brokers
        ]
        if (
            not all(domains)
            or len(domains) != len(set(domains))
            or len(legal_names) != len(set(legal_names))
        ):
            raise ValueError("Registry organization identity collision")
        with db.transaction() as conn:
            local_ids = {
                row["id"]
                for row in db.rows(
                    conn, "SELECT id FROM brokers WHERE official_registry=0"
                )
            }
        if any(b.id in local_ids for b in candidate.brokers):
            raise ValueError(
                "Registry update collides with a local broker ID; local record preserved"
            )
        staged = registry_updates.preview(candidate, official=True)
        applied = registry_updates.apply(
            staged["import_id"],
            staged["digest"],
            True,
            official=True,
            signed_sequence=signed["sequence"],
            signed_version=signed["version"],
        )
        return {
            "status": "applied",
            "version": signed["version"],
            "changed": applied["changed"],
        }
    except Exception as exc:
        with db.transaction() as conn:
            conn.execute(
                "UPDATE registry_update_state SET last_checked_at=?,last_error=? WHERE id=1",
                (registry_updates.stamp(), str(exc)[:300]),
            )
        raise


def rollback_latest() -> dict:
    state = status()
    if not state["last_import_id"]:
        raise ValueError("No official registry update is available to roll back")
    result = registry_updates.rollback(state["last_import_id"], official_state=True)
    return result


async def update_loop() -> None:
    """Check on startup and hourly thereafter when an approved root is configured."""
    while True:
        try:
            state = await asyncio.to_thread(status)
            if state["update_enabled"]:
                last = state["last_checked_at"]
                due = not last or _time(last) + timedelta(
                    hours=state["cadence_hours"]
                ) <= datetime.now(timezone.utc)
                if due:
                    try:
                        await asyncio.to_thread(check_and_apply)
                    except Exception:
                        # check_and_apply records a bounded error for the UI.
                        pass
        except asyncio.CancelledError:
            raise
        await asyncio.sleep(3600)
