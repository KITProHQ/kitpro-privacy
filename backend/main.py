"""KITPro Privacy v1 API. All network mail actions require an explicit user POST."""

import asyncio
import csv
import hashlib
import hmac
import imaplib
import io
import json
import os
import secrets
import smtplib
import ssl
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field, field_validator

from . import (
    adapters,
    breach_intelligence,
    breaches,
    crypto,
    db,
    discovery,
    engine,
    events,
    intelligence,
    mail_import,
    mailbox,
    privacy_intelligence,
    registry_delivery,
    registry_updates,
    reminders,
    scheduler,
    workflows,
)

APP_VERSION = "0.1.0-alpha.2"
COOKIE = "kitpro_session"
RATE: dict[str, list[float]] = {}


def now():
    return datetime.now(timezone.utc).isoformat()


def fail(code, message):
    raise HTTPException(code, message)


def password_hash(password, salt):
    return hashlib.scrypt(
        password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024
    )


def audit(conn, action, request_id=None, detail=""):
    conn.execute(
        "INSERT INTO activity(request_id,action,detail,created_at) VALUES (?,?,?,?)",
        (request_id, action, detail, now()),
    )


def migrate_and_seed():
    db.migrate()
    if os.getenv("KITPRO_DISABLE_BUNDLED_REGISTRY", "") == "1":
        return
    with db.transaction() as conn:
        candidate = registry_updates.bundled_candidate()
        for broker in candidate.brokers:
            conn.execute(
                "INSERT OR IGNORE INTO brokers(id,name,email,website,rights_url,source,coverage,updated_at,source_revision,source_url,request_subject,delete_url,export_url,registry_metadata_json,official_registry) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    broker.id,
                    broker.name,
                    broker.email,
                    broker.website,
                    broker.rights_url,
                    broker.source or candidate.source_name,
                    json.dumps(broker.coverage),
                    now(),
                    candidate.revision,
                    candidate.source_url,
                    broker.request_subject,
                    broker.delete_url,
                    broker.export_url,
                    json.dumps(broker.metadata, sort_keys=True),
                    1,
                ),
            )
        conn.execute(
            "UPDATE registry_update_state SET current_version=? WHERE id=1 AND current_version=''",
            (candidate.revision,),
        )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    migrate_and_seed()
    scheduler.register_imap_sync_callback(_run_imap_sync_core)
    scheduler.recover_interrupted_jobs()
    task = None
    registry_task = None
    if os.getenv("KITPRO_DISABLE_SCHEDULER", "") != "1":
        task = asyncio.create_task(scheduler.scheduler_loop())
        registry_task = asyncio.create_task(registry_delivery.update_loop())
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        if registry_task is not None:
            registry_task.cancel()
            try:
                await registry_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title="KITPro Privacy",
    version=APP_VERSION,
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method not in (
        "GET",
        "HEAD",
        "OPTIONS",
    ):
        origin = request.headers.get("origin")
        host = request.headers.get("host", "")
        if origin and origin not in (f"http://{host}", f"https://{host}"):
            return JSONResponse({"detail": "Origin rejected"}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    )
    return response


def current(request: Request):
    token = request.cookies.get(COOKIE, "")
    if not token:
        fail(401, "Sign in required")
    digest = hashlib.sha256(token.encode()).hexdigest()
    with db.transaction() as conn:
        session = conn.execute(
            "SELECT * FROM sessions WHERE token_hash=? AND expires_at>?",
            (digest, now()),
        ).fetchone()
    if not session:
        fail(401, "Session expired")
    if request.method not in ("GET", "HEAD", "OPTIONS") and not hmac.compare_digest(
        request.headers.get("x-csrf-token") or "", session["csrf"]
    ):
        fail(403, "CSRF token required")
    return dict(session)


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=60, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)
    setup_token: str = ""


@app.get("/api/v1/health")
def health():
    return {"status": "ok", "version": APP_VERSION}


@app.get("/api/v1/auth/state")
def auth_state():
    with db.transaction() as conn:
        return {
            "setup_required": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            == 0
        }


@app.post("/api/v1/auth/setup")
def setup(data: Credentials, request: Request):
    token = crypto.secret_value("KITPRO_SETUP_TOKEN")
    if len(token) < 32:
        fail(503, "Server setup token is not configured")
    if not hmac.compare_digest(token, data.setup_token):
        fail(403, "Invalid setup token")
    with db.transaction() as conn:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            fail(409, "Account already exists")
        salt = secrets.token_bytes(16)
        conn.execute(
            "INSERT INTO users(username,salt,password_hash,created_at) VALUES (?,?,?,?)",
            (data.username, salt, password_hash(data.password, salt), now()),
        )
        audit(conn, "account_created")
    return login(data, request)


@app.post("/api/v1/auth/login")
def login(data: Credentials, request: Request, response: Response = None):
    ip = request.client.host if request.client else "local"
    cutoff = time.monotonic() - 900
    if len(RATE) > 1000:
        for key in [k for k, v in RATE.items() if not any(t > cutoff for t in v)]:
            del RATE[key]
    attempts = [t for t in RATE.get(ip, []) if t > cutoff]
    if len(attempts) >= 8:
        fail(429, "Too many attempts; retry later")
    with db.transaction() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username=?", (data.username,)
        ).fetchone()
        dummy = b"0" * 16
        valid = hmac.compare_digest(
            password_hash(data.password, user["salt"] if user else dummy),
            user["password_hash"] if user else b"0" * 64,
        )
        if not valid:
            RATE[ip] = attempts + [time.monotonic()]
            fail(401, "Invalid credentials")
        RATE.pop(ip, None)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions VALUES (?,?,?,?)",
            (
                hashlib.sha256(token.encode()).hexdigest(),
                user["id"],
                csrf,
                (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat(),
            ),
        )
        audit(conn, "signed_in")
    result = JSONResponse({"username": data.username, "csrf": csrf})
    result.set_cookie(
        COOKIE,
        token,
        httponly=True,
        secure=os.getenv("KITPRO_COOKIE_SECURE", "false").lower() == "true",
        samesite="strict",
        max_age=43200,
        path="/",
    )
    return result


@app.get("/api/v1/auth/me")
def me(session=Depends(current)):
    with db.transaction() as conn:
        user = conn.execute(
            "SELECT username FROM users WHERE id=?", (session["user_id"],)
        ).fetchone()
    return {"username": user["username"], "csrf": session["csrf"]}


@app.post("/api/v1/auth/logout")
def logout(request: Request, session=Depends(current)):
    with db.transaction() as conn:
        conn.execute(
            "DELETE FROM sessions WHERE token_hash=?", (session["token_hash"],)
        )
        audit(conn, "signed_out")
    result = JSONResponse({"ok": True})
    result.delete_cookie(COOKIE, path="/")
    return result


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=256)


@app.post("/api/v1/auth/password")
def change_password(data: PasswordChange, session=Depends(current)):
    with db.transaction() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE id=?", (session["user_id"],)
        ).fetchone()
        if not hmac.compare_digest(
            password_hash(data.current_password, user["salt"]), user["password_hash"]
        ):
            fail(403, "Current password is incorrect")
        salt = secrets.token_bytes(16)
        conn.execute(
            "UPDATE users SET salt=?,password_hash=? WHERE id=?",
            (salt, password_hash(data.new_password, salt), user["id"]),
        )
        conn.execute(
            "DELETE FROM sessions WHERE user_id=? AND token_hash!=?",
            (user["id"], session["token_hash"]),
        )
        audit(conn, "password_changed")
    return {"ok": True}


class Profile(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    email2: str = Field(default="", max_length=500)
    city: str = Field(default="", max_length=100)
    region: str = Field(default="", max_length=100)
    country: str = Field(default="", max_length=100)
    place: str
    represented: bool = False
    authorized: bool = False
    household_group: str = Field(default="", max_length=60)
    usernames: str = Field(default="", max_length=240)
    monitoring_cadence_days: int = Field(default=30, ge=7, le=365)


@app.get("/api/v1/places")
def places(session=Depends(current)):
    return engine.places()


@app.get("/api/v1/profiles")
def profiles(session=Depends(current)):
    with db.transaction() as conn:
        return db.rows(conn, "SELECT * FROM profiles ORDER BY id DESC")


def validate_profile(data):
    if data.place not in engine.laws.PLACES:
        fail(422, "Choose a supported jurisdiction")
    if data.represented:
        fail(422, "Authorized-agent requests are unavailable in this alpha")
    others = [v.strip() for v in data.email2.split(",") if v.strip()]
    if any("@" not in v or " " in v for v in others):
        fail(422, "Invalid alternate email")
    return ", ".join(others)


@app.post("/api/v1/profiles")
def create_profile(data: Profile, session=Depends(current)):
    alt = validate_profile(data)
    clean_usernames = ", ".join(
        u.strip().lstrip("@") for u in data.usernames.split(",") if u.strip()
    )
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO profiles(name,email,email2,city,region,country,place,represented,authorized,household_group,usernames,monitoring_cadence_days,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                crypto.encrypt(data.name),
                crypto.encrypt(str(data.email)),
                crypto.encrypt(alt),
                crypto.encrypt(data.city),
                crypto.encrypt(data.region),
                crypto.encrypt(data.country),
                data.place,
                int(data.represented),
                int(data.authorized),
                data.household_group.strip(),
                crypto.encrypt(clean_usernames),
                int(data.monitoring_cadence_days),
                now(),
            ),
        )
        audit(conn, "profile_created", detail=f"profile:{cur.lastrowid}")
        return dict(
            conn.execute(
                "SELECT * FROM profiles WHERE id=?", (cur.lastrowid,)
            ).fetchone()
        )


@app.put("/api/v1/profiles/{profile_id}")
def update_profile(profile_id: int, data: Profile, session=Depends(current)):
    alt = validate_profile(data)
    clean_usernames = ", ".join(
        u.strip().lstrip("@") for u in data.usernames.split(",") if u.strip()
    )
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM profiles WHERE id=?", (profile_id,)
        ).fetchone():
            fail(404, "Profile not found")
        conn.execute(
            "UPDATE profiles SET name=?,email=?,email2=?,city=?,region=?,country=?,place=?,represented=?,authorized=?,household_group=?,usernames=?,monitoring_cadence_days=? WHERE id=?",
            (
                crypto.encrypt(data.name),
                crypto.encrypt(str(data.email)),
                crypto.encrypt(alt),
                crypto.encrypt(data.city),
                crypto.encrypt(data.region),
                crypto.encrypt(data.country),
                data.place,
                int(data.represented),
                int(data.authorized),
                data.household_group.strip(),
                crypto.encrypt(clean_usernames),
                int(data.monitoring_cadence_days),
                profile_id,
            ),
        )
        audit(conn, "profile_updated", detail=f"profile:{profile_id}")
        events.invalidate_stale_schedules_for_profile(
            conn,
            profile_id,
            scheduler.build_auto_discovery_plan,
            scheduler.build_breach_monitor_plan,
        )
        events.emit_event(
            conn,
            "profile_materially_changed",
            profile_id=profile_id,
            entity_type="profile",
            entity_id=profile_id,
            summary="Privacy profile details updated; recurring schedules revalidated.",
        )
    return {"ok": True}


@app.delete("/api/v1/profiles/{profile_id}")
def delete_profile(profile_id: int, force: bool = False, session=Depends(current)):
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM profiles WHERE id=?", (profile_id,)
        ).fetchone():
            fail(404, "Profile not found")
        count = conn.execute(
            "SELECT COUNT(*) FROM requests WHERE profile_id=?", (profile_id,)
        ).fetchone()[0]
        if count and not force:
            fail(409, "Profile has request history; confirm permanent deletion of it")
        if force:
            conn.execute("DELETE FROM requests WHERE profile_id=?", (profile_id,))
        conn.execute("DELETE FROM workflow_progress WHERE profile_id=?", (profile_id,))
        conn.execute("DELETE FROM profiles WHERE id=?", (profile_id,))
        audit(conn, "profile_deleted", detail=f"profile:{profile_id}, requests:{count}")
    return {"ok": True, "deleted_requests": count}


GENERIC_MAILBOXES = (
    "info@",
    "support@",
    "contact@",
    "hello@",
    "admin@",
    "help@",
    "sales@",
)
STATE_REGISTRY_SOURCES = (
    "california registry",
    "texas registry",
    "oregon registry",
)


def broker_contact_meta(item: dict) -> dict:
    """Derive provenance tier, opt-out method, and unverified-contact warnings."""
    email = (item.get("email") or "").strip()
    source = (item.get("source") or "").strip().lower()
    registry_info = json.loads(item.get("registry_metadata_json") or "{}")
    official = (
        bool(item.get("official_registry"))
        and registry_info.get("schema") == "broker-registry.v1"
    )
    form_url = (
        item.get("rights_url")
        or item.get("delete_url")
        or ("" if official else item.get("website"))
        or ""
    )
    if item["id"].startswith("app-"):
        opt_out_method = "platform_blocked"
    elif email:
        opt_out_method = "email"
    elif form_url:
        opt_out_method = "manual_form"
    else:
        opt_out_method = "none"

    if item["id"].startswith("app-"):
        provenance_tier = "platform"
    elif official:
        provenance_tier = "kitpro_registry"
    elif source in STATE_REGISTRY_SOURCES:
        provenance_tier = "state_registry"
    elif source == "reported, with evidence":
        provenance_tier = "community_reported"
    else:
        provenance_tier = "custom_import"

    is_generic = bool(email and email.lower().startswith(GENERIC_MAILBOXES))
    if opt_out_method in ("none", "platform_blocked"):
        contact_quality = "unverified"
        contact_warning = (
            "Platform account request requires account-specific review"
            if opt_out_method == "platform_blocked"
            else "No usable contact method listed"
        )
    elif official:
        contact_quality = "official_corrob"
        contact_warning = "Verify that the published channel is still current before disclosing information"
    elif provenance_tier == "community_reported" or is_generic:
        contact_quality = "unverified"
        if is_generic:
            contact_warning = "Generic mailbox; verify broker's designated privacy contact before sending"
        else:
            contact_warning = "Community-reported contact; verify against broker privacy policy before sending"
    elif provenance_tier == "state_registry":
        contact_quality = "registry_listed"
        contact_warning = ""
    else:
        contact_quality = "custom_reviewed"
        contact_warning = ""

    return {
        "opt_out_method": opt_out_method,
        "provenance_tier": provenance_tier,
        "contact_quality": contact_quality,
        "contact_warning": contact_warning,
        "is_generic_email": is_generic,
        "default_selectable": opt_out_method in ("email", "manual_form")
        and contact_quality != "unverified",
        "registry_info": registry_info,
    }


@app.get("/api/v1/brokers")
def brokers(
    q: str = "",
    source: str = "",
    place: str = "",
    method: str = "",
    verification: str = "",
    exposure: str = "",
    discovery_cap: str = "",
    organization_type: str = "",
    profile_id: int | None = None,
    session=Depends(current),
):
    if place and place not in engine.laws.PLACES:
        fail(422, "Unknown jurisdiction")
    with db.transaction() as conn:
        listed = db.rows(
            conn,
            "SELECT b.*, (SELECT COUNT(*) FROM requests r WHERE r.broker_id=b.id) request_count FROM brokers b WHERE active=1 AND (name LIKE ? OR website LIKE ?) AND source LIKE ? ORDER BY name LIMIT 2000",
            ("%" + q[:100] + "%", "%" + q[:100] + "%", "%" + source[:100] + "%"),
        )
        profile_place = None
        existing_map: dict[str, dict] = {}
        exposure_map: dict[str, dict] = {}
        if profile_id is not None:
            prof = conn.execute(
                "SELECT place FROM profiles WHERE id=?", (profile_id,)
            ).fetchone()
            if not prof:
                fail(404, "Profile not found")
            profile_place = prof["place"]
            for row in db.rows(
                conn,
                "SELECT id,ref,status,broker_id FROM requests WHERE profile_id=?",
                (profile_id,),
            ):
                existing_map[row["broker_id"]] = row
            for row in db.rows(
                conn,
                "SELECT id,broker_id,status,recheck_due_at FROM exposures WHERE profile_id=?",
                (profile_id,),
            ):
                exposure_map[row["broker_id"]] = row

    results = []
    for item in listed:
        coverage = json.loads(item["coverage"]) if item["coverage"] else []
        if place and coverage and place not in coverage:
            continue
        meta = broker_contact_meta(item)
        disc = discovery.classify_broker_discovery(item)
        if (
            organization_type
            and meta["registry_info"].get("organization_type") != organization_type
        ):
            continue
        if method and meta["opt_out_method"] != method:
            continue
        if verification == "verified" and meta["contact_quality"] == "unverified":
            continue
        if verification == "unverified" and meta["contact_quality"] != "unverified":
            continue
        if discovery_cap and disc["discovery_capability"] != discovery_cap:
            continue
        existing = existing_map.get(item["id"])
        exp = exposure_map.get(item["id"])
        exp_status = exp["status"] if exp else "not_investigated"
        if exposure == "confirmed" and exp_status not in (
            "confirmed_exposure",
            "reappeared",
        ):
            continue
        if exposure == "possible" and exp_status != "possible_match":
            continue
        if exposure == "unknown" and exp_status not in (
            "not_investigated",
            "investigation_pending",
            "lookup_unavailable",
        ):
            continue
        if exposure == "investigated" and exp_status == "not_investigated":
            continue
        jurisdiction_eligible = (
            not profile_place or not coverage or profile_place in coverage
        )
        results.append(
            {
                **item,
                **meta,
                **disc,
                "existing_request_id": existing["id"] if existing else None,
                "existing_request_ref": existing["ref"] if existing else None,
                "existing_request_status": existing["status"] if existing else None,
                "exposure_id": exp["id"] if exp else None,
                "exposure_status": exp_status,
                "recheck_due_at": exp["recheck_due_at"] if exp else None,
                "jurisdiction_eligible": jurisdiction_eligible,
            }
        )
    return results


@app.get("/api/v1/brokers/{broker_id}")
def broker(broker_id: str, session=Depends(current)):
    with db.transaction() as conn:
        item = conn.execute("SELECT * FROM brokers WHERE id=?", (broker_id,)).fetchone()
        if not item:
            fail(404, "Broker not found")
        row = dict(item)
        return {
            **row,
            **broker_contact_meta(row),
            **discovery.classify_broker_discovery(row),
            "requests": db.rows(
                conn,
                "SELECT id,ref,status,created_at FROM requests WHERE broker_id=?",
                (broker_id,),
            ),
        }


@app.get("/api/v1/registry/imports")
def registry_imports(session=Depends(current)):
    return registry_updates.history()


@app.get("/api/v1/registry/official/status")
def official_registry_status(session=Depends(current)):
    return registry_delivery.status()


@app.get("/api/v1/registry/official/coverage")
def official_registry_coverage(session=Depends(current)):
    with db.transaction() as conn:
        records = db.rows(
            conn,
            "SELECT email,rights_url,registry_metadata_json FROM brokers WHERE official_registry=1 AND active=1",
        )
    categories: dict[str, int] = {}
    tier_a = 0
    email_count = 0
    portal_count = 0
    for record in records:
        info = json.loads(record["registry_metadata_json"] or "{}")
        category = info.get("organization_type", "unknown")
        categories[category] = categories.get(category, 0) + 1
        tier_a += info.get("verification_tier") == "A"
        email_count += bool(record["email"])
        portal_count += bool(record["rights_url"])
    return {
        "organizations": len(records),
        "tier_a": tier_a,
        "tier_b": len(records) - tier_a,
        "email_contacts": email_count,
        "official_rights_urls": portal_count,
        "automated_broker_lookups": 0,
        "categories": categories,
    }


class OfficialRegistrySettings(BaseModel):
    enabled: bool
    cadence_hours: int = Field(ge=6, le=720)


@app.post("/api/v1/registry/official/settings")
def official_registry_settings(
    data: OfficialRegistrySettings, session=Depends(current)
):
    try:
        return registry_delivery.configure(data.enabled, data.cadence_hours)
    except ValueError as exc:
        fail(422, str(exc))


@app.post("/api/v1/registry/official/check")
def official_registry_check(session=Depends(current)):
    try:
        return registry_delivery.check_and_apply(force=True)
    except ValueError as exc:
        fail(422, str(exc))


@app.post("/api/v1/registry/official/rollback")
def official_registry_rollback(session=Depends(current)):
    try:
        return registry_delivery.rollback_latest()
    except ValueError as exc:
        fail(409, str(exc))


@app.post("/api/v1/registry/preview")
def preview_registry(
    candidate: registry_updates.RegistryCandidate, session=Depends(current)
):
    try:
        return registry_updates.preview(candidate)
    except ValueError as exc:
        fail(422, str(exc))


@app.post("/api/v1/registry/preview-bundled")
def preview_bundled(session=Depends(current)):
    return registry_updates.preview(registry_updates.bundled_candidate())


class ApplyRegistry(BaseModel):
    digest: str = Field(min_length=64, max_length=64)
    accept_duplicates: bool = False


@app.post("/api/v1/registry/imports/{import_id}/apply")
def apply_registry(import_id: int, data: ApplyRegistry, session=Depends(current)):
    try:
        bundled = registry_updates.is_bundled_import(import_id, data.digest)
        if bundled and registry_delivery.status()["sequence"]:
            raise ValueError("Bundled registry cannot replace a newer signed registry")
        result = registry_updates.apply(
            import_id, data.digest, data.accept_duplicates, official=bundled
        )
    except ValueError as exc:
        fail(409, str(exc))
    with db.transaction() as conn:
        audit(
            conn,
            "registry_applied",
            detail=f"import:{import_id}, changed:{result['changed']}",
        )
    return result


@app.post("/api/v1/registry/imports/{import_id}/rollback")
def rollback_registry(import_id: int, session=Depends(current)):
    try:
        result = registry_updates.rollback(import_id)
    except ValueError as exc:
        fail(409, str(exc))
    with db.transaction() as conn:
        audit(
            conn,
            "registry_rolled_back",
            detail=f"import:{import_id}, restored:{result['restored']}",
        )
    return result


@app.post("/api/v1/registry/refresh")
def refresh_brokers(session=Depends(current)):
    # Compatibility route for the pinned, trusted bundle. UI uses preview/apply.
    if registry_delivery.status()["sequence"]:
        fail(409, "Bundled registry cannot replace a newer signed registry")
    staged = registry_updates.preview(registry_updates.bundled_candidate())
    result = registry_updates.apply(
        staged["import_id"], staged["digest"], True, official=True
    )
    with db.transaction() as conn:
        audit(conn, "registry_refreshed", detail=f"{result['changed']} bundled records")
    return {
        "count": result["changed"],
        "upstream_revision": engine.UPSTREAM_REVISION,
        "kitpro_registry_version": registry_updates.bundled_candidate().revision,
        "import_id": staged["import_id"],
    }


class NewRequest(BaseModel):
    profile_id: int
    broker_id: str
    included_fields: list[str] | None = None


@app.get("/api/v1/requests")
def requests(session=Depends(current)):
    with db.transaction() as conn:
        items = db.rows(
            conn,
            "SELECT r.*,p.name profile_name,b.name broker_name,b.email broker_email,b.rights_url broker_rights_url,b.delete_url broker_delete_url,b.website broker_website,b.source broker_source,c.name campaign_name FROM requests r JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id LEFT JOIN campaigns c ON c.id=r.campaign_id ORDER BY r.id DESC",
        )
        return [
            {
                **item,
                **broker_contact_meta(
                    {
                        "id": item["broker_id"],
                        "email": item["broker_email"],
                        "rights_url": item["broker_rights_url"],
                        "delete_url": item["broker_delete_url"],
                        "website": item["broker_website"],
                        "source": item["broker_source"],
                    }
                ),
            }
            for item in items
        ]


@app.post("/api/v1/requests")
def create_request(data: NewRequest, session=Depends(current)):
    with db.transaction() as conn:
        profile = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        broker = conn.execute(
            "SELECT * FROM brokers WHERE id=? AND active=1", (data.broker_id,)
        ).fetchone()
        if not profile or not broker:
            fail(404, "Profile or broker not found")
        if profile["represented"]:
            fail(403, "Authorized-agent requests are unavailable in this alpha")
        if data.broker_id.startswith("app-"):
            fail(
                422,
                "Platform requests require account-specific review and are not supported in this release",
            )
        if json.loads(broker["coverage"]) and profile["place"] not in json.loads(
            broker["coverage"]
        ):
            fail(422, "Broker is listed only for other jurisdictions")
        method = "email" if broker["email"] else "manual_form"
        form_url = broker["rights_url"] or broker["delete_url"] or broker["website"]
        if method == "manual_form" and not form_url:
            fail(422, "This broker has no usable contact method")
        if conn.execute(
            "SELECT 1 FROM requests WHERE profile_id=? AND broker_id=?",
            (data.profile_id, data.broker_id),
        ).fetchone():
            fail(409, "A request already exists for this profile and broker")
        ref = "KPP-" + secrets.token_hex(5).upper()
        fields_to_use = (
            data.included_fields
            if data.included_fields is not None
            else list(discovery.MINIMAL_FIELDS)
        )
        minimized_profile, normalized_fields = discovery.minimize_profile(
            dict(profile), fields_to_use
        )
        subject, body = (
            engine.draft(minimized_profile, dict(broker), ref)
            if method == "email"
            else engine.form_draft(minimized_profile, dict(broker), ref)
        )
        cur = conn.execute(
            "INSERT INTO requests(ref,profile_id,broker_id,recipient,subject,body,status,created_at,method,included_fields) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                ref,
                data.profile_id,
                data.broker_id,
                broker["email"] if method == "email" else form_url,
                crypto.encrypt(subject),
                crypto.encrypt(body),
                "draft",
                now(),
                method,
                json.dumps(normalized_fields),
            ),
        )
        audit(conn, "request_drafted", cur.lastrowid)
        return dict(
            conn.execute(
                "SELECT * FROM requests WHERE id=?", (cur.lastrowid,)
            ).fetchone()
        )


@app.get("/api/v1/requests/{request_id}")
def request_detail(request_id: int, session=Depends(current)):
    with db.transaction() as conn:
        item = conn.execute(
            "SELECT r.*,p.name profile_name,b.name broker_name,b.email broker_email,b.rights_url broker_rights_url,b.delete_url broker_delete_url,b.website broker_website,b.source broker_source,c.name campaign_name FROM requests r JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id LEFT JOIN campaigns c ON c.id=r.campaign_id WHERE r.id=?",
            (request_id,),
        ).fetchone()
        if not item:
            fail(404, "Request not found")
        meta = broker_contact_meta(
            {
                "id": item["broker_id"],
                "email": item["broker_email"],
                "rights_url": item["broker_rights_url"],
                "delete_url": item["broker_delete_url"],
                "website": item["broker_website"],
                "source": item["broker_source"],
            }
        )
        resps = db.rows(
            conn,
            "SELECT * FROM responses WHERE request_id=? ORDER BY id DESC",
            (request_id,),
        )
        for resp_item in resps:
            resp_item["intelligence"] = intelligence.analyze_broker_response(
                str(resp_item.get("body") or ""),
                str(resp_item.get("classification") or ""),
                str(item["broker_name"] or ""),
            )
        return {
            **dict(item),
            **meta,
            "responses": resps,
            "followups": db.rows(
                conn,
                "SELECT * FROM followup_events WHERE request_id=? ORDER BY id DESC",
                (request_id,),
            ),
            "activity": db.rows(
                conn,
                "SELECT * FROM activity WHERE request_id=? ORDER BY id DESC",
                (request_id,),
            ),
            "manual_steps": db.rows(
                conn,
                "SELECT * FROM manual_steps WHERE request_id=? ORDER BY id DESC",
                (request_id,),
            ),
        }


class NewCampaign(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    profile_id: int
    notes: str = Field(default="", max_length=1000)
    broker_ids: list[str] = Field(min_length=1, max_length=500)
    include_unverified: bool = False
    acknowledge_unknown_exposure: bool = False
    included_fields: list[str] | None = None


class AddCampaignBrokers(BaseModel):
    broker_ids: list[str] = Field(min_length=1, max_length=500)
    include_unverified: bool = False
    acknowledge_unknown_exposure: bool = False
    included_fields: list[str] | None = None


def _prepare_campaign_drafts(
    conn,
    campaign_id: int,
    profile: dict,
    broker_ids: list[str],
    include_unverified: bool,
    included_fields: list[str] | None = None,
):
    created = []
    skipped = []
    seen: set[str] = set()
    fields_to_use = (
        included_fields
        if included_fields is not None
        else list(discovery.MINIMAL_FIELDS)
    )
    minimized_profile, normalized_fields = discovery.minimize_profile(
        profile, fields_to_use
    )
    fields_json = json.dumps(normalized_fields)
    for broker_id in broker_ids:
        if broker_id in seen:
            continue
        seen.add(broker_id)
        row = conn.execute(
            "SELECT * FROM brokers WHERE id=? AND active=1", (broker_id,)
        ).fetchone()
        if not row:
            skipped.append(
                {"broker_id": broker_id, "name": broker_id, "reason": "not_found"}
            )
            continue
        b = dict(row)
        if broker_id.startswith("app-"):
            skipped.append(
                {
                    "broker_id": broker_id,
                    "name": b["name"],
                    "reason": "platform_blocked",
                }
            )
            continue
        coverage = json.loads(b["coverage"]) if b["coverage"] else []
        if coverage and profile["place"] not in coverage:
            skipped.append(
                {
                    "broker_id": broker_id,
                    "name": b["name"],
                    "reason": "jurisdiction_mismatch",
                }
            )
            continue
        meta = broker_contact_meta(b)
        if meta["opt_out_method"] == "none":
            skipped.append(
                {"broker_id": broker_id, "name": b["name"], "reason": "no_contact"}
            )
            continue
        if meta["contact_quality"] == "unverified" and not include_unverified:
            skipped.append(
                {
                    "broker_id": broker_id,
                    "name": b["name"],
                    "reason": "unverified_contact",
                }
            )
            continue
        if conn.execute(
            "SELECT 1 FROM requests WHERE profile_id=? AND broker_id=?",
            (profile["id"], broker_id),
        ).fetchone():
            skipped.append(
                {
                    "broker_id": broker_id,
                    "name": b["name"],
                    "reason": "duplicate_request",
                }
            )
            continue
        method = meta["opt_out_method"]
        form_url = b["rights_url"] or b["delete_url"] or b["website"]
        ref = "KPP-" + secrets.token_hex(5).upper()
        subject, body = (
            engine.draft(minimized_profile, b, ref)
            if method == "email"
            else engine.form_draft(minimized_profile, b, ref)
        )
        cur = conn.execute(
            "INSERT INTO requests(ref,profile_id,broker_id,recipient,subject,body,status,created_at,method,campaign_id,included_fields) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                ref,
                profile["id"],
                broker_id,
                b["email"] if method == "email" else form_url,
                crypto.encrypt(subject),
                crypto.encrypt(body),
                "draft",
                now(),
                method,
                campaign_id,
                fields_json,
            ),
        )
        audit(conn, "request_drafted", cur.lastrowid, f"campaign:{campaign_id}")
        created.append(
            {"id": cur.lastrowid, "ref": ref, "broker_id": broker_id, "method": method}
        )
    return created, skipped


def _campaign_progress(rows: list[dict]) -> dict:
    statuses = [
        "draft",
        "approved",
        "sending",
        "sent",
        "responded",
        "confirmed",
        "rejected",
        "delivery_uncertain",
    ]
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in statuses}
    return {
        "total": len(rows),
        **counts,
        "email_count": sum(1 for r in rows if r.get("method") == "email"),
        "manual_form_count": sum(1 for r in rows if r.get("method") == "manual_form"),
        "manual_pending": sum(
            1
            for r in rows
            if r.get("method") == "manual_form"
            and r["status"] in ("draft", "approved", "sent", "responded")
        ),
        "unverified_count": sum(
            1 for r in rows if r.get("contact_quality") == "unverified"
        ),
        "completed_count": counts["confirmed"] + counts["rejected"],
    }


@app.get("/api/v1/campaigns")
def list_campaigns(session=Depends(current)):
    with db.transaction() as conn:
        camps = db.rows(
            conn,
            "SELECT c.*,p.name profile_name,p.place profile_place FROM campaigns c JOIN profiles p ON p.id=c.profile_id ORDER BY c.id DESC",
        )
        req_rows = db.rows(
            conn,
            "SELECT r.id,r.campaign_id,r.status,r.method,r.broker_id,b.email broker_email,b.rights_url broker_rights_url,b.delete_url broker_delete_url,b.website broker_website,b.source broker_source FROM requests r JOIN brokers b ON b.id=r.broker_id WHERE r.campaign_id IS NOT NULL",
        )
    by_camp: dict[int, list[dict]] = {}
    for r in req_rows:
        meta = broker_contact_meta(
            {
                "id": r["broker_id"],
                "email": r["broker_email"],
                "rights_url": r["broker_rights_url"],
                "delete_url": r["broker_delete_url"],
                "website": r["broker_website"],
                "source": r["broker_source"],
            }
        )
        by_camp.setdefault(r["campaign_id"], []).append({**r, **meta})
    return [
        {**c, "progress": _campaign_progress(by_camp.get(c["id"], []))} for c in camps
    ]


@app.post("/api/v1/campaigns")
def create_campaign(data: NewCampaign, session=Depends(current)):
    with db.transaction() as conn:
        prof_row = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        if not prof_row:
            fail(404, "Profile not found")
        profile = dict(prof_row)
        if profile["represented"]:
            fail(403, "Authorized-agent requests are unavailable in this alpha")
        if not data.acknowledge_unknown_exposure:
            placeholders = ",".join("?" for _ in data.broker_ids)
            confirmed_ids = {
                row["broker_id"]
                for row in db.rows(
                    conn,
                    f"SELECT broker_id FROM exposures WHERE profile_id=? AND status IN ('confirmed_exposure','reappeared') AND broker_id IN ({placeholders})",
                    (data.profile_id, *data.broker_ids),
                )
            }
            if any(bid not in confirmed_ids for bid in data.broker_ids):
                fail(
                    409,
                    "Selected brokers include unknown or unconfirmed exposure. Acknowledge proactive opt-out disclosure risk before preparing drafts.",
                )
        cur = conn.execute(
            "INSERT INTO campaigns(name,profile_id,notes,status,created_at) VALUES (?,?,?,?,?)",
            (
                crypto.encrypt(data.name.strip()),
                data.profile_id,
                crypto.encrypt(data.notes.strip()),
                "active",
                now(),
            ),
        )
        campaign_id = cur.lastrowid
        created, skipped = _prepare_campaign_drafts(
            conn,
            campaign_id,
            profile,
            data.broker_ids,
            data.include_unverified,
            data.included_fields,
        )
        if not created:
            conn.execute("DELETE FROM campaigns WHERE id=?", (campaign_id,))
            fail(
                422,
                "No eligible brokers remained after duplicate, jurisdiction, and contact-verification checks",
            )
        audit(
            conn,
            "campaign_created",
            detail=f"campaign:{campaign_id}, drafted:{len(created)}, skipped:{len(skipped)}",
        )
        camp = dict(
            conn.execute(
                "SELECT c.*,p.name profile_name,p.place profile_place FROM campaigns c JOIN profiles p ON p.id=c.profile_id WHERE c.id=?",
                (campaign_id,),
            ).fetchone()
        )
        return {
            **camp,
            "created_count": len(created),
            "skipped": skipped,
        }


@app.get("/api/v1/campaigns/{campaign_id}")
def campaign_detail(campaign_id: int, session=Depends(current)):
    with db.transaction() as conn:
        camp = conn.execute(
            "SELECT c.*,p.name profile_name,p.place profile_place FROM campaigns c JOIN profiles p ON p.id=c.profile_id WHERE c.id=?",
            (campaign_id,),
        ).fetchone()
        if not camp:
            fail(404, "Campaign not found")
        rows = db.rows(
            conn,
            "SELECT r.*,p.name profile_name,b.name broker_name,b.email broker_email,b.rights_url broker_rights_url,b.delete_url broker_delete_url,b.website broker_website,b.source broker_source,(SELECT COUNT(*) FROM manual_steps m WHERE m.request_id=r.id) manual_steps_count FROM requests r JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id WHERE r.campaign_id=? ORDER BY r.id ASC",
            (campaign_id,),
        )
    enriched = [
        {
            **r,
            **broker_contact_meta(
                {
                    "id": r["broker_id"],
                    "email": r["broker_email"],
                    "rights_url": r["broker_rights_url"],
                    "delete_url": r["broker_delete_url"],
                    "website": r["broker_website"],
                    "source": r["broker_source"],
                }
            ),
        }
        for r in rows
    ]
    return {
        **dict(camp),
        "progress": _campaign_progress(enriched),
        "requests": enriched,
    }


@app.post("/api/v1/campaigns/{campaign_id}/add-brokers")
def add_campaign_brokers(
    campaign_id: int, data: AddCampaignBrokers, session=Depends(current)
):
    with db.transaction() as conn:
        camp = conn.execute(
            "SELECT * FROM campaigns WHERE id=?", (campaign_id,)
        ).fetchone()
        if not camp:
            fail(404, "Campaign not found")
        profile = dict(
            conn.execute(
                "SELECT * FROM profiles WHERE id=?", (camp["profile_id"],)
            ).fetchone()
        )
        if not data.acknowledge_unknown_exposure:
            placeholders = ",".join("?" for _ in data.broker_ids)
            confirmed_ids = {
                row["broker_id"]
                for row in db.rows(
                    conn,
                    f"SELECT broker_id FROM exposures WHERE profile_id=? AND status IN ('confirmed_exposure','reappeared') AND broker_id IN ({placeholders})",
                    (camp["profile_id"], *data.broker_ids),
                )
            }
            if any(bid not in confirmed_ids for bid in data.broker_ids):
                fail(
                    409,
                    "Selected brokers include unknown or unconfirmed exposure. Acknowledge proactive opt-out disclosure risk before preparing drafts.",
                )
        created, skipped = _prepare_campaign_drafts(
            conn,
            campaign_id,
            profile,
            data.broker_ids,
            data.include_unverified,
            data.included_fields,
        )
        audit(
            conn,
            "campaign_brokers_added",
            detail=f"campaign:{campaign_id}, drafted:{len(created)}, skipped:{len(skipped)}",
        )
    return {"created_count": len(created), "skipped": skipped}


@app.delete("/api/v1/campaigns/{campaign_id}")
def delete_campaign(campaign_id: int, session=Depends(current)):
    with db.transaction() as conn:
        if not conn.execute(
            "DELETE FROM campaigns WHERE id=?", (campaign_id,)
        ).rowcount:
            fail(404, "Campaign not found")
        audit(conn, "campaign_deleted", detail=f"campaign:{campaign_id}")
    return {"ok": True}


class DraftEdit(BaseModel):
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=30000)

    @field_validator("subject")
    @classmethod
    def safe_header(cls, value: str) -> str:
        if any(ord(char) < 32 for char in value):
            raise ValueError("Subject cannot contain control characters")
        return value


@app.put("/api/v1/requests/{request_id}/draft")
def edit_draft(request_id: int, data: DraftEdit, session=Depends(current)):
    with db.transaction() as conn:
        prior = conn.execute(
            "SELECT status FROM requests WHERE id=?", (request_id,)
        ).fetchone()
        if not conn.execute(
            "UPDATE requests SET subject=?,body=?,status='draft',approved_at=NULL WHERE id=? AND status IN ('draft','approved')",
            (crypto.encrypt(data.subject), crypto.encrypt(data.body), request_id),
        ).rowcount:
            fail(409, "Only unsent drafts can be edited")
        audit(
            conn,
            "approval_invalidated"
            if prior and prior["status"] == "approved"
            else "draft_edited",
            request_id,
        )
    return {"ok": True}


class MinimizeRequest(BaseModel):
    included_fields: list[str] = Field(default_factory=lambda: ["name", "email"])


@app.get("/api/v1/requests/{request_id}/disclosure")
def request_disclosure(request_id: int, session=Depends(current)):
    with db.transaction() as conn:
        req = conn.execute(
            "SELECT * FROM requests WHERE id=?", (request_id,)
        ).fetchone()
        if not req:
            fail(404, "Request not found")
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (req["profile_id"],)
        ).fetchone()
        brk = conn.execute(
            "SELECT * FROM brokers WHERE id=?", (req["broker_id"],)
        ).fetchone()
        exp = conn.execute(
            "SELECT * FROM exposures WHERE profile_id=? AND broker_id=?",
            (req["profile_id"], req["broker_id"]),
        ).fetchone()
    meta = broker_contact_meta(dict(brk))
    return discovery.build_disclosure_preview(
        dict(req), dict(prof), dict(brk), dict(exp) if exp else None, meta
    )


@app.put("/api/v1/requests/{request_id}/minimize")
def minimize_request(request_id: int, data: MinimizeRequest, session=Depends(current)):
    with db.transaction() as conn:
        req = conn.execute(
            "SELECT * FROM requests WHERE id=? AND status IN ('draft','approved')",
            (request_id,),
        ).fetchone()
        if not req:
            fail(409, "Only unsent drafts can be regenerated with minimized fields")
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (req["profile_id"],)
        ).fetchone()
        brk = conn.execute(
            "SELECT * FROM brokers WHERE id=?", (req["broker_id"],)
        ).fetchone()
        minimized_profile, normalized_fields = discovery.minimize_profile(
            dict(prof), data.included_fields
        )
        subject, body = (
            engine.draft(minimized_profile, dict(brk), req["ref"])
            if req["method"] == "email"
            else engine.form_draft(minimized_profile, dict(brk), req["ref"])
        )
        conn.execute(
            "UPDATE requests SET subject=?,body=?,included_fields=?,status='draft',approved_at=NULL WHERE id=?",
            (
                crypto.encrypt(subject),
                crypto.encrypt(body),
                json.dumps(normalized_fields),
                request_id,
            ),
        )
        audit(
            conn,
            "request_minimized",
            request_id,
            f"fields:{','.join(normalized_fields)}"
            + (",approval_invalidated" if req["status"] == "approved" else ""),
        )
    return {
        "ok": True,
        "included_fields": normalized_fields,
        "status": "draft",
        "subject": subject,
        "body": body,
    }


class ApprovePayload(BaseModel):
    acknowledged_disclosure: bool = True


@app.post("/api/v1/requests/{request_id}/approve")
def approve(
    request_id: int,
    data: ApprovePayload | None = Body(default=None),
    session=Depends(current),
):
    if data is not None and not data.acknowledged_disclosure:
        fail(422, "Explicit disclosure acknowledgment is required before approval")
    with db.transaction() as conn:
        if not conn.execute(
            "UPDATE requests SET status='approved',approved_at=? WHERE id=? AND status='draft'",
            (now(), request_id),
        ).rowcount:
            fail(409, "Only drafts can be approved")
        audit(
            conn,
            "request_approved",
            request_id,
            "Disclosure reviewed" if data is not None else "",
        )
    return {"ok": True}


class ManualStep(BaseModel):
    step: Literal[
        "opened",
        "verification_requested",
        "verification_completed",
        "blocked_identity_document",
        "blocked_other",
        "submitted",
    ]
    evidence: str = Field(min_length=3, max_length=1000)


@app.post("/api/v1/requests/{request_id}/manual-step")
def record_manual_step(request_id: int, data: ManualStep, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT status,method FROM requests WHERE id=?", (request_id,)
        ).fetchone()
        if (
            not row
            or row["method"] != "manual_form"
            or row["status"] not in ("approved", "sent", "responded")
        ):
            fail(409, "Approve a manual form draft first")
        if data.step == "submitted" and row["status"] != "approved":
            fail(409, "Form submission was already recorded")
        conn.execute(
            "INSERT INTO manual_steps(request_id,step,evidence,created_at) VALUES (?,?,?,?)",
            (request_id, data.step, crypto.encrypt(data.evidence), now()),
        )
        if data.step == "submitted":
            stamp = now()
            due = (
                datetime.now(timezone.utc) + timedelta(days=reminder_days())
            ).isoformat()
            conn.execute(
                "UPDATE requests SET status='sent',sent_at=?,due_at=?,evidence=? WHERE id=? AND status='approved'",
                (stamp, due, crypto.encrypt(data.evidence), request_id),
            )
        audit(conn, "manual_form_" + data.step, request_id, "Evidence recorded")
    return {
        "ok": True,
        "note": "Manual progress recorded; no form was submitted by the application",
    }


@app.get("/api/v1/requests/{request_id}/export")
def export_request(request_id: int, session=Depends(current)):
    with db.transaction() as conn:
        item = conn.execute(
            "SELECT * FROM requests WHERE id=? AND status IN ('approved','sent','responded','confirmed','rejected')",
            (request_id,),
        ).fetchone()
        if not item or item["method"] != "email":
            fail(409, "Approve an email request before exporting")
    msg = EmailMessage()
    msg["To"] = item["recipient"]
    msg["Subject"] = item["subject"]
    msg.set_content(item["body"])
    return PlainTextResponse(
        msg.as_string(),
        media_type="message/rfc822",
        headers={"Content-Disposition": f'attachment; filename="{item["ref"]}.eml"'},
    )


def reminder_days():
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key='reminder_days'"
        ).fetchone()
    return int(row["value"]) if row else 30


class SentEvidence(BaseModel):
    evidence: str = Field(min_length=3, max_length=1000)


@app.post("/api/v1/requests/{request_id}/mark-sent")
def mark_sent(request_id: int, data: SentEvidence, session=Depends(current)):
    stamp = now()
    with db.transaction() as conn:
        if not conn.execute(
            "UPDATE requests SET status='sent',sent_at=?,due_at=?,evidence=? WHERE id=? AND status='approved' AND method='email'",
            (
                stamp,
                (
                    datetime.now(timezone.utc) + timedelta(days=reminder_days())
                ).isoformat(),
                crypto.encrypt(data.evidence),
                request_id,
            ),
        ).rowcount:
            fail(409, "Only an approved unsent request can be marked sent")
        audit(conn, "request_marked_sent", request_id, "Manual evidence recorded")
    return {"ok": True}


def mail_ssl_context() -> ssl.SSLContext:
    ca_file = os.getenv("KITPRO_MAIL_CA_FILE", "").strip()
    if ca_file:
        path = Path(ca_file)
        if not path.is_file():
            fail(503, "Configured mail CA file is unavailable")
        try:
            return ssl.create_default_context(cafile=str(path))
        except (OSError, ssl.SSLError):
            fail(503, "Configured mail CA file is invalid")
    return ssl.create_default_context()


RESTRICTION_CODES = {421, 450, 451, 452, 550, 551, 552, 553, 554}
RESTRICTION_WORDS = (
    "quota",
    "limit",
    "rate",
    "spam",
    "policy",
    "blocked",
    "suspended",
    "too many",
)


def get_settings_map(conn) -> dict[str, str]:
    return {
        r["key"]: r["value"] for r in db.rows(conn, "SELECT key,value FROM settings")
    }


def set_setting(conn, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def smtp_env_configured() -> bool:
    try:
        smtp_password = crypto.secret_value("KITPRO_SMTP_PASSWORD")
    except OSError:
        smtp_password = ""
    return all(
        (
            os.getenv("KITPRO_SMTP_HOST"),
            os.getenv("KITPRO_SMTP_USER"),
            smtp_password,
            os.getenv("KITPRO_SMTP_FROM"),
        )
    )


def imap_env_configured() -> bool:
    try:
        imap_password = crypto.secret_value("KITPRO_IMAP_PASSWORD")
    except OSError:
        imap_password = ""
    return all(
        (
            os.getenv("KITPRO_IMAP_HOST"),
            os.getenv("KITPRO_IMAP_USER"),
            imap_password,
        )
    )


def _mail_fingerprint(cfg: dict, kind: str) -> str:
    if kind == "smtp":
        raw = "|".join(
            [
                str(cfg.get("provider", "")),
                str(cfg.get("mailbox_email", "")),
                str(cfg.get("smtp_host", "")),
                str(cfg.get("smtp_port", "")),
                str(cfg.get("smtp_security", "")),
                str(cfg.get("smtp_user", "")),
                str(cfg.get("smtp_password", "")),
            ]
        )
    else:
        raw = "|".join(
            [
                str(cfg.get("provider", "")),
                str(cfg.get("imap_host", "")),
                str(cfg.get("imap_port", "")),
                str(cfg.get("imap_security", "")),
                str(cfg.get("imap_user", "")),
                str(cfg.get("imap_password", "")),
            ]
        )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _qualification_state(stored: dict, cfg: dict) -> dict:
    if cfg["source"] == "database":
        active = bool(cfg.get("active"))
        return {
            "smtp_qualified": active
            and bool(cfg.get("smtp_configured"))
            and cfg.get("last_smtp_test_ok") == 1,
            "imap_qualified": active
            and bool(cfg.get("imap_configured"))
            and cfg.get("last_imap_test_ok") == 1,
        }
    if cfg["source"] == "environment":
        smtp_ok = (
            bool(cfg.get("smtp_configured"))
            and stored.get("env_smtp_test_ok") == "true"
            and stored.get("env_smtp_fingerprint", "") == _mail_fingerprint(cfg, "smtp")
        )
        imap_ok = (
            bool(cfg.get("imap_configured"))
            and stored.get("env_imap_test_ok") == "true"
            and stored.get("env_imap_fingerprint", "") == _mail_fingerprint(cfg, "imap")
        )
        return {"smtp_qualified": smtp_ok, "imap_qualified": imap_ok}
    return {"smtp_qualified": False, "imap_qualified": False}


def mail_safety_state(conn) -> dict:
    stored = get_settings_map(conn)
    cfg = mailbox.resolve_runtime_mail_config(conn)
    qual = _qualification_state(stored, cfg)
    unresolved = conn.execute(
        "SELECT COUNT(*) FROM requests WHERE status='delivery_uncertain'"
    ).fetchone()[0]
    unresolved_fu = conn.execute(
        "SELECT COUNT(*) FROM followup_events WHERE status='delivery_uncertain'"
    ).fetchone()[0]
    recent = db.rows(
        conn,
        "SELECT d.id,d.request_id,d.outcome,d.smtp_code,d.detail,d.created_at,r.ref,b.name broker_name "
        "FROM delivery_events d "
        "LEFT JOIN requests r ON r.id=d.request_id "
        "LEFT JOIN brokers b ON b.id=r.broker_id "
        "ORDER BY d.id DESC LIMIT 20",
    )
    return {
        "smtp_configured": cfg["smtp_configured"],
        "imap_configured": cfg["imap_configured"],
        "smtp_qualified": qual["smtp_qualified"],
        "imap_qualified": qual["imap_qualified"],
        "mailbox_source": cfg["source"],
        "mailbox_email": cfg.get("mailbox_email", ""),
        "delivery_enabled": stored.get("mail_delivery_enabled", "false") == "true",
        "imap_enabled": stored.get("imap_sync_enabled", "false") == "true",
        "acknowledged_at": stored.get("mail_acknowledged_at", ""),
        "suspended": stored.get("mail_suspended", "false") == "true",
        "suspended_reason": stored.get("mail_suspended_reason", ""),
        "suspended_at": stored.get("mail_suspended_at", ""),
        "unresolved_uncertain_count": unresolved + unresolved_fu,
        "recent_deliveries": recent,
    }


def record_delivery_event(
    conn, request_id: int | None, outcome: str, smtp_code: int | None, detail: str
) -> None:
    conn.execute(
        "INSERT INTO delivery_events(request_id,outcome,smtp_code,detail,created_at) VALUES (?,?,?,?,?)",
        (request_id, outcome, smtp_code, detail[:240], now()),
    )


def classify_smtp_exception(exc: smtplib.SMTPResponseException) -> tuple[str, int, str]:
    raw_msg = (
        exc.smtp_error.decode("utf-8", errors="replace")
        if isinstance(exc.smtp_error, bytes)
        else str(exc.smtp_error or "")
    )
    lower = raw_msg.lower()
    is_restriction = exc.smtp_code in RESTRICTION_CODES or any(
        word in lower for word in RESTRICTION_WORDS
    )
    outcome = "provider_rejected" if is_restriction else "smtp_error"
    summary = (
        f"Provider rejected SMTP delivery (code {exc.smtp_code}); check sending limits and provider logs"
        if is_restriction
        else f"SMTP delivery failed with code {exc.smtp_code}; outcome uncertain"
    )
    return outcome, exc.smtp_code, summary


@app.post("/api/v1/requests/{request_id}/send")
def send_request(request_id: int, session=Depends(current)):
    with db.transaction() as conn:
        safety = mail_safety_state(conn)
        if not safety["acknowledged_at"] or not safety["delivery_enabled"]:
            fail(
                409,
                "Application SMTP delivery is disabled. Acknowledge mail safety risks and enable delivery in Settings, or export .eml to send manually.",
            )
        if safety["suspended"] or safety["unresolved_uncertain_count"] > 0:
            reason = (
                safety["suspended_reason"]
                or "unresolved delivery_uncertain requests exist"
            )
            fail(
                409,
                f"Application SMTP delivery is suspended ({reason}). Inspect provider logs, resolve uncertain requests, and explicitly resume in Settings.",
            )
        eligible = conn.execute(
            "SELECT 1 FROM requests WHERE id=? AND status='approved' AND method='email'",
            (request_id,),
        ).fetchone()
        try:
            cfg = mailbox.resolve_runtime_mail_config(conn)
        except OSError:
            fail(503, "SMTP credential file is unavailable")
    if not eligible:
        fail(409, "Only an approved unsent email request can be sent")
    if not cfg["smtp_configured"]:
        if cfg["source"] == "environment" and not all(
            (
                os.getenv("KITPRO_SMTP_HOST"),
                os.getenv("KITPRO_SMTP_USER"),
                os.getenv("KITPRO_SMTP_FROM"),
            )
        ):
            fail(503, "SMTP is not configured")
        fail(503, "SMTP is not configured")
    sender = cfg["mailbox_email"]
    ssl_ctx = mail_ssl_context()
    with db.transaction() as conn:
        # Claim atomically before external I/O; concurrent sends cannot both transmit.
        claimed = conn.execute(
            "UPDATE requests SET status='sending' WHERE id=? AND status='approved' AND method='email'",
            (request_id,),
        ).rowcount
        if not claimed:
            fail(409, "Only an approved unsent request can be sent")
        item = conn.execute(
            "SELECT * FROM requests WHERE id=?", (request_id,)
        ).fetchone()
        audit(conn, "delivery_attempt_started", request_id)
    try:
        message = EmailMessage()
        message["From"] = sender
        message["To"] = item["recipient"]
        message["Subject"] = item["subject"]
        message.set_content(item["body"])
        if cfg["source"] == "database":
            with mailbox.open_smtp(cfg, ssl_ctx) as smtp:
                smtp.send_message(message)
        else:
            with smtplib.SMTP(
                cfg["smtp_host"], int(cfg["smtp_port"]), timeout=15
            ) as smtp:
                smtp.starttls(context=ssl_ctx)
                smtp.login(cfg["smtp_user"], cfg["smtp_password"])
                smtp.send_message(message)
    except smtplib.SMTPResponseException as exc:
        outcome, code, summary = classify_smtp_exception(exc)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE requests SET status='delivery_uncertain' WHERE id=?",
                (request_id,),
            )
            record_delivery_event(conn, request_id, outcome, code, summary)
            set_setting(conn, "mail_suspended", "true")
            set_setting(conn, "mail_suspended_reason", summary)
            set_setting(conn, "mail_suspended_at", now())
            audit(conn, "delivery_uncertain", request_id, summary)
            audit(conn, "mail_delivery_suspended", request_id, summary)
        fail(
            502,
            f"{summary}. Application delivery is now suspended; no automatic retry is available.",
        )
    except Exception:
        summary = "SMTP transport or connection failure; outcome uncertain"
        with db.transaction() as conn:
            conn.execute(
                "UPDATE requests SET status='delivery_uncertain' WHERE id=?",
                (request_id,),
            )
            record_delivery_event(conn, request_id, "uncertain", None, summary)
            set_setting(conn, "mail_suspended", "true")
            set_setting(conn, "mail_suspended_reason", summary)
            set_setting(conn, "mail_suspended_at", now())
            audit(
                conn,
                "delivery_uncertain",
                request_id,
                "Review provider logs before any manual action",
            )
            audit(conn, "mail_delivery_suspended", request_id, summary)
        fail(
            502,
            "Delivery outcome uncertain; application delivery is now suspended. Inspect mail provider logs. No automatic retry is available",
        )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE requests SET status='sent',sent_at=?,due_at=?,evidence=? WHERE id=?",
            (
                now(),
                (
                    datetime.now(timezone.utc) + timedelta(days=reminder_days())
                ).isoformat(),
                crypto.encrypt("SMTP accepted message"),
                request_id,
            ),
        )
        record_delivery_event(
            conn,
            request_id,
            "accepted",
            250,
            "SMTP accepted message (removal unverified)",
        )
        audit(conn, "smtp_accepted", request_id)
    return {
        "status": "sent",
        "note": "SMTP accepted the message; removal is unverified",
    }


class ResolveUncertain(BaseModel):
    outcome: Literal["sent", "not_sent"]
    evidence: str = Field(min_length=3, max_length=1000)


@app.post("/api/v1/requests/{request_id}/resolve-uncertain")
def resolve_uncertain(
    request_id: int, data: ResolveUncertain, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT status FROM requests WHERE id=?", (request_id,)
        ).fetchone()
        if not row or row["status"] != "delivery_uncertain":
            fail(409, "Request is not awaiting uncertain-delivery review")
        if data.outcome == "sent":
            stamp = now()
            due = (
                datetime.now(timezone.utc) + timedelta(days=reminder_days())
            ).isoformat()
            conn.execute(
                "UPDATE requests SET status='sent',sent_at=?,due_at=?,evidence=? WHERE id=? AND status='delivery_uncertain'",
                (stamp, due, crypto.encrypt(data.evidence), request_id),
            )
            audit(
                conn,
                "delivery_uncertain_resolved_sent",
                request_id,
                "Operator confirmed delivery",
            )
            return {"status": "sent", "note": "Operator confirmed delivery"}
        conn.execute(
            "UPDATE requests SET status='draft',approved_at=NULL,evidence=? WHERE id=? AND status='delivery_uncertain'",
            (crypto.encrypt(data.evidence), request_id),
        )
        audit(
            conn,
            "delivery_uncertain_resolved_not_sent",
            request_id,
            "Returned to draft for re-review",
        )
        return {
            "status": "draft",
            "note": "Returned to draft; re-approval is required before sending",
        }


def _record_sync_status(status: str, detail: str) -> None:
    stamp = now()
    with db.transaction() as conn:
        if conn.execute("SELECT 1 FROM mailboxes WHERE id=1").fetchone():
            conn.execute(
                "UPDATE mailboxes SET last_sync_at=?,last_sync_status=?,last_sync_detail=? WHERE id=1",
                (stamp, status, detail[:240]),
            )
        set_setting(conn, "last_sync_at", stamp)
        set_setting(conn, "last_sync_status", status)
        set_setting(conn, "last_sync_detail", detail[:240])


def _run_imap_sync_core() -> dict:
    """Execute read-only IMAP response sync when safety gates and config allow."""
    with db.transaction() as conn:
        safety = mail_safety_state(conn)
        if not safety["acknowledged_at"] or not safety["imap_enabled"]:
            fail(
                409,
                "IMAP import is disabled. Acknowledge mail safety warnings and enable IMAP import in Settings.",
            )
        try:
            cfg = mailbox.resolve_runtime_mail_config(conn)
        except OSError:
            fail(503, "IMAP credential file is unavailable")
    if not cfg["imap_configured"]:
        fail(503, "IMAP is not configured")
    host = cfg["imap_host"]
    ssl_ctx = mail_ssl_context()
    imported = skipped_duplicate = skipped_unmatched = skipped_untrusted = 0

    def _sync_from_box(box):
        nonlocal imported, skipped_duplicate, skipped_unmatched, skipped_untrusted
        box.login(cfg["imap_user"], cfg["imap_password"])
        status, _ = box.select("INBOX", readonly=True)
        if status != "OK":
            fail(502, "Mailbox selection failed")
        status, ids = box.uid("search", None, "UNSEEN")
        if status != "OK":
            fail(502, "Mailbox search failed")
        uids = ids[0].split() if ids and ids[0] else []
        for uid in uids[-50:]:
            status, parts = box.uid("fetch", uid, "(BODY.PEEK[])")
            if status != "OK" or not parts or not isinstance(parts[0], tuple):
                skipped_untrusted += 1
                continue
            parsed = mail_import.plain_message(parts[0][1], host, uid)
            if not parsed:
                skipped_untrusted += 1
                continue
            subject, sender, body, message_id = parsed
            with db.transaction() as conn:
                if conn.execute(
                    "SELECT 1 FROM responses WHERE source_id=?",
                    (hashlib.sha256(message_id.encode()).hexdigest(),),
                ).fetchone():
                    skipped_duplicate += 1
                    continue
                candidates = db.rows(
                    conn,
                    "SELECT id,ref,status FROM requests WHERE status IN ('sent','responded','confirmed','rejected')",
                )
                matches = [
                    r for r in candidates if r["ref"] in subject or r["ref"] in body
                ]
                if len(matches) != 1:
                    skipped_unmatched += 1
                    continue
                request = matches[0]
                kind = engine.classify(body)
                if kind not in KINDS:
                    kind = "unclear"
                conn.execute(
                    "INSERT INTO responses(request_id,sender,body,classification,received_at,source_id) VALUES (?,?,?,?,?,?)",
                    (
                        request["id"],
                        crypto.encrypt(sender),
                        crypto.encrypt(body),
                        kind,
                        now(),
                        hashlib.sha256(message_id.encode()).hexdigest(),
                    ),
                )
                if request["status"] == "sent":
                    conn.execute(
                        "UPDATE requests SET status='responded' WHERE id=?",
                        (request["id"],),
                    )
                audit(conn, "response_imported", request["id"], kind)
                imported += 1

    try:
        if cfg["source"] == "database":
            clean_host, pinned_ip, port = mailbox.validate_mail_host(
                cfg["imap_host"], int(cfg["imap_port"])
            )
            if cfg.get("imap_security", "ssl") == "ssl":
                with mailbox._PinnedIMAPSSL(
                    clean_host, pinned_ip, port, ssl_ctx, timeout=15
                ) as box:
                    _sync_from_box(box)
            else:
                with mailbox._PinnedIMAP(
                    clean_host, pinned_ip, port, timeout=15
                ) as box:
                    box.starttls(ssl_context=ssl_ctx)
                    _sync_from_box(box)
        else:
            with imaplib.IMAP4_SSL(
                cfg["imap_host"],
                int(cfg["imap_port"]),
                ssl_context=ssl_ctx,
                timeout=15,
            ) as box:
                _sync_from_box(box)
    except (imaplib.IMAP4.error, OSError, ValueError):
        _record_sync_status("failed", "Mailbox sync failed; check IMAP config and TLS")
        fail(502, "Mailbox import failed; check IMAP configuration and TLS")
    detail = f"imported:{imported}, unmatched:{skipped_unmatched}, duplicate:{skipped_duplicate}, untrusted:{skipped_untrusted}"
    _record_sync_status("ok", detail)
    return {
        "imported": imported,
        "skipped_duplicate": skipped_duplicate,
        "skipped_unmatched": skipped_unmatched,
        "skipped_untrusted": skipped_untrusted,
        "note": "Messages were classified for review; no actions were triggered",
    }


@app.post("/api/v1/inbox/import")
def import_mail(session=Depends(current)):
    return _run_imap_sync_core()


class Incoming(BaseModel):
    request_id: int
    sender: str = Field(min_length=3, max_length=300)
    body: str = Field(min_length=1, max_length=100000)
    classification: str | None = None


KINDS = {
    "bounced",
    "moved",
    "wants_id",
    "wants_details",
    "use_form",
    "refused",
    "suppressed",
    "received",
    "done",
    "no_record",
    "unclear",
    "other",
}


@app.get("/api/v1/inbox")
def inbox(session=Depends(current)):
    with db.transaction() as conn:
        rows = db.rows(
            conn,
            "SELECT x.*,r.ref,b.name broker_name FROM responses x JOIN requests r ON x.request_id=r.id JOIN brokers b ON b.id=r.broker_id ORDER BY x.id DESC",
        )
        for item in rows:
            item["intelligence"] = intelligence.analyze_broker_response(
                str(item.get("body") or ""),
                str(item.get("classification") or ""),
                str(item.get("broker_name") or ""),
            )
        return rows


@app.post("/api/v1/inbox")
def add_response(data: Incoming, session=Depends(current)):
    if data.classification and data.classification not in KINDS:
        fail(422, "Invalid classification")
    with db.transaction() as conn:
        request = conn.execute(
            "SELECT * FROM requests WHERE id=?", (data.request_id,)
        ).fetchone()
        if not request:
            fail(404, "Request not found")
        if request["status"] not in ("sent", "responded", "confirmed", "rejected"):
            fail(409, "Record delivery before associating a response")
        kind = data.classification or engine.classify(data.body)
        if kind not in KINDS:
            kind = "unclear"
        cur = conn.execute(
            "INSERT INTO responses(request_id,sender,body,classification,received_at) VALUES (?,?,?,?,?)",
            (
                data.request_id,
                crypto.encrypt(data.sender),
                crypto.encrypt(data.body),
                kind,
                now(),
            ),
        )
        status = "responded" if request["status"] == "sent" else request["status"]
        conn.execute(
            "UPDATE requests SET status=? WHERE id=?", (status, data.request_id)
        )
        audit(conn, "response_recorded", data.request_id, kind)
        return {
            "id": cur.lastrowid,
            "classification": kind,
            "verification_required": kind in ("done", "no_record", "suppressed"),
        }


@app.post("/api/v1/inbox/{response_id}/suggested-reply")
def suggested_reply(response_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT x.classification,r.*,p.name,p.email,p.email2,p.city,p.region,p.country,p.place,b.name broker_name FROM responses x JOIN requests r ON r.id=x.request_id JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id WHERE x.id=?",
            (response_id,),
        ).fetchone()
        if not row:
            fail(404, "Response not found")
        kind = row["classification"]
        if kind not in engine.templates.ANSWERS:
            fail(422, "No template exists for this classification")
        profile = {
            key: row[key]
            for key in ("name", "email", "email2", "city", "region", "country", "place")
        }
        subject, body = engine.answer(
            profile, {"name": row["broker_name"]}, dict(row), kind
        )
        audit(conn, "reply_drafted", row["id"])
        return {
            "recipient": row["recipient"],
            "subject": subject,
            "body": body,
            "note": "Review manually; nothing was sent",
        }


class Classification(BaseModel):
    classification: str


@app.put("/api/v1/inbox/{response_id}/classification")
def change_classification(
    response_id: int, data: Classification, session=Depends(current)
):
    if data.classification not in KINDS:
        fail(422, "Invalid classification")
    with db.transaction() as conn:
        item = conn.execute(
            "SELECT request_id FROM responses WHERE id=?", (response_id,)
        ).fetchone()
        if not item:
            fail(404, "Response not found")
        conn.execute(
            "UPDATE responses SET classification=? WHERE id=?",
            (data.classification, response_id),
        )
        audit(conn, "classification_corrected", item["request_id"], data.classification)
    return {"ok": True}


class Verify(BaseModel):
    result: Literal["confirmed", "rejected"]
    evidence: str = Field(min_length=3, max_length=1000)


@app.post("/api/v1/requests/{request_id}/verify")
def verify(request_id: int, data: Verify, session=Depends(current)):
    with db.transaction() as conn:
        if not conn.execute(
            "UPDATE requests SET status=?,evidence=? WHERE id=? AND status IN ('sent','responded')",
            (data.result, crypto.encrypt(data.evidence), request_id),
        ).rowcount:
            fail(409, "Request is not awaiting verification")
        audit(conn, "request_" + data.result, request_id, "Evidence recorded")
    return {"ok": True}


@app.get("/api/v1/reminders")
def list_reminders(session=Depends(current)):
    return reminders.list_all()


@app.post("/api/v1/reminders/scan")
def scan_reminders(session=Depends(current)):
    created = reminders.scan()
    return {"created": created, "note": "Local identification only; no messages sent"}


@app.post("/api/v1/reminders/{reminder_id}/dismiss")
def dismiss_reminder(reminder_id: int, session=Depends(current)):
    if not reminders.dismiss(reminder_id):
        fail(409, "Reminder is not pending")
    with db.transaction() as conn:
        audit(conn, "reminder_dismissed", detail=f"reminder:{reminder_id}")
    return {"ok": True}


@app.get("/api/v1/follow-ups")
def followups(session=Depends(current)):
    with db.transaction() as conn:
        return db.rows(
            conn,
            "SELECT r.id,r.ref,r.status,r.due_at,p.name profile_name,b.name broker_name FROM requests r JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id WHERE r.status IN ('sent','responded') AND r.due_at IS NOT NULL ORDER BY r.due_at",
        )


@app.get("/api/v1/follow-ups/history")
def followup_history(session=Depends(current)):
    with db.transaction() as conn:
        return db.rows(
            conn,
            "SELECT f.*,r.ref,b.name broker_name FROM followup_events f JOIN requests r ON r.id=f.request_id JOIN brokers b ON b.id=r.broker_id ORDER BY f.id DESC LIMIT 300",
        )


@app.post("/api/v1/requests/{request_id}/follow-up")
def followup_draft(request_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT r.*,p.name,p.email,p.email2,p.city,p.region,p.country,p.place,b.name broker_name FROM requests r JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id WHERE r.id=? AND r.status IN ('sent','responded')",
            (request_id,),
        ).fetchone()
        if not row:
            fail(409, "Only sent requests can have follow-ups")
        existing = conn.execute(
            "SELECT * FROM followup_events WHERE request_id=? AND status='draft'",
            (request_id,),
        ).fetchone()
        if existing:
            return {**dict(existing), "note": "Saved draft; no message was transmitted"}
        profile = {
            k: row[k]
            for k in ("name", "email", "email2", "city", "region", "country", "place")
        }
        subject, body = engine.follow_up(
            profile, {"name": row["broker_name"]}, dict(row)
        )
        cur = conn.execute(
            "INSERT INTO followup_events(request_id,recipient,subject,body,status,created_at) VALUES (?,?,?,?,?,?)",
            (
                request_id,
                row["recipient"],
                crypto.encrypt(subject),
                crypto.encrypt(body),
                "draft",
                now(),
            ),
        )
        conn.execute(
            "UPDATE reminders SET status='drafted',updated_at=? WHERE request_id=? AND due_at=? AND status='pending'",
            (now(), request_id, row["due_at"]),
        )
        audit(conn, "follow_up_drafted", request_id)
        return {
            "id": cur.lastrowid,
            "request_id": request_id,
            "recipient": row["recipient"],
            "subject": subject,
            "body": body,
            "status": "draft",
            "note": "Review and send manually; no message was transmitted",
        }


@app.put("/api/v1/follow-ups/{event_id}")
def edit_followup(event_id: int, data: DraftEdit, session=Depends(current)):
    with db.transaction() as conn:
        prior = conn.execute(
            "SELECT status,request_id FROM followup_events WHERE id=?", (event_id,)
        ).fetchone()
        if not conn.execute(
            "UPDATE followup_events SET subject=?,body=?,status='draft',approved_at=NULL WHERE id=? AND status IN ('draft','approved')",
            (crypto.encrypt(data.subject), crypto.encrypt(data.body), event_id),
        ).rowcount:
            fail(409, "Follow-up draft is not editable")
        audit(
            conn,
            "follow_up_approval_invalidated"
            if prior and prior["status"] == "approved"
            else "follow_up_edited",
            prior["request_id"],
        )
    return {"ok": True}


@app.post("/api/v1/follow-ups/{event_id}/approve")
def approve_followup(event_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT request_id FROM followup_events WHERE id=? AND status='draft'",
            (event_id,),
        ).fetchone()
        if not row:
            fail(409, "Only follow-up drafts can be approved")
        conn.execute(
            "UPDATE followup_events SET status='approved',approved_at=? WHERE id=? AND status='draft'",
            (now(), event_id),
        )
        audit(conn, "follow_up_approved", row["request_id"])
    return {"ok": True}


@app.post("/api/v1/follow-ups/{event_id}/send")
def send_followup(event_id: int, session=Depends(current)):
    with db.transaction() as conn:
        safety = mail_safety_state(conn)
        if not safety["acknowledged_at"] or not safety["delivery_enabled"]:
            fail(
                409,
                "Application SMTP delivery is disabled. Acknowledge mail safety risks and enable delivery in Settings.",
            )
        if safety["suspended"] or safety["unresolved_uncertain_count"] > 0:
            reason = (
                safety["suspended_reason"]
                or "unresolved delivery_uncertain items exist"
            )
            fail(409, f"Application SMTP delivery is suspended ({reason}).")
        row = conn.execute(
            "SELECT * FROM followup_events WHERE id=? AND status='approved'",
            (event_id,),
        ).fetchone()
        if not row:
            fail(409, "Only an approved follow-up can be sent")
        try:
            cfg = mailbox.resolve_runtime_mail_config(conn)
        except OSError:
            fail(503, "SMTP credential file is unavailable")
        if not cfg["smtp_configured"]:
            fail(503, "SMTP is not configured")
        claimed = conn.execute(
            "UPDATE followup_events SET status='sending' WHERE id=? AND status='approved'",
            (event_id,),
        ).rowcount
        if not claimed:
            fail(409, "Only an approved follow-up can be sent")
        audit(conn, "follow_up_delivery_started", row["request_id"])

    ssl_ctx = mail_ssl_context()
    try:
        message = EmailMessage()
        message["From"] = cfg["mailbox_email"]
        message["To"] = row["recipient"]
        message["Subject"] = row["subject"]
        message.set_content(row["body"])
        if cfg["source"] == "database":
            with mailbox.open_smtp(cfg, ssl_ctx) as smtp:
                smtp.send_message(message)
        else:
            with smtplib.SMTP(
                cfg["smtp_host"], int(cfg["smtp_port"]), timeout=15
            ) as smtp:
                smtp.starttls(context=ssl_ctx)
                smtp.login(cfg["smtp_user"], cfg["smtp_password"])
                smtp.send_message(message)
    except smtplib.SMTPResponseException as exc:
        outcome, code, summary = classify_smtp_exception(exc)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE followup_events SET status='delivery_uncertain' WHERE id=?",
                (event_id,),
            )
            record_delivery_event(conn, row["request_id"], outcome, code, summary)
            set_setting(conn, "mail_suspended", "true")
            set_setting(conn, "mail_suspended_reason", summary)
            set_setting(conn, "mail_suspended_at", now())
            audit(conn, "follow_up_delivery_uncertain", row["request_id"], summary)
            audit(conn, "mail_delivery_suspended", row["request_id"], summary)
        fail(502, f"{summary}. Application delivery is now suspended.")
    except Exception:
        summary = "Follow-up SMTP transport failure; outcome uncertain"
        with db.transaction() as conn:
            conn.execute(
                "UPDATE followup_events SET status='delivery_uncertain' WHERE id=?",
                (event_id,),
            )
            record_delivery_event(conn, row["request_id"], "uncertain", None, summary)
            set_setting(conn, "mail_suspended", "true")
            set_setting(conn, "mail_suspended_reason", summary)
            set_setting(conn, "mail_suspended_at", now())
            audit(conn, "follow_up_delivery_uncertain", row["request_id"], summary)
            audit(conn, "mail_delivery_suspended", row["request_id"], summary)
        fail(502, "Follow-up delivery outcome uncertain; delivery is now suspended.")

    sent_at = now()
    due = (datetime.now(timezone.utc) + timedelta(days=reminder_days())).isoformat()
    with db.transaction() as conn:
        conn.execute(
            "UPDATE followup_events SET status='sent',sent_at=?,evidence=? WHERE id=?",
            (sent_at, crypto.encrypt("SMTP accepted follow-up"), event_id),
        )
        conn.execute(
            "UPDATE requests SET due_at=? WHERE id=? AND status IN ('sent','responded')",
            (due, row["request_id"]),
        )
        conn.execute(
            "UPDATE reminders SET status='resolved',updated_at=? WHERE request_id=? AND status IN ('pending','drafted')",
            (sent_at, row["request_id"]),
        )
        record_delivery_event(
            conn,
            row["request_id"],
            "accepted",
            250,
            "SMTP accepted follow-up (removal unverified)",
        )
        audit(conn, "follow_up_smtp_accepted", row["request_id"])
    return {"status": "sent", "next_due_at": due}


@app.post("/api/v1/follow-ups/{event_id}/resolve-uncertain")
def resolve_followup_uncertain(
    event_id: int, data: ResolveUncertain, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM followup_events WHERE id=?", (event_id,)
        ).fetchone()
        if not row or row["status"] != "delivery_uncertain":
            fail(409, "Follow-up is not awaiting uncertain-delivery review")
        if data.outcome == "sent":
            stamp = now()
            due = (
                datetime.now(timezone.utc) + timedelta(days=reminder_days())
            ).isoformat()
            conn.execute(
                "UPDATE followup_events SET status='sent',sent_at=?,evidence=? WHERE id=?",
                (stamp, crypto.encrypt(data.evidence), event_id),
            )
            conn.execute(
                "UPDATE requests SET due_at=? WHERE id=? AND status IN ('sent','responded')",
                (due, row["request_id"]),
            )
            audit(conn, "follow_up_uncertain_resolved_sent", row["request_id"])
            return {"status": "sent"}
        conn.execute(
            "UPDATE followup_events SET status='draft',approved_at=NULL,evidence=? WHERE id=?",
            (crypto.encrypt(data.evidence), event_id),
        )
        audit(conn, "follow_up_uncertain_resolved_not_sent", row["request_id"])
        return {"status": "draft"}


@app.post("/api/v1/follow-ups/{event_id}/mark-sent")
def mark_followup_sent(event_id: int, data: SentEvidence, session=Depends(current)):
    sent_at = now()
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT f.*,r.due_at FROM followup_events f JOIN requests r ON r.id=f.request_id WHERE f.id=? AND f.status IN ('draft','approved')",
            (event_id,),
        ).fetchone()
        if not row:
            fail(409, "Only an unsent follow-up draft can be marked sent")
        conn.execute(
            "UPDATE followup_events SET status='sent',sent_at=?,evidence=? WHERE id=? AND status IN ('draft','approved')",
            (sent_at, crypto.encrypt(data.evidence), event_id),
        )
        due = (datetime.now(timezone.utc) + timedelta(days=reminder_days())).isoformat()
        conn.execute(
            "UPDATE requests SET due_at=? WHERE id=? AND status IN ('sent','responded')",
            (due, row["request_id"]),
        )
        conn.execute(
            "UPDATE reminders SET status='resolved',updated_at=? WHERE request_id=? AND status IN ('pending','drafted')",
            (now(), row["request_id"]),
        )
        audit(
            conn, "follow_up_marked_sent", row["request_id"], "Manual evidence recorded"
        )
    return {"ok": True, "next_due_at": due}


def discovery_summary_data(conn, profile_id: int | None = None) -> dict:
    where = "WHERE profile_id=?" if profile_id is not None else ""
    args = (profile_id,) if profile_id is not None else ()
    exp_counts = {
        row["status"]: row["count"]
        for row in db.rows(
            conn,
            f"SELECT status, COUNT(*) count FROM exposures {where} GROUP BY status",
            args,
        )
    }
    confirmed_requiring_action = conn.execute(
        f"SELECT COUNT(*) FROM exposures e WHERE {'e.profile_id=? AND ' if profile_id is not None else ''}e.status IN ('confirmed_exposure','reappeared') AND NOT EXISTS (SELECT 1 FROM requests r WHERE r.profile_id=e.profile_id AND r.broker_id=e.broker_id)",
        args,
    ).fetchone()[0]
    due_rechecks = len(reminders.due_exposure_rechecks(conn, profile_id))
    all_brokers = db.rows(
        conn,
        "SELECT id,website,rights_url,delete_url,export_url,email FROM brokers WHERE active=1",
    )
    unsupported = sum(
        1
        for b in all_brokers
        if discovery.classify_broker_discovery(b)["discovery_capability"]
        in ("no_public_lookup", "unsupported")
    )
    investigated = sum(
        count for st, count in exp_counts.items() if st != "not_investigated"
    )
    return {
        "confirmed_exposure": exp_counts.get("confirmed_exposure", 0),
        "possible_match": exp_counts.get("possible_match", 0),
        "investigated": investigated,
        "no_public_match": exp_counts.get("no_public_match", 0),
        "lookup_unavailable": exp_counts.get("lookup_unavailable", 0),
        "unsupported_discovery": unsupported,
        "confirmed_requiring_action": confirmed_requiring_action,
        "due_rechecks": due_rechecks,
        "reappeared": exp_counts.get("reappeared", 0),
        "verified_removal": exp_counts.get("verified_removal", 0),
        "counts": exp_counts,
    }


def _decode_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x) for x in parsed if str(x).strip()]
    except (ValueError, TypeError):
        pass
    return []


def _upsert_exposure(
    conn,
    profile_id: int,
    broker_id: str,
    status: str,
    source_url: str,
    evidence_notes: str,
    provenance: str,
    recheck_days: int | None,
    event_type: str,
    exposed_categories: list[str] | None = None,
) -> int:
    stamp = now()
    recheck_due = (
        (datetime.now(timezone.utc) + timedelta(days=recheck_days)).isoformat()
        if recheck_days
        else None
    )
    existing = conn.execute(
        "SELECT id,status,exposed_categories,removal_attempts FROM exposures WHERE profile_id=? AND broker_id=?",
        (profile_id, broker_id),
    ).fetchone()
    prev_status = existing["status"] if existing else "not_investigated"
    enc_url = crypto.encrypt(source_url)
    enc_notes = crypto.encrypt(evidence_notes)
    cats = (
        breaches.normalize_categories(exposed_categories)
        if exposed_categories is not None
        else (_decode_json_list(existing["exposed_categories"]) if existing else [])
    )
    cats_json = json.dumps(cats)
    if existing:
        exposure_id = existing["id"]
        attempts = int(existing["removal_attempts"] or 0)
        if status == "reappeared" and prev_status != "reappeared":
            attempts += 1
        conn.execute(
            "UPDATE exposures SET status=?,source_url=?,evidence_notes=?,provenance=?,last_checked_at=?,recheck_due_at=COALESCE(?,recheck_due_at),exposed_categories=?,removal_attempts=?,updated_at=? WHERE id=?",
            (
                status,
                enc_url,
                enc_notes,
                provenance,
                stamp,
                recheck_due,
                cats_json,
                attempts,
                stamp,
                exposure_id,
            ),
        )
    else:
        attempts = 1 if status == "reappeared" else 0
        cur = conn.execute(
            "INSERT INTO exposures(profile_id,broker_id,status,source_url,evidence_notes,provenance,discovered_at,last_checked_at,recheck_due_at,exposed_categories,removal_attempts,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                profile_id,
                broker_id,
                status,
                enc_url,
                enc_notes,
                provenance,
                stamp,
                stamp,
                recheck_due,
                cats_json,
                attempts,
                stamp,
            ),
        )
        exposure_id = cur.lastrowid
    conn.execute(
        "INSERT INTO exposure_events(exposure_id,event_type,previous_status,new_status,source_url,notes,created_at) VALUES (?,?,?,?,?,?,?)",
        (
            exposure_id,
            event_type,
            prev_status,
            status,
            enc_url,
            enc_notes,
            stamp,
        ),
    )
    return exposure_id


@app.get("/api/v1/discovery/summary")
def discovery_summary(profile_id: int | None = None, session=Depends(current)):
    with db.transaction() as conn:
        return discovery_summary_data(conn, profile_id)


@app.get("/api/v1/exposures")
def list_exposures(
    profile_id: int | None = None, status: str = "", session=Depends(current)
):
    clauses = []
    args: list = []
    if profile_id is not None:
        clauses.append("e.profile_id=?")
        args.append(profile_id)
    if status:
        clauses.append("e.status=?")
        args.append(status)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with db.transaction() as conn:
        rows = db.rows(
            conn,
            f"SELECT e.*, p.name profile_name, b.name broker_name, b.website broker_website, b.rights_url broker_rights_url, b.delete_url broker_delete_url, b.export_url broker_export_url, b.email broker_email, "
            f"(SELECT r.id FROM requests r WHERE r.profile_id=e.profile_id AND r.broker_id=e.broker_id LIMIT 1) request_id, "
            f"(SELECT r.ref FROM requests r WHERE r.profile_id=e.profile_id AND r.broker_id=e.broker_id LIMIT 1) request_ref, "
            f"(SELECT r.status FROM requests r WHERE r.profile_id=e.profile_id AND r.broker_id=e.broker_id LIMIT 1) request_status "
            f"FROM exposures e JOIN profiles p ON p.id=e.profile_id JOIN brokers b ON b.id=e.broker_id {where} ORDER BY e.updated_at DESC LIMIT 500",
            tuple(args),
        )
    return [
        {
            **row,
            "exposed_categories_list": _decode_json_list(row.get("exposed_categories")),
            **discovery.classify_broker_discovery(
                {
                    "id": row["broker_id"],
                    "website": row["broker_website"],
                    "rights_url": row["broker_rights_url"],
                    "delete_url": row["broker_delete_url"],
                    "export_url": row["broker_export_url"],
                    "email": row["broker_email"],
                }
            ),
        }
        for row in rows
    ]


class ExposureInput(BaseModel):
    profile_id: int
    broker_id: str
    status: Literal[
        "not_investigated",
        "investigation_pending",
        "possible_match",
        "confirmed_exposure",
        "no_public_match",
        "lookup_unavailable",
        "removal_requested",
        "broker_reported_removal",
        "verified_removal",
        "reappeared",
    ]
    source_url: str = Field(default="", max_length=1000)
    evidence_notes: str = Field(default="", max_length=2000)
    provenance: str = Field(default="manual", max_length=60)
    recheck_days: int | None = Field(default=None, ge=1, le=365)
    exposed_categories: list[str] = Field(default_factory=list, max_length=16)


@app.post("/api/v1/exposures")
def create_or_update_exposure(data: ExposureInput, session=Depends(current)):
    try:
        cleaned_url = discovery.validate_external_url(data.source_url)
    except ValueError as exc:
        fail(422, str(exc))
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone():
            fail(404, "Profile not found")
        if not conn.execute(
            "SELECT 1 FROM brokers WHERE id=?", (data.broker_id,)
        ).fetchone():
            fail(404, "Broker not found")
        exposure_id = _upsert_exposure(
            conn,
            data.profile_id,
            data.broker_id,
            data.status,
            cleaned_url,
            data.evidence_notes,
            data.provenance,
            data.recheck_days,
            "manual_record",
            exposed_categories=data.exposed_categories,
        )
        audit(
            conn,
            "exposure_recorded",
            detail=f"exposure:{exposure_id},status:{data.status}",
        )
        row = conn.execute(
            "SELECT * FROM exposures WHERE id=?", (exposure_id,)
        ).fetchone()
        return dict(row)


@app.get("/api/v1/exposures/{exposure_id}")
def get_exposure(exposure_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT e.*, p.name profile_name, b.name broker_name, b.website broker_website, b.rights_url broker_rights_url, b.delete_url broker_delete_url, b.export_url broker_export_url, b.email broker_email "
            "FROM exposures e JOIN profiles p ON p.id=e.profile_id JOIN brokers b ON b.id=e.broker_id WHERE e.id=?",
            (exposure_id,),
        ).fetchone()
        if not row:
            fail(404, "Exposure record not found")
        events = db.rows(
            conn,
            "SELECT * FROM exposure_events WHERE exposure_id=? ORDER BY id DESC",
            (exposure_id,),
        )
        req = conn.execute(
            "SELECT id,ref,status FROM requests WHERE profile_id=? AND broker_id=?",
            (row["profile_id"], row["broker_id"]),
        ).fetchone()
    return {
        **dict(row),
        "exposed_categories_list": _decode_json_list(row["exposed_categories"]),
        **discovery.classify_broker_discovery(
            {
                "id": row["broker_id"],
                "website": row["broker_website"],
                "rights_url": row["broker_rights_url"],
                "delete_url": row["broker_delete_url"],
                "export_url": row["broker_export_url"],
                "email": row["broker_email"],
            }
        ),
        "events": events,
        "request": dict(req) if req else None,
    }


class ConfirmMatch(BaseModel):
    confirm: bool
    notes: str = Field(default="", max_length=1000)


@app.post("/api/v1/exposures/{exposure_id}/confirm-match")
def confirm_exposure_match(
    exposure_id: int, data: ConfirmMatch, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM exposures WHERE id=?", (exposure_id,)
        ).fetchone()
        if not row:
            fail(404, "Exposure record not found")
        new_status = "confirmed_exposure" if data.confirm else "no_public_match"
        stamp = now()
        notes = data.notes.strip() or (
            "Operator confirmed match belongs to profile"
            if data.confirm
            else "Operator marked listing as not matching profile"
        )
        enc_notes = crypto.encrypt(notes)
        conn.execute(
            "UPDATE exposures SET status=?,evidence_notes=?,last_checked_at=?,updated_at=? WHERE id=?",
            (new_status, enc_notes, stamp, stamp, exposure_id),
        )
        conn.execute(
            "INSERT INTO exposure_events(exposure_id,event_type,previous_status,new_status,source_url,notes,created_at) VALUES (?,?,?,?,?,?,?)",
            (
                exposure_id,
                "match_confirmed" if data.confirm else "match_rejected",
                row["status"],
                new_status,
                crypto.encrypt(row["source_url"]),
                enc_notes,
                stamp,
            ),
        )
        audit(
            conn,
            "exposure_match_confirmed" if data.confirm else "exposure_match_rejected",
            detail=f"exposure:{exposure_id}",
        )
    return {"ok": True, "status": new_status}


class VerifyExposure(BaseModel):
    outcome: Literal[
        "listing_still_present",
        "listing_not_found",
        "broker_reports_deletion",
        "verification_unavailable",
        "reappeared",
    ]
    source_url: str = Field(default="", max_length=1000)
    notes: str = Field(min_length=3, max_length=1000)
    recheck_days: int | None = Field(default=30, ge=1, le=365)
    exposed_categories: list[str] | None = Field(default=None, max_length=16)


VERIFICATION_TO_STATUS = {
    "listing_still_present": "confirmed_exposure",
    "listing_not_found": "verified_removal",
    "broker_reports_deletion": "broker_reported_removal",
    "verification_unavailable": "lookup_unavailable",
    "reappeared": "reappeared",
}


@app.post("/api/v1/exposures/{exposure_id}/verify")
def verify_exposure(exposure_id: int, data: VerifyExposure, session=Depends(current)):
    try:
        cleaned_url = discovery.validate_external_url(data.source_url)
    except ValueError as exc:
        fail(422, str(exc))
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM exposures WHERE id=?", (exposure_id,)
        ).fetchone()
        if not row:
            fail(404, "Exposure record not found")
        new_status = VERIFICATION_TO_STATUS[data.outcome]
        stamp = now()
        recheck_due = (
            (datetime.now(timezone.utc) + timedelta(days=data.recheck_days)).isoformat()
            if data.recheck_days
            else None
        )
        enc_url = crypto.encrypt(cleaned_url or row["source_url"])
        enc_notes = crypto.encrypt(data.notes.strip())
        attempts = int(row["removal_attempts"] or 0)
        if data.outcome == "reappeared" and row["status"] != "reappeared":
            attempts += 1
        cats_json = (
            json.dumps(breaches.normalize_categories(data.exposed_categories))
            if data.exposed_categories is not None
            else (row["exposed_categories"] or "[]")
        )
        conn.execute(
            "UPDATE exposures SET status=?,source_url=?,evidence_notes=?,last_checked_at=?,recheck_due_at=?,exposed_categories=?,removal_attempts=?,updated_at=? WHERE id=?",
            (
                new_status,
                enc_url,
                enc_notes,
                stamp,
                recheck_due,
                cats_json,
                attempts,
                stamp,
                exposure_id,
            ),
        )
        conn.execute(
            "INSERT INTO exposure_events(exposure_id,event_type,previous_status,new_status,source_url,notes,created_at) VALUES (?,?,?,?,?,?,?)",
            (
                exposure_id,
                f"verification:{data.outcome}",
                row["status"],
                new_status,
                enc_url,
                enc_notes,
                stamp,
            ),
        )
        audit(
            conn,
            "exposure_verified",
            detail=f"exposure:{exposure_id},outcome:{data.outcome}",
        )
    return {
        "ok": True,
        "status": new_status,
        "recheck_due_at": recheck_due,
        "note": (
            "A missing public listing does not prove all underlying broker records have been deleted."
            if data.outcome == "listing_not_found"
            else "Verification check recorded."
        ),
    }


@app.post("/api/v1/exposures/from-response/{response_id}")
def exposure_from_response(
    response_id: int, confirm: bool = False, session=Depends(current)
):
    with db.transaction() as conn:
        resp = conn.execute(
            "SELECT r.profile_id,r.broker_id,resp.classification,resp.received_at FROM responses resp JOIN requests r ON r.id=resp.request_id WHERE resp.id=?",
            (response_id,),
        ).fetchone()
        if not resp:
            fail(404, "Response not found")
        status = "confirmed_exposure" if confirm else "possible_match"
        exposure_id = _upsert_exposure(
            conn,
            resp["profile_id"],
            resp["broker_id"],
            status,
            "",
            f"Derived from broker correspondence ({resp['classification']}) received {resp['received_at']}",
            "correspondence",
            30,
            "correspondence_derived",
        )
        audit(conn, "exposure_from_response", detail=f"exposure:{exposure_id}")
    return {"ok": True, "exposure_id": exposure_id, "status": status}


class LookupPreviewRequest(BaseModel):
    profile_id: int
    broker_id: str
    included_fields: list[str] | None = None
    target_url: str = Field(default="", max_length=1000)


class LookupExecuteRequest(BaseModel):
    profile_id: int
    broker_id: str
    target_url: str = Field(min_length=8, max_length=1000)
    included_fields: list[str] | None = None
    approved_disclosure: bool = False
    disclosure_digest: str = Field(default="", max_length=128)


@app.post("/api/v1/discovery/lookup-preview")
def lookup_preview(data: LookupPreviewRequest, session=Depends(current)):
    with db.transaction() as conn:
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        brk = conn.execute(
            "SELECT * FROM brokers WHERE id=?", (data.broker_id,)
        ).fetchone()
        if not prof or not brk:
            fail(404, "Profile or broker not found")
    return discovery.build_lookup_preview(
        dict(prof), dict(brk), data.included_fields, target_url=data.target_url
    )


@app.post("/api/v1/discovery/lookup-execute")
def lookup_execute(data: LookupExecuteRequest, session=Depends(current)):
    if not data.approved_disclosure:
        fail(422, "Explicit disclosure approval is required before executing a lookup")
    try:
        discovery.validate_ssrf_target(data.target_url)
    except ValueError as exc:
        fail(422, str(exc))
    with db.transaction() as conn:
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        brk = conn.execute(
            "SELECT * FROM brokers WHERE id=?", (data.broker_id,)
        ).fetchone()
        if not prof or not brk:
            fail(404, "Profile or broker not found")
        profile_dict = dict(prof)
        expected_digest = discovery.build_lookup_preview(
            profile_dict, dict(brk), data.included_fields, target_url=data.target_url
        )["disclosure_digest"]
        if not data.disclosure_digest or not hmac.compare_digest(
            data.disclosure_digest.strip(), expected_digest
        ):
            fail(
                409,
                "Lookup destination or disclosed personal information changed since preview; preview again and renew approval before executing.",
            )
    outcome = discovery.execute_controlled_lookup(
        data.target_url, profile_dict, data.included_fields
    )
    with db.transaction() as conn:
        exposure_id = _upsert_exposure(
            conn,
            data.profile_id,
            data.broker_id,
            outcome["status"],
            data.target_url,
            outcome["summary"],
            "controlled_lookup",
            30,
            "controlled_lookup",
        )
        audit(
            conn,
            "discovery_lookup_executed",
            detail=f"exposure:{exposure_id},status:{outcome['status']}",
        )
    return {**outcome, "exposure_id": exposure_id}


def _plan_discovery_items(
    conn,
    profile_id: int,
    capabilities: list[str],
    preset: str,
    limit: int | None,
    include_revisit: bool,
    q: str = "",
) -> dict:
    all_brokers = db.rows(
        conn, "SELECT * FROM brokers WHERE active=1 ORDER BY name ASC"
    )
    investigated_ids = {
        row["broker_id"]
        for row in db.rows(
            conn,
            "SELECT broker_id FROM exposures WHERE profile_id=? AND status!='not_investigated'",
            (profile_id,),
        )
    }
    counts_by_capability: dict[str, int] = {
        c: 0 for c in discovery.DISCOVERY_CAPABILITIES
    }
    excluded_already_investigated = 0
    needle = q.strip().lower()
    eligible: list[dict] = []

    for brk in all_brokers:
        cls = discovery.classify_broker_discovery(brk)
        cap = cls["discovery_capability"]
        counts_by_capability[cap] = counts_by_capability.get(cap, 0) + 1
        already = brk["id"] in investigated_ids
        if already and not include_revisit:
            if not capabilities or cap in capabilities:
                excluded_already_investigated += 1
            continue
        if capabilities and cap not in capabilities:
            continue
        if (
            needle
            and needle not in brk["name"].lower()
            and needle not in (brk.get("website") or "").lower()
        ):
            continue
        eligible.append(
            {
                "broker_id": brk["id"],
                "broker_name": brk["name"],
                "capability": cap,
                "lookup_url": cls["lookup_url"],
                "discovery_note": cls["discovery_note"],
                "already_investigated": already,
                "programmatic_lookup": cap == "public_lookup",
            }
        )

    eff_limit: int | None = limit
    if preset == "all_public":
        eligible = [x for x in eligible if x["capability"] == "public_lookup"]
    elif preset == "first_10":
        eff_limit = 10
    elif preset == "first_25":
        eff_limit = 25
    elif preset == "public_and_official" and eff_limit is None:
        eff_limit = 15

    selected = (
        eligible[:eff_limit] if (eff_limit is not None and eff_limit > 0) else eligible
    )
    return {
        "profile_id": profile_id,
        "counts_by_capability": counts_by_capability,
        "excluded_already_investigated": excluded_already_investigated,
        "total_eligible": len(eligible),
        "items": selected,
    }


def _session_view(conn, session_id: int, include_items: bool = True) -> dict:
    row = conn.execute(
        "SELECT s.*, p.name profile_name FROM discovery_sessions s JOIN profiles p ON p.id=s.profile_id WHERE s.id=?",
        (session_id,),
    ).fetchone()
    if not row:
        fail(404, "Discovery session not found")
    sdict = dict(row)
    items = db.rows(
        conn,
        "SELECT i.*, b.name broker_name, b.website, b.rights_url, b.email broker_email, "
        "COALESCE(e.status, '') exposure_status "
        "FROM discovery_session_items i "
        "JOIN brokers b ON b.id=i.broker_id "
        "LEFT JOIN exposures e ON e.id=i.exposure_id "
        "WHERE i.session_id=? ORDER BY i.position ASC, i.id ASC",
        (session_id,),
    )
    counts = {
        "total": len(items),
        "pending": 0,
        "possible_match": 0,
        "confirmed_exposure": 0,
        "no_public_match": 0,
        "lookup_unavailable": 0,
        "lookup_failed": 0,
        "skipped": 0,
    }
    enriched_items: list[dict] = []
    for it in items:
        eff_status = it["status"]
        if (
            it["exposure_status"] in ("confirmed_exposure", "reappeared")
            and eff_status == "possible_match"
        ):
            eff_status = "confirmed_exposure"
        if eff_status in counts:
            counts[eff_status] += 1
        cls = discovery.classify_broker_discovery(
            {
                "id": it["broker_id"],
                "website": it["website"],
                "rights_url": it["rights_url"],
                "email": it["broker_email"],
            }
        )
        enriched_items.append(
            {
                "id": it["id"],
                "session_id": it["session_id"],
                "broker_id": it["broker_id"],
                "broker_name": it["broker_name"],
                "position": it["position"],
                "capability": it["capability"],
                "programmatic_lookup": it["capability"] == "public_lookup",
                "lookup_url": cls["lookup_url"],
                "discovery_note": cls["discovery_note"],
                "status": eff_status,
                "exposure_id": it["exposure_id"],
                "exposure_status": it["exposure_status"],
                "result_note": it["result_note"],
                "updated_at": it["updated_at"],
            }
        )
    counts["investigated"] = (
        counts["possible_match"]
        + counts["confirmed_exposure"]
        + counts["no_public_match"]
    )
    counts["failed"] = counts["lookup_failed"]
    counts["unavailable"] = counts["lookup_unavailable"]
    counts["completed_items"] = counts["investigated"]
    try:
        caps = json.loads(sdict.get("capability_filter") or "[]")
    except Exception:
        caps = []
    out = {
        "id": sdict["id"],
        "profile_id": sdict["profile_id"],
        "profile_name": sdict["profile_name"],
        "name": sdict["name"],
        "status": sdict["status"],
        "capability_filter": caps,
        "include_revisit": bool(sdict["include_revisit"]),
        "created_at": sdict["created_at"],
        "updated_at": sdict["updated_at"],
        "counts": counts,
        "coverage_note": (
            "Session covers only investigated brokers in this queue; skipped, failed, unavailable, "
            "and unqueued brokers remain uninvestigated and outside confirmed coverage."
        ),
    }
    if include_items:
        out["items"] = enriched_items
    return out


class DiscoveryPlanRequest(BaseModel):
    profile_id: int
    capabilities: list[
        Literal[
            "public_lookup",
            "official_lookup",
            "manual_investigation",
            "no_public_lookup",
        ]
    ] = Field(default_factory=lambda: ["public_lookup", "official_lookup"])
    preset: Literal[
        "all_public", "public_and_official", "first_10", "first_25", "custom"
    ] = "public_and_official"
    limit: int | None = Field(default=None, ge=1, le=200)
    include_revisit: bool = False
    q: str = Field(default="", max_length=120)


@app.post("/api/v1/discovery/sessions/plan")
def plan_discovery_session(data: DiscoveryPlanRequest, session=Depends(current)):
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone():
            fail(404, "Profile not found")
        return _plan_discovery_items(
            conn,
            data.profile_id,
            list(data.capabilities),
            data.preset,
            data.limit,
            data.include_revisit,
            data.q,
        )


class DiscoverySessionCreate(BaseModel):
    profile_id: int
    name: str = Field(default="", max_length=120)
    broker_ids: list[str] | None = None
    capabilities: list[
        Literal[
            "public_lookup",
            "official_lookup",
            "manual_investigation",
            "no_public_lookup",
        ]
    ] = Field(default_factory=lambda: ["public_lookup", "official_lookup"])
    preset: Literal[
        "all_public", "public_and_official", "first_10", "first_25", "custom"
    ] = "public_and_official"
    limit: int | None = Field(default=None, ge=1, le=200)
    include_revisit: bool = False


@app.post("/api/v1/discovery/sessions")
def create_discovery_session(data: DiscoverySessionCreate, session=Depends(current)):
    with db.transaction() as conn:
        prof = conn.execute(
            "SELECT id, name FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        if not prof:
            fail(404, "Profile not found")
        if data.broker_ids is not None:
            placeholders = ",".join("?" for _ in data.broker_ids)
            rows = (
                db.rows(
                    conn,
                    f"SELECT * FROM brokers WHERE active=1 AND id IN ({placeholders}) ORDER BY name ASC",
                    tuple(data.broker_ids),
                )
                if data.broker_ids
                else []
            )
            items = [
                {
                    "broker_id": r["id"],
                    "capability": discovery.classify_broker_discovery(r)[
                        "discovery_capability"
                    ],
                }
                for r in rows
            ]
        else:
            plan = _plan_discovery_items(
                conn,
                data.profile_id,
                list(data.capabilities),
                data.preset,
                data.limit,
                data.include_revisit,
            )
            items = plan["items"]
        if not items:
            fail(
                409,
                "No eligible brokers match this discovery plan; enable revisit or widen capability filters",
            )
        stamp = now()
        sess_name = data.name.strip() or f"Exposure Assessment — {prof['name']}"
        cur = conn.execute(
            "INSERT INTO discovery_sessions(profile_id,name,status,capability_filter,include_revisit,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
            (
                data.profile_id,
                sess_name,
                "active",
                json.dumps(list(data.capabilities)),
                1 if data.include_revisit else 0,
                stamp,
                stamp,
            ),
        )
        sid = cur.lastrowid
        for pos, it in enumerate(items, 1):
            conn.execute(
                "INSERT INTO discovery_session_items(session_id,broker_id,position,capability,status,result_note,updated_at) VALUES (?,?,?,?,?,?,?)",
                (
                    sid,
                    it["broker_id"],
                    pos,
                    it["capability"],
                    "pending",
                    crypto.encrypt(""),
                    stamp,
                ),
            )
        audit(
            conn,
            "discovery_session_created",
            detail=f"session:{sid},profile:{data.profile_id},items:{len(items)}",
        )
        return _session_view(conn, sid, include_items=True)


@app.get("/api/v1/discovery/sessions")
def list_discovery_sessions(profile_id: int = 0, session=Depends(current)):
    with db.transaction() as conn:
        sql = "SELECT id FROM discovery_sessions"
        args: tuple = ()
        if profile_id > 0:
            sql += " WHERE profile_id=?"
            args = (profile_id,)
        sql += " ORDER BY id DESC"
        return [
            _session_view(conn, r["id"], include_items=False)
            for r in db.rows(conn, sql, args)
        ]


@app.get("/api/v1/discovery/sessions/{session_id}")
def get_discovery_session(session_id: int, session=Depends(current)):
    with db.transaction() as conn:
        return _session_view(conn, session_id, include_items=True)


class DiscoverySessionStatusAction(BaseModel):
    action: Literal["pause", "resume", "cancel", "reopen"]


@app.post("/api/v1/discovery/sessions/{session_id}/status")
def update_discovery_session_status(
    session_id: int, data: DiscoverySessionStatusAction, session=Depends(current)
):
    status_map = {
        "pause": "paused",
        "resume": "active",
        "cancel": "cancelled",
        "reopen": "active",
    }
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM discovery_sessions WHERE id=?", (session_id,)
        ).fetchone():
            fail(404, "Discovery session not found")
        conn.execute(
            "UPDATE discovery_sessions SET status=?, updated_at=? WHERE id=?",
            (status_map[data.action], now(), session_id),
        )
        audit(
            conn,
            "discovery_session_updated",
            detail=f"session:{session_id},action:{data.action}",
        )
        return _session_view(conn, session_id, include_items=True)


@app.get("/api/v1/discovery/sessions/{session_id}/items/{item_id}/preview")
def preview_discovery_session_item(
    session_id: int,
    item_id: int,
    included_fields: str = "",
    session=Depends(current),
):
    fields = [f.strip() for f in included_fields.split(",") if f.strip()] or None
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT s.profile_id, i.broker_id FROM discovery_sessions s "
            "JOIN discovery_session_items i ON i.session_id=s.id "
            "WHERE s.id=? AND i.id=?",
            (session_id, item_id),
        ).fetchone()
        if not row:
            fail(404, "Discovery session item not found")
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (row["profile_id"],)
        ).fetchone()
        brk = conn.execute(
            "SELECT * FROM brokers WHERE id=?", (row["broker_id"],)
        ).fetchone()
        return discovery.build_lookup_preview(dict(prof), dict(brk), fields)


class DiscoveryItemActRequest(BaseModel):
    mode: Literal["execute_lookup", "record_outcome", "skip", "revisit"]
    approved_disclosure: bool = False
    disclosure_digest: str = Field(default="", max_length=128)
    target_url: str = Field(default="", max_length=1000)
    included_fields: list[str] | None = None
    outcome: Literal[
        "possible_match", "no_public_match", "lookup_unavailable", "lookup_failed"
    ] = "no_public_match"
    source_url: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=2000)
    exposed_categories: list[str] | None = None


@app.post("/api/v1/discovery/sessions/{session_id}/items/{item_id}/act")
def act_on_discovery_session_item(
    session_id: int,
    item_id: int,
    data: DiscoveryItemActRequest,
    session=Depends(current),
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT s.profile_id, s.status sess_status, i.broker_id, i.exposure_id "
            "FROM discovery_sessions s JOIN discovery_session_items i ON i.session_id=s.id "
            "WHERE s.id=? AND i.id=?",
            (session_id, item_id),
        ).fetchone()
        if not row:
            fail(404, "Discovery session item not found")
        profile_id = row["profile_id"]
        broker_id = row["broker_id"]
        prof = dict(
            conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
        )
        brk = dict(
            conn.execute("SELECT * FROM brokers WHERE id=?", (broker_id,)).fetchone()
        )

    stamp = now()
    if data.mode == "skip":
        with db.transaction() as conn:
            conn.execute(
                "UPDATE discovery_session_items SET status='skipped', updated_at=? WHERE id=?",
                (stamp, item_id),
            )
            pending = conn.execute(
                "SELECT COUNT(*) FROM discovery_session_items WHERE session_id=? AND status='pending'",
                (session_id,),
            ).fetchone()[0]
            if pending == 0:
                conn.execute(
                    "UPDATE discovery_sessions SET status='completed', updated_at=? WHERE id=? AND status='active'",
                    (stamp, session_id),
                )
            else:
                conn.execute(
                    "UPDATE discovery_sessions SET updated_at=? WHERE id=?",
                    (stamp, session_id),
                )
            return _session_view(conn, session_id, include_items=True)

    if data.mode == "revisit":
        with db.transaction() as conn:
            conn.execute(
                "UPDATE discovery_session_items SET status='pending', updated_at=? WHERE id=?",
                (stamp, item_id),
            )
            conn.execute(
                "UPDATE discovery_sessions SET status='active', updated_at=? WHERE id=?",
                (stamp, session_id),
            )
            return _session_view(conn, session_id, include_items=True)

    if data.mode == "execute_lookup":
        if not data.approved_disclosure:
            fail(
                422,
                "Explicit disclosure approval is required before executing a lookup",
            )
        target = (
            data.target_url.strip()
            or discovery.classify_broker_discovery(brk)["lookup_url"]
        )
        if not target:
            fail(422, "A valid lookup URL is required for programmatic lookup")
        expected_digest = discovery.build_lookup_preview(
            prof, brk, data.included_fields, target_url=target
        )["disclosure_digest"]
        if not data.disclosure_digest or not hmac.compare_digest(
            data.disclosure_digest.strip(), expected_digest
        ):
            fail(
                409,
                "Lookup destination or disclosed personal information changed since preview; preview again and renew approval before executing.",
            )
        try:
            discovery.validate_ssrf_target(target)
        except ValueError as exc:
            fail(422, str(exc))
        outcome = discovery.execute_controlled_lookup(
            target, prof, data.included_fields
        )
        exp_status = outcome["status"]
        http_code = outcome.get("http_status", 0)
        item_status = (
            "lookup_failed"
            if exp_status == "lookup_unavailable"
            and (http_code == 0 or http_code >= 500)
            else exp_status
        )
        note_text = outcome["summary"]
        src_url = target
        source_type = "controlled_lookup"
    else:
        try:
            src_url = discovery.validate_external_url(data.source_url)
        except ValueError as exc:
            fail(422, str(exc))
        item_status = data.outcome
        exp_status = (
            "lookup_unavailable" if data.outcome == "lookup_failed" else data.outcome
        )
        note_text = data.notes.strip()
        source_type = "discovery_session"

    with db.transaction() as conn:
        exposure_id = _upsert_exposure(
            conn,
            profile_id,
            broker_id,
            exp_status,
            src_url,
            note_text,
            source_type,
            30,
            source_type,
            data.exposed_categories,
        )
        conn.execute(
            "UPDATE discovery_session_items SET status=?, exposure_id=?, result_note=?, updated_at=? WHERE id=?",
            (item_status, exposure_id, crypto.encrypt(note_text), stamp, item_id),
        )
        pending = conn.execute(
            "SELECT COUNT(*) FROM discovery_session_items WHERE session_id=? AND status='pending'",
            (session_id,),
        ).fetchone()[0]
        if pending == 0:
            conn.execute(
                "UPDATE discovery_sessions SET status='completed', updated_at=? WHERE id=? AND status='active'",
                (stamp, session_id),
            )
        else:
            conn.execute(
                "UPDATE discovery_sessions SET updated_at=? WHERE id=?",
                (stamp, session_id),
            )
        audit(
            conn,
            "discovery_session_item_recorded",
            detail=f"session:{session_id},item:{item_id},status:{item_status}",
        )
        return _session_view(conn, session_id, include_items=True)


class DiscoverySessionCampaignRequest(BaseModel):
    name: str = Field(default="", max_length=120)


@app.post("/api/v1/discovery/sessions/{session_id}/create-campaign")
def create_campaign_from_discovery_session(
    session_id: int, data: DiscoverySessionCampaignRequest, session=Depends(current)
):
    with db.transaction() as conn:
        sess_row = conn.execute(
            "SELECT s.*, p.name profile_name FROM discovery_sessions s JOIN profiles p ON p.id=s.profile_id WHERE s.id=?",
            (session_id,),
        ).fetchone()
        if not sess_row:
            fail(404, "Discovery session not found")
        profile_id = sess_row["profile_id"]
        confirmed_rows = db.rows(
            conn,
            "SELECT DISTINCT e.broker_id FROM exposures e "
            "JOIN brokers b ON b.id=e.broker_id "
            "WHERE e.profile_id=? AND e.status IN ('confirmed_exposure','reappeared') "
            "AND b.active=1 AND e.broker_id NOT LIKE 'app-%' "
            "AND e.broker_id NOT IN (SELECT broker_id FROM requests WHERE profile_id=?)",
            (profile_id, profile_id),
        )
        broker_ids = [r["broker_id"] for r in confirmed_rows]
    if not broker_ids:
        fail(
            409,
            "No eligible confirmed exposures without existing requests are ready for a campaign",
        )
    camp_name = data.name.strip() or f"Confirmed Exposures — {sess_row['profile_name']}"
    return create_campaign(
        NewCampaign(
            name=camp_name,
            profile_id=profile_id,
            broker_ids=broker_ids,
            notes="Prepared from confirmed Privacy Discovery session findings.",
            acknowledge_unknown_exposure=False,
        ),
        session=session,
    )


@app.get("/api/v1/dashboard")
def dashboard(session=Depends(current)):
    with db.transaction() as conn:
        counts = {
            row["status"]: row["count"]
            for row in db.rows(
                conn, "SELECT status,COUNT(*) count FROM requests GROUP BY status"
            )
        }
        recent = db.rows(
            conn,
            "SELECT action,detail,created_at FROM activity ORDER BY id DESC LIMIT 10",
        )
        progress = db.rows(
            conn,
            "SELECT substr(created_at,1,10) day, COUNT(*) total FROM requests GROUP BY substr(created_at,1,10) ORDER BY day",
        )
        overdue = conn.execute(
            "SELECT COUNT(*) FROM requests WHERE status IN ('sent','responded') AND due_at<?",
            (now(),),
        ).fetchone()[0]
        disc_summary = discovery_summary_data(conn)
        breach_counts = {
            row["status"]: row["count"]
            for row in db.rows(
                conn,
                "SELECT status, COUNT(*) count FROM breach_incidents GROUP BY status",
            )
        }
        account_counts = {
            row["activity_status"]: row["count"]
            for row in db.rows(
                conn,
                "SELECT activity_status, COUNT(*) count FROM online_accounts GROUP BY activity_status",
            )
        }
        active_brokers = conn.execute(
            "SELECT COUNT(*) FROM brokers WHERE active=1"
        ).fetchone()[0]
        observed_categories = _observed_categories_summary(conn)
        action_center = _build_action_center(conn)
        candidate_findings = conn.execute(
            "SELECT COUNT(*) FROM discovery_scan_findings WHERE status='candidate'"
        ).fetchone()[0]
        active_automation_jobs = conn.execute(
            "SELECT COUNT(*) FROM automation_jobs WHERE status IN ('queued','running')"
        ).fetchone()[0]
        custom_exposures_open = conn.execute(
            "SELECT COUNT(*) FROM custom_exposures WHERE status IN ('identified','draft_prepared','reappeared')"
        ).fetchone()[0]
        unread_notifications = conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE dismissed_at='' AND read_at=''"
        ).fetchone()[0]
        breach_step_counts = conn.execute(
            "SELECT COUNT(*) total, SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) completed "
            "FROM breach_remediation_steps"
        ).fetchone()
        unknown_cred_breaches = conn.execute(
            "SELECT COUNT(*) FROM breach_incidents WHERE credential_exposure='unknown' AND status IN ('open','in_progress')"
        ).fetchone()[0]
        reported_cred_breaches = conn.execute(
            "SELECT COUNT(*) FROM breach_incidents WHERE credential_exposure IN ('plaintext_or_weak','hashed_or_encrypted','passwords_reported') AND status IN ('open','in_progress')"
        ).fetchone()[0]
        broker_matched_breaches = conn.execute(
            "SELECT COUNT(DISTINCT pr.source_id) FROM privacy_relationships pr "
            "JOIN breach_incidents bi ON CAST(bi.id AS TEXT)=pr.source_id "
            "WHERE pr.source_type='breach_incident' AND pr.target_type='broker' AND bi.status IN ('open','in_progress')"
        ).fetchone()[0]
        recent_events = events.list_events(conn, limit=12)
        household_summary = db.rows(
            conn,
            "SELECT p.id, p.name, p.household_group, "
            "(SELECT COUNT(*) FROM exposures e WHERE e.profile_id=p.id AND e.status IN ('confirmed_exposure','reappeared')) confirmed_exposures, "
            "(SELECT COUNT(*) FROM discovery_scan_findings f WHERE f.profile_id=p.id AND f.status='candidate') candidate_findings, "
            "(SELECT COUNT(*) FROM breach_incidents bi WHERE bi.profile_id=p.id AND bi.status IN ('open','in_progress')) open_breaches "
            "FROM profiles p ORDER BY p.id ASC",
        )
        automation_paused = scheduler.is_automation_paused(conn)
    exp_counts = disc_summary.get("counts", {})
    return {
        "counts": counts,
        "total": sum(counts.values()),
        "awaiting_approval": counts.get("draft", 0),
        "sent": sum(
            counts.get(s, 0) for s in ("sent", "responded", "confirmed", "rejected")
        ),
        "pending_responses": counts.get("sent", 0),
        "confirmed": counts.get("confirmed", 0),
        "rejected": counts.get("rejected", 0),
        "delivery_uncertain": counts.get("delivery_uncertain", 0),
        "overdue": overdue,
        "discovery": disc_summary,
        "outcomes": {
            "confirmed_exposures": disc_summary.get("confirmed_exposure", 0),
            "possible_matches": disc_summary.get("possible_match", 0),
            "broker_reported_removals": exp_counts.get("broker_reported_removal", 0),
            "verified_removals": disc_summary.get("verified_removal", 0),
            "reappeared_exposures": disc_summary.get("reappeared", 0),
            "open_breaches": breach_counts.get("open", 0)
            + breach_counts.get("in_progress", 0),
            "resolved_breaches": breach_counts.get("resolved", 0),
            "tracked_accounts": sum(account_counts.values()),
            "accounts_closure_pending": account_counts.get("closure_requested", 0),
            "investigated_brokers": disc_summary.get("investigated", 0),
            "uninvestigated_brokers": max(
                0, active_brokers - disc_summary.get("investigated", 0)
            ),
            "candidate_findings": candidate_findings,
            "active_automation_jobs": active_automation_jobs,
            "custom_exposures_open": custom_exposures_open,
            "unread_notifications": unread_notifications,
            "automation_paused": automation_paused,
            "outstanding_actions": action_center["total"],
            "breach_remediation_completed": int(breach_step_counts["completed"] or 0),
            "breach_remediation_total": int(breach_step_counts["total"] or 0),
            "unknown_credential_breaches": int(unknown_cred_breaches or 0),
            "reported_credential_breaches": int(reported_cred_breaches or 0),
            "broker_matched_breaches": int(broker_matched_breaches or 0),
            "request_budget": scheduler.request_budget_snapshot(),
        },
        "recent_events": recent_events,
        "household_summary": household_summary,
        "observed_categories": observed_categories,
        "action_center": action_center,
        "recent": recent,
        "progress": progress,
    }


@app.get("/api/v1/activity")
def activity(session=Depends(current)):
    with db.transaction() as conn:
        return db.rows(conn, "SELECT * FROM activity ORDER BY id DESC LIMIT 300")


@app.get("/api/v1/reports")
def reports(session=Depends(current)):
    with db.transaction() as conn:
        return {
            "profiles": db.rows(
                conn,
                'SELECT p.id,p.name,COUNT(r.id) requests,SUM(CASE WHEN r.status="confirmed" THEN 1 ELSE 0 END) confirmed FROM profiles p LEFT JOIN requests r ON r.profile_id=p.id GROUP BY p.id',
            ),
            "brokers": db.rows(
                conn,
                "SELECT b.id,b.name,COUNT(r.id) requests FROM brokers b JOIN requests r ON r.broker_id=b.id GROUP BY b.id ORDER BY requests DESC",
            ),
            "statuses": db.rows(
                conn, "SELECT status,COUNT(*) count FROM requests GROUP BY status"
            ),
        }


@app.get("/api/v1/reports/export")
def report_export(format: Literal["csv", "json"] = "json", session=Depends(current)):
    with db.transaction() as conn:
        records = db.rows(
            conn,
            "SELECT r.ref,b.name broker,r.status,r.created_at,r.sent_at,r.due_at FROM requests r JOIN brokers b ON b.id=r.broker_id ORDER BY r.id",
        )
    if format == "json":
        return JSONResponse({"requests": records})
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["ref", "broker", "status", "created_at", "sent_at", "due_at"],
    )
    writer.writeheader()
    for record in records:
        writer.writerow(
            {
                k: (
                    "'" + str(v)
                    if str(v).startswith(("=", "+", "-", "@", "\t", "\r"))
                    else v
                )
                for k, v in record.items()
            }
        )
    return PlainTextResponse(output.getvalue(), media_type="text/csv")


class PurgeRequest(BaseModel):
    older_than_days: int = Field(ge=1, le=3650)
    confirm: bool


@app.post("/api/v1/settings/purge")
def purge_history(data: PurgeRequest, session=Depends(current)):
    if not data.confirm:
        fail(422, "Explicit confirmation required")
    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=data.older_than_days)
    ).isoformat()
    with db.transaction() as conn:
        ids = [
            row["id"]
            for row in db.rows(
                conn,
                "SELECT id FROM requests WHERE status IN ('confirmed','rejected') AND created_at<?",
                (cutoff,),
            )
        ]
        for request_id in ids:
            conn.execute("DELETE FROM requests WHERE id=?", (request_id,))
        audit(
            conn,
            "history_purged",
            detail=f"{len(ids)} closed requests older than {data.older_than_days} days",
        )
    return {"deleted": len(ids)}


@app.get("/api/v1/settings")
def settings(session=Depends(current)):
    with db.transaction() as conn:
        stored = get_settings_map(conn)
        safety = mail_safety_state(conn)
        schema_ver = conn.execute(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
        ).fetchone()[0]
        counts = {
            "brokers": conn.execute(
                "SELECT COUNT(*) FROM brokers WHERE active=1"
            ).fetchone()[0],
            "profiles": conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0],
            "exposures": conn.execute("SELECT COUNT(*) FROM exposures").fetchone()[0],
            "breaches": conn.execute(
                "SELECT COUNT(*) FROM breach_incidents"
            ).fetchone()[0],
            "accounts": conn.execute("SELECT COUNT(*) FROM online_accounts").fetchone()[
                0
            ],
            "due_reminders": len(reminders.due_exposure_rechecks(conn))
            + len(reminders.due_breach_reviews(conn))
            + len(reminders.due_account_reviews(conn)),
        }
    return {
        "version": APP_VERSION,
        "schema_version": schema_ver,
        "upstream_revision": engine.UPSTREAM_REVISION,
        "kitpro_registry_version": registry_delivery.status()["current_version"],
        "smtp_configured": safety["smtp_configured"],
        "imap_configured": safety["imap_configured"],
        "mail_safety": safety,
        "appearance": stored.get("appearance", "system"),
        "reminder_days": int(stored.get("reminder_days", "30")),
        "registry_fingerprint": engine.registry.shipped(),
        "data_path": str(db.DB_FILE),
        "counts": counts,
    }


@app.post("/api/v1/settings/backup")
def download_encrypted_backup(session=Depends(current)):
    from scripts import backup as backup_mod

    payload = backup_mod.backup_bytes()
    with db.transaction() as conn:
        audit(conn, "encrypted_backup_downloaded", detail=f"bytes:{len(payload)}")
    return Response(
        content=payload,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="kitpro-privacy-backup.kppbackup"'
        },
    )


@app.get("/api/v1/mail/safety")
def get_mail_safety(session=Depends(current)):
    with db.transaction() as conn:
        return mail_safety_state(conn)


class MailSafetyUpdate(BaseModel):
    delivery_enabled: bool | None = None
    imap_enabled: bool | None = None
    acknowledge: bool = False
    resume_delivery: bool = False


@app.post("/api/v1/settings/mail-safety")
def update_mail_safety(data: MailSafetyUpdate, session=Depends(current)):
    with db.transaction() as conn:
        stored = get_settings_map(conn)
        cfg = mailbox.resolve_runtime_mail_config(conn)
        qual = _qualification_state(stored, cfg)
        ack_at = stored.get("mail_acknowledged_at", "")
        if data.acknowledge and not ack_at:
            ack_at = now()
            set_setting(conn, "mail_acknowledged_at", ack_at)
            audit(conn, "mail_safety_acknowledged")
        if (data.delivery_enabled is True or data.imap_enabled is True) and not ack_at:
            fail(
                409,
                "Acknowledge mail safety warnings before enabling mail integration",
            )
        if data.delivery_enabled is True and not qual["smtp_qualified"]:
            fail(
                409,
                "Run and pass the SMTP connection test before enabling SMTP delivery",
            )
        if data.imap_enabled is True and not qual["imap_qualified"]:
            fail(
                409,
                "Run and pass the IMAP connection test before enabling inbox synchronization",
            )
        if data.delivery_enabled is not None:
            set_setting(
                conn,
                "mail_delivery_enabled",
                "true" if data.delivery_enabled else "false",
            )
            audit(
                conn,
                "mail_delivery_enabled"
                if data.delivery_enabled
                else "mail_delivery_disabled",
            )
        if data.imap_enabled is not None:
            set_setting(
                conn, "imap_sync_enabled", "true" if data.imap_enabled else "false"
            )
            audit(
                conn,
                "imap_import_enabled" if data.imap_enabled else "imap_import_disabled",
            )
        if data.resume_delivery:
            unresolved = conn.execute(
                "SELECT COUNT(*) FROM requests WHERE status='delivery_uncertain'"
            ).fetchone()[0]
            unresolved_fu = conn.execute(
                "SELECT COUNT(*) FROM followup_events WHERE status='delivery_uncertain'"
            ).fetchone()[0]
            if unresolved + unresolved_fu > 0:
                fail(
                    409,
                    "Resolve all delivery_uncertain requests and follow-ups before resuming SMTP delivery",
                )
            set_setting(conn, "mail_suspended", "false")
            set_setting(conn, "mail_suspended_reason", "")
            set_setting(conn, "mail_suspended_at", "")
            audit(conn, "mail_delivery_resumed")
        return mail_safety_state(conn)


@app.get("/api/v1/mailbox/providers")
def mailbox_providers(session=Depends(current)):
    return {
        "providers": mailbox.PROVIDER_CATALOG,
        "local_mail_hosts_configured": bool(mailbox.allowed_local_mail_hosts()),
    }


def _sanitized_mailbox_view(conn) -> dict:
    stored = get_settings_map(conn)
    cfg = mailbox.resolve_runtime_mail_config(conn)
    qual = _qualification_state(stored, cfg)
    if cfg["source"] == "database":
        return {
            "source": "database",
            "provider": cfg["provider"],
            "mailbox_email": cfg["mailbox_email"],
            "auth_method": cfg["auth_method"],
            "smtp_host": cfg["smtp_host"],
            "smtp_port": cfg["smtp_port"],
            "smtp_security": cfg["smtp_security"],
            "smtp_user": cfg["smtp_user"],
            "smtp_password_set": bool(cfg["smtp_password"]),
            "imap_host": cfg["imap_host"],
            "imap_port": cfg["imap_port"],
            "imap_security": cfg["imap_security"],
            "imap_user": cfg["imap_user"],
            "imap_password_set": bool(cfg["imap_password"]),
            "active": bool(cfg["active"]),
            "smtp_qualified": qual["smtp_qualified"],
            "imap_qualified": qual["imap_qualified"],
            "last_smtp_test_at": cfg.get("last_smtp_test_at") or "",
            "last_smtp_test_ok": (
                bool(cfg["last_smtp_test_ok"])
                if cfg.get("last_smtp_test_ok") is not None
                else None
            ),
            "last_smtp_test_detail": cfg.get("last_smtp_test_detail") or "",
            "last_imap_test_at": cfg.get("last_imap_test_at") or "",
            "last_imap_test_ok": (
                bool(cfg["last_imap_test_ok"])
                if cfg.get("last_imap_test_ok") is not None
                else None
            ),
            "last_imap_test_detail": cfg.get("last_imap_test_detail") or "",
            "last_sync_at": cfg.get("last_sync_at") or "",
            "last_sync_status": cfg.get("last_sync_status") or "",
            "last_sync_detail": cfg.get("last_sync_detail") or "",
            "updated_at": cfg.get("updated_at") or "",
        }
    if cfg["source"] == "environment":
        env_smtp_ok = (
            True
            if qual["smtp_qualified"]
            else (
                False
                if stored.get("env_smtp_test_ok") == "false"
                and stored.get("env_smtp_fingerprint", "")
                == _mail_fingerprint(cfg, "smtp")
                else None
            )
        )
        env_imap_ok = (
            True
            if qual["imap_qualified"]
            else (
                False
                if stored.get("env_imap_test_ok") == "false"
                and stored.get("env_imap_fingerprint", "")
                == _mail_fingerprint(cfg, "imap")
                else None
            )
        )
        return {
            "source": "environment",
            "provider": "environment",
            "mailbox_email": cfg.get("mailbox_email", ""),
            "auth_method": "environment",
            "smtp_host": cfg.get("smtp_host", ""),
            "smtp_port": cfg.get("smtp_port", 587),
            "smtp_security": "starttls",
            "smtp_user": cfg.get("smtp_user", ""),
            "smtp_password_set": bool(cfg.get("smtp_password")),
            "imap_host": cfg.get("imap_host", ""),
            "imap_port": cfg.get("imap_port", 993),
            "imap_security": "ssl",
            "imap_user": cfg.get("imap_user", ""),
            "imap_password_set": bool(cfg.get("imap_password")),
            "active": True,
            "smtp_qualified": qual["smtp_qualified"],
            "imap_qualified": qual["imap_qualified"],
            "last_smtp_test_at": stored.get("env_smtp_test_at", "")
            if env_smtp_ok is not None
            else "",
            "last_smtp_test_ok": env_smtp_ok,
            "last_smtp_test_detail": stored.get("env_smtp_test_detail", "")
            if env_smtp_ok is not None
            else "",
            "last_imap_test_at": stored.get("env_imap_test_at", "")
            if env_imap_ok is not None
            else "",
            "last_imap_test_ok": env_imap_ok,
            "last_imap_test_detail": stored.get("env_imap_test_detail", "")
            if env_imap_ok is not None
            else "",
            "last_sync_at": stored.get("last_sync_at", ""),
            "last_sync_status": stored.get("last_sync_status", ""),
            "last_sync_detail": stored.get("last_sync_detail", ""),
            "updated_at": "",
        }
    return {
        "source": "none",
        "provider": "gmail",
        "mailbox_email": "",
        "auth_method": "app_password",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "smtp_user": "",
        "smtp_password_set": False,
        "imap_host": "",
        "imap_port": 993,
        "imap_security": "ssl",
        "imap_user": "",
        "imap_password_set": False,
        "active": False,
        "smtp_qualified": False,
        "imap_qualified": False,
        "last_smtp_test_at": "",
        "last_smtp_test_ok": None,
        "last_smtp_test_detail": "",
        "last_imap_test_at": "",
        "last_imap_test_ok": None,
        "last_imap_test_detail": "",
        "last_sync_at": stored.get("last_sync_at", ""),
        "last_sync_status": stored.get("last_sync_status", ""),
        "last_sync_detail": stored.get("last_sync_detail", ""),
        "updated_at": "",
    }


@app.get("/api/v1/mailbox")
def get_mailbox(session=Depends(current)):
    with db.transaction() as conn:
        return _sanitized_mailbox_view(conn)


class MailboxConfig(BaseModel):
    provider: Literal[
        "gmail",
        "google_workspace",
        "outlook",
        "microsoft_365",
        "yahoo",
        "icloud",
        "proton_bridge",
        "custom",
    ]
    mailbox_email: EmailStr
    smtp_host: str = Field(min_length=1, max_length=255)
    smtp_port: int = Field(ge=1, le=65535)
    smtp_security: Literal["starttls", "ssl"] = "starttls"
    smtp_user: str = Field(min_length=1, max_length=255)
    smtp_password: str = Field(default="", max_length=512)
    imap_host: str = Field(default="", max_length=255)
    imap_port: int = Field(default=993, ge=1, le=65535)
    imap_security: Literal["ssl", "starttls"] = "ssl"
    imap_user: str = Field(default="", max_length=255)
    imap_password: str = Field(default="", max_length=512)
    active: bool = True


@app.put("/api/v1/mailbox")
def save_mailbox(data: MailboxConfig, session=Depends(current)):
    spec = mailbox.PROVIDERS_BY_ID.get(data.provider)
    if not spec:
        fail(422, "Unknown mail provider")
    if spec["support"] == "oauth_required":
        fail(422, spec["notes"])
    try:
        smtp_host, _, smtp_port = mailbox.validate_mail_host(
            data.smtp_host, data.smtp_port
        )
        imap_host = ""
        if data.imap_host.strip():
            imap_host, _, imap_port = mailbox.validate_mail_host(
                data.imap_host, data.imap_port
            )
        else:
            imap_port = data.imap_port
    except ValueError as exc:
        fail(422, str(exc))

    with db.transaction() as conn:
        existing = conn.execute("SELECT * FROM mailboxes WHERE id=1").fetchone()
        smtp_pwd = data.smtp_password or (existing["smtp_password"] if existing else "")
        if not smtp_pwd:
            fail(422, "SMTP password or app password is required")
        imap_user = data.imap_user.strip() or (
            data.smtp_user.strip() if imap_host else ""
        )
        imap_pwd = data.imap_password or (existing["imap_password"] if existing else "")
        if imap_host and not imap_pwd:
            imap_pwd = smtp_pwd

        smtp_changed = (
            not existing
            or existing["provider"] != data.provider
            or existing["mailbox_email"] != str(data.mailbox_email)
            or existing["smtp_host"] != smtp_host
            or int(existing["smtp_port"]) != int(smtp_port)
            or existing["smtp_security"] != data.smtp_security
            or existing["smtp_user"] != data.smtp_user.strip()
            or (
                bool(data.smtp_password)
                and data.smtp_password != existing["smtp_password"]
            )
            or (not data.active and bool(existing["active"]))
        )
        imap_changed = (
            not existing
            or existing["provider"] != data.provider
            or existing["imap_host"] != imap_host
            or int(existing["imap_port"]) != int(imap_port)
            or existing["imap_security"] != data.imap_security
            or existing["imap_user"] != imap_user
            or (
                bool(data.imap_password)
                and data.imap_password != existing["imap_password"]
            )
            or (not data.active and bool(existing["active"]))
        )

        stamp = now()
        conn.execute(
            "INSERT INTO mailboxes(id,provider,mailbox_email,smtp_host,smtp_port,smtp_security,smtp_user,smtp_password,imap_host,imap_port,imap_security,imap_user,imap_password,auth_method,active,updated_at) "
            "VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "provider=excluded.provider,mailbox_email=excluded.mailbox_email,"
            "smtp_host=excluded.smtp_host,smtp_port=excluded.smtp_port,smtp_security=excluded.smtp_security,"
            "smtp_user=excluded.smtp_user,smtp_password=excluded.smtp_password,"
            "imap_host=excluded.imap_host,imap_port=excluded.imap_port,imap_security=excluded.imap_security,"
            "imap_user=excluded.imap_user,imap_password=excluded.imap_password,"
            "auth_method=excluded.auth_method,active=excluded.active,updated_at=excluded.updated_at",
            (
                data.provider,
                crypto.encrypt(str(data.mailbox_email)),
                smtp_host,
                smtp_port,
                data.smtp_security,
                crypto.encrypt(data.smtp_user.strip()),
                crypto.encrypt(smtp_pwd),
                imap_host,
                imap_port,
                data.imap_security,
                crypto.encrypt(imap_user),
                crypto.encrypt(imap_pwd),
                spec["auth_method"],
                1 if data.active else 0,
                stamp,
            ),
        )
        if smtp_changed:
            conn.execute(
                "UPDATE mailboxes SET last_smtp_test_at='',last_smtp_test_ok=NULL,last_smtp_test_detail='' WHERE id=1"
            )
            set_setting(conn, "mail_delivery_enabled", "false")
            if existing and existing["last_smtp_test_ok"] is not None:
                audit(conn, "smtp_qualification_invalidated")
        if imap_changed:
            conn.execute(
                "UPDATE mailboxes SET last_imap_test_at='',last_imap_test_ok=NULL,last_imap_test_detail='' WHERE id=1"
            )
            set_setting(conn, "imap_sync_enabled", "false")
            if existing and existing["last_imap_test_ok"] is not None:
                audit(conn, "imap_qualification_invalidated")
        audit(conn, "mailbox_configured", detail=f"provider:{data.provider}")
        return _sanitized_mailbox_view(conn)


@app.delete("/api/v1/mailbox")
def delete_mailbox(session=Depends(current)):
    with db.transaction() as conn:
        conn.execute("DELETE FROM mailboxes WHERE id=1")
        set_setting(conn, "mail_delivery_enabled", "false")
        set_setting(conn, "imap_sync_enabled", "false")
        audit(conn, "mailbox_removed")
        return _sanitized_mailbox_view(conn)


class SmtpTestRequest(BaseModel):
    send_self_test: bool = False
    confirm_self_test: bool = False


@app.post("/api/v1/mailbox/test-smtp")
def test_mailbox_smtp(data: SmtpTestRequest, session=Depends(current)):
    if data.send_self_test and not data.confirm_self_test:
        fail(
            422,
            "Explicit confirmation is required before sending a self-test email",
        )
    with db.transaction() as conn:
        cfg = mailbox.resolve_runtime_mail_config(conn)
    if not cfg["smtp_configured"]:
        fail(409, "Save SMTP mailbox configuration before testing")
    result = mailbox.test_smtp_connection(
        cfg, mail_ssl_context(), send_self_test=data.send_self_test
    )
    stamp = now()
    with db.transaction() as conn:
        if (
            cfg["source"] == "database"
            and conn.execute("SELECT 1 FROM mailboxes WHERE id=1").fetchone()
        ):
            conn.execute(
                "UPDATE mailboxes SET last_smtp_test_at=?,last_smtp_test_ok=?,last_smtp_test_detail=? WHERE id=1",
                (stamp, 1 if result["ok"] else 0, result["detail"][:240]),
            )
        elif cfg["source"] == "environment":
            set_setting(conn, "env_smtp_test_at", stamp)
            set_setting(conn, "env_smtp_test_ok", "true" if result["ok"] else "false")
            set_setting(conn, "env_smtp_test_detail", result["detail"][:240])
            set_setting(conn, "env_smtp_fingerprint", _mail_fingerprint(cfg, "smtp"))
        if not result["ok"]:
            set_setting(conn, "mail_delivery_enabled", "false")
        audit(conn, "smtp_connection_tested", detail=f"ok:{result['ok']}")
    return result


@app.post("/api/v1/mailbox/test-imap")
def test_mailbox_imap(session=Depends(current)):
    with db.transaction() as conn:
        cfg = mailbox.resolve_runtime_mail_config(conn)
    if not cfg["imap_configured"]:
        fail(409, "Save IMAP mailbox configuration before testing")
    result = mailbox.test_imap_connection(cfg, mail_ssl_context())
    stamp = now()
    with db.transaction() as conn:
        if (
            cfg["source"] == "database"
            and conn.execute("SELECT 1 FROM mailboxes WHERE id=1").fetchone()
        ):
            conn.execute(
                "UPDATE mailboxes SET last_imap_test_at=?,last_imap_test_ok=?,last_imap_test_detail=? WHERE id=1",
                (stamp, 1 if result["ok"] else 0, result["detail"][:240]),
            )
        elif cfg["source"] == "environment":
            set_setting(conn, "env_imap_test_at", stamp)
            set_setting(conn, "env_imap_test_ok", "true" if result["ok"] else "false")
            set_setting(conn, "env_imap_test_detail", result["detail"][:240])
            set_setting(conn, "env_imap_fingerprint", _mail_fingerprint(cfg, "imap"))
        if not result["ok"]:
            set_setting(conn, "imap_sync_enabled", "false")
        audit(conn, "imap_connection_tested", detail=f"ok:{result['ok']}")
    return result


OPTIONAL_JOURNEY_STEPS = {
    "mailbox",
    "exposure_review",
    "campaigns",
    "approval_delivery",
    "correspondence",
    "verification",
    "breaches",
    "accounts",
    "backups",
}


def onboarding_state(conn) -> dict:
    stored = get_settings_map(conn)
    cfg = mailbox.resolve_runtime_mail_config(conn)
    qual = _qualification_state(stored, cfg)
    profiles_count = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
    exposures_count = conn.execute(
        "SELECT COUNT(*) FROM exposures WHERE status!='not_investigated'"
    ).fetchone()[0]
    reviewed_exposures_count = conn.execute(
        "SELECT COUNT(*) FROM exposures WHERE status IN ('confirmed_exposure','no_public_match','removal_requested','broker_reported_removed','verified_removed','reappeared')"
    ).fetchone()[0]
    requests_count = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    campaigns_count = conn.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]
    approved_count = conn.execute(
        "SELECT COUNT(*) FROM requests WHERE status!='draft'"
    ).fetchone()[0]
    responses_count = conn.execute("SELECT COUNT(*) FROM responses").fetchone()[0]
    followup_events_count = conn.execute(
        "SELECT COUNT(*) FROM followup_events"
    ).fetchone()[0]
    verified_count = conn.execute("SELECT COUNT(*) FROM exposure_events").fetchone()[0]
    confirmed_req_count = conn.execute(
        "SELECT COUNT(*) FROM requests WHERE status='confirmed'"
    ).fetchone()[0]
    breaches_count = conn.execute("SELECT COUNT(*) FROM breach_incidents").fetchone()[0]
    breach_checked = (
        conn.execute(
            "SELECT COUNT(*) FROM activity WHERE action='breach_check_executed'"
        ).fetchone()[0]
        > 0
    )
    accounts_count = conn.execute("SELECT COUNT(*) FROM online_accounts").fetchone()[0]
    backup_downloaded = (
        conn.execute(
            "SELECT COUNT(*) FROM activity WHERE action='encrypted_backup_downloaded'"
        ).fetchone()[0]
        > 0
    )

    ack_at = stored.get("onboarding_ack_at", "")
    help_at = stored.get("help_reviewed_at", "")
    mail_ack_at = stored.get("mail_acknowledged_at", "")
    try:
        skipped = set(json.loads(stored.get("journey_skipped", "[]")))
    except Exception:
        skipped = set()

    raw_steps = [
        {
            "id": "responsible_use",
            "phase": "setup",
            "title": "Acknowledge responsible use",
            "summary": "Review discovery-first privacy, data minimization, and email safety boundaries.",
            "destination": "onboarding",
            "cta": "Review notice",
            "optional": False,
            "done": bool(ack_at),
        },
        {
            "id": "profile",
            "phase": "setup",
            "title": "Create a Privacy Profile",
            "summary": "Enter minimum identifying details (name, email, jurisdiction) to search and draft locally.",
            "destination": "Privacy Profiles",
            "cta": "Privacy Profiles",
            "optional": False,
            "done": profiles_count > 0,
        },
        {
            "id": "mailbox",
            "phase": "setup",
            "title": "Configure & test privacy mailbox",
            "summary": "Optional: connect a dedicated mailbox with App Password and pass connection diagnostics, or use .eml exports.",
            "destination": "Settings",
            "cta": "Mailbox setup",
            "optional": True,
            "done": qual["smtp_qualified"] or qual["imap_qualified"],
        },
        {
            "id": "discovery",
            "phase": "discover_act",
            "title": "Run Privacy Discovery",
            "summary": "Investigate potential public exposure before disclosing information to unknown brokers.",
            "destination": "Privacy Discovery",
            "cta": "Privacy Discovery",
            "optional": False,
            "done": exposures_count > 0,
        },
        {
            "id": "exposure_review",
            "phase": "discover_act",
            "title": "Confirm or rule out matches",
            "summary": "Human-verify possible matches and record redacted evidence URLs or no-match results.",
            "destination": "Privacy Discovery",
            "cta": "Review matches",
            "optional": True,
            "done": reviewed_exposures_count > 0,
        },
        {
            "id": "campaigns",
            "phase": "discover_act",
            "title": "Prepare targeted removal drafts",
            "summary": "Select eligible brokers and generate minimized local opt-out drafts.",
            "destination": "Campaigns",
            "cta": "Campaigns",
            "optional": True,
            "done": (requests_count + campaigns_count) > 0,
        },
        {
            "id": "approval_delivery",
            "phase": "discover_act",
            "title": "Review & approve individual requests",
            "summary": "Optional: inspect disclosure previews, approve drafts, and send or export .eml files.",
            "destination": "Removal Requests",
            "cta": "Removal Requests",
            "optional": True,
            "done": approved_count > 0,
        },
        {
            "id": "correspondence",
            "phase": "monitor_protect",
            "title": "Manage replies & follow-ups",
            "summary": "Sync read-only IMAP responses, review classifications, and prepare follow-up drafts.",
            "destination": "Inbox",
            "cta": "Inbox",
            "optional": True,
            "done": (responses_count + followup_events_count) > 0,
        },
        {
            "id": "verification",
            "phase": "monitor_protect",
            "title": "Verify removals & reappearance",
            "summary": "Record independent removal checks and monitor for reappeared public listings.",
            "destination": "Privacy Discovery",
            "cta": "Verify removals",
            "optional": True,
            "done": (verified_count + confirmed_req_count) > 0,
        },
        {
            "id": "breaches",
            "phase": "monitor_protect",
            "title": "Check data breach notifications",
            "summary": "Check email addresses for public breach metadata or record known incidents.",
            "destination": "Data Breaches",
            "cta": "Data Breaches",
            "optional": True,
            "done": breaches_count > 0 or breach_checked,
        },
        {
            "id": "accounts",
            "phase": "monitor_protect",
            "title": "Track online account inventory",
            "summary": "Record where you hold accounts, aliases used, and closure or deletion progress.",
            "destination": "Online Accounts",
            "cta": "Online Accounts",
            "optional": True,
            "done": accounts_count > 0,
        },
        {
            "id": "backups",
            "phase": "monitor_protect",
            "title": "Download an encrypted backup",
            "summary": "Save an encrypted .kppbackup archive separately from your external KITPRO_DATA_KEY.",
            "destination": "Settings",
            "cta": "Backups",
            "optional": True,
            "done": backup_downloaded,
        },
    ]

    journey: list[dict] = []
    completed_count = 0
    skipped_count = 0
    required_completed = 0
    required_total = 0
    next_step_id: str | None = None
    for s in raw_steps:
        is_done = s["done"]
        is_skipped = (not is_done) and s["optional"] and (s["id"] in skipped)
        status = "completed" if is_done else ("skipped" if is_skipped else "pending")
        if is_done:
            completed_count += 1
        elif is_skipped:
            skipped_count += 1
        elif next_step_id is None:
            next_step_id = s["id"]
        if not s["optional"]:
            required_total += 1
            if is_done:
                required_completed += 1
        journey.append(
            {
                "id": s["id"],
                "phase": s["phase"],
                "title": s["title"],
                "summary": s["summary"],
                "destination": s["destination"],
                "cta": s["cta"],
                "optional": s["optional"],
                "status": status,
            }
        )

    return {
        "acknowledged_at": ack_at,
        "dismissed": stored.get("onboarding_dismissed", "false") == "true",
        "help_reviewed_at": help_at,
        "checklist": {
            "responsible_use_acknowledged": bool(ack_at),
            "profile_created": profiles_count > 0,
            "discovery_started": exposures_count > 0,
            "drafts_prepared": (requests_count + campaigns_count) > 0,
            "request_approved": approved_count > 0,
            "mail_safety_or_help_reviewed": bool(help_at or mail_ack_at),
        },
        "journey": journey,
        "journey_summary": {
            "completed": completed_count,
            "skipped": skipped_count,
            "total": len(journey),
            "required_completed": required_completed,
            "required_total": required_total,
            "next_step_id": next_step_id,
        },
    }


@app.get("/api/v1/onboarding")
def get_onboarding(session=Depends(current)):
    with db.transaction() as conn:
        return onboarding_state(conn)


class OnboardingUpdate(BaseModel):
    acknowledge_responsible_use: bool | None = None
    dismissed: bool | None = None
    help_reviewed: bool | None = None
    skip_step: str | None = None
    unskip_step: str | None = None


@app.put("/api/v1/onboarding")
def update_onboarding(data: OnboardingUpdate, session=Depends(current)):
    with db.transaction() as conn:
        stored = get_settings_map(conn)
        if data.acknowledge_responsible_use:
            if not stored.get("onboarding_ack_at"):
                set_setting(conn, "onboarding_ack_at", now())
            audit(conn, "responsible_use_acknowledged")
        if data.dismissed is not None:
            set_setting(
                conn, "onboarding_dismissed", "true" if data.dismissed else "false"
            )
        if data.help_reviewed:
            if not stored.get("help_reviewed_at"):
                set_setting(conn, "help_reviewed_at", now())
            audit(conn, "help_center_reviewed")
        if data.skip_step or data.unskip_step:
            try:
                skipped = set(json.loads(stored.get("journey_skipped", "[]")))
            except Exception:
                skipped = set()
            if data.skip_step:
                if data.skip_step not in OPTIONAL_JOURNEY_STEPS:
                    fail(422, "Only optional journey steps can be skipped")
                skipped.add(data.skip_step)
            if data.unskip_step:
                skipped.discard(data.unskip_step)
            set_setting(conn, "journey_skipped", json.dumps(sorted(skipped)))
        return onboarding_state(conn)


@app.get("/api/v1/workflows")
def list_all_workflows(profile_id: int = 0, session=Depends(current)):
    with db.transaction() as conn:
        if (
            profile_id > 0
            and not conn.execute(
                "SELECT 1 FROM profiles WHERE id=?", (profile_id,)
            ).fetchone()
        ):
            fail(404, "Profile not found")
        stored = get_settings_map(conn)
        cfg = mailbox.resolve_runtime_mail_config(conn)
        qual = _qualification_state(stored, cfg)
        return {
            "profile_id": profile_id,
            "workflows": workflows.list_workflows(conn, profile_id, stored, qual, cfg),
        }


@app.get("/api/v1/workflows/{workflow_id}")
def get_workflow(workflow_id: str, profile_id: int = 0, session=Depends(current)):
    with db.transaction() as conn:
        if (
            profile_id > 0
            and not conn.execute(
                "SELECT 1 FROM profiles WHERE id=?", (profile_id,)
            ).fetchone()
        ):
            fail(404, "Profile not found")
        stored = get_settings_map(conn)
        cfg = mailbox.resolve_runtime_mail_config(conn)
        qual = _qualification_state(stored, cfg)
        try:
            return workflows.evaluate_workflow(
                conn, workflow_id, profile_id, stored, qual, cfg
            )
        except KeyError:
            fail(404, "Workflow not found")


class WorkflowProgressAction(BaseModel):
    profile_id: int = 0
    action: Literal[
        "start",
        "goto",
        "next",
        "prev",
        "pause",
        "resume",
        "skip",
        "unskip",
        "reopen",
        "restart",
        "exit",
    ]
    step_id: str = ""


@app.post("/api/v1/workflows/{workflow_id}/progress")
def post_workflow_progress(
    workflow_id: str, data: WorkflowProgressAction, session=Depends(current)
):
    with db.transaction() as conn:
        if (
            data.profile_id > 0
            and not conn.execute(
                "SELECT 1 FROM profiles WHERE id=?", (data.profile_id,)
            ).fetchone()
        ):
            fail(404, "Profile not found")
        stored = get_settings_map(conn)
        cfg = mailbox.resolve_runtime_mail_config(conn)
        qual = _qualification_state(stored, cfg)
        try:
            return workflows.update_workflow_progress(
                conn,
                workflow_id,
                data.profile_id,
                data.action,
                data.step_id,
                stored,
                qual,
                cfg,
            )
        except KeyError:
            fail(404, "Workflow not found")
        except ValueError as exc:
            fail(422, str(exc))


class Preferences(BaseModel):
    appearance: Literal["light", "dark", "system"]
    reminder_days: int = Field(ge=1, le=365)


@app.put("/api/v1/settings")
def save_settings(data: Preferences, session=Depends(current)):
    with db.transaction() as conn:
        for key, value in {
            "appearance": data.appearance,
            "reminder_days": str(data.reminder_days),
        }.items():
            conn.execute(
                "INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
        for row in db.rows(
            conn,
            "SELECT id,sent_at FROM requests WHERE status IN ('sent','responded') AND sent_at IS NOT NULL",
        ):
            due = (
                datetime.fromisoformat(row["sent_at"])
                + timedelta(days=data.reminder_days)
            ).isoformat()
            conn.execute("UPDATE requests SET due_at=? WHERE id=?", (due, row["id"]))
        audit(conn, "settings_updated")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Phase 9: Breaches, Online Accounts, Adapters, Action Center & Exposure Reports
# ---------------------------------------------------------------------------


def _observed_categories_summary(conn, profile_id: int | None = None) -> list[dict]:
    """Count observed exposed categories strictly from persisted exposures and breaches."""
    exp_counts = {cat: 0 for cat in breaches.EXPOSURE_CATEGORIES}
    breach_counts = {cat: 0 for cat in breaches.EXPOSURE_CATEGORIES}

    exp_where = (
        "WHERE status IN ('confirmed_exposure','reappeared','removal_requested','broker_reported_removal','possible_match')"
        + (" AND profile_id=?" if profile_id is not None else "")
    )
    args = (profile_id,) if profile_id is not None else ()
    for row in db.rows(
        conn, f"SELECT exposed_categories FROM exposures {exp_where}", args
    ):
        for cat in breaches.normalize_categories(
            _decode_json_list(row.get("exposed_categories"))
        ):
            exp_counts[cat] += 1

    br_where = "WHERE status IN ('open','in_progress')" + (
        " AND profile_id=?" if profile_id is not None else ""
    )
    for row in db.rows(
        conn, f"SELECT data_classes_json FROM breach_incidents {br_where}", args
    ):
        for cat in breaches.normalize_categories(
            _decode_json_list(row.get("data_classes_json"))
        ):
            breach_counts[cat] += 1

    return [
        {
            "category": cat,
            "label": breaches.CATEGORY_LABELS[cat],
            "exposure_count": exp_counts[cat],
            "breach_count": breach_counts[cat],
            "total": exp_counts[cat] + breach_counts[cat],
        }
        for cat in breaches.EXPOSURE_CATEGORIES
    ]


def _build_action_center(conn, profile_id: int | None = None) -> dict:
    """Build prioritized, evidence-backed privacy actions from persistent state."""
    return intelligence.build_unified_recommendations(
        conn, profile_id, mail_safety=mail_safety_state(conn)
    )


def _hibp_key_info(conn) -> tuple[str, str]:
    db_key = db.get_integration_secret(conn, "hibp_api_key")
    if db_key:
        return db_key, "db"
    env_key = os.getenv("KITPRO_HIBP_API_KEY", "").strip()
    if env_key:
        return env_key, "env"
    return "", "none"


@app.get("/api/v1/integrations/hibp-key")
def get_hibp_key_status(session=Depends(current)):
    with db.transaction() as conn:
        _, source = _hibp_key_info(conn)
    return {"configured": source != "none", "source": source}


class HibpKeyInput(BaseModel):
    api_key: str = Field(min_length=8, max_length=256)


@app.put("/api/v1/integrations/hibp-key")
def save_hibp_key(data: HibpKeyInput, session=Depends(current)):
    cleaned = data.api_key.strip()
    if not cleaned:
        fail(422, "API key cannot be empty")
    with db.transaction() as conn:
        db.set_integration_secret(conn, "hibp_api_key", cleaned, now())
        audit(conn, "hibp_key_configured")
    return {"ok": True, "configured": True, "source": "db"}


@app.delete("/api/v1/integrations/hibp-key")
def remove_hibp_key(session=Depends(current)):
    with db.transaction() as conn:
        deleted = db.delete_integration_secret(conn, "hibp_api_key")
        audit(conn, "hibp_key_removed")
    return {"ok": True, "deleted": deleted}


def _decode_json_objects(raw: str | None) -> list[dict]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
    except (ValueError, TypeError):
        pass
    return []


def _hydrate_breach_row(conn, row: dict) -> dict:
    bid = int(row["id"])
    pid = int(row["profile_id"])
    step_row = conn.execute(
        "SELECT COUNT(*) total, "
        "SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) completed, "
        "SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) pending, "
        "SUM(CASE WHEN status='skipped' THEN 1 ELSE 0 END) skipped, "
        "SUM(CASE WHEN status='deferred' THEN 1 ELSE 0 END) deferred, "
        "SUM(CASE WHEN status='pending' AND priority='high' THEN 1 ELSE 0 END) high_pending "
        "FROM breach_remediation_steps WHERE breach_id=?",
        (bid,),
    ).fetchone()
    link_row = conn.execute(
        "SELECT SUM(CASE WHEN link_status='confirmed' THEN 1 ELSE 0 END) confirmed, "
        "SUM(CASE WHEN link_status='suggested' THEN 1 ELSE 0 END) suggested "
        "FROM breach_account_links WHERE breach_id=?",
        (bid,),
    ).fetchone()
    overlap_key = str(row.get("overlap_group_key") or "")
    overlap_count = 0
    if overlap_key:
        overlap_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM breach_incidents WHERE profile_id=? AND overlap_group_key=? AND id!=?",
                (pid, overlap_key, bid),
            ).fetchone()[0]
        )
    matched_brokers = db.rows(
        conn,
        "SELECT pr.id rel_id, pr.target_id broker_id, pr.status rel_status, pr.confidence, pr.explanation, "
        "b.name broker_name, b.website "
        "FROM privacy_relationships pr JOIN brokers b ON b.id=pr.target_id "
        "WHERE pr.profile_id=? AND pr.source_type='breach_incident' AND pr.source_id=? "
        "AND pr.target_type='broker' AND pr.relationship_type='matches_broker' "
        "ORDER BY pr.id ASC",
        (pid, str(bid)),
    )
    return {
        **row,
        "data_classes": _decode_json_list(row.get("data_classes_json")),
        "raw_data_classes": _decode_json_list(row.get("raw_data_classes_json")),
        "official_disclosures": _decode_json_objects(
            row.get("official_disclosures_json")
        ),
        "official_resources": _decode_json_objects(row.get("official_resources_json")),
        "enrichment_sources": _decode_json_list(row.get("enrichment_sources_json")),
        "matched_brokers": matched_brokers,
        "remediation_summary": {
            "total": int(step_row["total"] or 0),
            "completed": int(step_row["completed"] or 0),
            "pending": int(step_row["pending"] or 0),
            "skipped": int(step_row["skipped"] or 0),
            "deferred": int(step_row["deferred"] or 0),
            "high_pending": int(step_row["high_pending"] or 0),
        },
        "linked_accounts_count": int(link_row["confirmed"] or 0),
        "suggested_accounts_count": int(link_row["suggested"] or 0),
        "overlap_count": overlap_count,
    }


def _build_breach_detail(conn, breach_id: int) -> dict:
    row = conn.execute(
        "SELECT bi.*, p.name profile_name, p.place profile_place FROM breach_incidents bi "
        "JOIN profiles p ON p.id=bi.profile_id WHERE bi.id=?",
        (breach_id,),
    ).fetchone()
    if not row:
        fail(404, "Breach incident not found")
    hydrated = _hydrate_breach_row(conn, dict(row))
    steps = db.rows(
        conn,
        "SELECT * FROM breach_remediation_steps WHERE breach_id=? "
        "ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id ASC",
        (breach_id,),
    )
    if not steps:
        # Zero-network local hydration for pre-existing v14 migrated incidents
        place = str(row["profile_place"] or "default")
        merged = breach_intelligence.enrich_incident_fields(
            {
                **hydrated,
                "raw_data_classes": hydrated["raw_data_classes"]
                or hydrated["data_classes"],
            },
            place=place,
        )
        conn.execute(
            "UPDATE breach_incidents SET "
            "affected_service=CASE WHEN affected_service='' THEN ? ELSE affected_service END, "
            "credential_exposure=CASE WHEN credential_exposure='unknown' THEN ? ELSE credential_exposure END, "
            "overlap_group_key=CASE WHEN overlap_group_key='' THEN ? ELSE overlap_group_key END, "
            "official_resources_json=CASE WHEN official_resources_json='[]' THEN ? ELSE official_resources_json END, "
            "source_attribution=CASE WHEN source_attribution='' THEN ? ELSE source_attribution END, "
            "source_limitations=CASE WHEN source_limitations='' THEN ? ELSE source_limitations END, "
            "explanation_summary=CASE WHEN explanation_summary='' OR explanation_summary IS NULL THEN ? ELSE explanation_summary END "
            "WHERE id=?",
            (
                merged.get("affected_service", ""),
                merged.get("credential_exposure", "unknown"),
                merged.get("overlap_group_key", ""),
                json.dumps(merged.get("official_resources") or []),
                merged.get("source_attribution", ""),
                merged.get("source_limitations", ""),
                crypto.encrypt(merged.get("explanation_summary", "")),
                breach_id,
            ),
        )
        scheduler.sync_breach_remediation_and_links(
            conn, breach_id, int(row["profile_id"]), merged
        )
        events.sync_breach_organization_and_relationships(conn, breach_id)
        row = conn.execute(
            "SELECT bi.*, p.name profile_name FROM breach_incidents bi "
            "JOIN profiles p ON p.id=bi.profile_id WHERE bi.id=?",
            (breach_id,),
        ).fetchone()
        hydrated = _hydrate_breach_row(conn, dict(row))
        steps = db.rows(
            conn,
            "SELECT * FROM breach_remediation_steps WHERE breach_id=? "
            "ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id ASC",
            (breach_id,),
        )
    hydrated.pop("profile_place", None)
    links = db.rows(
        conn,
        "SELECT bal.*, oa.service_name, oa.website, oa.activity_status, oa.closure_url "
        "FROM breach_account_links bal JOIN online_accounts oa ON oa.id=bal.account_id "
        "WHERE bal.breach_id=? ORDER BY CASE bal.link_status WHEN 'confirmed' THEN 0 WHEN 'suggested' THEN 1 ELSE 2 END, bal.id ASC",
        (breach_id,),
    )
    overlaps = []
    if hydrated.get("overlap_group_key"):
        overlaps = db.rows(
            conn,
            "SELECT id, source, breach_name, breach_domain, breach_date, status, discovered_at "
            "FROM breach_incidents WHERE profile_id=? AND overlap_group_key=? AND id!=? ORDER BY id ASC",
            (hydrated["profile_id"], hydrated["overlap_group_key"], breach_id),
        )
    breach_events_list = db.rows(
        conn,
        "SELECT * FROM breach_events WHERE breach_id=? ORDER BY id DESC LIMIT 100",
        (breach_id,),
    )
    return {
        **hydrated,
        "remediation_steps": steps,
        "account_links": links,
        "suggested_new_account": breach_intelligence.suggest_account_from_breach(
            hydrated
        ),
        "overlapping_incidents": overlaps,
        "events": breach_events_list,
    }


@app.get("/api/v1/breach-intelligence/contract")
def breach_intelligence_contract(session=Depends(current)):
    return breach_intelligence.contract_capabilities()


@app.get("/api/v1/breaches")
def list_breaches(
    profile_id: int | None = None,
    status: str = "",
    source: str = "",
    credential_exposure: str = "",
    q: str = "",
    session=Depends(current),
):
    clauses = []
    args: list = []
    if profile_id is not None:
        clauses.append("bi.profile_id=?")
        args.append(profile_id)
    if status:
        clauses.append("bi.status=?")
        args.append(status)
    if source:
        clauses.append("bi.source=?")
        args.append(source)
    if credential_exposure:
        clauses.append("bi.credential_exposure=?")
        args.append(credential_exposure)
    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append(
            "(bi.breach_name LIKE ? OR bi.affected_service LIKE ? OR bi.breach_domain LIKE ?)"
        )
        args.extend([like, like, like])
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with db.transaction() as conn:
        rows = db.rows(
            conn,
            f"SELECT bi.*, p.name profile_name FROM breach_incidents bi "
            f"JOIN profiles p ON p.id=bi.profile_id {where} ORDER BY bi.updated_at DESC LIMIT 500",
            tuple(args),
        )
        return [_hydrate_breach_row(conn, row) for row in rows]


@app.get("/api/v1/breaches/{breach_id}")
def get_breach_detail(breach_id: int, session=Depends(current)):
    with db.transaction() as conn:
        return _build_breach_detail(conn, breach_id)


class BreachInput(BaseModel):
    profile_id: int
    breach_name: str = Field(min_length=2, max_length=200)
    affected_service: str = Field(default="", max_length=200)
    breach_domain: str = Field(default="", max_length=200)
    breach_date: str = Field(default="", max_length=40)
    discovery_date: str = Field(default="", max_length=40)
    data_classes: list[str] = Field(default_factory=list, max_length=16)
    raw_data_classes: list[str] = Field(default_factory=list, max_length=24)
    credential_exposure: Literal[
        "plaintext_or_weak",
        "hashed_or_encrypted",
        "passwords_reported",
        "no_passwords_reported",
        "unknown",
    ] = "unknown"
    verification_status: Literal[
        "source_reported",
        "source_unverified",
        "user_confirmed_affected",
        "user_disputed_or_not_affected",
    ] = "user_confirmed_affected"
    description: str = Field(default="", max_length=2000)
    remediation_notes: str = Field(default="", max_length=2000)
    status: Literal["open", "in_progress", "resolved", "dismissed"] = "open"
    recheck_days: int | None = Field(default=30, ge=1, le=365)


@app.post("/api/v1/breaches")
def create_manual_breach(data: BreachInput, session=Depends(current)):
    raw_list = [s.strip() for s in data.raw_data_classes if s.strip()] or [
        s.strip() for s in data.data_classes if s.strip()
    ]
    cats = breaches.normalize_categories(raw_list) or ["email"]
    stamp = now()
    recheck_due = (
        (datetime.now(timezone.utc) + timedelta(days=data.recheck_days)).isoformat()
        if data.recheck_days
        else ""
    )
    notes = data.remediation_notes.strip() or breaches.remediation_guidance_for(cats)
    resolved_at = stamp if data.status == "resolved" else ""
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone():
            fail(404, "Profile not found")
        incident_in = {
            "breach_name": data.breach_name.strip(),
            "affected_service": (data.affected_service or data.breach_name).strip(),
            "breach_domain": data.breach_domain.strip(),
            "breach_date": data.breach_date.strip(),
            "discovery_date": data.discovery_date.strip(),
            "data_classes": cats,
            "raw_data_classes": raw_list or cats,
            "credential_exposure": data.credential_exposure,
            "verification_status": data.verification_status,
            "description": data.description.strip(),
            "remediation_notes": notes,
            "is_verified": 1,
            "enrichment_status": "manual",
            "enrichment_sources": ["manual_notice"],
            "source_attribution": "User-recorded breach notice",
        }
        up = scheduler.upsert_breach_incidents(
            conn,
            data.profile_id,
            "manual",
            [incident_in],
            allow_enrichment_enqueue=False,
            recheck_due_at=recheck_due,
        )
        bid = up["stored_ids"][0]
        if data.status != "open" or resolved_at:
            conn.execute(
                "UPDATE breach_incidents SET status=?, resolved_at=?, updated_at=? WHERE id=?",
                (data.status, resolved_at, stamp, bid),
            )
        audit(conn, "breach_recorded", detail=f"breach:{bid},source:manual")
        row = conn.execute(
            "SELECT bi.*, p.name profile_name FROM breach_incidents bi "
            "JOIN profiles p ON p.id=bi.profile_id WHERE bi.id=?",
            (bid,),
        ).fetchone()
        return _hydrate_breach_row(conn, dict(row))


class BreachUpdate(BaseModel):
    status: Literal["open", "in_progress", "resolved", "dismissed"]
    remediation_notes: str | None = Field(default=None, max_length=2000)
    data_classes: list[str] | None = Field(default=None, max_length=16)
    recheck_days: int | None = Field(default=None, ge=1, le=365)
    verification_status: (
        Literal[
            "source_reported",
            "source_unverified",
            "user_confirmed_affected",
            "user_disputed_or_not_affected",
        ]
        | None
    ) = None


@app.put("/api/v1/breaches/{breach_id}")
def update_breach(breach_id: int, data: BreachUpdate, session=Depends(current)):
    stamp = now()
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM breach_incidents WHERE id=?", (breach_id,)
        ).fetchone()
        if not row:
            fail(404, "Breach incident not found")
        cats = (
            breaches.normalize_categories(data.data_classes)
            if data.data_classes is not None
            else _decode_json_list(row["data_classes_json"])
        )
        notes = (
            data.remediation_notes.strip()
            if data.remediation_notes is not None
            else row["remediation_notes"]
        )
        resolved_at = stamp if data.status == "resolved" else row["resolved_at"]
        recheck_due = (
            (datetime.now(timezone.utc) + timedelta(days=data.recheck_days)).isoformat()
            if data.recheck_days
            else row["recheck_due_at"]
        )
        ver_status = data.verification_status or str(
            row["verification_status"] or "source_reported"
        )
        conn.execute(
            "UPDATE breach_incidents SET status=?,remediation_notes=?,data_classes_json=?,resolved_at=?,recheck_due_at=?,verification_status=?,updated_at=? WHERE id=?",
            (
                data.status,
                crypto.encrypt(str(notes)),
                json.dumps(cats),
                resolved_at,
                recheck_due,
                ver_status,
                stamp,
                breach_id,
            ),
        )
        if data.status != row["status"]:
            scheduler.record_breach_event(
                conn,
                breach_id,
                "status_changed",
                f"Incident status updated from {row['status']} to {data.status}.",
            )
        if (
            data.verification_status
            and data.verification_status != row["verification_status"]
        ):
            scheduler.record_breach_event(
                conn,
                breach_id,
                "verification_updated",
                f"Verification status set to {data.verification_status}.",
            )
        audit(conn, "breach_updated", detail=f"breach:{breach_id},status:{data.status}")
        updated = conn.execute(
            "SELECT bi.*, p.name profile_name FROM breach_incidents bi "
            "JOIN profiles p ON p.id=bi.profile_id WHERE bi.id=?",
            (breach_id,),
        ).fetchone()
        return _hydrate_breach_row(conn, dict(updated))


@app.delete("/api/v1/breaches/{breach_id}")
def delete_breach(breach_id: int, session=Depends(current)):
    with db.transaction() as conn:
        deleted = conn.execute(
            "DELETE FROM breach_incidents WHERE id=?", (breach_id,)
        ).rowcount
        if not deleted:
            fail(404, "Breach incident not found")
        audit(conn, "breach_deleted", detail=f"breach:{breach_id}")
    return {"ok": True}


@app.post("/api/v1/breaches/{breach_id}/enrich")
def enrich_breach(breach_id: int, session=Depends(current)):
    with db.transaction() as conn:
        try:
            res = scheduler.enrich_single_breach_incident(
                conn, breach_id, allow_network=True, pace_fn=scheduler._pace_provider
            )
        except KeyError:
            fail(404, "Breach incident not found")
        if res.get("rate_limited"):
            fail(
                429,
                f"Public breach catalog rate limit reached; retry in {res.get('retry_after_seconds', 60)}s.",
            )
        audit(
            conn,
            "breach_enriched",
            detail=f"breach:{breach_id},ok:{res.get('enriched')}",
        )
        return _build_breach_detail(conn, breach_id)


class EnrichAllRequest(BaseModel):
    profile_id: int | None = None


@app.post("/api/v1/breaches/enrich-all")
def enrich_all_breaches(data: EnrichAllRequest | None = None, session=Depends(current)):
    pid = data.profile_id if data else None
    with db.transaction() as conn:
        if scheduler.is_automation_paused(conn):
            fail(409, "Automation is currently paused")
        job = scheduler.enqueue_job(
            conn,
            job_type="breach_enrichment",
            profile_id=pid,
            payload={"profile_id": pid},
            total_items=1,
            priority=5,
        )
        audit(conn, "breach_enrichment_queued", detail=f"job:{job['id']}")
        return job


class RemediationStepUpdate(BaseModel):
    status: Literal["pending", "completed", "skipped", "deferred"]
    defer_days: int | None = Field(default=None, ge=1, le=365)
    deferred_until: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=2000)


@app.put("/api/v1/breaches/{breach_id}/steps/{step_id}")
def update_remediation_step(
    breach_id: int, step_id: int, data: RemediationStepUpdate, session=Depends(current)
):
    stamp = now()
    with db.transaction() as conn:
        step = conn.execute(
            "SELECT * FROM breach_remediation_steps WHERE id=? AND breach_id=?",
            (step_id, breach_id),
        ).fetchone()
        if not step:
            fail(404, "Remediation step not found")
        deferred_until = ""
        if data.status == "deferred":
            if data.deferred_until:
                deferred_until = data.deferred_until.strip()
            else:
                days = data.defer_days or 14
                deferred_until = (
                    datetime.now(timezone.utc) + timedelta(days=days)
                ).isoformat()
        completed_at = stamp if data.status == "completed" else ""
        completion_basis = "user_reported" if data.status == "completed" else "none"
        notes_val = (
            data.notes.strip() if data.notes is not None else str(step["notes"] or "")
        )
        conn.execute(
            "UPDATE breach_remediation_steps SET status=?, completion_basis=?, deferred_until=?, notes=?, completed_at=?, updated_at=? WHERE id=?",
            (
                data.status,
                completion_basis,
                deferred_until,
                crypto.encrypt(notes_val),
                completed_at,
                stamp,
                step_id,
            ),
        )
        if data.status in ("completed", "skipped", "deferred"):
            conn.execute(
                "UPDATE breach_incidents SET status='in_progress', updated_at=? WHERE id=? AND status='open'",
                (stamp, breach_id),
            )
        scheduler.record_breach_event(
            conn,
            breach_id,
            "step_updated",
            f"Step '{step['title']}' marked {data.status}.",
        )
        audit(
            conn,
            "breach_step_updated",
            detail=f"breach:{breach_id},step:{step_id},status:{data.status}",
        )
        return _build_breach_detail(conn, breach_id)


class BreachAccountLinkInput(BaseModel):
    account_id: int
    link_status: Literal["confirmed", "dismissed"]


@app.post("/api/v1/breaches/{breach_id}/account-links")
def update_breach_account_link(
    breach_id: int, data: BreachAccountLinkInput, session=Depends(current)
):
    stamp = now()
    with db.transaction() as conn:
        br = conn.execute(
            "SELECT id, profile_id FROM breach_incidents WHERE id=?", (breach_id,)
        ).fetchone()
        if not br:
            fail(404, "Breach incident not found")
        acc = conn.execute(
            "SELECT id, profile_id, service_name FROM online_accounts WHERE id=?",
            (data.account_id,),
        ).fetchone()
        if not acc:
            fail(404, "Online account not found")
        if int(acc["profile_id"]) != int(br["profile_id"]):
            fail(422, "Account and breach incident must belong to the same profile")
        conn.execute(
            "INSERT INTO breach_account_links(breach_id,account_id,link_status,match_reason,confidence,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(breach_id,account_id) DO UPDATE SET link_status=excluded.link_status, updated_at=excluded.updated_at",
            (
                breach_id,
                data.account_id,
                data.link_status,
                "Confirmed by user"
                if data.link_status == "confirmed"
                else "Dismissed by user",
                "user_confirmed" if data.link_status == "confirmed" else "dismissed",
                stamp,
                stamp,
            ),
        )
        scheduler.record_breach_event(
            conn,
            breach_id,
            "account_linked",
            f"Account '{acc['service_name']}' link marked {data.link_status}.",
        )
        audit(
            conn,
            "breach_account_link_updated",
            detail=f"breach:{breach_id},account:{data.account_id},status:{data.link_status}",
        )
        return _build_breach_detail(conn, breach_id)


class BreachCreateAccountInput(BaseModel):
    service_name: str = Field(min_length=1, max_length=160)
    website: str = Field(default="", max_length=500)
    identifier: str = Field(default="", max_length=254)
    activity_status: Literal[
        "active", "dormant", "closure_requested", "closed", "data_deleted"
    ] = "active"
    closure_url: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=2000)
    recheck_days: int | None = Field(default=30, ge=1, le=365)


@app.post("/api/v1/breaches/{breach_id}/create-account")
def create_account_from_breach(
    breach_id: int, data: BreachCreateAccountInput, session=Depends(current)
):
    try:
        cleaned_web = discovery.validate_external_url(data.website)
        cleaned_closure = discovery.validate_external_url(data.closure_url)
    except ValueError as exc:
        fail(422, str(exc))
    stamp = now()
    recheck_due = (
        (datetime.now(timezone.utc) + timedelta(days=data.recheck_days)).isoformat()
        if data.recheck_days
        else ""
    )
    with db.transaction() as conn:
        br = conn.execute(
            "SELECT id, profile_id, breach_name FROM breach_incidents WHERE id=?",
            (breach_id,),
        ).fetchone()
        if not br:
            fail(404, "Breach incident not found")
        cur = conn.execute(
            "INSERT INTO online_accounts(profile_id,service_name,website,identifier,created_date,activity_status,privacy_reviewed,export_available,closure_url,deletion_status,notes,recheck_due_at,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                br["profile_id"],
                data.service_name.strip(),
                cleaned_web,
                crypto.encrypt(data.identifier.strip()),
                "",
                data.activity_status,
                0,
                0,
                cleaned_closure,
                "none",
                crypto.encrypt(data.notes.strip()),
                recheck_due,
                stamp,
                stamp,
            ),
        )
        acc_id = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO breach_account_links(breach_id,account_id,link_status,match_reason,confidence,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                breach_id,
                acc_id,
                "confirmed",
                "Created from breach incident",
                "user_confirmed",
                stamp,
                stamp,
            ),
        )
        scheduler.record_breach_event(
            conn,
            breach_id,
            "account_created",
            f"Created and linked online account '{data.service_name.strip()}'.",
        )
        audit(
            conn,
            "breach_account_created",
            detail=f"breach:{breach_id},account:{acc_id}",
        )
        return _build_breach_detail(conn, breach_id)


class BreachCheckRequest(BaseModel):
    profile_id: int
    source: Literal["xposedornot", "hibp"]
    approved_disclosure: bool = False


@app.post("/api/v1/breaches/check-preview")
def breach_check_preview(data: BreachCheckRequest, session=Depends(current)):
    with db.transaction() as conn:
        profile = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        if not profile:
            fail(404, "Profile not found")
        hibp_key, _ = _hibp_key_info(conn)
        try:
            return breaches.preview_breach_check(
                dict(profile), data.source, hibp_configured=bool(hibp_key)
            )
        except ValueError as exc:
            fail(422, str(exc))


@app.post("/api/v1/breaches/check-execute")
def breach_check_execute(data: BreachCheckRequest, session=Depends(current)):
    if not data.approved_disclosure:
        fail(
            422,
            "Explicit disclosure approval is required before transmitting an email address to a breach service",
        )
    with db.transaction() as conn:
        profile = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        if not profile:
            fail(404, "Profile not found")
        hibp_key, _ = _hibp_key_info(conn)
        try:
            result = breaches.execute_breach_check(
                dict(profile), data.source, hibp_key=hibp_key
            )
        except ValueError as exc:
            fail(422, str(exc))
        recheck_due = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
        up = scheduler.upsert_breach_incidents(
            conn,
            data.profile_id,
            data.source,
            result["incidents"],
            allow_enrichment_enqueue=True,
            recheck_due_at=recheck_due,
        )
        stored = len(up["stored_ids"])
        audit(
            conn,
            "breach_check_executed",
            detail=f"profile:{data.profile_id},source:{data.source},incidents:{stored},added:{up['added']}",
        )
        return {
            "ok": True,
            "source": data.source,
            "provider_label": result["provider_label"],
            "incidents_found": stored,
            "new_incidents": up["added"],
            "note": result["note"],
        }


CLOSURE_GUIDES = [
    {
        "service": "Google Account",
        "website": "https://myaccount.google.com",
        "closure_url": "https://myaccount.google.com/delete-services-or-account",
        "export_url": "https://takeout.google.com",
        "note": "Export data via Google Takeout before deleting services or your account.",
    },
    {
        "service": "Apple Account",
        "website": "https://account.apple.com",
        "closure_url": "https://privacy.apple.com",
        "export_url": "https://privacy.apple.com",
        "note": "Apple separates temporary deactivation from permanent data & account deletion.",
    },
    {
        "service": "Microsoft Account",
        "website": "https://account.microsoft.com",
        "closure_url": "https://account.live.com/closeaccount.aspx",
        "export_url": "https://account.microsoft.com/privacy",
        "note": "Includes a 30–60 day reopening grace period before permanent deletion.",
    },
    {
        "service": "Meta (Facebook / Instagram)",
        "website": "https://accountscenter.meta.com",
        "closure_url": "https://accountscenter.meta.com/personal_info/account_ownership_and_control",
        "export_url": "https://accountscenter.meta.com/info_and_permissions/dyi",
        "note": "Choose permanent deletion rather than deactivation if you want records removed.",
    },
    {
        "service": "GitHub",
        "website": "https://github.com",
        "closure_url": "https://github.com/settings/admin",
        "export_url": "https://github.com/settings/admin",
        "note": "Public commits and forks may persist in third-party clones even after account deletion.",
    },
    {
        "service": "LinkedIn",
        "website": "https://www.linkedin.com",
        "closure_url": "https://www.linkedin.com/mypreferences/d/close-account",
        "export_url": "https://www.linkedin.com/mypreferences/d/download-my-data",
        "note": "Download your archive first; search engines may cache public profile URLs temporarily.",
    },
]


@app.get("/api/v1/accounts/closure-guides")
def account_closure_guides(session=Depends(current)):
    return {
        "guides": CLOSURE_GUIDES,
        "distinction_notice": (
            "Closing or deactivating an account does not automatically delete all personal data "
            "retained for legal, billing, or backup reasons. Submit a separate data deletion request where available."
        ),
    }


@app.get("/api/v1/accounts")
def list_accounts(
    profile_id: int | None = None,
    activity_status: str = "",
    session=Depends(current),
):
    clauses = []
    args: list = []
    if profile_id is not None:
        clauses.append("oa.profile_id=?")
        args.append(profile_id)
    if activity_status:
        clauses.append("oa.activity_status=?")
        args.append(activity_status)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with db.transaction() as conn:
        return db.rows(
            conn,
            f"SELECT oa.*, p.name profile_name, "
            f"(SELECT COUNT(*) FROM breach_account_links bal WHERE bal.account_id=oa.id AND bal.link_status='confirmed') linked_breach_count, "
            f"(SELECT COUNT(*) FROM breach_account_links bal JOIN breach_incidents bi ON bi.id=bal.breach_id WHERE bal.account_id=oa.id AND bal.link_status='confirmed' AND bi.status IN ('open','in_progress')) open_linked_breach_count "
            f"FROM online_accounts oa "
            f"JOIN profiles p ON p.id=oa.profile_id {where} ORDER BY oa.updated_at DESC LIMIT 500",
            tuple(args),
        )


class OnlineAccountInput(BaseModel):
    profile_id: int
    service_name: str = Field(min_length=1, max_length=160)
    website: str = Field(default="", max_length=500)
    identifier: str = Field(default="", max_length=254)
    created_date: str = Field(default="", max_length=40)
    activity_status: Literal[
        "active", "dormant", "closure_requested", "closed", "data_deleted"
    ] = "active"
    privacy_reviewed: bool = False
    export_available: bool = False
    closure_url: str = Field(default="", max_length=1000)
    deletion_status: Literal["none", "requested", "broker_reported", "verified"] = (
        "none"
    )
    notes: str = Field(default="", max_length=2000)
    recheck_days: int | None = Field(default=None, ge=1, le=365)


@app.post("/api/v1/accounts")
def create_account(data: OnlineAccountInput, session=Depends(current)):
    try:
        cleaned_web = discovery.validate_external_url(data.website)
        cleaned_closure = discovery.validate_external_url(data.closure_url)
    except ValueError as exc:
        fail(422, str(exc))
    stamp = now()
    recheck_due = (
        (datetime.now(timezone.utc) + timedelta(days=data.recheck_days)).isoformat()
        if data.recheck_days
        else ""
    )
    with db.transaction() as conn:
        if not conn.execute(
            "SELECT 1 FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone():
            fail(404, "Profile not found")
        cur = conn.execute(
            "INSERT INTO online_accounts(profile_id,service_name,website,identifier,created_date,activity_status,privacy_reviewed,export_available,closure_url,deletion_status,notes,recheck_due_at,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                data.profile_id,
                data.service_name.strip(),
                cleaned_web,
                crypto.encrypt(data.identifier.strip()),
                data.created_date.strip(),
                data.activity_status,
                1 if data.privacy_reviewed else 0,
                1 if data.export_available else 0,
                cleaned_closure,
                data.deletion_status,
                crypto.encrypt(data.notes.strip()),
                recheck_due,
                stamp,
                stamp,
            ),
        )
        account_id = cur.lastrowid
        audit(conn, "account_recorded", detail=f"account:{account_id}")
        row = conn.execute(
            "SELECT * FROM online_accounts WHERE id=?", (account_id,)
        ).fetchone()
        return dict(row)


@app.put("/api/v1/accounts/{account_id}")
def update_account(account_id: int, data: OnlineAccountInput, session=Depends(current)):
    try:
        cleaned_web = discovery.validate_external_url(data.website)
        cleaned_closure = discovery.validate_external_url(data.closure_url)
    except ValueError as exc:
        fail(422, str(exc))
    stamp = now()
    with db.transaction() as conn:
        existing = conn.execute(
            "SELECT * FROM online_accounts WHERE id=?", (account_id,)
        ).fetchone()
        if not existing:
            fail(404, "Online account not found")
        recheck_due = (
            (datetime.now(timezone.utc) + timedelta(days=data.recheck_days)).isoformat()
            if data.recheck_days
            else existing["recheck_due_at"]
        )
        conn.execute(
            "UPDATE online_accounts SET profile_id=?,service_name=?,website=?,identifier=?,created_date=?,activity_status=?,privacy_reviewed=?,export_available=?,closure_url=?,deletion_status=?,notes=?,recheck_due_at=?,updated_at=? WHERE id=?",
            (
                data.profile_id,
                data.service_name.strip(),
                cleaned_web,
                crypto.encrypt(data.identifier.strip()),
                data.created_date.strip(),
                data.activity_status,
                1 if data.privacy_reviewed else 0,
                1 if data.export_available else 0,
                cleaned_closure,
                data.deletion_status,
                crypto.encrypt(data.notes.strip()),
                recheck_due,
                stamp,
                account_id,
            ),
        )
        audit(conn, "account_updated", detail=f"account:{account_id}")
        row = conn.execute(
            "SELECT * FROM online_accounts WHERE id=?", (account_id,)
        ).fetchone()
        return dict(row)


@app.delete("/api/v1/accounts/{account_id}")
def delete_account(account_id: int, session=Depends(current)):
    with db.transaction() as conn:
        deleted = conn.execute(
            "DELETE FROM online_accounts WHERE id=?", (account_id,)
        ).rowcount
        if not deleted:
            fail(404, "Online account not found")
        audit(conn, "account_deleted", detail=f"account:{account_id}")
    return {"ok": True}


@app.get("/api/v1/discovery/adapters")
def list_discovery_adapters(session=Depends(current)):
    return {
        "adapters": adapters.list_adapters(),
        "policy": (
            "All discovery adapters are statically reviewed, domain-allowlisted, and declare "
            "minimal required fields. Untrusted runtime code loading is disabled."
        ),
    }


class UsernamePreviewRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)


@app.post("/api/v1/discovery/username-preview")
def username_discovery_preview(data: UsernamePreviewRequest, session=Depends(current)):
    try:
        return adapters.build_username_discovery_preview(data.username)
    except ValueError as exc:
        fail(422, str(exc))


@app.get("/api/v1/privacy-intelligence/contract")
def privacy_intelligence_contract(session=Depends(current)):
    return privacy_intelligence.contract_descriptor()


@app.get("/api/v1/discovery/capability-matrix")
def discovery_capability_matrix(session=Depends(current)):
    with db.transaction() as conn:
        return adapters.build_discovery_capability_matrix(conn)


@app.get("/api/v1/events")
def get_domain_events(
    profile_id: int | None = None, limit: int = 30, session=Depends(current)
):
    with db.transaction() as conn:
        return events.list_events(conn, profile_id=profile_id, limit=limit)


@app.get("/api/v1/relationships")
def list_privacy_relationships(profile_id: int | None = None, session=Depends(current)):
    with db.transaction() as conn:
        where = "WHERE pr.profile_id=?" if profile_id is not None else ""
        args = (profile_id,) if profile_id is not None else ()
        rels = db.rows(
            conn,
            f"SELECT pr.*, p.name profile_name FROM privacy_relationships pr "
            f"JOIN profiles p ON p.id=pr.profile_id {where} ORDER BY pr.id DESC LIMIT 200",
            args,
        )
        orgs = db.rows(
            conn,
            "SELECT * FROM organizations ORDER BY updated_at DESC LIMIT 200",
        )
        return {"relationships": rels, "organizations": orgs}


class RelationshipStatusInput(BaseModel):
    status: Literal["suggested", "confirmed", "rejected"]


@app.post("/api/v1/relationships/{rel_id}/status")
def update_relationship_status(
    rel_id: int, data: RelationshipStatusInput, session=Depends(current)
):
    stamp = now()
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM privacy_relationships WHERE id=?", (rel_id,)
        ).fetchone()
        if not row:
            fail(404, "Relationship not found")
        conn.execute(
            "UPDATE privacy_relationships SET status=?, updated_at=? WHERE id=?",
            (data.status, stamp, rel_id),
        )
        audit(
            conn,
            "relationship_status_updated",
            detail=f"rel:{rel_id},status:{data.status}",
        )
        return dict(
            conn.execute(
                "SELECT * FROM privacy_relationships WHERE id=?", (rel_id,)
            ).fetchone()
        )


@app.post("/api/v1/breaches/{breach_id}/start-broker-discovery")
def start_broker_discovery_from_breach(breach_id: int, session=Depends(current)):
    """Create a prioritized Discovery Session for broker(s) matched to a breach incident."""
    with db.transaction() as conn:
        br = conn.execute(
            "SELECT * FROM breach_incidents WHERE id=?", (breach_id,)
        ).fetchone()
        if not br:
            fail(404, "Breach incident not found")
        pid = int(br["profile_id"])
        rels = db.rows(
            conn,
            "SELECT target_id FROM privacy_relationships "
            "WHERE profile_id=? AND source_type='breach_incident' AND source_id=? "
            "AND target_type='broker' AND relationship_type='matches_broker' AND status!='rejected'",
            (pid, str(breach_id)),
        )
        broker_ids = [str(r["target_id"]) for r in rels]
        if not broker_ids:
            # Fall back to live exact matching against active brokers
            active_brokers = db.rows(
                conn, "SELECT id, name, website, rights_url FROM brokers WHERE active=1"
            )
            matches = privacy_intelligence.match_organization_to_brokers(
                str(br["affected_service"] or br["breach_name"]),
                str(br["breach_domain"] or ""),
                active_brokers,
            )
            broker_ids = [m["broker_id"] for m in matches]
        if not broker_ids:
            fail(422, "No matching broker registry entries were found for this breach")

        stamp = now()
        sess_cur = conn.execute(
            "INSERT INTO discovery_sessions(profile_id,name,status,capability_filter,include_revisit,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                pid,
                f"Breach Broker Check: {br['affected_service'] or br['breach_name']}"[
                    :120
                ],
                "active",
                json.dumps(
                    ["public_lookup", "official_lookup", "manual_investigation"]
                ),
                1,
                stamp,
                stamp,
            ),
        )
        session_id = int(sess_cur.lastrowid)
        for idx, bid in enumerate(broker_ids, 1):
            b_row = conn.execute("SELECT * FROM brokers WHERE id=?", (bid,)).fetchone()
            if not b_row:
                continue
            cap = discovery.classify_broker_discovery(dict(b_row))[
                "discovery_capability"
            ]
            conn.execute(
                "INSERT OR IGNORE INTO discovery_session_items(session_id,broker_id,position,capability,status,result_note,updated_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (session_id, bid, idx, cap, "pending", crypto.encrypt(""), stamp),
            )
        events.emit_event(
            conn,
            "broker_discovery_started_from_breach",
            profile_id=pid,
            entity_type="discovery_session",
            entity_id=session_id,
            summary="Started targeted Privacy Discovery session from matched breach organization.",
            dedup_suffix=f"breach:{breach_id}:{session_id}",
        )
        audit(
            conn,
            "breach_broker_discovery_started",
            detail=f"breach:{breach_id},session:{session_id},brokers:{len(broker_ids)}",
        )
        return {
            "session_id": session_id,
            "profile_id": pid,
            "broker_ids": broker_ids,
            "note": "Created targeted Privacy Discovery session. Existing inclusion in a breach does not confirm current broker exposure.",
        }


@app.get("/api/v1/action-center")
def action_center(
    profile_id: int | None = None,
    include_resolved: bool = False,
    session=Depends(current),
):
    with db.transaction() as conn:
        return intelligence.build_unified_recommendations(
            conn,
            profile_id,
            mail_safety=mail_safety_state(conn),
            include_resolved=include_resolved,
        )


class RecommendationStateInput(BaseModel):
    status: Literal["active", "completed", "deferred", "dismissed"]
    defer_days: int | None = Field(default=14, ge=1, le=365)
    dismiss_reason: str = Field(default="", max_length=500)
    profile_id: int | None = None


@app.post("/api/v1/action-center/{rec_key}/state")
def update_recommendation_state(
    rec_key: str, data: RecommendationStateInput, session=Depends(current)
):
    stamp = now()
    deferred_until = ""
    if data.status == "deferred":
        deferred_until = (
            datetime.now(timezone.utc) + timedelta(days=data.defer_days or 14)
        ).isoformat()
    completed_at = stamp if data.status == "completed" else ""
    with db.transaction() as conn:
        if data.profile_id is not None:
            prof = conn.execute(
                "SELECT id FROM profiles WHERE id=?", (data.profile_id,)
            ).fetchone()
            if not prof:
                raise HTTPException(404, "Profile not found")
        conn.execute(
            "INSERT INTO recommendation_states(rec_key,profile_id,status,deferred_until,dismiss_reason,completed_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(rec_key) DO UPDATE SET profile_id=excluded.profile_id, status=excluded.status, deferred_until=excluded.deferred_until, "
            "dismiss_reason=excluded.dismiss_reason, completed_at=excluded.completed_at, updated_at=excluded.updated_at",
            (
                rec_key[:120],
                data.profile_id,
                data.status,
                deferred_until,
                crypto.encrypt(data.dismiss_reason.strip()),
                completed_at,
                stamp,
            ),
        )
        audit(
            conn,
            "recommendation_state_updated",
            detail=f"rec:{rec_key[:60]},status:{data.status}",
        )
        return {"ok": True, "rec_key": rec_key, "status": data.status}


def _build_exposure_report(conn, profile_id: int | None = None) -> dict:
    p_filter = "WHERE p.id=?" if profile_id is not None else ""
    args = (profile_id,) if profile_id is not None else ()
    profiles = db.rows(
        conn,
        f"SELECT p.id, p.name, p.place, COUNT(r.id) requests, "
        f"SUM(CASE WHEN r.status='confirmed' THEN 1 ELSE 0 END) confirmed "
        f"FROM profiles p LEFT JOIN requests r ON r.profile_id=p.id {p_filter} GROUP BY p.id",
        args,
    )
    exp_where = "WHERE e.profile_id=?" if profile_id is not None else ""
    exposures = db.rows(
        conn,
        f"SELECT e.id, e.profile_id, p.name profile_name, e.broker_id, b.name broker_name, "
        f"e.status, e.provenance, e.exposed_categories, e.removal_attempts, e.discovered_at, e.last_checked_at, e.updated_at "
        f"FROM exposures e JOIN profiles p ON p.id=e.profile_id JOIN brokers b ON b.id=e.broker_id "
        f"{exp_where} ORDER BY e.updated_at DESC LIMIT 500",
        args,
    )
    for row in exposures:
        row["exposed_categories_list"] = _decode_json_list(
            row.get("exposed_categories")
        )
    br_where = "WHERE bi.profile_id=?" if profile_id is not None else ""
    breach_rows = db.rows(
        conn,
        f"SELECT bi.id, bi.profile_id, p.name profile_name, bi.source, bi.breach_name, bi.affected_service, bi.breach_domain, "
        f"bi.breach_date, bi.data_classes_json, bi.credential_exposure, bi.verification_status, bi.enrichment_status, "
        f"bi.status, bi.is_verified, bi.discovered_at, bi.resolved_at, "
        f"(SELECT COUNT(*) FROM breach_remediation_steps bs WHERE bs.breach_id=bi.id) remediation_total, "
        f"(SELECT COUNT(*) FROM breach_remediation_steps bs WHERE bs.breach_id=bi.id AND bs.status='completed') remediation_completed, "
        f"(SELECT COUNT(*) FROM breach_account_links bal WHERE bal.breach_id=bi.id AND bal.link_status='confirmed') linked_accounts_count "
        f"FROM breach_incidents bi JOIN profiles p ON p.id=bi.profile_id {br_where} ORDER BY bi.updated_at DESC LIMIT 500",
        args,
    )
    for row in breach_rows:
        row["data_classes"] = _decode_json_list(row.get("data_classes_json"))
    acc_where = "WHERE oa.profile_id=?" if profile_id is not None else ""
    accounts = db.rows(
        conn,
        f"SELECT oa.id, oa.profile_id, p.name profile_name, oa.service_name, oa.website, "
        f"oa.activity_status, oa.privacy_reviewed, oa.export_available, oa.deletion_status, oa.updated_at "
        f"FROM online_accounts oa JOIN profiles p ON p.id=oa.profile_id {acc_where} ORDER BY oa.updated_at DESC LIMIT 500",
        args,
    )
    reappearances = [
        row
        for row in exposures
        if row["status"] == "reappeared" or int(row.get("removal_attempts") or 0) > 0
    ]
    timeline = db.rows(
        conn,
        "SELECT ee.id, ee.exposure_id, b.name broker_name, ee.event_type, ee.previous_status, ee.new_status, ee.created_at "
        "FROM exposure_events ee JOIN exposures e ON e.id=ee.exposure_id JOIN brokers b ON b.id=e.broker_id "
        + ("WHERE e.profile_id=? " if profile_id is not None else "")
        + "ORDER BY ee.id DESC LIMIT 40",
        args,
    )
    disc_cov = discovery_summary_data(conn, profile_id)
    active_brokers_count = conn.execute(
        "SELECT COUNT(*) FROM brokers WHERE active=1"
    ).fetchone()[0]
    unknown_cred_count = sum(
        1
        for b in breach_rows
        if (b.get("credential_exposure") or "unknown") == "unknown"
    )
    return {
        "generated_at": now(),
        "profiles": profiles,
        "observed_categories": _observed_categories_summary(conn, profile_id),
        "exposures": exposures,
        "breaches": breach_rows,
        "accounts": accounts,
        "reappearances": reappearances,
        "timeline": timeline,
        "action_center": _build_action_center(conn, profile_id),
        "discovery_coverage": {
            "active_brokers": active_brokers_count,
            "investigated_brokers": disc_cov.get("investigated", 0),
            "uninvestigated_brokers": max(
                0, active_brokers_count - disc_cov.get("investigated", 0)
            ),
        },
        "unknown_credential_breaches": unknown_cred_count,
        "provenance_notice": (
            "All figures reflect persistent observations recorded in this KITPro Privacy instance. "
            "Zero observed exposures or breaches does not prove absence of third-party records."
        ),
    }


@app.get("/api/v1/reports/exposure")
def exposure_report(profile_id: int | None = None, session=Depends(current)):
    with db.transaction() as conn:
        return _build_exposure_report(conn, profile_id)


@app.get("/api/v1/reports/exposure/export")
def exposure_report_export(
    format: Literal["json", "csv"] = "json",
    include_sensitive: bool = False,
    confirm_sensitive: bool = False,
    profile_id: int | None = None,
    session=Depends(current),
):
    if include_sensitive and not confirm_sensitive:
        fail(
            422,
            "Explicit authorization (confirm_sensitive=true) is required to export unredacted personal details",
        )
    with db.transaction() as conn:
        report = _build_exposure_report(conn, profile_id)
        if include_sensitive:
            acc_where = "WHERE oa.profile_id=?" if profile_id is not None else ""
            args = (profile_id,) if profile_id is not None else ()
            report["accounts_sensitive"] = db.rows(
                conn,
                f"SELECT oa.id, oa.service_name, oa.identifier, oa.notes, oa.activity_status FROM online_accounts oa {acc_where}",
                args,
            )
            audit(conn, "exposure_report_exported_sensitive", detail=f"format:{format}")
        else:
            # Redact profile names and identifiers by default.
            for idx, prof in enumerate(report["profiles"], 1):
                prof["name"] = f"Profile #{idx}"
            for row in report["exposures"]:
                row["profile_name"] = f"Profile #{row['profile_id']}"
            for row in report["breaches"]:
                row["profile_name"] = f"Profile #{row['profile_id']}"
            for row in report["accounts"]:
                row["profile_name"] = f"Profile #{row['profile_id']}"
            audit(conn, "exposure_report_exported_redacted", detail=f"format:{format}")
    if format == "json":
        return JSONResponse({"redacted": not include_sensitive, **report})

    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["record_type", "subject", "status", "categories", "updated_at"],
    )
    writer.writeheader()

    def _safe_csv(val: object) -> str:
        s = str(val or "")
        return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s

    for row in report["exposures"]:
        writer.writerow(
            {
                "record_type": "exposure",
                "subject": _safe_csv(row["broker_name"]),
                "status": _safe_csv(row["status"]),
                "categories": _safe_csv(",".join(row["exposed_categories_list"])),
                "updated_at": _safe_csv(row["updated_at"]),
            }
        )
    for row in report["breaches"]:
        writer.writerow(
            {
                "record_type": "breach",
                "subject": _safe_csv(row["breach_name"]),
                "status": _safe_csv(row["status"]),
                "categories": _safe_csv(",".join(row["data_classes"])),
                "updated_at": _safe_csv(row["discovered_at"]),
            }
        )
    for row in report["accounts"]:
        writer.writerow(
            {
                "record_type": "account",
                "subject": _safe_csv(row["service_name"]),
                "status": _safe_csv(row["activity_status"]),
                "categories": _safe_csv(row["deletion_status"]),
                "updated_at": _safe_csv(row["updated_at"]),
            }
        )
    return PlainTextResponse(output.getvalue(), media_type="text/csv")


# ---------------------------------------------------------------------------
# Phase 16: Automated Discovery Scans, Custom Exposures, Scheduler & Alerts
# ---------------------------------------------------------------------------


class AutoDiscoveryPlanRequest(BaseModel):
    profile_id: int
    adapter_ids: list[str] | None = None
    breach_sources: list[Literal["xposedornot", "hibp"]] | None = None
    broker_ids: list[str] | None = None


class AutoDiscoveryStartRequest(AutoDiscoveryPlanRequest):
    approved_plan_digest: str = Field(min_length=16, max_length=128)


@app.post("/api/v1/discovery/auto-scan/plan")
def plan_auto_discovery(data: AutoDiscoveryPlanRequest, session=Depends(current)):
    with db.transaction() as conn:
        try:
            return scheduler.build_auto_discovery_plan(
                conn,
                data.profile_id,
                data.adapter_ids,
                data.breach_sources,
                data.broker_ids,
            )
        except KeyError:
            fail(404, "Profile not found")


@app.post("/api/v1/discovery/auto-scan/start")
def start_auto_discovery(data: AutoDiscoveryStartRequest, session=Depends(current)):
    with db.transaction() as conn:
        try:
            return scheduler.enqueue_auto_discovery_scan(
                conn,
                data.profile_id,
                data.adapter_ids,
                data.breach_sources,
                data.broker_ids,
                data.approved_plan_digest,
            )
        except KeyError:
            fail(404, "Profile not found")
        except (ValueError, PermissionError, FileExistsError) as exc:
            fail(409, str(exc))


@app.get("/api/v1/discovery/findings")
def list_discovery_findings(
    profile_id: int = 0,
    status: str = "",
    job_id: int = 0,
    session=Depends(current),
):
    clauses: list[str] = []
    args: list = []
    if profile_id > 0:
        clauses.append("f.profile_id=?")
        args.append(profile_id)
    if status:
        clauses.append("f.status=?")
        args.append(status)
    if job_id > 0:
        clauses.append("f.job_id=?")
        args.append(job_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.transaction() as conn:
        rows = db.rows(
            conn,
            f"SELECT f.*, p.name profile_name FROM discovery_scan_findings f "
            f"JOIN profiles p ON p.id=f.profile_id {where} ORDER BY f.id DESC LIMIT 200",
            tuple(args),
        )
        for item in rows:
            try:
                item["extracted_fields"] = json.loads(
                    str(item.get("extracted_fields_json") or "{}")
                )
            except json.JSONDecodeError:
                item["extracted_fields"] = {}
            item["exposed_categories_list"] = [
                c for c in str(item.get("exposed_categories") or "").split(",") if c
            ]
        return rows


class FindingDecisionRequest(BaseModel):
    decision: Literal["confirm_exposure", "track_account", "dismiss", "reopen"]
    notes: str = Field(default="", max_length=1000)


@app.post("/api/v1/discovery/findings/{finding_id}/decision")
def decide_discovery_finding(
    finding_id: int, data: FindingDecisionRequest, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM discovery_scan_findings WHERE id=?", (finding_id,)
        ).fetchone()
        if not row:
            fail(404, "Discovery finding not found")
        finding = dict(row)
        stamp = now()
        if data.decision == "dismiss":
            conn.execute(
                "UPDATE discovery_scan_findings SET status='dismissed', updated_at=? WHERE id=?",
                (stamp, finding_id),
            )
            audit(conn, "finding_dismissed", detail=f"finding:{finding_id}")
            return {"id": finding_id, "status": "dismissed"}
        if data.decision == "reopen":
            conn.execute(
                "UPDATE discovery_scan_findings SET status='candidate', updated_at=? WHERE id=?",
                (stamp, finding_id),
            )
            return {"id": finding_id, "status": "candidate"}
        if data.decision == "track_account":
            conn.execute(
                "INSERT INTO online_accounts(profile_id,service_name,website,identifier,created_date,activity_status,privacy_reviewed,export_available,closure_url,deletion_status,notes,recheck_due_at,created_at,updated_at) "
                "VALUES (?,?,?,?,?,'active',0,0,'','none',?,?,?,?)",
                (
                    finding["profile_id"],
                    finding["source_name"][:120],
                    str(finding.get("source_url") or "")[:300],
                    crypto.encrypt(str(finding.get("matched_identifier") or "")),
                    "",
                    crypto.encrypt(data.notes or str(finding.get("summary") or "")),
                    (datetime.now(timezone.utc) + timedelta(days=90)).isoformat(),
                    stamp,
                    stamp,
                ),
            )
            conn.execute(
                "UPDATE discovery_scan_findings SET status='converted_to_account', updated_at=? WHERE id=?",
                (stamp, finding_id),
            )
            audit(conn, "finding_tracked_account", detail=f"finding:{finding_id}")
            return {"id": finding_id, "status": "converted_to_account"}

        # confirm_exposure: if broker:<id>, upsert exposures; otherwise create custom_exposures
        extracted = {}
        try:
            extracted = json.loads(str(finding.get("extracted_fields_json") or "{}"))
        except json.JSONDecodeError:
            pass
        broker_id = str(extracted.get("broker_id") or "")
        if (
            broker_id
            and conn.execute(
                "SELECT 1 FROM brokers WHERE id=?", (broker_id,)
            ).fetchone()
        ):
            cats = [
                c for c in str(finding.get("exposed_categories") or "").split(",") if c
            ]
            recheck = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
            existing_exp = conn.execute(
                "SELECT id, status FROM exposures WHERE profile_id=? AND broker_id=?",
                (finding["profile_id"], broker_id),
            ).fetchone()
            if existing_exp:
                conn.execute(
                    "UPDATE exposures SET status='confirmed_exposure', source_url=?, evidence_notes=?, exposed_categories=?, last_checked_at=?, recheck_due_at=?, updated_at=? WHERE id=?",
                    (
                        crypto.encrypt(str(finding.get("source_url") or "")),
                        crypto.encrypt(data.notes or str(finding.get("summary") or "")),
                        json.dumps(cats),
                        stamp,
                        recheck,
                        stamp,
                        existing_exp["id"],
                    ),
                )
            else:
                conn.execute(
                    "INSERT INTO exposures(profile_id,broker_id,status,source_url,evidence_notes,provenance,exposed_categories,removal_attempts,discovered_at,last_checked_at,recheck_due_at,updated_at) "
                    "VALUES (?,?,?,?,?,'automated_discovery',?,0,?,?,?,?)",
                    (
                        finding["profile_id"],
                        broker_id,
                        "confirmed_exposure",
                        crypto.encrypt(str(finding.get("source_url") or "")),
                        crypto.encrypt(data.notes or str(finding.get("summary") or "")),
                        json.dumps(cats),
                        stamp,
                        stamp,
                        recheck,
                        stamp,
                    ),
                )
        else:
            conn.execute(
                "INSERT INTO custom_exposures(profile_id,site_name,source_url,contact_email,removal_url,exposed_categories,notes,status,draft_subject,draft_body,recheck_due_at,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?,'identified',?,?,?,?,?)",
                (
                    finding["profile_id"],
                    finding["source_name"][:120],
                    crypto.encrypt(str(finding.get("source_url") or "")),
                    "",
                    "",
                    str(finding.get("exposed_categories") or ""),
                    crypto.encrypt(data.notes or str(finding.get("summary") or "")),
                    crypto.encrypt(""),
                    crypto.encrypt(""),
                    (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
                    stamp,
                    stamp,
                ),
            )
        conn.execute(
            "UPDATE discovery_scan_findings SET status='converted_to_exposure', updated_at=? WHERE id=?",
            (stamp, finding_id),
        )
        audit(conn, "finding_confirmed_exposure", detail=f"finding:{finding_id}")
        return {"id": finding_id, "status": "converted_to_exposure"}


class CustomExposureCreate(BaseModel):
    profile_id: int
    site_name: str = Field(min_length=2, max_length=120)
    source_url: str = Field(default="", max_length=1000)
    contact_email: str = Field(default="", max_length=240)
    removal_url: str = Field(default="", max_length=1000)
    exposed_categories: list[str] = Field(default_factory=list)
    notes: str = Field(default="", max_length=2000)
    prepare_draft: bool = True


class CustomExposureUpdate(BaseModel):
    status: (
        Literal[
            "identified",
            "draft_prepared",
            "request_sent",
            "verified_removed",
            "reappeared",
        ]
        | None
    ) = None
    contact_email: str | None = Field(default=None, max_length=240)
    removal_url: str | None = Field(default=None, max_length=1000)
    notes: str | None = Field(default=None, max_length=2000)
    draft_subject: str | None = Field(default=None, max_length=300)
    draft_body: str | None = Field(default=None, max_length=10000)


@app.get("/api/v1/custom-exposures")
def list_custom_exposures(
    profile_id: int = 0, status: str = "", session=Depends(current)
):
    clauses: list[str] = []
    args: list = []
    if profile_id > 0:
        clauses.append("c.profile_id=?")
        args.append(profile_id)
    if status:
        clauses.append("c.status=?")
        args.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.transaction() as conn:
        rows = db.rows(
            conn,
            f"SELECT c.*, p.name profile_name FROM custom_exposures c "
            f"JOIN profiles p ON p.id=c.profile_id {where} ORDER BY c.id DESC LIMIT 200",
            tuple(args),
        )
        for row in rows:
            row["exposed_categories_list"] = [
                cat
                for cat in str(row.get("exposed_categories") or "").split(",")
                if cat
            ]
        return rows


@app.post("/api/v1/custom-exposures")
def create_custom_exposure(data: CustomExposureCreate, session=Depends(current)):
    try:
        clean_source = (
            discovery.validate_external_url(data.source_url) if data.source_url else ""
        )
        clean_removal = (
            discovery.validate_external_url(data.removal_url)
            if data.removal_url
            else ""
        )
    except ValueError as exc:
        fail(422, str(exc))
    with db.transaction() as conn:
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (data.profile_id,)
        ).fetchone()
        if not prof:
            fail(404, "Profile not found")
        cats = breaches.normalize_categories(data.exposed_categories)
        stamp = now()
        subject = body = ""
        status = "identified"
        if data.prepare_draft:
            subject, body = intelligence.build_custom_exposure_draft(
                dict(prof),
                {"site_name": data.site_name, "source_url": clean_source},
            )
            status = "draft_prepared"
        cur = conn.execute(
            "INSERT INTO custom_exposures(profile_id,site_name,source_url,contact_email,removal_url,exposed_categories,notes,status,draft_subject,draft_body,recheck_due_at,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                data.profile_id,
                data.site_name.strip(),
                crypto.encrypt(clean_source),
                data.contact_email.strip(),
                clean_removal,
                ",".join(cats),
                crypto.encrypt(data.notes.strip()),
                status,
                crypto.encrypt(subject),
                crypto.encrypt(body),
                (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
                stamp,
                stamp,
            ),
        )
        audit(conn, "custom_exposure_created", detail=f"custom:{cur.lastrowid}")
        row = dict(
            conn.execute(
                "SELECT c.*, p.name profile_name FROM custom_exposures c JOIN profiles p ON p.id=c.profile_id WHERE c.id=?",
                (cur.lastrowid,),
            ).fetchone()
        )
        row["exposed_categories_list"] = cats
        return row


@app.put("/api/v1/custom-exposures/{custom_id}")
def update_custom_exposure(
    custom_id: int, data: CustomExposureUpdate, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM custom_exposures WHERE id=?", (custom_id,)
        ).fetchone()
        if not row:
            fail(404, "Custom exposure not found")
        try:
            clean_removal = (
                discovery.validate_external_url(data.removal_url)
                if data.removal_url is not None and data.removal_url
                else ("" if data.removal_url == "" else row["removal_url"])
            )
        except ValueError as exc:
            fail(422, str(exc))
        conn.execute(
            "UPDATE custom_exposures SET status=?, contact_email=?, removal_url=?, notes=?, draft_subject=?, draft_body=?, updated_at=? WHERE id=?",
            (
                data.status or row["status"],
                data.contact_email.strip()
                if data.contact_email is not None
                else row["contact_email"],
                clean_removal,
                crypto.encrypt(data.notes)
                if data.notes is not None
                else crypto.encrypt(str(row["notes"] or "")),
                crypto.encrypt(data.draft_subject)
                if data.draft_subject is not None
                else crypto.encrypt(str(row["draft_subject"] or "")),
                crypto.encrypt(data.draft_body)
                if data.draft_body is not None
                else crypto.encrypt(str(row["draft_body"] or "")),
                now(),
                custom_id,
            ),
        )
        audit(conn, "custom_exposure_updated", detail=f"custom:{custom_id}")
        return dict(
            conn.execute(
                "SELECT c.*, p.name profile_name FROM custom_exposures c JOIN profiles p ON p.id=c.profile_id WHERE c.id=?",
                (custom_id,),
            ).fetchone()
        )


@app.post("/api/v1/custom-exposures/{custom_id}/prepare-draft")
def prepare_custom_exposure_draft(custom_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM custom_exposures WHERE id=?", (custom_id,)
        ).fetchone()
        if not row:
            fail(404, "Custom exposure not found")
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (row["profile_id"],)
        ).fetchone()
        subject, body = intelligence.build_custom_exposure_draft(dict(prof), dict(row))
        new_status = (
            "draft_prepared" if row["status"] == "identified" else row["status"]
        )
        conn.execute(
            "UPDATE custom_exposures SET draft_subject=?, draft_body=?, status=?, updated_at=? WHERE id=?",
            (
                crypto.encrypt(subject),
                crypto.encrypt(body),
                new_status,
                now(),
                custom_id,
            ),
        )
        return {
            "id": custom_id,
            "draft_subject": subject,
            "draft_body": body,
            "status": new_status,
        }


@app.get("/api/v1/custom-exposures/{custom_id}/export-eml")
def export_custom_exposure_eml(custom_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT c.*, p.email profile_email FROM custom_exposures c JOIN profiles p ON p.id=c.profile_id WHERE c.id=?",
            (custom_id,),
        ).fetchone()
        if not row:
            fail(404, "Custom exposure not found")
        msg = EmailMessage()
        msg["From"] = str(row["profile_email"] or "")
        if row["contact_email"]:
            msg["To"] = row["contact_email"]
        msg["Subject"] = str(
            row["draft_subject"] or f"Data Deletion Request - {row['site_name']}"
        )
        msg.set_content(str(row["draft_body"] or ""))
        return PlainTextResponse(
            msg.as_string(),
            media_type="message/rfc822",
            headers={
                "Content-Disposition": f'attachment; filename="custom-removal-{custom_id}.eml"'
            },
        )


@app.delete("/api/v1/custom-exposures/{custom_id}")
def delete_custom_exposure(custom_id: int, session=Depends(current)):
    with db.transaction() as conn:
        deleted = conn.execute(
            "DELETE FROM custom_exposures WHERE id=?", (custom_id,)
        ).rowcount
        if not deleted:
            fail(404, "Custom exposure not found")
        return {"ok": True}


@app.get("/api/v1/automation/status")
def automation_status(session=Depends(current)):
    with db.transaction() as conn:
        counts = {
            row["status"]: row["count"]
            for row in db.rows(
                conn,
                "SELECT status, COUNT(*) count FROM automation_jobs GROUP BY status",
            )
        }
        schedules_enabled = conn.execute(
            "SELECT COUNT(*) FROM automation_schedules WHERE enabled=1"
        ).fetchone()[0]
        return {
            "paused": scheduler.is_automation_paused(conn),
            "job_counts": counts,
            "schedules_enabled": schedules_enabled,
            "provider_cooldowns": scheduler.provider_cooldowns_snapshot(),
            "request_budget": scheduler.request_budget_snapshot(),
        }


@app.post("/api/v1/automation/emergency-stop")
def automation_emergency_stop(session=Depends(current)):
    with db.transaction() as conn:
        return scheduler.set_automation_paused(conn, True)


@app.post("/api/v1/automation/resume")
def automation_resume(session=Depends(current)):
    with db.transaction() as conn:
        return scheduler.set_automation_paused(conn, False)


@app.get("/api/v1/automation/jobs")
def list_automation_jobs(
    profile_id: int = 0, status: str = "", limit: int = 50, session=Depends(current)
):
    with db.transaction() as conn:
        return scheduler.list_jobs(
            conn, profile_id=profile_id, status=status, limit=limit
        )


@app.get("/api/v1/automation/jobs/{job_id}")
def get_automation_job(job_id: int, session=Depends(current)):
    with db.transaction() as conn:
        try:
            return scheduler.get_job(conn, job_id)
        except KeyError:
            fail(404, "Automation job not found")


class JobActionRequest(BaseModel):
    action: Literal["pause", "resume", "cancel", "retry"]


@app.post("/api/v1/automation/jobs/{job_id}/action")
def act_on_automation_job(
    job_id: int, data: JobActionRequest, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT status FROM automation_jobs WHERE id=?", (job_id,)
        ).fetchone()
        if not row:
            fail(404, "Automation job not found")
        stamp = now()
        if data.action == "pause":
            conn.execute(
                "UPDATE automation_jobs SET status='paused', updated_at=? WHERE id=? AND status IN ('queued','running')",
                (stamp, job_id),
            )
        elif data.action == "resume":
            conn.execute(
                "UPDATE automation_jobs SET status='queued', error_class='', error_detail='', next_run_at='', updated_at=? WHERE id=? AND status IN ('paused','interrupted','rate_limited')",
                (stamp, job_id),
            )
        elif data.action == "cancel":
            conn.execute(
                "UPDATE automation_jobs SET status='cancelled', finished_at=?, updated_at=? WHERE id=? AND status IN ('queued','running','paused','rate_limited','interrupted')",
                (stamp, stamp, job_id),
            )
        elif data.action == "retry":
            conn.execute(
                "UPDATE automation_jobs SET status='queued', error_class='', error_detail='', next_run_at='', finished_at='', updated_at=? WHERE id=? AND status IN ('failed','interrupted','rate_limited','cancelled')",
                (stamp, job_id),
            )
        audit(
            conn, "automation_job_action", detail=f"job:{job_id},action:{data.action}"
        )
        return scheduler.get_job(conn, job_id)


class ScheduleCreateRequest(BaseModel):
    profile_id: int | None = None
    schedule_type: Literal[
        "breach_monitor", "imap_sync", "exposure_recheck", "auto_discovery_scan"
    ]
    cadence_hours: int = Field(default=168, ge=1, le=2160)
    source: Literal["xposedornot", "hibp"] = "xposedornot"
    adapter_ids: list[str] | None = None
    breach_sources: list[Literal["xposedornot", "hibp"]] | None = None
    approved_plan_digest: str = Field(default="", max_length=128)


class ScheduleUpdateRequest(BaseModel):
    enabled: bool | None = None
    cadence_hours: int | None = Field(default=None, ge=1, le=2160)


@app.get("/api/v1/automation/schedules")
def list_automation_schedules(profile_id: int = 0, session=Depends(current)):
    with db.transaction() as conn:
        where = "WHERE s.profile_id=?" if profile_id > 0 else ""
        args = (profile_id,) if profile_id > 0 else ()
        rows = db.rows(
            conn,
            f"SELECT s.id,s.profile_id,p.name profile_name,s.schedule_type,s.cadence_hours,"
            f"s.plan_digest,s.enabled,s.last_run_at,s.next_run_at,s.last_status,s.created_at,s.updated_at "
            f"FROM automation_schedules s LEFT JOIN profiles p ON p.id=s.profile_id {where} ORDER BY s.id DESC",
            args,
        )
        return rows


@app.post("/api/v1/automation/schedules/preview")
def preview_automation_schedule(data: ScheduleCreateRequest, session=Depends(current)):
    with db.transaction() as conn:
        if data.schedule_type in ("exposure_recheck", "imap_sync"):
            return {
                "requires_approval": False,
                "plan_digest": "",
                "destination_url": "",
                "disclosed_fields": [],
                "disclosed_values": {},
                "ready": True,
                "blocker": "",
            }
        if not data.profile_id:
            fail(422, "profile_id is required for this schedule type")
        if data.schedule_type == "auto_discovery_scan":
            try:
                plan = scheduler.build_auto_discovery_plan(
                    conn,
                    data.profile_id,
                    data.adapter_ids,
                    data.breach_sources,
                    None,
                )
            except KeyError:
                fail(404, "Profile not found")
            return {"requires_approval": True, **plan}
        try:
            plan = scheduler.build_breach_monitor_plan(
                conn, data.profile_id, data.source
            )
        except KeyError:
            fail(404, "Profile not found")
        except ValueError as exc:
            fail(422, str(exc))
        return {"requires_approval": True, **plan}


@app.post("/api/v1/automation/schedules")
def create_automation_schedule(data: ScheduleCreateRequest, session=Depends(current)):
    with db.transaction() as conn:
        pid = data.profile_id
        cfg: dict = {}
        digest = data.approved_plan_digest
        if data.schedule_type in ("breach_monitor", "auto_discovery_scan"):
            if not pid:
                fail(422, "profile_id is required for this schedule type")
            if data.schedule_type == "auto_discovery_scan":
                try:
                    plan = scheduler.build_auto_discovery_plan(
                        conn, pid, data.adapter_ids, data.breach_sources, None
                    )
                except KeyError:
                    fail(404, "Profile not found")
                if plan["planned_count"] == 0 or digest != plan["plan_digest"]:
                    fail(
                        409,
                        "Recurring auto-discovery schedules require an explicit matching approved_plan_digest.",
                    )
                cfg = {
                    "adapter_ids": data.adapter_ids,
                    "breach_sources": data.breach_sources,
                }
            else:
                try:
                    plan = scheduler.build_breach_monitor_plan(conn, pid, data.source)
                except KeyError:
                    fail(404, "Profile not found")
                except ValueError as exc:
                    fail(422, str(exc))
                if not plan["ready"] or not digest or digest != plan["plan_digest"]:
                    fail(
                        409,
                        "Recurring breach monitor schedules require an explicit matching approved_plan_digest.",
                    )
                cfg = {"source": data.source}
        stamp = now()
        next_run = (
            datetime.now(timezone.utc) + timedelta(hours=data.cadence_hours)
        ).isoformat()
        cur = conn.execute(
            "INSERT INTO automation_schedules(profile_id,schedule_type,cadence_hours,config_json,plan_digest,enabled,last_run_at,next_run_at,last_status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,1,'',?,'scheduled',?,?)",
            (
                pid,
                data.schedule_type,
                data.cadence_hours,
                crypto.encrypt(json.dumps(cfg)),
                digest,
                next_run,
                stamp,
                stamp,
            ),
        )
        audit(
            conn,
            "schedule_created",
            detail=f"schedule:{cur.lastrowid},{data.schedule_type}",
        )
        return dict(
            conn.execute(
                "SELECT s.id,s.profile_id,p.name profile_name,s.schedule_type,s.cadence_hours,"
                "s.plan_digest,s.enabled,s.last_run_at,s.next_run_at,s.last_status,s.created_at,s.updated_at "
                "FROM automation_schedules s LEFT JOIN profiles p ON p.id=s.profile_id WHERE s.id=?",
                (cur.lastrowid,),
            ).fetchone()
        )


@app.put("/api/v1/automation/schedules/{schedule_id}")
def update_automation_schedule(
    schedule_id: int, data: ScheduleUpdateRequest, session=Depends(current)
):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM automation_schedules WHERE id=?", (schedule_id,)
        ).fetchone()
        if not row:
            fail(404, "Schedule not found")
        enabled = int(data.enabled) if data.enabled is not None else row["enabled"]
        cadence = (
            data.cadence_hours
            if data.cadence_hours is not None
            else row["cadence_hours"]
        )
        conn.execute(
            "UPDATE automation_schedules SET enabled=?, cadence_hours=?, updated_at=? WHERE id=?",
            (enabled, cadence, now(), schedule_id),
        )
        return {"id": schedule_id, "enabled": bool(enabled), "cadence_hours": cadence}


@app.delete("/api/v1/automation/schedules/{schedule_id}")
def delete_automation_schedule(schedule_id: int, session=Depends(current)):
    with db.transaction() as conn:
        deleted = conn.execute(
            "DELETE FROM automation_schedules WHERE id=?", (schedule_id,)
        ).rowcount
        if not deleted:
            fail(404, "Schedule not found")
        return {"ok": True}


@app.post("/api/v1/automation/schedules/{schedule_id}/run-now")
def run_schedule_now(schedule_id: int, session=Depends(current)):
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM automation_schedules WHERE id=?", (schedule_id,)
        ).fetchone()
        if not row:
            fail(404, "Schedule not found")
        cfg = json.loads(str(row["config_json"] or "{}"))
        stype = row["schedule_type"]
        pid = row["profile_id"]
        if stype == "auto_discovery_scan" and pid:
            try:
                job = scheduler.enqueue_auto_discovery_scan(
                    conn,
                    int(pid),
                    cfg.get("adapter_ids"),
                    cfg.get("breach_sources"),
                    None,
                    str(row["plan_digest"] or ""),
                )
            except PermissionError as exc:
                conn.execute(
                    "UPDATE automation_schedules SET enabled=0, last_status='reauth_required', updated_at=? WHERE id=?",
                    (now(), schedule_id),
                )
                conn.commit()
                fail(409, str(exc))
            except (ValueError, FileExistsError) as exc:
                fail(409, str(exc))
        elif stype == "breach_monitor" and pid:
            source = str(cfg.get("source") or "xposedornot")
            try:
                plan = scheduler.build_breach_monitor_plan(conn, int(pid), source)
            except (KeyError, ValueError) as exc:
                fail(409, str(exc))
            if not plan["ready"] or plan["plan_digest"] != str(
                row["plan_digest"] or ""
            ):
                conn.execute(
                    "UPDATE automation_schedules SET enabled=0, last_status='reauth_required', updated_at=? WHERE id=?",
                    (now(), schedule_id),
                )
                conn.commit()
                fail(
                    409,
                    "Profile email or provider changed; re-authorize this breach monitor schedule.",
                )
            job = scheduler.enqueue_job(
                conn,
                job_type=stype,
                profile_id=int(pid),
                payload=cfg,
                plan_digest=plan["plan_digest"],
            )
        else:
            job = scheduler.enqueue_job(
                conn,
                job_type=stype,
                profile_id=int(pid) if pid else None,
                payload=cfg,
                plan_digest=str(row["plan_digest"] or ""),
            )
        conn.execute(
            "UPDATE automation_schedules SET last_run_at=?, last_status='queued', updated_at=? WHERE id=?",
            (now(), now(), schedule_id),
        )
        return job


@app.get("/api/v1/notifications")
def get_notifications(
    unread_only: bool = False, limit: int = 50, session=Depends(current)
):
    with db.transaction() as conn:
        return scheduler.list_notifications(conn, unread_only=unread_only, limit=limit)


@app.post("/api/v1/notifications/{notif_id}/read")
def mark_notification_read(notif_id: int, session=Depends(current)):
    with db.transaction() as conn:
        conn.execute(
            "UPDATE notifications SET read_at=? WHERE id=? AND read_at=''",
            (now(), notif_id),
        )
        return {"ok": True}


@app.post("/api/v1/notifications/read-all")
def mark_all_notifications_read(session=Depends(current)):
    with db.transaction() as conn:
        conn.execute(
            "UPDATE notifications SET read_at=? WHERE read_at='' AND dismissed_at=''",
            (now(),),
        )
        return {"ok": True}


@app.post("/api/v1/notifications/{notif_id}/dismiss")
def dismiss_notification(notif_id: int, session=Depends(current)):
    with db.transaction() as conn:
        conn.execute(
            "UPDATE notifications SET dismissed_at=? WHERE id=?",
            (now(), notif_id),
        )
        return {"ok": True}


@app.post("/api/v1/inbox/{response_id}/auto-prepare-followup")
def auto_prepare_followup_from_response(response_id: int, session=Depends(current)):
    """Deterministically prepare a local follow-up draft from a classified response (never auto-sent)."""
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT x.classification,x.body resp_body,r.*,p.name,p.email,p.email2,p.city,p.region,p.country,p.place,b.name broker_name "
            "FROM responses x JOIN requests r ON r.id=x.request_id "
            "JOIN profiles p ON p.id=r.profile_id JOIN brokers b ON b.id=r.broker_id WHERE x.id=?",
            (response_id,),
        ).fetchone()
        if not row:
            fail(404, "Response not found")
        intel = intelligence.analyze_broker_response(
            str(row["resp_body"] or ""),
            str(row["classification"] or ""),
            str(row["broker_name"] or ""),
        )
        kind = intel["suggested_draft_kind"]
        if not kind:
            fail(
                409,
                "No follow-up draft is recommended for this response classification.",
            )
        profile = {
            k: row[k]
            for k in ("name", "email", "email2", "city", "region", "country", "place")
        }
        broker = {"name": row["broker_name"]}
        req_dict = dict(row)
        if not req_dict.get("sent_at"):
            req_dict["sent_at"] = now()
        if kind in engine.templates.ANSWERS:
            subject, body = engine.answer(profile, broker, req_dict, kind)
        else:
            subject, body = engine.follow_up(profile, broker, req_dict)
        existing_draft = conn.execute(
            "SELECT id FROM followup_events WHERE request_id=? AND status='draft'",
            (row["id"],),
        ).fetchone()
        stamp = now()
        if existing_draft:
            conn.execute(
                "UPDATE followup_events SET subject=?, body=?, created_at=? WHERE id=?",
                (
                    crypto.encrypt(subject),
                    crypto.encrypt(body),
                    stamp,
                    existing_draft["id"],
                ),
            )
            fid = int(existing_draft["id"])
        else:
            cur = conn.execute(
                "INSERT INTO followup_events(request_id,recipient,subject,body,status,created_at) VALUES (?,?,?,?,?,?)",
                (
                    row["id"],
                    row["recipient"],
                    crypto.encrypt(subject),
                    crypto.encrypt(body),
                    "draft",
                    stamp,
                ),
            )
            fid = int(cur.lastrowid)
        audit(conn, "followup_auto_prepared", row["id"], kind)
        return {
            "id": fid,
            "request_id": row["id"],
            "recipient": row["recipient"],
            "subject": subject,
            "body": body,
            "status": "draft",
            "note": "Draft prepared locally for your review. Individual approval is required before sending.",
        }


# The production image places Vite's output here; the dev server proxies /api.
static = Path(__file__).resolve().parents[1] / "frontend/dist"
if static.exists():
    app.mount("/", StaticFiles(directory=static, html=True), name="frontend")
