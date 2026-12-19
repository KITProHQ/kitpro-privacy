"""Persistent SQLite-backed task queue, responsible pacing, scheduler, and notifications."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from . import (
    adapters,
    breach_intelligence,
    breaches,
    crypto,
    db,
    discovery,
    events,
    reminders,
)

_PACE_LOCK = threading.Lock()
_PROVIDER_LAST_REQUEST: dict[str, float] = {}
_PROVIDER_COOLDOWNS: dict[str, float] = {}
_REQUEST_TIMESTAMPS: list[float] = []
_IMAP_SYNC_CALLBACK: Callable[[], dict[str, Any]] | None = None


def register_imap_sync_callback(fn: Callable[[], dict[str, Any]]) -> None:
    """Register the read-only IMAP sync function from main.py."""
    global _IMAP_SYNC_CALLBACK
    _IMAP_SYNC_CALLBACK = fn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _now_plus(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=max(0, seconds))).isoformat()


def _pace_seconds() -> float:
    try:
        return max(0.0, float(os.getenv("KITPRO_AUTOMATION_PACE_SECONDS", "1.5")))
    except ValueError:
        return 1.5


def _tick_seconds() -> float:
    try:
        return max(0.2, float(os.getenv("KITPRO_SCHEDULER_TICK_SECONDS", "5.0")))
    except ValueError:
        return 5.0


def _audit(conn, action: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO activity(request_id,action,detail,created_at) VALUES (NULL,?,?,?)",
        (action, detail[:240], _now()),
    )


def create_notification(
    conn,
    title: str,
    body: str,
    severity: str = "info",
    category: str = "system",
    profile_id: int | None = None,
    destination: str = "Dashboard",
    dedup_key: str = "",
) -> int:
    """Insert an encrypted notification, deduplicating unread alerts with the same dedup_key."""
    if dedup_key:
        existing = conn.execute(
            "SELECT id FROM notifications WHERE dedup_key=? AND read_at='' AND dismissed_at=''",
            (dedup_key,),
        ).fetchone()
        if existing:
            return int(existing["id"])
    cur = conn.execute(
        "INSERT INTO notifications(profile_id,severity,category,title,body,destination,dedup_key,read_at,dismissed_at,created_at) "
        "VALUES (?,?,?,?,?,?,?,'','',?)",
        (
            profile_id,
            severity,
            category,
            title[:160],
            crypto.encrypt(body[:2000]),
            destination[:80],
            dedup_key[:160],
            _now(),
        ),
    )
    return int(cur.lastrowid)


def list_notifications(
    conn, unread_only: bool = False, limit: int = 50
) -> dict[str, Any]:
    where = "WHERE dismissed_at=''"
    if unread_only:
        where += " AND read_at=''"
    items = db.rows(
        conn,
        f"SELECT n.*, p.name profile_name FROM notifications n "
        f"LEFT JOIN profiles p ON p.id=n.profile_id {where} "
        "ORDER BY n.id DESC LIMIT ?",
        (max(1, min(limit, 200)),),
    )
    unread = conn.execute(
        "SELECT COUNT(*) c FROM notifications WHERE dismissed_at='' AND read_at=''"
    ).fetchone()["c"]
    return {"unread_count": int(unread), "items": items}


def is_automation_paused(conn) -> bool:
    row = conn.execute(
        "SELECT value FROM settings WHERE key='automation_paused'"
    ).fetchone()
    return bool(row and str(row["value"]) == "1")


def set_automation_paused(conn, paused: bool) -> dict[str, Any]:
    stamp = _now()
    val = "1" if paused else "0"
    conn.execute(
        "INSERT INTO settings(key,value) VALUES ('automation_paused',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (val,),
    )
    if paused:
        conn.execute(
            "UPDATE automation_jobs SET status='paused', updated_at=? WHERE status='running'",
            (stamp,),
        )
        create_notification(
            conn,
            title="Automation paused by operator",
            body="Emergency pause is active. Queued and scheduled background tasks will not run until resumed.",
            severity="warning",
            category="automation",
            destination="Automation",
            dedup_key="automation_emergency_paused",
        )
        _audit(conn, "automation_emergency_paused", "operator")
    else:
        _audit(conn, "automation_resumed", "operator")
    return {"paused": paused, "updated_at": stamp}


def _provider_cooldown_remaining(provider_key: str) -> float:
    with _PACE_LOCK:
        until = _PROVIDER_COOLDOWNS.get(provider_key, 0.0)
        rem = until - time.monotonic()
        return rem if rem > 0 else 0.0


def _set_provider_cooldown(provider_key: str, seconds: int) -> None:
    with _PACE_LOCK:
        _PROVIDER_COOLDOWNS[provider_key] = time.monotonic() + max(1, seconds)


def _max_requests_per_hour() -> int:
    try:
        return max(10, int(os.getenv("KITPRO_MAX_REQUESTS_PER_HOUR", "120")))
    except ValueError:
        return 120


def request_budget_snapshot() -> dict[str, int]:
    now_mono = time.monotonic()
    cutoff = now_mono - 3600.0
    with _PACE_LOCK:
        _REQUEST_TIMESTAMPS[:] = [t for t in _REQUEST_TIMESTAMPS if t >= cutoff]
        used = len(_REQUEST_TIMESTAMPS)
    limit = _max_requests_per_hour()
    return {
        "used_last_hour": used,
        "max_per_hour": limit,
        "remaining": max(0, limit - used),
    }


def _pace_provider(provider_key: str) -> None:
    pace = _pace_seconds()
    now_mono = time.monotonic()
    cutoff = now_mono - 3600.0
    limit = _max_requests_per_hour()
    wait_for = 0.0
    with _PACE_LOCK:
        _REQUEST_TIMESTAMPS[:] = [t for t in _REQUEST_TIMESTAMPS if t >= cutoff]
        if len(_REQUEST_TIMESTAMPS) >= limit:
            _PROVIDER_COOLDOWNS[provider_key] = now_mono + 60.0
            raise ValueError(
                "Hourly global automation request budget reached; retry later"
            )
        last = _PROVIDER_LAST_REQUEST.get(provider_key, 0.0)
        elapsed = now_mono - last
        if pace > 0 and elapsed < pace:
            wait_for = pace - elapsed
    if wait_for > 0:
        time.sleep(wait_for)
    with _PACE_LOCK:
        now_after = time.monotonic()
        _PROVIDER_LAST_REQUEST[provider_key] = now_after
        _REQUEST_TIMESTAMPS.append(now_after)


def provider_cooldowns_snapshot() -> dict[str, int]:
    now_mono = time.monotonic()
    with _PACE_LOCK:
        return {
            k: int(round(v - now_mono))
            for k, v in _PROVIDER_COOLDOWNS.items()
            if v > now_mono
        }


def clear_rate_limits_for_tests() -> None:
    with _PACE_LOCK:
        _PROVIDER_LAST_REQUEST.clear()
        _PROVIDER_COOLDOWNS.clear()
        _REQUEST_TIMESTAMPS.clear()


def build_breach_monitor_plan(
    conn, profile_id: int, source: str = "xposedornot"
) -> dict[str, Any]:
    """Build a digest-bound disclosure plan for recurring breach monitoring."""
    prof = conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
    if not prof:
        raise KeyError("Profile not found")
    profile = dict(prof)
    hibp_configured = db.has_integration_secret(conn, "hibp_api_key")
    preview = breaches.preview_breach_check(
        profile, source, hibp_configured=hibp_configured
    )
    digest = hashlib.sha256(
        json.dumps(
            {
                "profile_id": profile_id,
                "source": source,
                "destination_url": preview["destination_url"],
                "disclosed_values": preview["disclosed_values"],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return {**preview, "plan_digest": digest}


def build_auto_discovery_plan(
    conn,
    profile_id: int,
    adapter_ids: list[str] | None = None,
    breach_sources: list[str] | None = None,
    broker_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Build an immutable, digest-bound disclosure plan for automated discovery."""
    prof = conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
    if not prof:
        raise KeyError("Profile not found")
    profile = dict(prof)
    email = str(profile.get("email") or "").strip()
    raw_usernames = [
        u.strip().lstrip("@")
        for u in str(profile.get("usernames") or "").split(",")
        if u.strip()
    ]
    hibp_configured = db.has_integration_secret(conn, "hibp_api_key")

    chosen_adapters = list(
        adapter_ids
        if adapter_ids is not None
        else [a["id"] for a in adapters.list_automated_adapters()]
    )
    chosen_breaches = list(breach_sources or [])
    chosen_brokers = list(broker_ids or [])[:15]

    planned_items: list[dict[str, Any]] = []
    skipped_items: list[dict[str, Any]] = []

    for aid in chosen_adapters:
        try:
            ad = adapters.get_adapter(aid)
        except KeyError:
            skipped_items.append({"target": aid, "reason": "Unknown adapter"})
            continue
        if ad.capability_tier not in ("automated_api", "automated_public_profile"):
            skipped_items.append(
                {"target": ad.name, "reason": "Manual preview adapter only"}
            )
            continue
        if aid == "gravatar_email_hash":
            if not email:
                skipped_items.append(
                    {"target": ad.name, "reason": "Profile has no primary email"}
                )
                continue
            url, field_label, disclosed_val = adapters.adapter_target_url(aid, email)
            planned_items.append(
                {
                    "kind": "adapter",
                    "adapter_id": aid,
                    "provider_key": ad.provider_key,
                    "destination_name": ad.name,
                    "target_url": url,
                    "disclosed_fields": [field_label],
                    "disclosed_values": {field_label: disclosed_val},
                    "identifier": email,
                }
            )
        else:
            if not raw_usernames:
                skipped_items.append(
                    {
                        "target": ad.name,
                        "reason": "Add at least one public username on this profile to scan",
                    }
                )
                continue
            for uname in raw_usernames[:3]:
                try:
                    url, field_label, disclosed_val = adapters.adapter_target_url(
                        aid, uname
                    )
                except ValueError as exc:
                    skipped_items.append(
                        {"target": f"{ad.name} ({uname})", "reason": str(exc)}
                    )
                    continue
                planned_items.append(
                    {
                        "kind": "adapter",
                        "adapter_id": aid,
                        "provider_key": ad.provider_key,
                        "destination_name": f"{ad.name} (@{uname})",
                        "target_url": url,
                        "disclosed_fields": [field_label],
                        "disclosed_values": {field_label: disclosed_val},
                        "identifier": uname,
                    }
                )

    for src in chosen_breaches:
        if src not in ("xposedornot", "hibp"):
            continue
        try:
            preview = breaches.preview_breach_check(
                profile, src, hibp_configured=hibp_configured
            )
        except ValueError as exc:
            skipped_items.append({"target": src, "reason": str(exc)})
            continue
        if not preview["ready"]:
            skipped_items.append(
                {"target": preview["provider_label"], "reason": preview["blocker"]}
            )
            continue
        planned_items.append(
            {
                "kind": "breach",
                "source": src,
                "provider_key": src,
                "destination_name": preview["provider_label"],
                "target_url": preview["destination_url"],
                "disclosed_fields": preview["disclosed_fields"],
                "disclosed_values": preview["disclosed_values"],
                "identifier": email,
            }
        )

    if chosen_brokers:
        placeholders = ",".join("?" for _ in chosen_brokers)
        for row in db.rows(
            conn,
            f"SELECT * FROM brokers WHERE active=1 AND id IN ({placeholders}) ORDER BY name ASC",
            tuple(chosen_brokers),
        ):
            cap = discovery.classify_broker_discovery(row)
            if cap["discovery_capability"] != "public_lookup" or not cap["lookup_url"]:
                skipped_items.append(
                    {
                        "target": row["name"],
                        "reason": "Broker does not have an automated public lookup target",
                    }
                )
                continue
            lp = discovery.build_lookup_preview(profile, row, ["name"])
            planned_items.append(
                {
                    "kind": "broker_lookup",
                    "broker_id": row["id"],
                    "provider_key": f"broker_{row['id']}",
                    "destination_name": row["name"],
                    "target_url": lp["target_url"],
                    "disclosed_fields": lp["included_fields"],
                    "disclosed_values": lp["disclosed_values"],
                    "identifier": profile.get("name", ""),
                }
            )

    canonical = [
        {
            "kind": it["kind"],
            "target_url": it["target_url"],
            "disclosed_values": it["disclosed_values"],
        }
        for it in planned_items
    ]
    digest = hashlib.sha256(
        json.dumps(
            {"profile_id": profile_id, "items": canonical},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    return {
        "profile_id": profile_id,
        "profile_name": profile["name"],
        "planned_count": len(planned_items),
        "skipped_count": len(skipped_items),
        "planned_items": planned_items,
        "skipped_items": skipped_items,
        "plan_digest": digest,
        "estimated_seconds": int(round(len(planned_items) * _pace_seconds())),
        "warning": (
            "Starting this scan authorizes KITPro Privacy to query only the exact destinations "
            "and identifiers listed above. Candidate matches are never auto-confirmed."
        ),
    }


def enqueue_auto_discovery_scan(
    conn,
    profile_id: int,
    adapter_ids: list[str] | None,
    breach_sources: list[str] | None,
    broker_ids: list[str] | None,
    approved_plan_digest: str,
) -> dict[str, Any]:
    plan = build_auto_discovery_plan(
        conn, profile_id, adapter_ids, breach_sources, broker_ids
    )
    if plan["planned_count"] == 0:
        raise ValueError(
            "No eligible discovery targets are ready for this profile. Add a username or select breach metadata."
        )
    if not approved_plan_digest or approved_plan_digest != plan["plan_digest"]:
        raise PermissionError(
            "Approved plan digest does not match current destinations or disclosed identifiers. Review and re-approve the plan."
        )
    dup = conn.execute(
        "SELECT id FROM automation_jobs WHERE profile_id=? AND plan_digest=? AND status IN ('queued','running')",
        (profile_id, plan["plan_digest"]),
    ).fetchone()
    if dup:
        raise FileExistsError(
            f"An identical discovery scan (job #{dup['id']}) is already queued or running."
        )

    payload = {
        "profile_id": profile_id,
        "items": plan["planned_items"],
    }
    stamp = _now()
    cur = conn.execute(
        "INSERT INTO automation_jobs(job_type,profile_id,status,priority,payload_json,plan_digest,total_items,completed_items,findings_count,error_class,error_detail,attempts,max_attempts,next_run_at,started_at,finished_at,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,'','',0,2,'','','',?,?)",
        (
            "auto_discovery_scan",
            profile_id,
            "queued",
            3,
            crypto.encrypt(json.dumps(payload)),
            plan["plan_digest"],
            plan["planned_count"],
            0,
            0,
            stamp,
            stamp,
        ),
    )
    job_id = int(cur.lastrowid)
    _audit(
        conn,
        "auto_discovery_queued",
        f"job:{job_id},profile:{profile_id},items:{plan['planned_count']}",
    )
    return get_job(conn, job_id)


def enqueue_job(
    conn,
    job_type: str,
    profile_id: int | None = None,
    payload: dict[str, Any] | None = None,
    plan_digest: str = "",
    total_items: int = 1,
    priority: int = 5,
) -> dict[str, Any]:
    dup_sql = "SELECT id FROM automation_jobs WHERE job_type=? AND COALESCE(profile_id,0)=? AND status IN ('queued','running')"
    dup = conn.execute(dup_sql, (job_type, profile_id or 0)).fetchone()
    if dup:
        return get_job(conn, int(dup["id"]))
    stamp = _now()
    cur = conn.execute(
        "INSERT INTO automation_jobs(job_type,profile_id,status,priority,payload_json,plan_digest,total_items,completed_items,findings_count,error_class,error_detail,attempts,max_attempts,next_run_at,started_at,finished_at,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,'','',0,2,'','','',?,?)",
        (
            job_type,
            profile_id,
            "queued",
            priority,
            crypto.encrypt(json.dumps(payload or {})),
            plan_digest,
            total_items,
            0,
            0,
            stamp,
            stamp,
        ),
    )
    return get_job(conn, int(cur.lastrowid))


def get_job(conn, job_id: int) -> dict[str, Any]:
    row = conn.execute(
        "SELECT j.*, p.name profile_name FROM automation_jobs j "
        "LEFT JOIN profiles p ON p.id=j.profile_id WHERE j.id=?",
        (job_id,),
    ).fetchone()
    if not row:
        raise KeyError("Automation job not found")
    data = dict(row)
    data.pop("payload_json", None)
    return data


def list_jobs(
    conn, profile_id: int = 0, status: str = "", limit: int = 50
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    args: list[Any] = []
    if profile_id > 0:
        clauses.append("j.profile_id=?")
        args.append(profile_id)
    if status:
        clauses.append("j.status=?")
        args.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    args.append(max(1, min(limit, 200)))
    rows = db.rows(
        conn,
        f"SELECT j.id,j.job_type,j.profile_id,p.name profile_name,j.status,j.priority,j.plan_digest,"
        f"j.total_items,j.completed_items,j.findings_count,j.error_class,j.error_detail,"
        f"j.attempts,j.max_attempts,j.next_run_at,j.started_at,j.finished_at,j.created_at,j.updated_at "
        f"FROM automation_jobs j LEFT JOIN profiles p ON p.id=j.profile_id {where} "
        f"ORDER BY j.id DESC LIMIT ?",
        tuple(args),
    )
    return rows


def recover_interrupted_jobs() -> int:
    """Transition any jobs left 'running' after an unexpected restart to 'interrupted'."""
    with db.transaction() as conn:
        running = db.rows(
            conn,
            "SELECT id, job_type, profile_id FROM automation_jobs WHERE status='running'",
        )
        if not running:
            return 0
        stamp = _now()
        conn.execute(
            "UPDATE automation_jobs SET status='interrupted', error_class='internal_error', "
            "error_detail='Application restarted while job was running; resume or retry safely.', "
            "updated_at=? WHERE status='running'",
            (stamp,),
        )
        create_notification(
            conn,
            title=f"{len(running)} background job(s) interrupted by restart",
            body="KITPro Privacy safely marked in-flight jobs as interrupted instead of replaying external requests automatically. Review and resume them from Automation.",
            severity="warning",
            category="automation",
            destination="Automation",
            dedup_key="restart_interrupted_jobs",
        )
        _audit(conn, "automation_restart_recovery", f"interrupted:{len(running)}")
        return len(running)


def record_breach_event(
    conn, breach_id: int, event_type: str, summary: str, detail: str = ""
) -> None:
    conn.execute(
        "INSERT INTO breach_events(breach_id,event_type,summary,detail,created_at) VALUES (?,?,?,?,?)",
        (
            breach_id,
            event_type[:60],
            summary[:240],
            crypto.encrypt(detail[:2000]),
            _now(),
        ),
    )


def sync_breach_remediation_and_links(
    conn, breach_id: int, profile_id: int, incident_dict: dict[str, Any]
) -> None:
    """Create missing personalized remediation steps and candidate account links."""
    stamp = _now()
    accounts = db.rows(
        conn, "SELECT * FROM online_accounts WHERE profile_id=?", (profile_id,)
    )
    candidates = breach_intelligence.match_breach_to_accounts(incident_dict, accounts)
    for cand in candidates:
        conn.execute(
            "INSERT OR IGNORE INTO breach_account_links(breach_id,account_id,link_status,match_reason,confidence,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                breach_id,
                cand["account_id"],
                "suggested",
                cand["match_reason"][:200],
                cand["confidence"],
                stamp,
                stamp,
            ),
        )

    linked_acc = conn.execute(
        "SELECT oa.* FROM breach_account_links bal "
        "JOIN online_accounts oa ON oa.id=bal.account_id "
        "WHERE bal.breach_id=? AND bal.link_status='confirmed' LIMIT 1",
        (breach_id,),
    ).fetchone()
    steps = breach_intelligence.generate_remediation_checklist(
        incident_dict, dict(linked_acc) if linked_acc else None
    )
    for step in steps:
        conn.execute(
            "INSERT OR IGNORE INTO breach_remediation_steps("
            "breach_id,step_key,category,priority,title,description,rationale,resource_url,resource_label,status,completion_basis,deferred_until,notes,completed_at,updated_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,'pending','none','',?,'',?)",
            (
                breach_id,
                step["step_key"],
                step["category"],
                step["priority"],
                step["title"],
                step["description"],
                step["rationale"],
                step["resource_url"],
                step["resource_label"],
                crypto.encrypt(""),
                stamp,
            ),
        )


def upsert_breach_incidents(
    conn,
    profile_id: int,
    source: str,
    incidents: list[dict[str, Any]],
    allow_enrichment_enqueue: bool = True,
    recheck_due_at: str = "",
) -> dict[str, Any]:
    """Insert new breach incidents or refresh metadata on re-seen ones without losing user progress."""
    prof = conn.execute(
        "SELECT place FROM profiles WHERE id=?", (profile_id,)
    ).fetchone()
    place = str(prof["place"]) if prof else "default"
    stamp = _now()
    today_prefix = stamp[:10]
    added = 0
    updated = 0
    new_ids: list[int] = []
    stored_ids: list[int] = []
    needs_enrichment = False

    for raw_inc in incidents:
        inc = breach_intelligence.enrich_incident_fields(
            {**raw_inc, "source": source}, place=place
        )
        raw_classes = list(inc.get("raw_data_classes") or [])
        cats = list(inc.get("data_classes") or [])
        enr_sources = list(inc.get("enrichment_sources") or [f"{source}_check"])
        enr_status = str(inc.get("enrichment_status") or "pending")
        if enr_status == "pending":
            needs_enrichment = True

        existing = conn.execute(
            "SELECT * FROM breach_incidents WHERE profile_id=? AND source=? AND breach_name=?",
            (profile_id, source, inc["breach_name"]),
        ).fetchone()
        if existing:
            ex = dict(existing)
            bid = int(ex["id"])
            stored_ids.append(bid)
            updated += 1
            conn.execute(
                "UPDATE breach_incidents SET "
                "affected_service=CASE WHEN affected_service='' THEN ? ELSE affected_service END, "
                "breach_domain=CASE WHEN breach_domain='' THEN ? ELSE breach_domain END, "
                "breach_date=CASE WHEN breach_date='' THEN ? ELSE breach_date END, "
                "discovery_date=CASE WHEN discovery_date='' THEN ? ELSE discovery_date END, "
                "raw_data_classes_json=CASE WHEN raw_data_classes_json='[]' THEN ? ELSE raw_data_classes_json END, "
                "data_classes_json=CASE WHEN data_classes_json='[]' THEN ? ELSE data_classes_json END, "
                "credential_exposure=CASE WHEN credential_exposure='unknown' THEN ? ELSE credential_exposure END, "
                "password_risk=CASE WHEN password_risk='' THEN ? ELSE password_risk END, "
                "pwn_count=CASE WHEN pwn_count=0 THEN ? ELSE pwn_count END, "
                "overlap_group_key=CASE WHEN overlap_group_key='' THEN ? ELSE overlap_group_key END, "
                "official_disclosures_json=CASE WHEN official_disclosures_json='[]' THEN ? ELSE official_disclosures_json END, "
                "official_resources_json=CASE WHEN official_resources_json='[]' THEN ? ELSE official_resources_json END, "
                "source_attribution=CASE WHEN source_attribution='' THEN ? ELSE source_attribution END, "
                "source_limitations=CASE WHEN source_limitations='' THEN ? ELSE source_limitations END, "
                "explanation_summary=CASE WHEN explanation_summary='' OR explanation_summary IS NULL THEN ? ELSE explanation_summary END, "
                "last_seen_at=?, updated_at=? WHERE id=?",
                (
                    inc.get("affected_service", ""),
                    inc.get("breach_domain", ""),
                    inc.get("breach_date", ""),
                    inc.get("discovery_date", ""),
                    json.dumps(raw_classes),
                    json.dumps(cats),
                    inc.get("credential_exposure", "unknown"),
                    inc.get("password_risk", ""),
                    int(inc.get("pwn_count") or 0),
                    inc.get("overlap_group_key", ""),
                    json.dumps(inc.get("official_disclosures") or []),
                    json.dumps(inc.get("official_resources") or []),
                    inc.get("source_attribution", ""),
                    inc.get("source_limitations", ""),
                    crypto.encrypt(inc.get("explanation_summary", "")),
                    stamp,
                    stamp,
                    bid,
                ),
            )
            sync_breach_remediation_and_links(conn, bid, profile_id, inc)
            recent_ev = conn.execute(
                "SELECT 1 FROM breach_events WHERE breach_id=? AND event_type IN ('discovered','reseen') AND substr(created_at,1,10)=?",
                (bid, today_prefix),
            ).fetchone()
            if not recent_ev:
                record_breach_event(
                    conn,
                    bid,
                    "reseen",
                    f"Re-confirmed in {source} breach check (user status '{ex['status']}' preserved).",
                )
            continue

        cur = conn.execute(
            "INSERT INTO breach_incidents("
            "profile_id,source,breach_name,breach_domain,breach_date,data_classes_json,"
            "description,remediation_notes,status,is_verified,discovered_at,resolved_at,recheck_due_at,updated_at,"
            "affected_service,discovery_date,raw_data_classes_json,credential_exposure,password_risk,"
            "verification_status,source_attribution,source_limitations,official_disclosures_json,official_resources_json,"
            "enrichment_status,enriched_at,enrichment_sources_json,overlap_group_key,first_seen_at,last_seen_at,pwn_count,explanation_summary,"
            "organization_type,organization_key,classification_rationale,implies_user_account,catalog_identifier"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                profile_id,
                source,
                inc["breach_name"],
                inc.get("breach_domain", ""),
                inc.get("breach_date", ""),
                json.dumps(cats),
                crypto.encrypt(inc.get("description", "")),
                crypto.encrypt(inc.get("remediation_notes", "")),
                "open",
                int(inc.get("is_verified") or 0),
                stamp,
                "",
                recheck_due_at,
                stamp,
                inc.get("affected_service", ""),
                inc.get("discovery_date", ""),
                json.dumps(raw_classes),
                inc.get("credential_exposure", "unknown"),
                inc.get("password_risk", ""),
                inc.get("verification_status", "source_reported"),
                inc.get("source_attribution", ""),
                inc.get("source_limitations", ""),
                json.dumps(inc.get("official_disclosures") or []),
                json.dumps(inc.get("official_resources") or []),
                enr_status,
                stamp if enr_status == "enriched" else "",
                json.dumps(enr_sources),
                inc.get("overlap_group_key", ""),
                stamp,
                stamp,
                int(inc.get("pwn_count") or 0),
                crypto.encrypt(inc.get("explanation_summary", "")),
                inc.get("organization_type", "unknown"),
                inc.get("organization_key", ""),
                inc.get("classification_rationale", ""),
                int(inc.get("implies_user_account") or 0),
                inc.get("catalog_identifier", ""),
            ),
        )
        bid = int(cur.lastrowid)
        new_ids.append(bid)
        stored_ids.append(bid)
        added += 1
        events.sync_breach_organization_and_relationships(conn, bid)
        sync_breach_remediation_and_links(conn, bid, profile_id, inc)
        record_breach_event(
            conn,
            bid,
            "discovered",
            f"Discovered via {source} metadata check.",
        )
        events.emit_event(
            conn,
            "breach_recorded",
            profile_id=profile_id,
            entity_type="breach_incident",
            entity_id=bid,
            summary=f"Breach incident recorded from {source} metadata.",
            dedup_suffix=f"init:{bid}",
        )

    if needs_enrichment and allow_enrichment_enqueue and not is_automation_paused(conn):
        enqueue_job(
            conn,
            job_type="breach_enrichment",
            profile_id=profile_id,
            payload={"profile_id": profile_id},
            total_items=max(1, len(new_ids)),
            priority=7,
        )

    return {
        "added": added,
        "updated": updated,
        "new_ids": new_ids,
        "stored_ids": stored_ids,
    }


def _upsert_breach_incidents(
    conn, profile_id: int, source: str, incidents: list[dict[str, Any]]
) -> int:
    return upsert_breach_incidents(
        conn, profile_id, source, incidents, allow_enrichment_enqueue=True
    )["added"]


def enrich_single_breach_incident(
    conn,
    breach_id: int,
    allow_network: bool = True,
    pace_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Enrich a single breach incident using zero-PII public catalog metadata."""
    row = conn.execute(
        "SELECT bi.*, p.place FROM breach_incidents bi "
        "JOIN profiles p ON p.id=bi.profile_id WHERE bi.id=?",
        (breach_id,),
    ).fetchone()
    if not row:
        raise KeyError("Breach incident not found")
    inc = dict(row)
    place = str(inc.get("place") or "default")
    raw_classes = json.loads(str(inc.get("raw_data_classes_json") or "[]"))
    data_classes = json.loads(str(inc.get("data_classes_json") or "[]"))
    disclosures = json.loads(str(inc.get("official_disclosures_json") or "[]"))
    enr_sources = json.loads(str(inc.get("enrichment_sources_json") or "[]"))

    cat_res = breaches.resolve_public_catalog_metadata(
        conn,
        inc["breach_name"],
        inc.get("breach_domain", ""),
        allow_network=allow_network,
        pace_fn=pace_fn,
        source=str(inc.get("source") or "xposedornot"),
        catalog_identifier=str(inc.get("catalog_identifier") or ""),
    )
    if cat_res.get("rate_limited"):
        return {
            "enriched": False,
            "rate_limited": True,
            "retry_after_seconds": int(cat_res.get("retry_after_seconds") or 60),
            "sources": enr_sources,
        }

    catalog_entry = cat_res.get("catalog_entry")
    for s in cat_res.get("enrichment_sources") or []:
        if s not in enr_sources:
            enr_sources.append(s)

    base = {
        **inc,
        "raw_data_classes": raw_classes,
        "data_classes": data_classes,
        "official_disclosures": disclosures,
    }
    merged = breach_intelligence.enrich_incident_fields(
        base, catalog_entry=catalog_entry, place=place, enrichment_sources=enr_sources
    )
    new_cats = (
        breaches.normalize_categories(
            merged.get("raw_data_classes") or merged.get("data_classes") or []
        )
        or data_classes
    )
    stamp = _now()
    new_status = (
        "enriched"
        if catalog_entry
        else (
            "partial"
            if merged.get("raw_data_classes") or merged.get("description")
            else "unavailable"
        )
    )
    conn.execute(
        "UPDATE breach_incidents SET "
        "affected_service=?, breach_domain=?, breach_date=?, discovery_date=?, "
        "raw_data_classes_json=?, data_classes_json=?, credential_exposure=?, password_risk=?, "
        "pwn_count=?, description=?, overlap_group_key=?, official_disclosures_json=?, "
        "official_resources_json=?, enrichment_status=?, enriched_at=?, enrichment_sources_json=?, "
        "explanation_summary=?, updated_at=? WHERE id=?",
        (
            merged.get("affected_service", ""),
            merged.get("breach_domain", ""),
            merged.get("breach_date", ""),
            merged.get("discovery_date", ""),
            json.dumps(merged.get("raw_data_classes") or []),
            json.dumps(new_cats),
            merged.get("credential_exposure", "unknown"),
            merged.get("password_risk", ""),
            int(merged.get("pwn_count") or 0),
            crypto.encrypt(merged.get("description", "")),
            merged.get("overlap_group_key", ""),
            json.dumps(merged.get("official_disclosures") or []),
            json.dumps(merged.get("official_resources") or []),
            new_status,
            stamp,
            json.dumps(enr_sources),
            crypto.encrypt(merged.get("explanation_summary", "")),
            stamp,
            breach_id,
        ),
    )
    sync_breach_remediation_and_links(
        conn,
        breach_id,
        int(inc["profile_id"]),
        {**merged, "data_classes": new_cats},
    )
    events.sync_breach_organization_and_relationships(conn, breach_id)
    record_breach_event(
        conn,
        breach_id,
        "enriched",
        f"Metadata enrichment completed ({new_status}).",
        detail=", ".join(enr_sources) if enr_sources else "local_deterministic",
    )
    events.emit_event(
        conn,
        "breach_enriched",
        profile_id=int(inc["profile_id"]),
        entity_type="breach_incident",
        entity_id=breach_id,
        summary=f"Breach metadata enrichment completed ({new_status}).",
        dedup_suffix=f"{new_status}:{stamp[:16]}",
    )
    return {
        "enriched": bool(catalog_entry),
        "rate_limited": False,
        "retry_after_seconds": 0,
        "sources": enr_sources,
        "enrichment_status": new_status,
    }


def _record_scan_finding(
    conn,
    job_id: int,
    profile_id: int,
    adapter_id: str,
    source_name: str,
    source_url: str,
    matched_identifier: str,
    summary: str,
    extracted_fields: dict[str, Any],
    exposed_categories: list[str],
    provenance: str,
) -> int:
    stamp = _now()
    cur = conn.execute(
        "INSERT INTO discovery_scan_findings(job_id,profile_id,adapter_id,source_name,source_url,matched_identifier,summary,extracted_fields_json,exposed_categories,status,provenance,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            job_id,
            profile_id,
            adapter_id,
            source_name[:120],
            crypto.encrypt(source_url[:1000]),
            crypto.encrypt(matched_identifier[:240]),
            crypto.encrypt(summary[:1000]),
            crypto.encrypt(json.dumps(extracted_fields)),
            ",".join(exposed_categories),
            "candidate",
            provenance,
            stamp,
            stamp,
        ),
    )
    return int(cur.lastrowid)


def _execute_auto_discovery_job(job: dict[str, Any]) -> None:
    job_id = int(job["id"])
    profile_id = int(job["profile_id"])
    payload = json.loads(str(job.get("payload_json") or "{}"))
    items: list[dict[str, Any]] = payload.get("items") or []
    start_index = int(job.get("completed_items") or 0)

    with db.transaction() as conn:
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (profile_id,)
        ).fetchone()
        if not prof:
            conn.execute(
                "UPDATE automation_jobs SET status='failed', error_class='invalid_target', "
                "error_detail='Profile no longer exists.', finished_at=?, updated_at=? WHERE id=?",
                (_now(), _now(), job_id),
            )
            return
        profile = dict(prof)
        hibp_key = db.get_integration_secret(conn, "hibp_api_key")

    findings_added = int(job.get("findings_count") or 0)
    completed = start_index

    for idx in range(start_index, len(items)):
        with db.transaction() as conn:
            if is_automation_paused(conn):
                conn.execute(
                    "UPDATE automation_jobs SET status='paused', completed_items=?, findings_count=?, updated_at=? WHERE id=?",
                    (completed, findings_added, _now(), job_id),
                )
                return
            st_row = conn.execute(
                "SELECT status FROM automation_jobs WHERE id=?", (job_id,)
            ).fetchone()
            if not st_row or st_row["status"] in ("paused", "cancelled"):
                return

        item = items[idx]
        provider_key = str(item.get("provider_key") or "generic")
        rem_cd = _provider_cooldown_remaining(provider_key)
        if rem_cd > 0:
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE automation_jobs SET status='rate_limited', completed_items=?, findings_count=?, "
                    "error_class='rate_limited', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                    (
                        completed,
                        findings_added,
                        f"Provider '{provider_key}' is in Retry-After cooldown ({int(rem_cd)}s remaining).",
                        _now_plus(int(rem_cd) + 1),
                        _now(),
                        job_id,
                    ),
                )
            return

        try:
            _pace_provider(provider_key)
        except ValueError as exc:
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE automation_jobs SET status='rate_limited', completed_items=?, findings_count=?, "
                    "error_class='rate_limited', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                    (
                        completed,
                        findings_added,
                        str(exc),
                        _now_plus(60),
                        _now(),
                        job_id,
                    ),
                )
            return
        kind = item.get("kind")

        if kind == "adapter":
            res = adapters.execute_adapter_check(
                item["adapter_id"], profile, str(item.get("identifier") or "")
            )
            outcome = res["outcome"]
            if outcome == "rate_limited":
                ra = int(res.get("retry_after_seconds") or 60)
                _set_provider_cooldown(provider_key, ra)
                with db.transaction() as conn:
                    conn.execute(
                        "UPDATE automation_jobs SET status='rate_limited', completed_items=?, findings_count=?, "
                        "error_class='rate_limited', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                        (
                            completed,
                            findings_added,
                            res["summary"],
                            _now_plus(ra),
                            _now(),
                            job_id,
                        ),
                    )
                    create_notification(
                        conn,
                        title=f"Discovery paused: {res['source_name']} rate limit",
                        body=f"{res['summary']} KITPro Privacy paused this provider and will resume after the Retry-After window.",
                        severity="warning",
                        category="automation",
                        profile_id=profile_id,
                        destination="Automation",
                        dedup_key=f"ratelimit:{job_id}:{provider_key}",
                    )
                return
            if outcome == "access_blocked":
                with db.transaction() as conn:
                    completed += 1
                    conn.execute(
                        "UPDATE automation_jobs SET completed_items=?, error_class='access_blocked', error_detail=?, updated_at=? WHERE id=?",
                        (completed, res["summary"], _now(), job_id),
                    )
                    create_notification(
                        conn,
                        title=f"Access restricted on {res['source_name']}",
                        body=f"{res['summary']} Manual inspection is available without bypassing protections.",
                        severity="warning",
                        category="discovery",
                        profile_id=profile_id,
                        destination="Privacy Discovery",
                        dedup_key=f"blocked:{job_id}:{item['adapter_id']}",
                    )
                continue
            if outcome == "transient_error":
                attempts = int(job.get("attempts") or 1)
                max_attempts = int(job.get("max_attempts") or 2)
                if attempts < max_attempts:
                    with db.transaction() as conn:
                        conn.execute(
                            "UPDATE automation_jobs SET status='queued', completed_items=?, findings_count=?, "
                            "error_class='transient_network', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                            (
                                completed,
                                findings_added,
                                f"{res['summary']} Scheduled bounded retry.",
                                _now_plus(10 * attempts),
                                _now(),
                                job_id,
                            ),
                        )
                    return
                with db.transaction() as conn:
                    completed += 1
                    conn.execute(
                        "UPDATE automation_jobs SET completed_items=?, error_class='transient_network', error_detail=?, updated_at=? WHERE id=?",
                        (completed, res["summary"], _now(), job_id),
                    )
                continue
            if outcome == "candidate_found":
                with db.transaction() as conn:
                    _record_scan_finding(
                        conn,
                        job_id=job_id,
                        profile_id=profile_id,
                        adapter_id=res["adapter_id"],
                        source_name=res["source_name"],
                        source_url=res.get("source_url", ""),
                        matched_identifier=res.get("matched_identifier", ""),
                        summary=res.get("summary", ""),
                        extracted_fields=res.get("extracted_fields") or {},
                        exposed_categories=res.get("exposed_categories")
                        or ["username"],
                        provenance=res.get("provenance", "automated_api"),
                    )
                    findings_added += 1
            completed += 1

        elif kind == "breach":
            src = item["source"]
            try:
                bres = breaches.execute_breach_check(
                    profile, src, hibp_key=hibp_key if src == "hibp" else ""
                )
                with db.transaction() as conn:
                    added = _upsert_breach_incidents(
                        conn, profile_id, src, bres["incidents"]
                    )
                    findings_added += added
                    if added > 0:
                        create_notification(
                            conn,
                            title=f"{added} new breach record(s) found",
                            body=bres["note"],
                            severity="action_required",
                            category="breach",
                            profile_id=profile_id,
                            destination="Data Breaches",
                            dedup_key=f"breach:{profile_id}:{src}:{added}",
                        )
            except ValueError as exc:
                msg = str(exc)
                if "rate limit" in msg.lower():
                    _set_provider_cooldown(provider_key, 60)
                    with db.transaction() as conn:
                        conn.execute(
                            "UPDATE automation_jobs SET status='rate_limited', completed_items=?, findings_count=?, "
                            "error_class='rate_limited', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                            (
                                completed,
                                findings_added,
                                msg,
                                _now_plus(60),
                                _now(),
                                job_id,
                            ),
                        )
                    return
                with db.transaction() as conn:
                    conn.execute(
                        "UPDATE automation_jobs SET error_class='auth_failed', error_detail=?, updated_at=? WHERE id=?",
                        (msg, _now(), job_id),
                    )
            completed += 1

        elif kind == "broker_lookup":
            lres = discovery.execute_controlled_lookup(
                item["target_url"], profile, item.get("disclosed_fields")
            )
            if lres.get("status") == "possible_match":
                with db.transaction() as conn:
                    _record_scan_finding(
                        conn,
                        job_id=job_id,
                        profile_id=profile_id,
                        adapter_id=f"broker:{item['broker_id']}",
                        source_name=item["destination_name"],
                        source_url=item["target_url"],
                        matched_identifier=profile.get("name", ""),
                        summary=lres.get("summary", "Potential public match found."),
                        extracted_fields={"broker_id": item["broker_id"]},
                        exposed_categories=["name"],
                        provenance="public_lookup",
                    )
                    findings_added += 1
            completed += 1
        else:
            completed += 1

        with db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET completed_items=?, findings_count=?, updated_at=? WHERE id=?",
                (completed, findings_added, _now(), job_id),
            )

    with db.transaction() as conn:
        conn.execute(
            "UPDATE automation_jobs SET status='completed', completed_items=?, findings_count=?, finished_at=?, updated_at=? WHERE id=?",
            (completed, findings_added, _now(), _now(), job_id),
        )
        create_notification(
            conn,
            title=f"Discovery scan finished ({findings_added} candidate finding(s))",
            body=(
                f"Checked {completed} authorized source(s) for {profile['name']}. "
                + (
                    "Review candidate matches in Privacy Discovery before confirming."
                    if findings_added > 0
                    else "No public matches were returned; absence is not proof of no data."
                )
            ),
            severity="action_required" if findings_added > 0 else "success",
            category="discovery",
            profile_id=profile_id,
            destination="Privacy Discovery",
            dedup_key=f"scan_done:{job_id}",
        )
        _audit(
            conn,
            "auto_discovery_completed",
            f"job:{job_id},completed:{completed},findings:{findings_added}",
        )


def _execute_breach_monitor_job(job: dict[str, Any]) -> None:
    job_id = int(job["id"])
    profile_id = int(job["profile_id"])
    payload = json.loads(str(job.get("payload_json") or "{}"))
    source = str(payload.get("source") or "xposedornot")
    with db.transaction() as conn:
        prof = conn.execute(
            "SELECT * FROM profiles WHERE id=?", (profile_id,)
        ).fetchone()
        if not prof:
            conn.execute(
                "UPDATE automation_jobs SET status='failed', error_class='invalid_target', "
                "error_detail='Profile not found.', finished_at=?, updated_at=? WHERE id=?",
                (_now(), _now(), job_id),
            )
            return
        profile = dict(prof)
        hibp_key = db.get_integration_secret(conn, "hibp_api_key")
        expected_digest = str(job.get("plan_digest") or "")
        if expected_digest:
            try:
                cur_plan = build_breach_monitor_plan(conn, profile_id, source)
            except ValueError as exc:
                conn.execute(
                    "UPDATE automation_jobs SET status='failed', error_class='auth_failed', "
                    "error_detail=?, finished_at=?, updated_at=? WHERE id=?",
                    (str(exc), _now(), _now(), job_id),
                )
                return
            if cur_plan["plan_digest"] != expected_digest:
                conn.execute(
                    "UPDATE automation_jobs SET status='failed', error_class='auth_failed', "
                    "error_detail='Profile email or destination changed; re-authorize breach monitoring.', "
                    "finished_at=?, updated_at=? WHERE id=?",
                    (_now(), _now(), job_id),
                )
                return
    try:
        _pace_provider(source)
        res = breaches.execute_breach_check(profile, source, hibp_key=hibp_key)
    except ValueError as exc:
        msg = str(exc)
        err_cls = (
            "rate_limited"
            if ("rate limit" in msg.lower() or "budget" in msg.lower())
            else "auth_failed"
        )
        if err_cls == "rate_limited":
            _set_provider_cooldown(source, 60)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET status=?, error_class=?, error_detail=?, next_run_at=?, finished_at=?, updated_at=? WHERE id=?",
                (
                    "rate_limited" if err_cls == "rate_limited" else "failed",
                    err_cls,
                    msg,
                    _now_plus(60) if err_cls == "rate_limited" else "",
                    "" if err_cls == "rate_limited" else _now(),
                    _now(),
                    job_id,
                ),
            )
        return
    with db.transaction() as conn:
        added = _upsert_breach_incidents(conn, profile_id, source, res["incidents"])
        conn.execute(
            "UPDATE automation_jobs SET status='completed', completed_items=1, findings_count=?, finished_at=?, updated_at=? WHERE id=?",
            (added, _now(), _now(), job_id),
        )
        if added > 0:
            create_notification(
                conn,
                title=f"Scheduled breach check: {added} new incident(s)",
                body=res["note"],
                severity="action_required",
                category="breach",
                profile_id=profile_id,
                destination="Data Breaches",
                dedup_key=f"sched_breach:{profile_id}:{source}:{added}",
            )


def _execute_exposure_recheck_job(job: dict[str, Any]) -> None:
    job_id = int(job["id"])
    profile_id = job.get("profile_id")
    with db.transaction() as conn:
        due = reminders.due_exposure_rechecks(
            conn, profile_id=int(profile_id) if profile_id else None
        )
        if due:
            create_notification(
                conn,
                title=f"{len(due)} exposure verification recheck(s) due",
                body="Verify whether previously removed or reported broker listings remain suppressed.",
                severity="action_required",
                category="discovery",
                profile_id=int(profile_id) if profile_id else None,
                destination="Privacy Discovery",
                dedup_key=f"recheck_due:{profile_id or 0}:{len(due)}",
            )
        conn.execute(
            "UPDATE automation_jobs SET status='completed', completed_items=1, findings_count=?, finished_at=?, updated_at=? WHERE id=?",
            (len(due), _now(), _now(), job_id),
        )


def _execute_imap_sync_job(job: dict[str, Any]) -> None:
    job_id = int(job["id"])
    if _IMAP_SYNC_CALLBACK is None:
        with db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET status='failed', error_class='internal_error', "
                "error_detail='IMAP sync handler is not registered.', finished_at=?, updated_at=? WHERE id=?",
                (_now(), _now(), job_id),
            )
        return
    try:
        res = _IMAP_SYNC_CALLBACK()
        imported = int(res.get("imported") or 0)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET status='completed', completed_items=1, findings_count=?, finished_at=?, updated_at=? WHERE id=?",
                (imported, _now(), _now(), job_id),
            )
            if imported > 0:
                create_notification(
                    conn,
                    title=f"Imported {imported} broker reply(ies)",
                    body="New plain-text responses were imported read-only for your review.",
                    severity="action_required",
                    category="correspondence",
                    destination="Inbox",
                    dedup_key=f"imap_imported:{job_id}:{imported}",
                )
    except Exception as exc:
        with db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET status='failed', error_class='transient_network', "
                "error_detail=?, finished_at=?, updated_at=? WHERE id=?",
                (str(exc)[:240], _now(), _now(), job_id),
            )


def _execute_breach_enrichment_job(job: dict[str, Any]) -> None:
    job_id = int(job["id"])
    profile_id = job.get("profile_id")
    with db.transaction() as conn:
        sql = "SELECT id FROM breach_incidents WHERE enrichment_status IN ('pending','unavailable')"
        args: list[Any] = []
        if profile_id:
            sql += " AND profile_id=?"
            args.append(int(profile_id))
        sql += " ORDER BY id ASC LIMIT 50"
        target_ids = [int(r["id"]) for r in conn.execute(sql, tuple(args)).fetchall()]
        conn.execute(
            "UPDATE automation_jobs SET total_items=?, updated_at=? WHERE id=?",
            (len(target_ids), _now(), job_id),
        )

    completed = 0
    enriched_count = 0
    for bid in target_ids:
        with db.transaction() as conn:
            if is_automation_paused(conn):
                conn.execute(
                    "UPDATE automation_jobs SET status='paused', completed_items=?, findings_count=?, updated_at=? WHERE id=?",
                    (completed, enriched_count, _now(), job_id),
                )
                return
            try:
                res = enrich_single_breach_incident(
                    conn, bid, allow_network=True, pace_fn=_pace_provider
                )
            except ValueError as exc:
                conn.execute(
                    "UPDATE automation_jobs SET status='rate_limited', completed_items=?, findings_count=?, "
                    "error_class='rate_limited', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                    (
                        completed,
                        enriched_count,
                        str(exc),
                        _now_plus(60),
                        _now(),
                        job_id,
                    ),
                )
                return
            if res.get("rate_limited"):
                ra = int(res.get("retry_after_seconds") or 60)
                _set_provider_cooldown("breach_catalog", ra)
                conn.execute(
                    "UPDATE automation_jobs SET status='rate_limited', completed_items=?, findings_count=?, "
                    "error_class='rate_limited', error_detail=?, next_run_at=?, updated_at=? WHERE id=?",
                    (
                        completed,
                        enriched_count,
                        f"Public breach catalog rate limit reached; retry in {ra}s.",
                        _now_plus(ra),
                        _now(),
                        job_id,
                    ),
                )
                return
            if res.get("enriched"):
                enriched_count += 1
            completed += 1
            conn.execute(
                "UPDATE automation_jobs SET completed_items=?, findings_count=?, updated_at=? WHERE id=?",
                (completed, enriched_count, _now(), job_id),
            )

    with db.transaction() as conn:
        conn.execute(
            "UPDATE automation_jobs SET status='completed', completed_items=?, findings_count=?, finished_at=?, updated_at=? WHERE id=?",
            (completed, enriched_count, _now(), _now(), job_id),
        )


def process_one_job() -> bool:
    """Claim and execute the highest-priority eligible queued/rate-limited job synchronously."""
    stamp = _now()
    with db.transaction() as conn:
        if is_automation_paused(conn):
            return False
        row = conn.execute(
            "SELECT * FROM automation_jobs "
            "WHERE ((status='queued' AND (next_run_at='' OR next_run_at<=?)) OR (status='rate_limited' AND next_run_at<=?)) "
            "ORDER BY priority ASC, id ASC LIMIT 1",
            (stamp, stamp),
        ).fetchone()
        if not row:
            return False
        job = dict(row)
        conn.execute(
            "UPDATE automation_jobs SET status='running', attempts=attempts+1, "
            "started_at=CASE WHEN started_at='' THEN ? ELSE started_at END, updated_at=? WHERE id=?",
            (stamp, stamp, job["id"]),
        )

    jtype = job["job_type"]
    try:
        if jtype == "auto_discovery_scan":
            _execute_auto_discovery_job(job)
        elif jtype == "breach_monitor":
            _execute_breach_monitor_job(job)
        elif jtype == "breach_enrichment":
            _execute_breach_enrichment_job(job)
        elif jtype == "exposure_recheck":
            _execute_exposure_recheck_job(job)
        elif jtype == "imap_sync":
            _execute_imap_sync_job(job)
        elif jtype == "reminder_scan":
            created = reminders.scan()
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE automation_jobs SET status='completed', completed_items=1, findings_count=?, finished_at=?, updated_at=? WHERE id=?",
                    (created, _now(), _now(), job["id"]),
                )
        else:
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE automation_jobs SET status='failed', error_class='invalid_target', "
                    "error_detail=?, finished_at=?, updated_at=? WHERE id=?",
                    (f"Unknown job_type '{jtype}'", _now(), _now(), job["id"]),
                )
    except Exception as exc:
        with db.transaction() as conn:
            conn.execute(
                "UPDATE automation_jobs SET status='failed', error_class='internal_error', "
                "error_detail=?, finished_at=?, updated_at=? WHERE id=?",
                (str(exc)[:240], _now(), _now(), job["id"]),
            )
    return True


def tick_schedules() -> int:
    """Enqueue due recurring schedules without duplicating active jobs."""
    stamp = _now()
    enqueued = 0
    with db.transaction() as conn:
        if is_automation_paused(conn):
            return 0
        due = db.rows(
            conn,
            "SELECT * FROM automation_schedules WHERE enabled=1 AND (next_run_at='' OR next_run_at<=?) ORDER BY id ASC",
            (stamp,),
        )
        for sched in due:
            cfg = json.loads(str(sched.get("config_json") or "{}"))
            stype = sched["schedule_type"]
            pid = sched.get("profile_id")
            if stype == "auto_discovery_scan" and pid:
                try:
                    plan = build_auto_discovery_plan(
                        conn,
                        int(pid),
                        cfg.get("adapter_ids"),
                        cfg.get("breach_sources"),
                        cfg.get("broker_ids"),
                    )
                    if plan["planned_count"] > 0 and plan["plan_digest"] == sched.get(
                        "plan_digest"
                    ):
                        enqueue_auto_discovery_scan(
                            conn,
                            int(pid),
                            cfg.get("adapter_ids"),
                            cfg.get("breach_sources"),
                            cfg.get("broker_ids"),
                            plan["plan_digest"],
                        )
                        enqueued += 1
                    else:
                        conn.execute(
                            "UPDATE automation_schedules SET enabled=0, last_status='reauth_required', updated_at=? WHERE id=?",
                            (stamp, sched["id"]),
                        )
                        create_notification(
                            conn,
                            title="Recurring discovery schedule requires re-authorization",
                            body="Profile identifiers or targets changed since you approved this schedule. Review and re-authorize it in Automation.",
                            severity="warning",
                            category="automation",
                            profile_id=int(pid),
                            destination="Automation",
                            dedup_key=f"reauth:{sched['id']}",
                        )
                        _audit(
                            conn,
                            "schedule_reauth_required",
                            f"schedule:{sched['id']},type:{stype}",
                        )
                        continue
                except (ValueError, PermissionError, FileExistsError, KeyError):
                    pass
            elif stype == "breach_monitor" and pid:
                source = str(cfg.get("source") or "xposedornot")
                try:
                    plan = build_breach_monitor_plan(conn, int(pid), source)
                    if not plan["ready"] or plan["plan_digest"] != sched.get(
                        "plan_digest"
                    ):
                        conn.execute(
                            "UPDATE automation_schedules SET enabled=0, last_status='reauth_required', updated_at=? WHERE id=?",
                            (stamp, sched["id"]),
                        )
                        create_notification(
                            conn,
                            title="Recurring breach monitor requires re-authorization",
                            body="Profile email or provider configuration changed since approval. Re-authorize this schedule in Automation.",
                            severity="warning",
                            category="automation",
                            profile_id=int(pid),
                            destination="Automation",
                            dedup_key=f"reauth:{sched['id']}",
                        )
                        _audit(
                            conn,
                            "schedule_reauth_required",
                            f"schedule:{sched['id']},type:{stype}",
                        )
                        continue
                    enqueue_job(
                        conn,
                        job_type=stype,
                        profile_id=int(pid),
                        payload=cfg,
                        plan_digest=plan["plan_digest"],
                        total_items=1,
                        priority=6,
                    )
                    enqueued += 1
                except (ValueError, KeyError):
                    conn.execute(
                        "UPDATE automation_schedules SET enabled=0, last_status='reauth_required', updated_at=? WHERE id=?",
                        (stamp, sched["id"]),
                    )
                    continue
            else:
                enqueue_job(
                    conn,
                    job_type=stype,
                    profile_id=int(pid) if pid else None,
                    payload=cfg,
                    plan_digest=str(sched.get("plan_digest") or ""),
                    total_items=1,
                    priority=6,
                )
                enqueued += 1
            cadence_sec = max(3600, int(sched.get("cadence_hours") or 168) * 3600)
            conn.execute(
                "UPDATE automation_schedules SET last_run_at=?, next_run_at=?, last_status='queued', updated_at=? WHERE id=?",
                (stamp, _now_plus(cadence_sec), stamp, sched["id"]),
            )
    return enqueued


async def scheduler_loop() -> None:
    """Background async loop for recurring schedules, hourly reminders, and queued jobs."""
    last_reminder_mono = 0.0
    while True:
        try:
            now_mono = time.monotonic()
            if now_mono - last_reminder_mono >= 3600.0:
                await asyncio.to_thread(reminders.scan)
                last_reminder_mono = now_mono
            await asyncio.to_thread(tick_schedules)
            # Drain up to 5 queued jobs per tick without blocking the event loop.
            for _ in range(5):
                did_work = await asyncio.to_thread(process_one_job)
                if not did_work:
                    break
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(_tick_seconds())
