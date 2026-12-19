"""Persistent, idempotent domain event log and cross-feature coordination."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from . import crypto, db, privacy_intelligence


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def emit_event(
    conn,
    event_type: str,
    profile_id: int | None = None,
    entity_type: str = "",
    entity_id: str | int = "",
    summary: str = "",
    payload: dict[str, Any] | None = None,
    dedup_suffix: str = "",
) -> int | None:
    """Record an idempotent, encrypted-payload domain event without PII in summary."""
    stamp = _now()
    eid_str = str(entity_id)
    if dedup_suffix:
        raw_key = (
            f"{event_type}:{profile_id or 0}:{entity_type}:{eid_str}:{dedup_suffix}"
        )
    else:
        raw_key = f"{event_type}:{profile_id or 0}:{entity_type}:{eid_str}:{stamp}"
    event_key = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:40]
    cur = conn.execute(
        "INSERT OR IGNORE INTO domain_events(event_key,event_type,profile_id,entity_type,entity_id,summary,payload_json,processed_at,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            event_key,
            event_type[:64],
            profile_id,
            entity_type[:48],
            eid_str[:64],
            summary[:240],
            crypto.encrypt(json.dumps(payload or {})),
            stamp,
            stamp,
        ),
    )
    if cur.rowcount == 0:
        return None
    return int(cur.lastrowid)


def list_events(
    conn, profile_id: int | None = None, limit: int = 30
) -> list[dict[str, Any]]:
    where = "WHERE de.profile_id=?" if profile_id is not None else ""
    args: list[Any] = [profile_id] if profile_id is not None else []
    args.append(max(1, min(limit, 100)))
    return db.rows(
        conn,
        f"SELECT de.id, de.event_type, de.profile_id, p.name profile_name, de.entity_type, de.entity_id, de.summary, de.created_at "
        f"FROM domain_events de LEFT JOIN profiles p ON p.id=de.profile_id {where} "
        f"ORDER BY de.id DESC LIMIT ?",
        tuple(args),
    )


def sync_breach_organization_and_relationships(conn, breach_id: int) -> dict[str, Any]:
    """Classify a breach's organization, upsert organizations, and create suggested broker relationships."""
    row = conn.execute(
        "SELECT * FROM breach_incidents WHERE id=?", (breach_id,)
    ).fetchone()
    if not row:
        return {"organization_type": "unknown", "matched_brokers": []}
    inc = dict(row)
    profile_id = int(inc["profile_id"])
    svc = str(inc.get("affected_service") or inc.get("breach_name") or "").strip()
    dom = str(inc.get("breach_domain") or "").strip()
    desc = str(inc.get("description") or "").strip()
    raw_classes = json.loads(str(inc.get("raw_data_classes_json") or "[]"))

    active_brokers = db.rows(
        conn, "SELECT id, name, website, rights_url FROM brokers WHERE active=1"
    )
    broker_matches = privacy_intelligence.match_organization_to_brokers(
        svc, dom, active_brokers
    )
    primary_broker = broker_matches[0] if broker_matches else None
    org_info = privacy_intelligence.classify_organization(
        svc, dom, desc, raw_classes, broker_match=primary_broker
    )
    stamp = _now()
    existing_org = conn.execute(
        "SELECT aliases_json FROM organizations WHERE org_key=?",
        (org_info["organization_key"],),
    ).fetchone()
    aliases: list[str] = []
    if existing_org:
        try:
            aliases = [
                str(a).strip()
                for a in json.loads(str(existing_org["aliases_json"] or "[]"))
                if str(a).strip()
            ]
        except Exception:
            aliases = []
    new_alias = str(inc.get("breach_name") or "").strip()
    if new_alias and new_alias.lower() not in {a.lower() for a in aliases}:
        aliases.append(new_alias)
    aliases = aliases[:25]

    conn.execute(
        "INSERT INTO organizations(org_key,display_name,primary_domain,aliases_json,organization_type,broker_id,classification_confidence,rationale,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(org_key) DO UPDATE SET "
        "primary_domain=CASE WHEN organizations.primary_domain='' THEN excluded.primary_domain ELSE organizations.primary_domain END, "
        "aliases_json=excluded.aliases_json, "
        "organization_type=CASE WHEN organizations.organization_type='unknown' THEN excluded.organization_type ELSE organizations.organization_type END, "
        "broker_id=CASE WHEN organizations.broker_id='' THEN excluded.broker_id ELSE organizations.broker_id END, "
        "rationale=CASE WHEN organizations.rationale='' THEN excluded.rationale ELSE organizations.rationale END, "
        "updated_at=excluded.updated_at",
        (
            org_info["organization_key"],
            svc[:160],
            privacy_intelligence._normalize_domain(dom),
            json.dumps(aliases),
            org_info["organization_type"],
            primary_broker["broker_id"] if primary_broker else "",
            org_info["confidence"],
            org_info["rationale"],
            stamp,
            stamp,
        ),
    )

    conn.execute(
        "UPDATE breach_incidents SET organization_type=?, organization_key=?, classification_rationale=?, implies_user_account=? WHERE id=?",
        (
            org_info["organization_type"],
            org_info["organization_key"],
            org_info["rationale"],
            1 if org_info["implies_user_account"] else 0,
            breach_id,
        ),
    )

    conn.execute(
        "INSERT OR IGNORE INTO privacy_relationships(profile_id,source_type,source_id,target_type,target_id,relationship_type,status,confidence,provenance,explanation,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            profile_id,
            "breach_incident",
            str(breach_id),
            "organization",
            org_info["organization_key"],
            "involves_organization",
            "confirmed",
            org_info["confidence"],
            "privacy_intelligence.v1",
            org_info["rationale"],
            stamp,
            stamp,
        ),
    )

    for bm in broker_matches:
        conn.execute(
            "INSERT OR IGNORE INTO privacy_relationships(profile_id,source_type,source_id,target_type,target_id,relationship_type,status,confidence,provenance,explanation,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                profile_id,
                "breach_incident",
                str(breach_id),
                "broker",
                bm["broker_id"],
                "matches_broker",
                "suggested",
                bm["confidence"],
                "broker_registry_match",
                bm["match_reason"],
                stamp,
                stamp,
            ),
        )

    return {"organization": org_info, "matched_brokers": broker_matches}


def invalidate_stale_schedules_for_profile(
    conn, profile_id: int, build_auto_plan_fn, build_breach_plan_fn
) -> int:
    """Disable enabled recurring schedules whose plan_digest no longer matches after a profile change."""
    stamp = _now()
    invalidated = 0
    rows = db.rows(
        conn,
        "SELECT * FROM automation_schedules WHERE profile_id=? AND enabled=1",
        (profile_id,),
    )
    for sched in rows:
        cfg = json.loads(str(sched.get("config_json") or "{}"))
        stype = sched["schedule_type"]
        mismatch = False
        try:
            if stype == "auto_discovery_scan":
                plan = build_auto_plan_fn(
                    conn,
                    profile_id,
                    cfg.get("adapter_ids"),
                    cfg.get("breach_sources"),
                    cfg.get("broker_ids"),
                )
                mismatch = plan["plan_digest"] != sched.get("plan_digest")
            elif stype == "breach_monitor":
                plan = build_breach_plan_fn(
                    conn, profile_id, str(cfg.get("source") or "xposedornot")
                )
                mismatch = (not plan["ready"]) or (
                    plan["plan_digest"] != sched.get("plan_digest")
                )
        except (ValueError, KeyError):
            mismatch = True
        if mismatch:
            conn.execute(
                "UPDATE automation_schedules SET enabled=0, last_status='reauth_required', updated_at=? WHERE id=?",
                (stamp, sched["id"]),
            )
            emit_event(
                conn,
                "monitoring_authorization_invalidated",
                profile_id=profile_id,
                entity_type="automation_schedule",
                entity_id=sched["id"],
                summary="Recurring monitoring schedule paused for re-authorization after profile change.",
                dedup_suffix=stamp[:16],
            )
            invalidated += 1
    return invalidated
