"""Deterministic, zero-network correspondence intelligence and custom opt-out drafting."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from . import db, engine, reminders

_CASE_REF_RE = re.compile(
    r"\b(?:ticket|case|request|reference|ref|confirmation)\s*(?:id|no\.?|number|#|:)?\s*[:#-]?\s*([A-Z0-9][A-Z0-9-]{2,28})\b",
    re.IGNORECASE,
)
_DEADLINE_RE = re.compile(
    r"\b(\d{1,3}\s+(?:calendar\s+|business\s+)?days?|\d{4}-\d{2}-\d{2})\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)

_VERIFICATION_CUES: tuple[tuple[str, str], ...] = (
    ("government id", "Requests government-issued ID"),
    ("photo id", "Requests photo ID"),
    ("driver's license", "Requests driver's license"),
    ("drivers license", "Requests driver's license"),
    ("passport", "Requests passport"),
    ("utility bill", "Requests utility bill"),
    ("confirm your email", "Requests email confirmation"),
    ("verification link", "Includes verification link"),
    ("verify your identity", "Requests identity verification"),
    ("additional address", "Requests additional address"),
    ("phone number", "Requests phone number"),
)


def analyze_broker_response(
    body: str, classification: str, broker_name: str = ""
) -> dict[str, Any]:
    """Deterministically extract case references, deadlines, verification cues, and next steps."""
    text = str(body or "")
    low = text.lower()

    case_refs: list[str] = []
    for match in _CASE_REF_RE.finditer(text):
        token = match.group(1).strip()
        if token and token not in case_refs and len(case_refs) < 5:
            case_refs.append(token)

    deadlines: list[str] = []
    for match in _DEADLINE_RE.finditer(text):
        token = re.sub(r"\s+", " ", match.group(1).strip())
        if token and token not in deadlines and len(deadlines) < 5:
            deadlines.append(token)

    verification_reqs: list[str] = []
    for phrase, label in _VERIFICATION_CUES:
        if phrase in low and label not in verification_reqs:
            verification_reqs.append(label)

    urls = _URL_RE.findall(text)
    untrusted_links_count = len(urls)

    cls = (classification or "unknown").strip().lower()
    suggested_draft_kind = ""
    if cls in ("wants_id", "verify", "identity_verification", "needs_verification"):
        suggested_draft_kind = "wants_id"
        recommended_action = (
            "Broker requested identity verification. Prepare a minimized verification reply "
            "without sending sensitive ID documents unless legally required."
        )
    elif cls == "wants_details":
        suggested_draft_kind = "wants_details"
        recommended_action = (
            "Broker requested additional locating details. Prepare a minimized clarification "
            "draft with only the minimum fields needed."
        )
    elif cls == "use_form":
        suggested_draft_kind = "use_form"
        recommended_action = (
            "Broker directed you to a web opt-out form. Record form steps or prepare a reply "
            "requesting email processing if the form is inaccessible."
        )
    elif cls in ("done", "suppressed", "confirm", "deleted", "completed"):
        suggested_draft_kind = ""
        recommended_action = (
            "Broker reported completion/suppression. Schedule an independent public listing check "
            "in 14-30 days to verify removal and watch for reappearance."
        )
    elif cls in ("refused", "deny", "denied", "rejected"):
        suggested_draft_kind = "refused"
        recommended_action = (
            "Broker refused or disputed the request. Prepare a statutory objection/escalation draft "
            "citing your jurisdiction's deletion rights."
        )
    elif cls in ("received", "ack", "acknowledged", "in_progress"):
        suggested_draft_kind = "followup"
        recommended_action = (
            "Broker acknowledged receipt. Track the compliance deadline and prepare a follow-up "
            "if no completion notice arrives in time."
        )
    elif cls in ("bounced", "moved"):
        suggested_draft_kind = ""
        recommended_action = (
            "Delivery bounced or address moved. Check the broker's official website/rights URL "
            "for an updated privacy contact or web form."
        )
    elif cls == "no_record":
        suggested_draft_kind = ""
        recommended_action = (
            "Broker reported no record found. Review any existing public listing evidence before "
            "closing or re-checking."
        )
    else:
        suggested_draft_kind = "followup"
        recommended_action = (
            "Review the plain-text message manually, update the classification if needed, and "
            "prepare a follow-up draft if action is required."
        )

    safety_warning = ""
    if untrusted_links_count > 0:
        safety_warning = (
            f"Detected {untrusted_links_count} URL(s) in untrusted incoming mail. "
            "Inspect the exact domain before opening any link."
        )
    elif any(
        "ID" in req or "license" in req or "passport" in req
        for req in verification_reqs
    ):
        safety_warning = (
            "Message mentions identity documents. Never upload unredacted government IDs "
            "unless you have verified the recipient and legal necessity."
        )

    return {
        "broker_name": broker_name,
        "case_references": case_refs,
        "mentioned_deadlines": deadlines,
        "verification_requirements": verification_reqs,
        "untrusted_links_count": untrusted_links_count,
        "safety_warning": safety_warning,
        "recommended_action": recommended_action,
        "suggested_draft_kind": suggested_draft_kind,
    }


def build_custom_exposure_draft(
    profile: dict[str, Any], custom_exposure: dict[str, Any]
) -> tuple[str, str]:
    """Generate a minimized local statutory deletion/opt-out draft for a custom exposure source."""
    site_name = str(custom_exposure.get("site_name") or "Data Controller").strip()
    source_url = str(custom_exposure.get("source_url") or "").strip()
    place_key = str(profile.get("place") or "default").strip()
    places_map = {p["key"]: p["name"] for p in engine.places()}
    place_label = places_map.get(place_key, place_key or "applicable privacy law")

    name = str(profile.get("name") or "").strip()
    email = str(profile.get("email") or "").strip()
    location_parts = [
        str(profile.get(f) or "").strip()
        for f in ("city", "region", "country")
        if str(profile.get(f) or "").strip()
    ]

    subject = f"Personal Data Deletion and Opt-Out Request — {name or 'Data Subject'}"
    lines = [
        f"To the Privacy / Data Protection Team at {site_name},",
        "",
        (
            f"I am writing to exercise my personal data deletion and opt-out rights under "
            f"applicable privacy law ({place_label})."
        ),
        "",
        "Observed public listing / source:",
        f"- Site: {site_name}",
    ]
    if source_url:
        lines.append(f"- Listing URL: {source_url}")
    lines.extend(
        [
            "",
            "Minimum identifying details to locate and suppress my record:",
            f"- Name: {name}",
            f"- Email: {email}",
        ]
    )
    if location_parts:
        lines.append(f"- General location: {', '.join(location_parts)}")
    lines.extend(
        [
            "",
            (
                "Please delete or suppress all personal information associated with this listing "
                "from your public directory and underlying databases, and confirm completion in writing."
            ),
            "",
            "Sincerely,",
            name or "Data Subject",
        ]
    )
    return subject, "\n".join(lines)


def build_unified_recommendations(
    conn,
    profile_id: int | None = None,
    mail_safety: dict[str, Any] | None = None,
    include_resolved: bool = False,
) -> dict[str, Any]:
    """Build deterministic, evidence-backed next-step recommendations across all privacy features."""
    items: list[dict[str, Any]] = []
    args = (profile_id,) if profile_id is not None else ()
    p_filter = "AND e.profile_id=?" if profile_id is not None else ""
    now_iso = datetime.now(timezone.utc).isoformat()

    if mail_safety and mail_safety.get("delivery_suspended"):
        items.append(
            {
                "id": "mail-suspended",
                "priority": "high",
                "category": "mailbox",
                "title": "Mail delivery is paused after a provider restriction",
                "detail": mail_safety.get("suspension_reason")
                or "Review delivery diagnostics in Settings before resuming.",
                "reason": "SMTP safety state is currently suspended.",
                "destination": "settings",
                "action_label": "Review Mail Safety",
                "profile_id": profile_id,
                "related_entity_type": "mailbox",
                "related_entity_id": None,
            }
        )

    f_where = "WHERE f.status='candidate'" + (
        " AND f.profile_id=?" if profile_id is not None else ""
    )
    cand_count = conn.execute(
        f"SELECT COUNT(*) FROM discovery_scan_findings f {f_where}", args
    ).fetchone()[0]
    if cand_count:
        items.append(
            {
                "id": "scan-candidates-pending",
                "priority": "high",
                "category": "discovery",
                "title": f"{cand_count} automated discovery finding(s) awaiting your review",
                "detail": "Confirm genuine matches as exposures or online accounts, or dismiss false positives.",
                "reason": f"{cand_count} candidate finding(s) remain unreviewed in Privacy Discovery.",
                "destination": "discovery",
                "action_label": "Review Findings",
                "profile_id": profile_id,
                "related_entity_type": "discovery_scan_findings",
                "related_entity_id": None,
            }
        )

    j_where = "WHERE j.status IN ('rate_limited','interrupted')" + (
        " AND j.profile_id=?" if profile_id is not None else ""
    )
    stalled_jobs = conn.execute(
        f"SELECT COUNT(*) FROM automation_jobs j {j_where}", args
    ).fetchone()[0]
    if stalled_jobs:
        items.append(
            {
                "id": "automation-stalled",
                "priority": "high",
                "category": "automation",
                "title": f"{stalled_jobs} background job(s) paused or rate-limited",
                "detail": "Inspect Retry-After cooldowns or restart-interrupted tasks in Automation.",
                "reason": f"{stalled_jobs} job(s) in rate_limited or interrupted state.",
                "destination": "automation",
                "action_label": "Open Automation",
                "profile_id": profile_id,
                "related_entity_type": "automation_jobs",
                "related_entity_id": None,
            }
        )

    s_where = "WHERE s.last_status='reauth_required'" + (
        " AND s.profile_id=?" if profile_id is not None else ""
    )
    reauth_scheds = conn.execute(
        f"SELECT COUNT(*) FROM automation_schedules s {s_where}", args
    ).fetchone()[0]
    if reauth_scheds:
        items.append(
            {
                "id": "schedules-reauth-required",
                "priority": "high",
                "category": "automation",
                "title": f"{reauth_scheds} recurring schedule(s) require re-authorization",
                "detail": "Profile identifiers or provider settings changed since approval.",
                "reason": f"{reauth_scheds} schedule(s) paused with status reauth_required.",
                "destination": "automation",
                "action_label": "Re-Authorize Schedule",
                "profile_id": profile_id,
                "related_entity_type": "automation_schedules",
                "related_entity_id": None,
            }
        )

    for row in db.rows(
        conn,
        f"SELECT e.id, e.profile_id, b.name broker_name, p.name profile_name FROM exposures e "
        f"JOIN brokers b ON b.id=e.broker_id JOIN profiles p ON p.id=e.profile_id "
        f"WHERE e.status='reappeared' {p_filter} ORDER BY e.updated_at DESC LIMIT 10",
        args,
    ):
        items.append(
            {
                "id": f"reappeared-{row['id']}",
                "priority": "high",
                "category": "reappearance",
                "title": f"Reappeared listing at {row['broker_name']}",
                "detail": f"Profile: {row['profile_name']}. Record reappeared after prior removal.",
                "reason": "Exposure status is 'reappeared' after a previous removal.",
                "destination": "discovery",
                "action_label": "Review Reappearance",
                "profile_id": row["profile_id"],
                "related_entity_type": "exposure",
                "related_entity_id": row["id"],
            }
        )

    for row in db.rows(
        conn,
        f"SELECT e.id, e.profile_id, b.name broker_name, p.name profile_name FROM exposures e "
        f"JOIN brokers b ON b.id=e.broker_id JOIN profiles p ON p.id=e.profile_id "
        f"WHERE e.status='possible_match' {p_filter} ORDER BY e.updated_at DESC LIMIT 10",
        args,
    ):
        items.append(
            {
                "id": f"possible-{row['id']}",
                "priority": "high",
                "category": "discovery",
                "title": f"Possible exposure match at {row['broker_name']}",
                "detail": f"Profile: {row['profile_name']}. Human confirmation required.",
                "reason": "Exposure status is 'possible_match' awaiting human verification.",
                "destination": "discovery",
                "action_label": "Confirm or Reject",
                "profile_id": row["profile_id"],
                "related_entity_type": "exposure",
                "related_entity_id": row["id"],
            }
        )

    br_where = "WHERE bi.status IN ('open','in_progress')" + (
        " AND bi.profile_id=?" if profile_id is not None else ""
    )
    for row in db.rows(
        conn,
        f"SELECT bi.id, bi.profile_id, bi.breach_name, bi.affected_service, bi.status, "
        f"bi.credential_exposure, p.name profile_name, "
        f"(SELECT COUNT(*) FROM breach_remediation_steps bs WHERE bs.breach_id=bi.id AND bs.status='pending' AND bs.priority='high') high_pending "
        f"FROM breach_incidents bi JOIN profiles p ON p.id=bi.profile_id {br_where} "
        f"ORDER BY CASE WHEN bi.credential_exposure IN ('plaintext_or_weak','hashed_or_encrypted','passwords_reported') THEN 0 ELSE 1 END, "
        f"bi.updated_at DESC LIMIT 10",
        args,
    ):
        cred = str(row.get("credential_exposure") or "unknown")
        has_cred = cred in (
            "plaintext_or_weak",
            "hashed_or_encrypted",
            "passwords_reported",
        )
        high_pending = int(row.get("high_pending") or 0)
        svc = row.get("affected_service") or row["breach_name"]
        if has_cred:
            prio = "high"
            reason = f"Incident status is '{row['status']}' with credential exposure '{cred}' and {high_pending} high-priority step(s) pending."
            detail = f"Profile: {row['profile_name']}. Passwords reported — prioritize unique password & MFA checklist."
        else:
            prio = "high" if row["status"] == "open" else "medium"
            reason = f"Incident status is '{row['status']}' awaiting review or checklist completion."
            detail = f"Profile: {row['profile_name']}. Review reported categories and complete relevant checklist steps."
        items.append(
            {
                "id": f"breach-{row['id']}",
                "priority": prio,
                "category": "breach",
                "title": f"Unresolved breach: {svc}",
                "detail": detail,
                "reason": reason,
                "destination": "breaches",
                "action_label": "Open Remediation",
                "profile_id": row["profile_id"],
                "related_entity_type": "breach_incident",
                "related_entity_id": row["id"],
            }
        )

    link_where = "WHERE bal.link_status='suggested'" + (
        " AND bi.profile_id=?" if profile_id is not None else ""
    )
    suggested_links = conn.execute(
        f"SELECT COUNT(*) FROM breach_account_links bal JOIN breach_incidents bi ON bi.id=bal.breach_id {link_where}",
        args,
    ).fetchone()[0]
    if suggested_links:
        items.append(
            {
                "id": "breach-account-links-suggested",
                "priority": "medium",
                "category": "breach",
                "title": f"{suggested_links} suggested breach-to-account link(s) to confirm",
                "detail": "Confirm whether you hold an account with the matched service or dismiss the suggestion.",
                "reason": f"{suggested_links} candidate breach_account_links row(s) in 'suggested' state.",
                "destination": "breaches",
                "action_label": "Review Account Links",
                "profile_id": profile_id,
                "related_entity_type": "breach_account_links",
                "related_entity_id": None,
            }
        )

    for row in db.rows(
        conn,
        f"SELECT e.id, e.profile_id, b.name broker_name, p.name profile_name FROM exposures e "
        f"JOIN brokers b ON b.id=e.broker_id JOIN profiles p ON p.id=e.profile_id "
        f"WHERE e.status='confirmed_exposure' {p_filter} "
        f"AND NOT EXISTS (SELECT 1 FROM requests r WHERE r.profile_id=e.profile_id AND r.broker_id=e.broker_id) "
        f"ORDER BY e.updated_at DESC LIMIT 10",
        args,
    ):
        items.append(
            {
                "id": f"confirmed-noreq-{row['id']}",
                "priority": "medium",
                "category": "removal",
                "title": f"Confirmed exposure at {row['broker_name']} has no removal request",
                "detail": f"Profile: {row['profile_name']}. Prepare a targeted, minimized request.",
                "reason": "Exposure is confirmed_exposure with no corresponding removal request.",
                "destination": "campaigns",
                "action_label": "Prepare Removal",
                "profile_id": row["profile_id"],
                "related_entity_type": "exposure",
                "related_entity_id": row["id"],
            }
        )

    req_filter = "AND r.profile_id=?" if profile_id is not None else ""
    drafts = conn.execute(
        f"SELECT COUNT(*) FROM requests r WHERE r.status='draft' {req_filter}", args
    ).fetchone()[0]
    if drafts:
        items.append(
            {
                "id": "drafts-pending",
                "priority": "medium",
                "category": "requests",
                "title": f"{drafts} removal draft(s) awaiting individual review",
                "detail": "Inspect recipient, disclosure preview, and approve before sending or exporting.",
                "reason": f"{drafts} request(s) remain in 'draft' status.",
                "destination": "requests",
                "action_label": "Review Drafts",
                "profile_id": profile_id,
                "related_entity_type": "requests",
                "related_entity_id": None,
            }
        )

    resp_count = conn.execute(
        f"SELECT COUNT(*) FROM responses rp JOIN requests r ON r.id=rp.request_id "
        f"WHERE r.status='responded' AND rp.classification IN ('wants_id','wants_details','refused','use_form') {req_filter}",
        args,
    ).fetchone()[0]
    if resp_count:
        items.append(
            {
                "id": "correspondence-actionable",
                "priority": "medium",
                "category": "correspondence",
                "title": f"{resp_count} broker reply(ies) require follow-up action",
                "detail": "Brokers requested verification, additional details, web form submission, or refused.",
                "reason": f"{resp_count} actionable classification(s) on requests in 'responded' status.",
                "destination": "inbox",
                "action_label": "Review Inbox",
                "profile_id": profile_id,
                "related_entity_type": "responses",
                "related_entity_id": None,
            }
        )

    due_steps = reminders.due_remediation_steps(conn, profile_id)
    if due_steps:
        items.append(
            {
                "id": "due-remediation-steps",
                "priority": "medium",
                "category": "breach",
                "title": f"{len(due_steps)} deferred breach remediation step(s) are now due",
                "detail": "Revisit deferred security actions on open or in-progress breaches.",
                "reason": f"{len(due_steps)} remediation step(s) reached deferred_until date.",
                "destination": "breaches",
                "action_label": "Review Checklist",
                "profile_id": profile_id,
                "related_entity_type": "breach_remediation_steps",
                "related_entity_id": None,
            }
        )

    due_exp = reminders.due_exposure_rechecks(conn, profile_id)
    if due_exp:
        items.append(
            {
                "id": "due-rechecks",
                "priority": "medium",
                "category": "reappearance",
                "title": f"{len(due_exp)} exposure recheck(s) due",
                "detail": "Verify whether previously checked listings remain removed.",
                "reason": f"{len(due_exp)} exposure(s) reached recheck_due_at.",
                "destination": "discovery",
                "action_label": "Verify Listings",
                "profile_id": profile_id,
                "related_entity_type": "exposures",
                "related_entity_id": None,
            }
        )

    due_br = reminders.due_breach_reviews(conn, profile_id)
    if due_br:
        items.append(
            {
                "id": "due-breach-reviews",
                "priority": "low",
                "category": "breach",
                "title": f"{len(due_br)} breach review reminder(s) due",
                "detail": "Confirm remediation steps were completed.",
                "reason": f"{len(due_br)} unresolved breach(es) reached recheck_due_at.",
                "destination": "breaches",
                "action_label": "Review Breaches",
                "profile_id": profile_id,
                "related_entity_type": "breach_incidents",
                "related_entity_id": None,
            }
        )

    due_acc = reminders.due_account_reviews(conn, profile_id)
    if due_acc:
        items.append(
            {
                "id": "due-account-reviews",
                "priority": "low",
                "category": "accounts",
                "title": f"{len(due_acc)} online account review(s) due",
                "detail": "Review privacy settings, data exports, or closure requests.",
                "reason": f"{len(due_acc)} online account(s) reached recheck_due_at.",
                "destination": "accounts",
                "action_label": "Review Accounts",
                "profile_id": profile_id,
                "related_entity_type": "online_accounts",
                "related_entity_id": None,
            }
        )

    # Broker-matched breaches ready for Privacy Discovery
    rel_where = "AND bi.profile_id=?" if profile_id is not None else ""
    for row in db.rows(
        conn,
        f"SELECT pr.id rel_id, bi.id breach_id, bi.profile_id, bi.breach_name, b.name broker_name "
        f"FROM privacy_relationships pr "
        f"JOIN breach_incidents bi ON CAST(bi.id AS TEXT)=pr.source_id "
        f"JOIN brokers b ON b.id=pr.target_id "
        f"WHERE pr.source_type='breach_incident' AND pr.target_type='broker' "
        f"AND pr.relationship_type='matches_broker' AND pr.status='suggested' "
        f"AND bi.status IN ('open','in_progress') {rel_where} "
        f"ORDER BY pr.id DESC LIMIT 5",
        args,
    ):
        items.append(
            {
                "id": f"breach-broker-{row['breach_id']}",
                "priority": "medium",
                "category": "discovery",
                "title": f"Investigate {row['broker_name']} in Privacy Discovery",
                "detail": f"Breach '{row['breach_name']}' matches data broker {row['broker_name']}.",
                "reason": "Organization matched an active broker registry entry; inclusion in a breach does not prove current listing.",
                "destination": "breaches",
                "action_label": "Start Broker Discovery",
                "profile_id": row["profile_id"],
                "related_entity_type": "breach_incident",
                "related_entity_id": row["breach_id"],
                "external_disclosure_required": True,
            }
        )

    # Pending zero-PII breach metadata enrichment
    enr_where = "WHERE enrichment_status='pending'" + (
        " AND profile_id=?" if profile_id is not None else ""
    )
    enr_pending = conn.execute(
        f"SELECT COUNT(*) FROM breach_incidents {enr_where}", args
    ).fetchone()[0]
    if enr_pending:
        items.append(
            {
                "id": "breach-enrich-pending",
                "priority": "low",
                "category": "breach",
                "title": f"{enr_pending} breach record(s) have incomplete metadata",
                "detail": "Run zero-PII public catalog enrichment to retrieve dates, categories, and disclosures.",
                "reason": f"{enr_pending} breach incident(s) are in 'pending' enrichment state.",
                "destination": "breaches",
                "action_label": "Refresh Metadata",
                "profile_id": profile_id,
                "related_entity_type": "breach_incidents",
                "related_entity_id": None,
            }
        )

    # Backup verification reminder if no backup activity has ever been recorded
    has_backup = conn.execute(
        "SELECT 1 FROM activity WHERE action LIKE '%backup%' LIMIT 1"
    ).fetchone()
    if not has_backup:
        items.append(
            {
                "id": "verify-backup-available",
                "priority": "low",
                "category": "system",
                "title": "Create and verify an encrypted database backup",
                "detail": "Download an encrypted .kppbackup from Settings and store your data key separately.",
                "reason": "No backup event has been recorded in the activity log yet.",
                "destination": "settings",
                "action_label": "Open Settings",
                "profile_id": None,
                "related_entity_type": "settings",
                "related_entity_id": None,
            }
        )

    # Deduplicate by id, attach persistent recommendation_states, and filter resolved unless requested
    if profile_id is not None:
        state_rows = db.rows(
            conn,
            "SELECT * FROM recommendation_states WHERE profile_id IS NULL OR profile_id=? ORDER BY profile_id ASC",
            (profile_id,),
        )
    else:
        state_rows = db.rows(conn, "SELECT * FROM recommendation_states")
    states_map = {row["rec_key"]: row for row in state_rows}
    seen_ids: set[str] = set()
    final_items: list[dict[str, Any]] = []
    for item in items:
        rid = item["id"]
        if rid in seen_ids:
            continue
        seen_ids.add(rid)
        st = states_map.get(rid)
        status = str(st["status"]) if st else "active"
        deferred_until = str(st["deferred_until"] or "") if st else ""
        if status == "deferred" and deferred_until and deferred_until <= now_iso:
            status = "active"
        is_hidden = status in ("completed", "dismissed") or (
            status == "deferred" and deferred_until > now_iso
        )
        if is_hidden and not include_resolved:
            continue
        ext_disc = bool(
            item.get("external_disclosure_required")
            or item.get("category") in ("requests", "removal")
        )
        enriched = {
            **item,
            "what_to_do": item.get("what_to_do") or item.get("detail", ""),
            "external_disclosure_required": ext_disc,
            "outcome_note": item.get("outcome_note")
            or (
                "Requires your explicit disclosure approval before any external transmission."
                if ext_disc
                else "Handled locally; completing this task updates your local privacy record."
            ),
            "status": status,
            "deferred_until": deferred_until,
            "dismiss_reason": str(st["dismiss_reason"] or "") if st else "",
        }
        final_items.append(enriched)

    return {"total": len(final_items), "items": final_items[:25]}
