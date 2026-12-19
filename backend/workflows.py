"""Declarative, reusable workflow and walkthrough engine derived from persistent DB state."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class WorkflowStep:
    id: str
    phase: str
    title: str
    summary: str
    destination: str
    cta: str
    optional: bool = False
    depends_on: tuple[str, ...] = ()
    guidance: str = ""


@dataclass(frozen=True)
class WorkflowDefinition:
    id: str
    title: str
    description: str
    scope: str  # "profile" or "global"
    page: str
    steps: tuple[WorkflowStep, ...]


WORKFLOW_REGISTRY: dict[str, WorkflowDefinition] = {
    "privacy_journey": WorkflowDefinition(
        id="privacy_journey",
        title="Guided Privacy Journey",
        description="End-to-end, profile-driven privacy workflow from setup through ongoing verification.",
        scope="profile",
        page="Dashboard",
        steps=(
            WorkflowStep(
                id="responsible_use",
                phase="setup",
                title="Acknowledge responsible use",
                summary="Review discovery-first privacy, data minimization, and email safety boundaries.",
                destination="onboarding",
                cta="Review notice",
                optional=False,
                guidance="Required once per installation so you understand external disclosure and email limits.",
            ),
            WorkflowStep(
                id="profile",
                phase="setup",
                title="Create a Privacy Profile",
                summary="Enter minimum identifying details (name, email, jurisdiction) to search and draft locally.",
                destination="Privacy Profiles",
                cta="Privacy Profiles",
                optional=False,
                guidance="Only name, primary email, and jurisdiction are required.",
            ),
            WorkflowStep(
                id="mailbox",
                phase="setup",
                title="Configure & test privacy mailbox",
                summary="Optional: connect a dedicated mailbox with App Password and pass connection diagnostics, or use .eml exports.",
                destination="Settings",
                cta="Mailbox setup",
                optional=True,
                guidance="Pass both SMTP and IMAP connection tests before enabling delivery or sync.",
            ),
            WorkflowStep(
                id="discovery",
                phase="discover_act",
                title="Run Privacy Discovery",
                summary="Investigate potential public exposure before disclosing information to unknown brokers. Sessions cover only investigated brokers, not comprehensive exposure.",
                destination="Privacy Discovery",
                cta="Privacy Discovery",
                optional=False,
                depends_on=("profile",),
                guidance="Check public/official lookup mechanisms or record manual investigation evidence.",
            ),
            WorkflowStep(
                id="exposure_review",
                phase="discover_act",
                title="Confirm or rule out matches",
                summary="Human-verify possible matches and record redacted evidence URLs or no-match results.",
                destination="Privacy Discovery",
                cta="Review matches",
                optional=True,
                depends_on=("profile",),
                guidance="Possible matches are never auto-confirmed; confirm only records that belong to you.",
            ),
            WorkflowStep(
                id="campaigns",
                phase="discover_act",
                title="Prepare targeted removal drafts",
                summary="Select eligible brokers and generate minimized local opt-out drafts.",
                destination="Campaigns",
                cta="Campaigns",
                optional=True,
                depends_on=("profile",),
                guidance="Start with Confirmed exposures; preparing local drafts sends zero messages.",
            ),
            WorkflowStep(
                id="approval_delivery",
                phase="discover_act",
                title="Review & approve individual requests",
                summary="Optional: inspect disclosure previews, approve drafts, and send or export .eml files.",
                destination="Removal Requests",
                cta="Removal Requests",
                optional=True,
                depends_on=("profile",),
                guidance="Every outbound request requires individual review and approval.",
            ),
            WorkflowStep(
                id="correspondence",
                phase="monitor_protect",
                title="Manage replies & follow-ups",
                summary="Sync read-only IMAP responses, review classifications, and prepare follow-up drafts.",
                destination="Inbox",
                cta="Inbox",
                optional=True,
                depends_on=("profile",),
                guidance="Incoming emails are treated as untrusted text and never auto-confirm deletion.",
            ),
            WorkflowStep(
                id="verification",
                phase="monitor_protect",
                title="Verify removals & reappearance",
                summary="Record independent removal checks and monitor for reappeared public listings.",
                destination="Privacy Discovery",
                cta="Verify removals",
                optional=True,
                depends_on=("profile",),
                guidance="A missing public listing does not prove all underlying records were deleted.",
            ),
            WorkflowStep(
                id="breaches",
                phase="monitor_protect",
                title="Check data breach notifications",
                summary="Check email addresses for public breach metadata or record known incidents.",
                destination="Data Breaches",
                cta="Data Breaches",
                optional=True,
                depends_on=("profile",),
                guidance="Preview exact email disclosure before executing any breach check.",
            ),
            WorkflowStep(
                id="accounts",
                phase="monitor_protect",
                title="Track online account inventory",
                summary="Record where you hold accounts, aliases used, and closure or deletion progress.",
                destination="Online Accounts",
                cta="Online Accounts",
                optional=True,
                depends_on=("profile",),
                guidance="Closing an account is distinct from full personal data deletion.",
            ),
            WorkflowStep(
                id="backups",
                phase="monitor_protect",
                title="Download an encrypted backup",
                summary="Save an encrypted .kppbackup archive separately from your external KITPRO_DATA_KEY.",
                destination="Settings",
                cta="Backups",
                optional=True,
                guidance="Store backups and your external encryption key in separate safe locations.",
            ),
        ),
    ),
    "mailbox_setup": WorkflowDefinition(
        id="mailbox_setup",
        title="Guided Mailbox Setup",
        description="Configure encrypted credentials, pass stage-by-stage diagnostics, and safely enable delivery.",
        scope="global",
        page="Settings",
        steps=(
            WorkflowStep(
                id="mailbox_credentials",
                phase="setup",
                title="Save encrypted provider credentials",
                summary="Choose your provider, follow the App Password guide, and save encrypted credentials.",
                destination="Settings",
                cta="Configure mailbox",
                optional=False,
            ),
            WorkflowStep(
                id="mailbox_smtp_test",
                phase="setup",
                title="Pass SMTP connection test",
                summary="Verify DNS, TCP, TLS, certificate, and SMTP authentication without sending email.",
                destination="Settings",
                cta="Test SMTP",
                optional=False,
                depends_on=("mailbox_credentials",),
            ),
            WorkflowStep(
                id="mailbox_imap_test",
                phase="setup",
                title="Pass IMAP connection test (optional)",
                summary="Verify read-only INBOX access if you want to import broker replies.",
                destination="Settings",
                cta="Test IMAP",
                optional=True,
                depends_on=("mailbox_credentials",),
            ),
            WorkflowStep(
                id="mailbox_safety_ack",
                phase="setup",
                title="Acknowledge email safety & enable",
                summary="Review provider sending limits and enable SMTP/IMAP only when ready.",
                destination="Settings",
                cta="Mail safety",
                optional=True,
                depends_on=("mailbox_smtp_test",),
            ),
        ),
    ),
    "privacy_discovery": WorkflowDefinition(
        id="privacy_discovery",
        title="Privacy Discovery Walkthrough",
        description="Investigate public exposure and verify matches before disclosing data.",
        scope="profile",
        page="Privacy Discovery",
        steps=(
            WorkflowStep(
                id="discovery",
                phase="discover_act",
                title="Investigate broker exposure",
                summary="Preview lookup disclosures or record manual discovery evidence. Skipped, failed, or unavailable checks remain uninvestigated.",
                destination="Privacy Discovery",
                cta="Start discovery",
                optional=False,
            ),
            WorkflowStep(
                id="exposure_review",
                phase="discover_act",
                title="Confirm or rule out possible matches",
                summary="Review possible matches manually; never auto-confirm.",
                destination="Privacy Discovery",
                cta="Review matches",
                optional=True,
            ),
            WorkflowStep(
                id="verification",
                phase="monitor_protect",
                title="Record verification rechecks",
                summary="Track whether removed listings stay gone or reappear.",
                destination="Privacy Discovery",
                cta="Verify status",
                optional=True,
            ),
        ),
    ),
    "removal_campaigns": WorkflowDefinition(
        id="removal_campaigns",
        title="Targeted Removal Campaigns Walkthrough",
        description="Filter eligible brokers, minimize disclosed fields, and approve requests individually.",
        scope="profile",
        page="Campaigns",
        steps=(
            WorkflowStep(
                id="campaigns",
                phase="discover_act",
                title="Create a targeted campaign",
                summary="Prioritize confirmed exposures and generate local drafts (0 messages sent automatically).",
                destination="Campaigns",
                cta="Build campaign",
                optional=False,
            ),
            WorkflowStep(
                id="approval_delivery",
                phase="discover_act",
                title="Inspect disclosure & approve requests",
                summary="Review recipient, disclosure summary, and message before approving or exporting .eml.",
                destination="Removal Requests",
                cta="Review requests",
                optional=True,
            ),
            WorkflowStep(
                id="correspondence",
                phase="monitor_protect",
                title="Track replies & follow-ups",
                summary="Monitor broker responses and send individually approved follow-ups.",
                destination="Inbox",
                cta="Open Inbox",
                optional=True,
            ),
        ),
    ),
    "breach_monitoring": WorkflowDefinition(
        id="breach_monitoring",
        title="Data Breach Monitoring Walkthrough",
        description="Preview email disclosure, check public breach metadata, and track remediation.",
        scope="profile",
        page="Data Breaches",
        steps=(
            WorkflowStep(
                id="breaches",
                phase="monitor_protect",
                title="Check or record breach incidents",
                summary="Approve external breach check disclosure or record a known notification offline.",
                destination="Data Breaches",
                cta="Data Breaches",
                optional=False,
            ),
            WorkflowStep(
                id="breach_remediate",
                phase="monitor_protect",
                title="Resolve open breach incidents",
                summary="Rotate compromised passwords, enable MFA, and mark resolved incidents.",
                destination="Data Breaches",
                cta="Review incidents",
                optional=True,
            ),
            WorkflowStep(
                id="backups",
                phase="monitor_protect",
                title="Save an encrypted backup",
                summary="Back up your updated breach and remediation records.",
                destination="Settings",
                cta="Backups",
                optional=True,
            ),
        ),
    ),
    "account_inventory": WorkflowDefinition(
        id="account_inventory",
        title="Online Account Inventory Walkthrough",
        description="Track active accounts, email aliases, privacy settings, and deletion requests.",
        scope="profile",
        page="Online Accounts",
        steps=(
            WorkflowStep(
                id="accounts",
                phase="monitor_protect",
                title="Add an online account",
                summary="Record the service name, email alias used, and privacy review notes.",
                destination="Online Accounts",
                cta="Online Accounts",
                optional=False,
            ),
            WorkflowStep(
                id="account_cleanup",
                phase="monitor_protect",
                title="Review closure or deletion status",
                summary="Track data export availability and account closure vs. data deletion.",
                destination="Online Accounts",
                cta="Review accounts",
                optional=True,
            ),
            WorkflowStep(
                id="backups",
                phase="monitor_protect",
                title="Download an encrypted backup",
                summary="Preserve your encrypted account inventory.",
                destination="Settings",
                cta="Backups",
                optional=True,
            ),
        ),
    ),
    "correspondence_verification": WorkflowDefinition(
        id="correspondence_verification",
        title="Correspondence & Verification Walkthrough",
        description="Review incoming broker replies, send follow-ups, and verify actual removal.",
        scope="profile",
        page="Inbox",
        steps=(
            WorkflowStep(
                id="correspondence",
                phase="monitor_protect",
                title="Review responses & follow-ups",
                summary="Sync read-only IMAP or paste plain-text replies and verify classifications.",
                destination="Inbox",
                cta="Inbox",
                optional=False,
            ),
            WorkflowStep(
                id="verification",
                phase="monitor_protect",
                title="Independently verify removal",
                summary="Confirm whether the public listing is gone and schedule rechecks.",
                destination="Privacy Discovery",
                cta="Privacy Discovery",
                optional=True,
            ),
            WorkflowStep(
                id="backups",
                phase="monitor_protect",
                title="Export encrypted backup",
                summary="Keep an encrypted copy of your correspondence history.",
                destination="Settings",
                cta="Backups",
                optional=True,
            ),
        ),
    ),
    "backups_recovery": WorkflowDefinition(
        id="backups_recovery",
        title="Encrypted Backups & Recovery Walkthrough",
        description="Download encrypted .kppbackup archives and keep your external data key safe.",
        scope="global",
        page="Settings",
        steps=(
            WorkflowStep(
                id="backups",
                phase="monitor_protect",
                title="Download an encrypted backup",
                summary="Download a .kppbackup file encrypted with your external KITPRO_DATA_KEY.",
                destination="Settings",
                cta="Download backup",
                optional=False,
            ),
            WorkflowStep(
                id="responsible_use",
                phase="setup",
                title="Verify key custody reminders",
                summary="Store KITPRO_DATA_KEY separately from backup files; losing the key prevents recovery.",
                destination="Settings",
                cta="Settings",
                optional=True,
            ),
        ),
    ),
}


def _signals(
    conn, profile_id: int, stored: dict, mail_qual: dict, mail_cfg: dict
) -> dict[str, tuple[bool, bool]]:
    """Return {step_id: (completed, action_required)} evaluated from persistent DB state."""
    p_filter = "profile_id=?" if profile_id > 0 else "1=1"
    p_args = (profile_id,) if profile_id > 0 else ()

    profiles_count = conn.execute(
        f"SELECT COUNT(*) FROM profiles WHERE {'id=?' if profile_id > 0 else '1=1'}",
        p_args,
    ).fetchone()[0]
    exp_investigated = conn.execute(
        f"SELECT COUNT(*) FROM exposures WHERE {p_filter} AND status IN ('possible_match','confirmed_exposure','no_public_match','removal_requested','broker_reported_removed','verified_removed','reappeared')",
        p_args,
    ).fetchone()[0]
    completed_sessions = conn.execute(
        f"SELECT COUNT(*) FROM discovery_sessions s WHERE {p_filter} AND s.status='completed' "
        "AND EXISTS (SELECT 1 FROM discovery_session_items i WHERE i.session_id=s.id AND i.status IN ('possible_match','confirmed_exposure','no_public_match'))",
        p_args,
    ).fetchone()[0]
    active_sessions = conn.execute(
        f"SELECT COUNT(*) FROM discovery_sessions s WHERE {p_filter} AND s.status IN ('active','paused') "
        "AND EXISTS (SELECT 1 FROM discovery_session_items i WHERE i.session_id=s.id AND i.status='pending')",
        p_args,
    ).fetchone()[0]
    exp_possible = conn.execute(
        f"SELECT COUNT(*) FROM exposures WHERE {p_filter} AND status='possible_match'",
        p_args,
    ).fetchone()[0]
    exp_reviewed = conn.execute(
        f"SELECT COUNT(*) FROM exposures WHERE {p_filter} AND status IN ('confirmed_exposure','no_public_match','removal_requested','broker_reported_removed','verified_removed','reappeared')",
        p_args,
    ).fetchone()[0]
    exp_reappeared = conn.execute(
        f"SELECT COUNT(*) FROM exposures WHERE {p_filter} AND status='reappeared'",
        p_args,
    ).fetchone()[0]
    camps = conn.execute(
        f"SELECT COUNT(*) FROM campaigns WHERE {p_filter}", p_args
    ).fetchone()[0]
    reqs = conn.execute(
        f"SELECT COUNT(*) FROM requests WHERE {p_filter}", p_args
    ).fetchone()[0]
    reqs_approved = conn.execute(
        f"SELECT COUNT(*) FROM requests WHERE {p_filter} AND status!='draft'", p_args
    ).fetchone()[0]
    reqs_uncertain = conn.execute(
        f"SELECT COUNT(*) FROM requests WHERE {p_filter} AND status='delivery_uncertain'",
        p_args,
    ).fetchone()[0]
    reqs_confirmed = conn.execute(
        f"SELECT COUNT(*) FROM requests WHERE {p_filter} AND status='confirmed'",
        p_args,
    ).fetchone()[0]
    resps = conn.execute(
        f"SELECT COUNT(*) FROM responses WHERE request_id IN (SELECT id FROM requests WHERE {p_filter})",
        p_args,
    ).fetchone()[0]
    followups = conn.execute(
        f"SELECT COUNT(*) FROM followup_events WHERE request_id IN (SELECT id FROM requests WHERE {p_filter})",
        p_args,
    ).fetchone()[0]
    ev_count = conn.execute(
        f"SELECT COUNT(*) FROM exposure_events WHERE exposure_id IN (SELECT id FROM exposures WHERE {p_filter})",
        p_args,
    ).fetchone()[0]
    breaches_total = conn.execute(
        f"SELECT COUNT(*) FROM breach_incidents WHERE {p_filter}", p_args
    ).fetchone()[0]
    breaches_open = conn.execute(
        f"SELECT COUNT(*) FROM breach_incidents WHERE {p_filter} AND status='open'",
        p_args,
    ).fetchone()[0]
    breach_checked = (
        conn.execute(
            "SELECT COUNT(*) FROM activity WHERE action='breach_check_executed'"
        ).fetchone()[0]
        > 0
    )
    accounts_total = conn.execute(
        f"SELECT COUNT(*) FROM online_accounts WHERE {p_filter}", p_args
    ).fetchone()[0]
    accounts_pending = conn.execute(
        f"SELECT COUNT(*) FROM online_accounts WHERE {p_filter} AND deletion_status='requested'",
        p_args,
    ).fetchone()[0]
    backup_dl = (
        conn.execute(
            "SELECT COUNT(*) FROM activity WHERE action='encrypted_backup_downloaded'"
        ).fetchone()[0]
        > 0
    )

    ack_at = bool(stored.get("onboarding_ack_at", ""))
    mail_saved = mail_cfg["source"] != "none" and bool(mail_cfg.get("smtp_configured"))
    smtp_qual = bool(mail_qual.get("smtp_qualified"))
    imap_qual = bool(mail_qual.get("imap_qualified"))
    mail_suspended = stored.get("mail_suspended", "false") == "true"
    mail_enabled = stored.get("mail_delivery_enabled", "false") == "true"

    return {
        "responsible_use": (ack_at, not ack_at),
        "profile": (profiles_count > 0, profiles_count == 0),
        "mailbox": (smtp_qual or imap_qual, mail_saved and not smtp_qual),
        "mailbox_credentials": (mail_saved, False),
        "mailbox_smtp_test": (smtp_qual, mail_saved and not smtp_qual),
        "mailbox_imap_test": (
            imap_qual,
            bool(mail_cfg.get("imap_configured")) and not imap_qual,
        ),
        "mailbox_safety_ack": (
            bool(stored.get("mail_acknowledged_at", ""))
            and (mail_enabled or stored.get("imap_sync_enabled") == "true"),
            mail_suspended,
        ),
        "discovery": (
            completed_sessions > 0 or exp_investigated >= 5,
            active_sessions > 0,
        ),
        "exposure_review": (exp_reviewed > 0, exp_possible > 0),
        "campaigns": ((camps + reqs) > 0, False),
        "approval_delivery": (reqs_approved > 0, reqs_uncertain > 0 or mail_suspended),
        "correspondence": ((resps + followups) > 0, False),
        "verification": ((ev_count + reqs_confirmed) > 0, exp_reappeared > 0),
        "breaches": (breaches_total > 0 or breach_checked, breaches_open > 0),
        "breach_remediate": (
            breaches_total > 0 and breaches_open == 0,
            breaches_open > 0,
        ),
        "accounts": (accounts_total > 0, False),
        "account_cleanup": (
            accounts_total > 0 and accounts_pending == 0,
            accounts_pending > 0,
        ),
        "backups": (backup_dl, False),
    }


def evaluate_workflow(
    conn,
    workflow_id: str,
    profile_id: int,
    stored: dict,
    mail_qual: dict,
    mail_cfg: dict,
) -> dict:
    defn = WORKFLOW_REGISTRY.get(workflow_id)
    if not defn:
        raise KeyError(workflow_id)
    eff_profile = profile_id if defn.scope == "profile" else 0
    row = conn.execute(
        "SELECT * FROM workflow_progress WHERE workflow_id=? AND profile_id=?",
        (workflow_id, eff_profile),
    ).fetchone()
    row_dict = dict(row) if row else {}
    try:
        skipped = set(json.loads(row_dict.get("skipped_steps") or "[]"))
    except Exception:
        skipped = set()
    cur_step = row_dict.get("current_step_id") or ""
    wf_status = row_dict.get("status") or "pending"

    sigs = _signals(conn, eff_profile, stored, mail_qual, mail_cfg)
    steps_out: list[dict] = []
    counts = {
        "completed": 0,
        "action_required": 0,
        "skipped": 0,
        "in_progress": 0,
        "pending": 0,
    }
    next_step_id: str | None = None

    for step in defn.steps:
        done, req_action = sigs.get(step.id, (False, False))
        deps_met = all(sigs.get(dep, (False, False))[0] for dep in step.depends_on)
        if done:
            st = "completed"
        elif req_action:
            st = "action_required"
        elif step.optional and step.id in skipped:
            st = "skipped"
        elif cur_step == step.id and wf_status in ("active", "paused"):
            st = "in_progress"
        else:
            st = "pending"

        counts[st] += 1
        if (
            st in ("action_required", "in_progress", "pending")
            and next_step_id is None
            and deps_met
        ):
            next_step_id = step.id

        steps_out.append(
            {
                "id": step.id,
                "phase": step.phase,
                "title": step.title,
                "summary": step.summary,
                "guidance": step.guidance,
                "destination": step.destination,
                "cta": step.cta,
                "optional": step.optional,
                "depends_on": list(step.depends_on),
                "dependencies_met": deps_met,
                "status": st,
            }
        )

    return {
        "id": defn.id,
        "title": defn.title,
        "description": defn.description,
        "scope": defn.scope,
        "page": defn.page,
        "profile_id": eff_profile,
        "progress_status": wf_status,
        "current_step_id": cur_step or (next_step_id or defn.steps[0].id),
        "next_step_id": next_step_id,
        "restarted_at": row_dict.get("restarted_at") or "",
        "updated_at": row_dict.get("updated_at") or "",
        "counts": counts,
        "total": len(steps_out),
        "steps": steps_out,
    }


def list_workflows(
    conn,
    profile_id: int,
    stored: dict,
    mail_qual: dict,
    mail_cfg: dict,
) -> list[dict]:
    return [
        evaluate_workflow(conn, wf_id, profile_id, stored, mail_qual, mail_cfg)
        for wf_id in WORKFLOW_REGISTRY
    ]


def update_workflow_progress(
    conn,
    workflow_id: str,
    profile_id: int,
    action: str,
    step_id: str,
    stored: dict,
    mail_qual: dict,
    mail_cfg: dict,
) -> dict:
    defn = WORKFLOW_REGISTRY.get(workflow_id)
    if not defn:
        raise KeyError(workflow_id)
    eff_profile = profile_id if defn.scope == "profile" else 0
    step_ids = [s.id for s in defn.steps]
    step_map = {s.id: s for s in defn.steps}

    row = conn.execute(
        "SELECT * FROM workflow_progress WHERE workflow_id=? AND profile_id=?",
        (workflow_id, eff_profile),
    ).fetchone()
    row_dict = dict(row) if row else {}
    try:
        skipped = set(json.loads(row_dict.get("skipped_steps") or "[]"))
    except Exception:
        skipped = set()
    cur_step = row_dict.get("current_step_id") or step_ids[0]
    wf_status = row_dict.get("status") or "pending"
    restarted_at = row_dict.get("restarted_at") or ""

    if action in ("goto", "skip", "unskip") and step_id not in step_map:
        raise ValueError("Unknown workflow step")

    if action == "start":
        wf_status = "active"
        if step_id and step_id in step_map:
            cur_step = step_id
        elif cur_step not in step_map:
            cur_step = step_ids[0]
    elif action == "reopen":
        wf_status = "active"
        if step_id and step_id in step_map:
            cur_step = step_id
    elif action == "goto":
        wf_status = "active"
        cur_step = step_id
    elif action == "next":
        wf_status = "active"
        idx = step_ids.index(cur_step) if cur_step in step_ids else 0
        cur_step = step_ids[min(len(step_ids) - 1, idx + 1)]
    elif action == "prev":
        wf_status = "active"
        idx = step_ids.index(cur_step) if cur_step in step_ids else 0
        cur_step = step_ids[max(0, idx - 1)]
    elif action == "pause":
        wf_status = "paused"
    elif action == "resume":
        wf_status = "active"
    elif action == "exit":
        wf_status = "exited"
    elif action == "skip":
        if not step_map[step_id].optional:
            raise ValueError("Only optional workflow steps can be skipped")
        skipped.add(step_id)
        if cur_step == step_id:
            idx = step_ids.index(step_id)
            cur_step = step_ids[min(len(step_ids) - 1, idx + 1)]
    elif action == "unskip":
        skipped.discard(step_id)
        cur_step = step_id
        wf_status = "active"
    elif action == "restart":
        skipped.clear()
        cur_step = step_ids[0]
        wf_status = "active"
        restarted_at = _now()
    else:
        raise ValueError("Unsupported workflow action")

    stamp = _now()
    conn.execute(
        "INSERT INTO workflow_progress(workflow_id,profile_id,status,current_step_id,skipped_steps,restarted_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?) "
        "ON CONFLICT(workflow_id,profile_id) DO UPDATE SET "
        "status=excluded.status,current_step_id=excluded.current_step_id,"
        "skipped_steps=excluded.skipped_steps,restarted_at=excluded.restarted_at,"
        "updated_at=excluded.updated_at",
        (
            workflow_id,
            eff_profile,
            wf_status,
            cur_step,
            json.dumps(sorted(skipped)),
            restarted_at,
            stamp,
        ),
    )
    return evaluate_workflow(
        conn, workflow_id, eff_profile, stored, mail_qual, mail_cfg
    )
