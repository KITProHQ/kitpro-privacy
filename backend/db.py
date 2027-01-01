"""SQLite connection and ordered, transactional migrations."""

import os
import sqlite3
from collections.abc import Mapping
from contextlib import closing, contextmanager
from pathlib import Path

from . import crypto

DATA_DIR = Path(os.environ.get("KITPRO_DATA_DIR", "./data")).resolve()
DB_FILE = DATA_DIR / "privacy.sqlite3"


SENSITIVE = {
    "profiles": ("name", "email", "email2", "city", "region", "country", "usernames"),
    "requests": ("subject", "body", "evidence"),
    "responses": ("sender", "body"),
    "followup_events": ("subject", "body", "evidence"),
    "manual_steps": ("evidence",),
    "campaigns": ("name", "notes"),
    "exposures": ("source_url", "evidence_notes"),
    "exposure_events": ("source_url", "notes"),
    "mailboxes": (
        "mailbox_email",
        "smtp_user",
        "smtp_password",
        "imap_user",
        "imap_password",
    ),
    "breach_incidents": ("description", "remediation_notes", "explanation_summary"),
    "breach_remediation_steps": ("notes",),
    "breach_events": ("detail",),
    "online_accounts": ("identifier", "notes"),
    "integration_secrets": ("value",),
    "discovery_session_items": ("result_note",),
    "automation_jobs": ("payload_json",),
    "automation_schedules": ("config_json",),
    "discovery_scan_findings": (
        "source_url",
        "matched_identifier",
        "summary",
        "extracted_fields_json",
    ),
    "notifications": ("body",),
    "custom_exposures": ("source_url", "notes", "draft_subject", "draft_body"),
    "recommendation_states": ("dismiss_reason",),
    "domain_events": ("payload_json",),
}


class SecureRow(Mapping):
    def __init__(self, cursor, values):
        self._keys = [column[0] for column in cursor.description]
        self._values = [crypto.decode(value) for value in values]
        self._data = dict(zip(self._keys, self._values))

    def __getitem__(self, key):
        return self._values[key] if isinstance(key, int) else self._data[key]

    def __iter__(self):
        return iter(self._keys)

    def __len__(self):
        return len(self._keys)


def protect_existing():
    secret = crypto.key()
    conn = sqlite3.connect(DB_FILE, timeout=10)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS encryption_state(id INTEGER PRIMARY KEY CHECK(id=1), verifier BLOB NOT NULL)"
        )
        found = conn.execute(
            "SELECT verifier FROM encryption_state WHERE id=1"
        ).fetchone()
        if found:
            if crypto.decrypt_with_key(found[0], secret) != crypto.VERIFIER:
                raise RuntimeError("Configured data key does not match this database")
        else:
            for table, columns in SENSITIVE.items():
                if not conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone():
                    continue
                existing_cols = {
                    r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
                }
                active_cols = [c for c in columns if c in existing_cols]
                if not active_cols:
                    continue
                for row in conn.execute(
                    f"SELECT id,{','.join(active_cols)} FROM {table}"
                ).fetchall():
                    values = [
                        value
                        if isinstance(value, bytes) and value.startswith(crypto.MAGIC)
                        else crypto.encrypt_with_key(str(value or ""), secret)
                        for value in row[1:]
                    ]
                    assignments = ",".join(f"{column}=?" for column in active_cols)
                    conn.execute(
                        f"UPDATE {table} SET {assignments} WHERE id=?",
                        (*values, row[0]),
                    )
            # Message IDs are only needed for deduplication; keep their digest, not the identifier.
            for response_id, source_id in conn.execute(
                "SELECT id,source_id FROM responses WHERE source_id IS NOT NULL"
            ).fetchall():
                import hashlib

                conn.execute(
                    "UPDATE responses SET source_id=? WHERE id=?",
                    (hashlib.sha256(source_id.encode()).hexdigest(), response_id),
                )
            conn.execute(
                "INSERT INTO encryption_state VALUES (1,?)",
                (crypto.encrypt_with_key(crypto.VERIFIER, secret),),
            )
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations VALUES (2, datetime('now'))"
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def rotate_key(new_secret: bytes):
    old_secret = crypto.key()
    if old_secret == new_secret:
        raise ValueError("New key must differ from current key")
    if any(Path(str(DB_FILE) + suffix).exists() for suffix in ("-wal", "-shm")):
        raise RuntimeError(
            "SQLite sidecar files exist; stop the application and checkpoint first"
        )
    conn = sqlite3.connect(DB_FILE, timeout=10)
    try:
        conn.execute("BEGIN IMMEDIATE")
        verifier = conn.execute(
            "SELECT verifier FROM encryption_state WHERE id=1"
        ).fetchone()
        if (
            not verifier
            or crypto.decrypt_with_key(verifier[0], old_secret) != crypto.VERIFIER
        ):
            raise RuntimeError("Current key does not match database")
        for table, columns in SENSITIVE.items():
            if not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone():
                continue
            for row in conn.execute(
                f"SELECT id,{','.join(columns)} FROM {table}"
            ).fetchall():
                values = [
                    crypto.encrypt_with_key(
                        crypto.decrypt_with_key(value, old_secret)
                        if isinstance(value, bytes) and value.startswith(crypto.MAGIC)
                        else str(value),
                        new_secret,
                    )
                    if value is not None
                    else None
                    for value in row[1:]
                ]
                assignments = ",".join(f"{column}=?" for column in columns)
                conn.execute(
                    f"UPDATE {table} SET {assignments} WHERE id=?", (*values, row[0])
                )
        conn.execute(
            "UPDATE encryption_state SET verifier=? WHERE id=1",
            (crypto.encrypt_with_key(crypto.VERIFIER, new_secret),),
        )
        conn.commit()
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Database failed integrity check after key rotation")
        conn.execute("VACUUM")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


REGISTRY_MIGRATION = """
ALTER TABLE brokers ADD COLUMN source_revision TEXT NOT NULL DEFAULT '';
ALTER TABLE brokers ADD COLUMN source_url TEXT NOT NULL DEFAULT '';
ALTER TABLE brokers ADD COLUMN request_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE brokers ADD COLUMN delete_url TEXT NOT NULL DEFAULT '';
ALTER TABLE brokers ADD COLUMN export_url TEXT NOT NULL DEFAULT '';
ALTER TABLE brokers ADD COLUMN import_id INTEGER;
CREATE TABLE registry_imports(id INTEGER PRIMARY KEY, source_name TEXT NOT NULL, source_url TEXT NOT NULL, revision TEXT NOT NULL, digest TEXT NOT NULL, base_digest TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, applied_at TEXT);
CREATE TABLE registry_snapshots(import_id INTEGER NOT NULL REFERENCES registry_imports(id) ON DELETE CASCADE, broker_id TEXT NOT NULL, prior_json TEXT, PRIMARY KEY(import_id,broker_id));
"""

REMINDER_MIGRATION = """
CREATE TABLE reminders(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE, due_at TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(request_id,due_at));
CREATE INDEX ix_reminders_status_due ON reminders(status,due_at);
"""


FOLLOWUP_MIGRATION = """
CREATE TABLE followup_events(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE, recipient TEXT NOT NULL, subject BLOB NOT NULL, body BLOB NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, sent_at TEXT, evidence BLOB);
CREATE UNIQUE INDEX ux_followup_open_draft ON followup_events(request_id) WHERE status='draft';
CREATE INDEX ix_followup_request_created ON followup_events(request_id,created_at);
"""


MANUAL_MIGRATION = """
ALTER TABLE requests ADD COLUMN method TEXT NOT NULL DEFAULT 'email';
CREATE TABLE manual_steps(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE, step TEXT NOT NULL, evidence BLOB NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX ix_manual_request_created ON manual_steps(request_id,created_at);
"""


CAMPAIGN_MIGRATION = """
CREATE TABLE campaigns(id INTEGER PRIMARY KEY, name BLOB NOT NULL, profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE, notes BLOB NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL);
ALTER TABLE requests ADD COLUMN campaign_id INTEGER REFERENCES campaigns(id) ON DELETE SET NULL;
CREATE INDEX ix_requests_campaign ON requests(campaign_id);
"""


MAIL_SAFETY_MIGRATION = """
CREATE TABLE IF NOT EXISTS delivery_events(id INTEGER PRIMARY KEY, request_id INTEGER REFERENCES requests(id) ON DELETE SET NULL, outcome TEXT NOT NULL, smtp_code INTEGER, detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_delivery_events_created ON delivery_events(created_at);
"""


DISCOVERY_MIGRATION = """
CREATE TABLE IF NOT EXISTS exposures(id INTEGER PRIMARY KEY, profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE, broker_id TEXT NOT NULL REFERENCES brokers(id) ON DELETE RESTRICT, status TEXT NOT NULL DEFAULT 'not_investigated', source_url BLOB NOT NULL DEFAULT '', evidence_notes BLOB NOT NULL DEFAULT '', provenance TEXT NOT NULL DEFAULT 'manual', discovered_at TEXT, last_checked_at TEXT, recheck_due_at TEXT, updated_at TEXT NOT NULL, UNIQUE(profile_id,broker_id));
CREATE TABLE IF NOT EXISTS exposure_events(id INTEGER PRIMARY KEY, exposure_id INTEGER NOT NULL REFERENCES exposures(id) ON DELETE CASCADE, event_type TEXT NOT NULL, previous_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL, source_url BLOB NOT NULL DEFAULT '', notes BLOB NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_exposures_profile_status ON exposures(profile_id,status);
CREATE INDEX IF NOT EXISTS ix_exposures_recheck_due ON exposures(recheck_due_at);
CREATE INDEX IF NOT EXISTS ix_exposure_events_exp ON exposure_events(exposure_id,created_at);
"""


MAILBOX_MIGRATION = """
CREATE TABLE IF NOT EXISTS mailboxes(id INTEGER PRIMARY KEY CHECK(id=1), provider TEXT NOT NULL, mailbox_email BLOB NOT NULL, smtp_host TEXT NOT NULL DEFAULT '', smtp_port INTEGER NOT NULL DEFAULT 587, smtp_security TEXT NOT NULL DEFAULT 'starttls', smtp_user BLOB NOT NULL DEFAULT '', smtp_password BLOB NOT NULL DEFAULT '', imap_host TEXT NOT NULL DEFAULT '', imap_port INTEGER NOT NULL DEFAULT 993, imap_security TEXT NOT NULL DEFAULT 'ssl', imap_user BLOB NOT NULL DEFAULT '', imap_password BLOB NOT NULL DEFAULT '', auth_method TEXT NOT NULL DEFAULT 'app_password', active INTEGER NOT NULL DEFAULT 1, last_smtp_test_at TEXT, last_smtp_test_ok INTEGER, last_smtp_test_detail TEXT NOT NULL DEFAULT '', last_imap_test_at TEXT, last_imap_test_ok INTEGER, last_imap_test_detail TEXT NOT NULL DEFAULT '', last_sync_at TEXT, last_sync_status TEXT NOT NULL DEFAULT '', last_sync_detail TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
"""


PHASE9_MIGRATION = """
CREATE TABLE IF NOT EXISTS breach_incidents(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    breach_name TEXT NOT NULL,
    breach_domain TEXT NOT NULL DEFAULT '',
    breach_date TEXT NOT NULL DEFAULT '',
    data_classes_json TEXT NOT NULL DEFAULT '[]',
    description BLOB NOT NULL DEFAULT '',
    remediation_notes BLOB NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    is_verified INTEGER NOT NULL DEFAULT 0,
    discovered_at TEXT NOT NULL,
    resolved_at TEXT NOT NULL DEFAULT '',
    recheck_due_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(profile_id, source, breach_name)
);
CREATE INDEX IF NOT EXISTS ix_breach_incidents_profile_status ON breach_incidents(profile_id, status);
CREATE INDEX IF NOT EXISTS ix_breach_incidents_recheck ON breach_incidents(recheck_due_at);

CREATE TABLE IF NOT EXISTS online_accounts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    service_name TEXT NOT NULL,
    website TEXT NOT NULL DEFAULT '',
    identifier BLOB NOT NULL DEFAULT '',
    created_date TEXT NOT NULL DEFAULT '',
    activity_status TEXT NOT NULL DEFAULT 'active',
    privacy_reviewed INTEGER NOT NULL DEFAULT 0,
    export_available INTEGER NOT NULL DEFAULT 0,
    closure_url TEXT NOT NULL DEFAULT '',
    deletion_status TEXT NOT NULL DEFAULT 'none',
    notes BLOB NOT NULL DEFAULT '',
    recheck_due_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_online_accounts_profile_status ON online_accounts(profile_id, activity_status);
CREATE INDEX IF NOT EXISTS ix_online_accounts_recheck ON online_accounts(recheck_due_at);

CREATE TABLE IF NOT EXISTS integration_secrets(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    value BLOB NOT NULL,
    updated_at TEXT NOT NULL
);
"""

WORKFLOW_MIGRATION = """
CREATE TABLE IF NOT EXISTS workflow_progress(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id TEXT NOT NULL,
    profile_id INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    current_step_id TEXT NOT NULL DEFAULT '',
    skipped_steps TEXT NOT NULL DEFAULT '[]',
    restarted_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    UNIQUE(workflow_id, profile_id)
);
CREATE INDEX IF NOT EXISTS ix_workflow_progress_lookup ON workflow_progress(workflow_id, profile_id);
"""

DISCOVERY_SESSION_MIGRATION = """
CREATE TABLE IF NOT EXISTS discovery_sessions(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    capability_filter TEXT NOT NULL DEFAULT '[]',
    include_revisit INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_discovery_sessions_profile ON discovery_sessions(profile_id, status);

CREATE TABLE IF NOT EXISTS discovery_session_items(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES discovery_sessions(id) ON DELETE CASCADE,
    broker_id TEXT NOT NULL REFERENCES brokers(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    capability TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    exposure_id INTEGER REFERENCES exposures(id) ON DELETE SET NULL,
    result_note BLOB NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(session_id, broker_id)
);
CREATE INDEX IF NOT EXISTS ix_discovery_session_items_session ON discovery_session_items(session_id, position);
"""

PHASE16_AUTOMATION_MIGRATION = """
CREATE TABLE IF NOT EXISTS automation_jobs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_type TEXT NOT NULL,
    profile_id INTEGER REFERENCES profiles(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'queued',
    priority INTEGER NOT NULL DEFAULT 5,
    payload_json BLOB NOT NULL DEFAULT '',
    plan_digest TEXT NOT NULL DEFAULT '',
    total_items INTEGER NOT NULL DEFAULT 0,
    completed_items INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    error_class TEXT NOT NULL DEFAULT '',
    error_detail TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 2,
    next_run_at TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_automation_jobs_status_next ON automation_jobs(status, next_run_at);
CREATE INDEX IF NOT EXISTS ix_automation_jobs_profile ON automation_jobs(profile_id, created_at);

CREATE TABLE IF NOT EXISTS automation_schedules(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER REFERENCES profiles(id) ON DELETE CASCADE,
    schedule_type TEXT NOT NULL,
    cadence_hours INTEGER NOT NULL DEFAULT 168,
    config_json BLOB NOT NULL DEFAULT '',
    plan_digest TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT NOT NULL DEFAULT '',
    next_run_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_automation_schedules_enabled_next ON automation_schedules(enabled, next_run_at);

CREATE TABLE IF NOT EXISTS discovery_scan_findings(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES automation_jobs(id) ON DELETE CASCADE,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    adapter_id TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url BLOB NOT NULL DEFAULT '',
    matched_identifier BLOB NOT NULL DEFAULT '',
    summary BLOB NOT NULL DEFAULT '',
    extracted_fields_json BLOB NOT NULL DEFAULT '',
    exposed_categories TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'candidate',
    provenance TEXT NOT NULL DEFAULT 'automated_api',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_scan_findings_profile_status ON discovery_scan_findings(profile_id, status);
CREATE INDEX IF NOT EXISTS ix_scan_findings_job ON discovery_scan_findings(job_id);

CREATE TABLE IF NOT EXISTS notifications(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER REFERENCES profiles(id) ON DELETE CASCADE,
    severity TEXT NOT NULL DEFAULT 'info',
    category TEXT NOT NULL DEFAULT 'system',
    title TEXT NOT NULL,
    body BLOB NOT NULL DEFAULT '',
    destination TEXT NOT NULL DEFAULT 'Dashboard',
    dedup_key TEXT NOT NULL DEFAULT '',
    read_at TEXT NOT NULL DEFAULT '',
    dismissed_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notifications_unread ON notifications(dismissed_at, read_at, created_at);

CREATE TABLE IF NOT EXISTS custom_exposures(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    site_name TEXT NOT NULL,
    source_url BLOB NOT NULL DEFAULT '',
    contact_email TEXT NOT NULL DEFAULT '',
    removal_url TEXT NOT NULL DEFAULT '',
    exposed_categories TEXT NOT NULL DEFAULT '',
    notes BLOB NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'identified',
    draft_subject BLOB NOT NULL DEFAULT '',
    draft_body BLOB NOT NULL DEFAULT '',
    recheck_due_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_custom_exposures_profile ON custom_exposures(profile_id, status);
"""


PHASE17_BREACH_INTELLIGENCE_MIGRATION = """
CREATE TABLE IF NOT EXISTS breach_metadata_cache(
    cache_key TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    breach_name TEXT NOT NULL,
    normalized_name TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_breach_cache_norm ON breach_metadata_cache(normalized_name);
CREATE INDEX IF NOT EXISTS ix_breach_cache_domain ON breach_metadata_cache(domain);

CREATE TABLE IF NOT EXISTS breach_remediation_steps(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    breach_id INTEGER NOT NULL REFERENCES breach_incidents(id) ON DELETE CASCADE,
    step_key TEXT NOT NULL,
    category TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'medium',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    resource_url TEXT NOT NULL DEFAULT '',
    resource_label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    completion_basis TEXT NOT NULL DEFAULT 'none',
    deferred_until TEXT NOT NULL DEFAULT '',
    notes BLOB NOT NULL DEFAULT '',
    completed_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(breach_id, step_key)
);
CREATE INDEX IF NOT EXISTS ix_breach_steps_breach_status ON breach_remediation_steps(breach_id, status);
CREATE INDEX IF NOT EXISTS ix_breach_steps_deferred ON breach_remediation_steps(deferred_until);

CREATE TABLE IF NOT EXISTS breach_account_links(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    breach_id INTEGER NOT NULL REFERENCES breach_incidents(id) ON DELETE CASCADE,
    account_id INTEGER NOT NULL REFERENCES online_accounts(id) ON DELETE CASCADE,
    link_status TEXT NOT NULL DEFAULT 'suggested',
    match_reason TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'possible',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(breach_id, account_id)
);
CREATE INDEX IF NOT EXISTS ix_breach_links_breach ON breach_account_links(breach_id, link_status);
CREATE INDEX IF NOT EXISTS ix_breach_links_account ON breach_account_links(account_id, link_status);

CREATE TABLE IF NOT EXISTS breach_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    breach_id INTEGER NOT NULL REFERENCES breach_incidents(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail BLOB NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_breach_events_breach ON breach_events(breach_id, id);
"""

PHASE18_PRIVACY_INTELLIGENCE_MIGRATION = """
CREATE TABLE IF NOT EXISTS organizations(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_key TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    primary_domain TEXT NOT NULL DEFAULT '',
    aliases_json TEXT NOT NULL DEFAULT '[]',
    organization_type TEXT NOT NULL DEFAULT 'unknown',
    broker_id TEXT NOT NULL DEFAULT '',
    classification_confidence TEXT NOT NULL DEFAULT 'inferred',
    rationale TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_organizations_domain ON organizations(primary_domain);
CREATE INDEX IF NOT EXISTS ix_organizations_broker ON organizations(broker_id);

CREATE TABLE IF NOT EXISTS privacy_relationships(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'suggested',
    confidence TEXT NOT NULL DEFAULT 'possible',
    provenance TEXT NOT NULL DEFAULT '',
    explanation TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(profile_id, source_type, source_id, target_type, target_id, relationship_type)
);
CREATE INDEX IF NOT EXISTS ix_privacy_rel_source ON privacy_relationships(profile_id, source_type, source_id);
CREATE INDEX IF NOT EXISTS ix_privacy_rel_status ON privacy_relationships(profile_id, status);

CREATE TABLE IF NOT EXISTS recommendation_states(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rec_key TEXT NOT NULL UNIQUE,
    profile_id INTEGER REFERENCES profiles(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active',
    deferred_until TEXT NOT NULL DEFAULT '',
    dismiss_reason BLOB NOT NULL DEFAULT '',
    completed_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rec_states_status_due ON recommendation_states(status, deferred_until);

CREATE TABLE IF NOT EXISTS domain_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    profile_id INTEGER REFERENCES profiles(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL DEFAULT '',
    entity_id TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    payload_json BLOB NOT NULL DEFAULT '',
    processed_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_domain_events_profile ON domain_events(profile_id, id);
"""


def apply_later_migrations():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    try:
        current = conn.execute(
            "SELECT COALESCE(MAX(version),0) FROM schema_migrations"
        ).fetchone()[0]
        if current < 3:
            conn.executescript(
                "BEGIN; "
                + REGISTRY_MIGRATION
                + " INSERT INTO schema_migrations VALUES (3, datetime('now')); COMMIT;"
            )
        if current < 4:
            conn.executescript(
                "BEGIN; "
                + REMINDER_MIGRATION
                + " INSERT INTO schema_migrations VALUES (4, datetime('now')); COMMIT;"
            )
        if current < 5:
            conn.executescript(
                "BEGIN; "
                + FOLLOWUP_MIGRATION
                + " INSERT INTO schema_migrations VALUES (5, datetime('now')); COMMIT;"
            )
        if current < 6:
            conn.executescript(
                "BEGIN; "
                + MANUAL_MIGRATION
                + " INSERT INTO schema_migrations VALUES (6, datetime('now')); COMMIT;"
            )
        if current < 7:
            conn.executescript(
                "BEGIN; "
                + CAMPAIGN_MIGRATION
                + " INSERT INTO schema_migrations VALUES (7, datetime('now')); COMMIT;"
            )
        if current < 8:
            conn.executescript(
                "BEGIN; "
                + MAIL_SAFETY_MIGRATION
                + " INSERT INTO schema_migrations VALUES (8, datetime('now')); COMMIT;"
            )
        if current < 9:
            req_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(requests)").fetchall()
            }
            extra = (
                "ALTER TABLE requests ADD COLUMN included_fields TEXT NOT NULL DEFAULT '';\n"
                if "included_fields" not in req_cols
                else ""
            )
            conn.executescript(
                "BEGIN; "
                + extra
                + DISCOVERY_MIGRATION
                + " INSERT INTO schema_migrations VALUES (9, datetime('now')); COMMIT;"
            )
        if current < 10:
            fu_cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(followup_events)").fetchall()
            }
            extra_fu = (
                "ALTER TABLE followup_events ADD COLUMN approved_at TEXT;\n"
                if "approved_at" not in fu_cols
                else ""
            )
            conn.executescript(
                "BEGIN; "
                + extra_fu
                + MAILBOX_MIGRATION
                + " INSERT INTO schema_migrations VALUES (10, datetime('now')); COMMIT;"
            )
        if current < 11:
            exp_cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(exposures)").fetchall()
            }
            extra_exp = ""
            if "exposed_categories" not in exp_cols:
                extra_exp += "ALTER TABLE exposures ADD COLUMN exposed_categories TEXT NOT NULL DEFAULT '';\n"
            if "removal_attempts" not in exp_cols:
                extra_exp += "ALTER TABLE exposures ADD COLUMN removal_attempts INTEGER NOT NULL DEFAULT 0;\n"
            conn.executescript(
                "BEGIN; "
                + extra_exp
                + PHASE9_MIGRATION
                + " INSERT INTO schema_migrations VALUES (11, datetime('now')); COMMIT;"
            )
        if current < 12:
            conn.executescript(
                "BEGIN; "
                + WORKFLOW_MIGRATION
                + " INSERT INTO schema_migrations VALUES (12, datetime('now')); COMMIT;"
            )
        if current < 13:
            conn.executescript(
                "BEGIN; "
                + DISCOVERY_SESSION_MIGRATION
                + " INSERT INTO schema_migrations VALUES (13, datetime('now')); COMMIT;"
            )
        if current < 14:
            prof_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(profiles)").fetchall()
            }
            extra_prof = ""
            if "household_group" not in prof_cols:
                extra_prof += "ALTER TABLE profiles ADD COLUMN household_group TEXT NOT NULL DEFAULT '';\n"
            if "usernames" not in prof_cols:
                extra_prof += "ALTER TABLE profiles ADD COLUMN usernames BLOB NOT NULL DEFAULT '';\n"
            if "monitoring_cadence_days" not in prof_cols:
                extra_prof += "ALTER TABLE profiles ADD COLUMN monitoring_cadence_days INTEGER NOT NULL DEFAULT 30;\n"
            conn.executescript(
                "BEGIN; "
                + extra_prof
                + PHASE16_AUTOMATION_MIGRATION
                + " INSERT INTO schema_migrations VALUES (14, datetime('now')); COMMIT;"
            )
        if current < 15:
            br_cols = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(breach_incidents)"
                ).fetchall()
            }
            extra_br_cols = [
                ("affected_service", "TEXT NOT NULL DEFAULT ''"),
                ("discovery_date", "TEXT NOT NULL DEFAULT ''"),
                ("raw_data_classes_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("credential_exposure", "TEXT NOT NULL DEFAULT 'unknown'"),
                ("password_risk", "TEXT NOT NULL DEFAULT ''"),
                ("verification_status", "TEXT NOT NULL DEFAULT 'source_reported'"),
                ("source_attribution", "TEXT NOT NULL DEFAULT ''"),
                ("source_limitations", "TEXT NOT NULL DEFAULT ''"),
                ("official_disclosures_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("official_resources_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("enrichment_status", "TEXT NOT NULL DEFAULT 'pending'"),
                ("enriched_at", "TEXT NOT NULL DEFAULT ''"),
                ("enrichment_sources_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("overlap_group_key", "TEXT NOT NULL DEFAULT ''"),
                ("first_seen_at", "TEXT NOT NULL DEFAULT ''"),
                ("last_seen_at", "TEXT NOT NULL DEFAULT ''"),
                ("pwn_count", "INTEGER NOT NULL DEFAULT 0"),
                ("explanation_summary", "BLOB NOT NULL DEFAULT ''"),
            ]
            extra_br = ""
            for col_name, col_def in extra_br_cols:
                if col_name not in br_cols:
                    extra_br += f"ALTER TABLE breach_incidents ADD COLUMN {col_name} {col_def};\n"
            conn.executescript(
                "BEGIN; "
                + extra_br
                + PHASE17_BREACH_INTELLIGENCE_MIGRATION
                + "UPDATE breach_incidents SET first_seen_at=discovered_at, last_seen_at=updated_at WHERE first_seen_at='';\n"
                + "CREATE INDEX IF NOT EXISTS ix_breach_incidents_overlap ON breach_incidents(profile_id, overlap_group_key);\n"
                + " INSERT INTO schema_migrations VALUES (15, datetime('now')); COMMIT;"
            )
        if current < 16:
            br_cols_16 = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(breach_incidents)"
                ).fetchall()
            }
            extra_br_16_cols = [
                ("organization_type", "TEXT NOT NULL DEFAULT 'unknown'"),
                ("organization_key", "TEXT NOT NULL DEFAULT ''"),
                ("classification_rationale", "TEXT NOT NULL DEFAULT ''"),
                ("implies_user_account", "INTEGER NOT NULL DEFAULT 0"),
                ("catalog_identifier", "TEXT NOT NULL DEFAULT ''"),
            ]
            extra_br_16 = ""
            for col_name, col_def in extra_br_16_cols:
                if col_name not in br_cols_16:
                    extra_br_16 += f"ALTER TABLE breach_incidents ADD COLUMN {col_name} {col_def};\n"
            conn.executescript(
                "BEGIN; "
                + extra_br_16
                + PHASE18_PRIVACY_INTELLIGENCE_MIGRATION
                + "UPDATE breach_incidents SET catalog_identifier=breach_name WHERE source IN ('xposedornot','hibp') AND catalog_identifier='';\n"
                + " INSERT INTO schema_migrations VALUES (16, datetime('now')); COMMIT;"
            )
        if current < 17:
            broker_columns = {
                row[1] for row in conn.execute("PRAGMA table_info(brokers)")
            }
            metadata_column = (
                "ALTER TABLE brokers ADD COLUMN registry_metadata_json TEXT NOT NULL DEFAULT '{}';\n"
                if "registry_metadata_json" not in broker_columns
                else ""
            )
            official_column = (
                "ALTER TABLE brokers ADD COLUMN official_registry INTEGER NOT NULL DEFAULT 0;\n"
                if "official_registry" not in broker_columns
                else ""
            )
            conn.executescript(
                "BEGIN; "
                + metadata_column
                + official_column
                + "CREATE INDEX IF NOT EXISTS ix_brokers_name ON brokers(name);\n"
                + "CREATE TABLE IF NOT EXISTS registry_update_state(id INTEGER PRIMARY KEY CHECK(id=1), current_version TEXT NOT NULL DEFAULT '', available_version TEXT NOT NULL DEFAULT '', sequence INTEGER NOT NULL DEFAULT 0, last_import_id INTEGER, last_checked_at TEXT NOT NULL DEFAULT '', last_success_at TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '', update_enabled INTEGER NOT NULL DEFAULT 0, cadence_hours INTEGER NOT NULL DEFAULT 24, endpoint TEXT NOT NULL DEFAULT '');\n"
                + "INSERT OR IGNORE INTO registry_update_state(id) VALUES (1);\n"
                + "INSERT INTO schema_migrations VALUES (17, datetime('now')); COMMIT;"
            )
    finally:
        conn.close()


MIGRATIONS = [
    """CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, salt BLOB NOT NULL, password_hash BLOB NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE profiles(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, email2 TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '', place TEXT NOT NULL, represented INTEGER NOT NULL DEFAULT 0, authorized INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE brokers(id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', rights_url TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', coverage TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE requests(id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT, broker_id TEXT NOT NULL REFERENCES brokers(id) ON DELETE RESTRICT, recipient TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, approved_at TEXT, sent_at TEXT, due_at TEXT, evidence TEXT NOT NULL DEFAULT '', UNIQUE(profile_id,broker_id));
CREATE TABLE responses(id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL REFERENCES requests(id) ON DELETE CASCADE, sender TEXT NOT NULL, body TEXT NOT NULL, classification TEXT NOT NULL, received_at TEXT NOT NULL, source_id TEXT UNIQUE);
CREATE TABLE activity(id INTEGER PRIMARY KEY, request_id INTEGER REFERENCES requests(id) ON DELETE SET NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE INDEX ix_requests_status_due ON requests(status,due_at);
CREATE INDEX ix_activity_created ON activity(created_at);""",
]


def connect():
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    db = sqlite3.connect(DB_FILE, timeout=10)
    db.row_factory = SecureRow
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=10000")
    return db


def migrate():
    with closing(connect()) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        current = db.execute(
            "SELECT COALESCE(MAX(version),0) FROM schema_migrations"
        ).fetchone()[0]
        for version, script in enumerate(MIGRATIONS, 1):
            if version > current:
                db.executescript(
                    "BEGIN; "
                    + script
                    + f" INSERT INTO schema_migrations VALUES ({version}, datetime('now')); COMMIT;"
                )
    os.chmod(DB_FILE, 0o600)
    protect_existing()
    apply_later_migrations()


@contextmanager
def transaction():
    db = connect()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args).fetchall()]


def set_integration_secret(conn, key: str, value: str, updated_at: str) -> None:
    conn.execute(
        "INSERT INTO integration_secrets(key,value,updated_at) VALUES (?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, crypto.encrypt(value), updated_at),
    )


def get_integration_secret(conn, key: str) -> str:
    row = conn.execute(
        "SELECT value FROM integration_secrets WHERE key=?", (key,)
    ).fetchone()
    if not row:
        return ""
    return str(row["value"] or "")


def delete_integration_secret(conn, key: str) -> int:
    return conn.execute("DELETE FROM integration_secrets WHERE key=?", (key,)).rowcount


def has_integration_secret(conn, key: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM integration_secrets WHERE key=?", (key,)
    ).fetchone()
    return bool(row)
