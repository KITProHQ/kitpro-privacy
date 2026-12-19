# Changelog

## Public alpha distribution correction (`v0.1.0-alpha.1`)

- Exclude the historical 1,009-record upstream broker dataset from public source and native archives because source-specific redistribution rights were not established. The public default starts with zero broker contacts; documented, reviewed local imports remain available.
- Use first-person, non-statutory request wording and disable authorized-agent drafting in the public alpha. Historical upstream code remains attributed but its jurisdiction-specific assertions are not used by the application.
- Exclude historical screenshots that show the removed dataset. Earlier changelog entries describe private development history and do not describe the public alpha's bundled coverage.

## Unreleased — Public Alpha Release Preparation (`v0.1.0-alpha.1`)

- Harden `scripts/backup.py` (`KITPROBK1` AES-256-GCM authenticated backups) with symlink refusal, explicit truncation length validation, and `0600` temp-file permissions; expand backup tamper regression tests.
- Add bounded `json-file` container logging (`10m` × `3`) in `docker-compose.yml` and clear overwrite protection in `scripts/init_env.py`.
- Add `CODE_OF_CONDUCT.md`, GitHub issue templates directing vulnerabilities to Private Vulnerability Reporting, [beginner installation guide](docs/deployment/beginner-guide.md), and curated public screenshot allowlist (excluding private-deployment captures).
- Add `scripts/prepare_public_repo.py` for clean, single-commit public repository initialization with automated secret and private-reference hygiene scanning.

## Unreleased — Intelligent Privacy Management, Cross-Feature Automation & Unified Experience (Phase 18, Schema v16)

- Add **Schema v16** (`organizations`, `privacy_relationships`, `recommendation_states`, `domain_events`, plus 5 organization-classification/catalog columns on `breach_incidents`) with AES-256-GCM encryption for `recommendation_states.dismiss_reason` and `domain_events.payload_json`, covered by `protect_existing()` and `rotate_key()`.
- Add **Context-Aware Privacy Intelligence (`backend/privacy_intelligence.py`, `privacy-intelligence.v1`)** classifying 12 organization types (`data_broker`, `people_search`, `data_aggregator`, `credential_collection`, `scraped_dataset`, `online_service`, `social_media`, `retailer`, `financial_service`, `public_directory`, `breach_provider`, `unknown`), preventing false account assumptions for broker/collection breaches, and routing broker-matched breaches into **Privacy Discovery** (`POST /api/v1/breaches/{id}/start-broker-discovery`).
- Harden **catalog-controlled breach enrichment**: `validate_catalog_identifier()` ensures arbitrary user-entered manual breach titles are never transmitted in external catalog URL paths.
- Add **idempotent Domain Event Log (`backend/events.py`)**, **2 additional automated public profile adapters** (`devto_public_profile`, `wikimedia_public_profile`), **Discovery Capability Matrix** (`GET /api/v1/discovery/capability-matrix`), and **server-side hourly global request budget** (`KITPRO_MAX_REQUESTS_PER_HOUR`) in `backend/scheduler.py`.
- Upgrade **Unified Action Center** (`POST /api/v1/action-center/{rec_key}/state` for Complete/Defer/Dismiss/Reopen + history toggle + disclosure badges), **Dashboard** (explicit `Credential Exposure` vs `Credential Status Unknown` KPIs + `Recent Privacy Developments`), **Data Breaches** (org type & metadata completeness badges + Broker Discovery Pathway), and **Exposure Reports** (`discovery_coverage` & `unknown_credential_breaches`).

## Unreleased — Enriched Breach Intelligence, Personalized Remediation & Unified Privacy Coordination (Phase 17, Schema v15)

- Add **Schema v15** (`18` additive columns on `breach_incidents`, plus `breach_metadata_cache`, `breach_remediation_steps`, `breach_account_links`, and `breach_events`) with AES-256-GCM encryption for `explanation_summary`, `breach_remediation_steps.notes`, and `breach_events.detail`, `protect_existing()`, and `rotate_key()` support.
- Add **reusable, zero-network Breach Intelligence core** (`backend/breach_intelligence.py`, contract `breach-intelligence.v1`, exposed at `GET /api/v1/breach-intelligence/contract`) providing HTML sanitization & official `https://` link extraction, credential exposure classification (`plaintext_or_weak`, `hashed_or_encrypted`, `passwords_reported`, `no_passwords_reported`, `unknown`), cross-provider overlap key normalization, curated official security/MFA/closure/identity resources, plain-language explanations, personalized remediation checklist generation, and candidate online-account matching.
- Add **zero-PII public catalog enrichment & 24h caching** (`backend/breaches.py`, `backend/scheduler.py`) querying HIBP `/api/v3/breach/{name}` and XposedOrNot `/v1/breaches` without transmitting user email addresses, respecting per-provider pacing and `Retry-After` cooldowns, and preserving user `resolved`/`dismissed` status and checklist progress on re-seen incidents.
- Add **Unified Privacy Recommendations engine** (`intelligence.build_unified_recommendations()`) powering `/api/v1/action-center` and Dashboard with deterministic, evidence-backed `reason` explanations across credential breaches, due deferred steps, suggested account links, correspondence, reappearances, and stalled automation.
- Redesign **`BreachesPage.tsx` + `BreachDetailPanel.tsx`** with compact KPI strip, multi-facet search/filtering, expandable plain-language intelligence, verification status selector, interactive persistent remediation checklist (complete/defer/skip/reopen + encrypted notes + `user_reported` basis), cross-feature Online Account linking/creation, incident timeline, and updated `AccountsPage.tsx` / `ReportsPage.tsx` / `DashboardPage.tsx`.
- Document `breach-intelligence.v1` reusable intelligence contract in [breach-intelligence-contract.md](docs/architecture/breach-intelligence-contract.md).

## Unreleased — Competitive Product Transformation: Automated Discovery, Scheduler & Intelligence (Phase 16, Schema v14)

- Add **Schema v14** (`automation_jobs`, `automation_schedules`, `discovery_scan_findings`, `notifications`, `custom_exposures`, plus encrypted `profiles.usernames`, `profiles.household_group`, and `profiles.monitoring_cadence_days`) with full `protect_existing()` and `rotate_key()` AES-256-GCM support.
- Add **7 SSRF-hardened automated discovery adapters** (`github_public_profile`, `gitlab_public_profile`, `hackernews_public_profile`, `keybase_public_profile`, `reddit_public_profile`, `gravatar_email_hash` SHA-256-only, `npm_public_profile`) and fix bare/multi-domain URL normalization in `backend/discovery.py` (raising `public_lookup` broker matches from 9 to 15 across 1,009 bundled brokers).
- Add **persistent SQLite-backed automation & scheduling engine** (`backend/scheduler.py`) with immutable `plan_digest` authorization, per-provider pacing, `Retry-After` respect, zero-bypass handling of HTTP 403/CAPTCHA blocks, emergency pause/resume, and safe restart recovery (`running` → `interrupted`).
- Add **Custom Exposure Sources** (`CustomExposuresPanel.tsx`), **Notification Center** (`NotificationBell.tsx`), **Automation & Monitoring Center** (`AutomationPage.tsx`), **Household Privacy Overview**, and **deterministic Correspondence Intelligence** (`backend/intelligence.py`) with 1-click local follow-up draft preparation.

## Unreleased — Profile-Driven Exposure Discovery Sessions (Phase 15)

- Add persistent **Exposure Discovery Sessions** (`discovery_sessions` and `discovery_session_items`, schema v13) with AES-256-GCM encrypted `discovery_session_items.result_note`, capability-based planning (`public_lookup`, `official_lookup`, `manual_investigation`, `no_public_lookup`), deterministic selection presets (`10`, `25`, `50`, `100`, `all`, `custom`), and default exclusion of previously investigated brokers (`include_revisit` option).
- Add 8 Discovery Session API endpoints (`POST /api/v1/discovery/sessions/plan`, `POST /api/v1/discovery/sessions`, `GET /api/v1/discovery/sessions`, `GET /api/v1/discovery/sessions/{id}`, `POST /api/v1/discovery/sessions/{id}/status`, `GET /api/v1/discovery/sessions/{id}/items/{item_id}/preview`, `POST /api/v1/discovery/sessions/{id}/items/{item_id}/act`, and `POST /api/v1/discovery/sessions/{id}/create-campaign`).
- Redesign `DiscoveryPage.tsx` around `DiscoverySessionPanel.tsx` with **"Discover my exposure"** as the primary action, persistent investigation queues, per-item external destination and minimum-disclosure previews, explicit `approved_disclosure` authorization, skip/pause/resume/revisit/cancel controls, distinct `lookup_failed` / `lookup_unavailable` / `no_public_match` / `possible_match` outcomes (never auto-confirming identity), and direct campaign creation from confirmed exposures, while retaining single-broker investigation as standalone/advanced.
- Fix misleading workflow completion in `backend/workflows.py` so investigating a single broker no longer marks the `"discovery"` milestone as `"completed"` (requires a completed discovery session or `>= 5` investigated exposures).

## Unreleased — Guided Mailbox Setup, Diagnostics, Reusable Workflow Engine & Native Packaging (Phase 12–14)

- Add step-by-step provider setup guides and official links in `backend/mailbox.py` and `MailboxSetup.tsx` (including Gmail 2-Step Verification, `KITPro Privacy` App Password naming, non-sending auth tests, and optional self-test).
- Upgrade `test_smtp_connection` / `test_imap_connection` with truthful stage-by-stage diagnostics (`dns`, `connect`, `tls`, `cert`, `auth`, `rejection`, `mailbox`) and provider-tailored troubleshooting without fabricating unattempted stages.
- Enforce SMTP/IMAP qualification gates before enabling delivery/sync in `POST /api/v1/settings/mail-safety` and automatically invalidate qualification when credentials or server settings materially change.
- Implement a declarative, reusable workflow engine (`backend/workflows.py`, schema v12 `workflow_progress`) with 8 workflows, profile-driven `PrivacyJourney` progress, post-profile-creation journey offer, inline `WorkflowDrawer.tsx`, and Help Center / per-page walkthrough launchers.
- Add `scripts/install_native.py` to fix staged virtualenv shebang relocation at its source with `pip check` and automatic rollback.

## Unreleased — Integrated Mailbox Configuration & Correspondence (Phase 8)

- Add guided in-app **Mailbox configuration** (`MailboxSetup.tsx`, `backend/mailbox.py`, schema v10 `mailboxes` table) supporting Gmail, Google Workspace, Yahoo Mail, iCloud Mail, Proton Mail Bridge (`KITPRO_ALLOW_LOCAL_MAIL_HOSTS`), and custom TLS SMTP/IMAP servers, while clearly rejecting Outlook.com / Microsoft 365 Basic Auth (`oauth_required`).
- Encrypt all stored mailbox credentials with AES-256-GCM (`SENSITIVE["mailboxes"]`), enforce write-only credential APIs, pinned-IP SSRF/DNS-rebinding protection, and separate SMTP/IMAP connection diagnostics (sending 0 external emails unless self-test is explicitly confirmed).
- Add **Direct follow-up approval and SMTP delivery** (`POST /api/v1/follow-ups/{id}/approve`, `/send`, `/resolve-uncertain`), unified **Correspondence timeline** in Removal Requests, enhanced Inbox sync counters (`imported`, `skipped_unmatched`, `skipped_duplicate`, `skipped_untrusted`), and **Record as exposure** directly from broker replies.

## Unreleased — Discovery-First Privacy Platform (Phase 7)

- Add a modular **Privacy Discovery** engine (`backend/discovery.py`) and **Privacy Discovery** dashboard (`DiscoveryPage.tsx`) classifying brokers into 5 discovery capabilities (`public_lookup`, `official_lookup`, `manual_investigation`, `no_public_lookup`, `unsupported`).
- Add persistent exposure evidence management (`exposures` and `exposure_events` tables, schema v9) with 10 explicit states, encrypted URLs/notes, correspondence-to-exposure derivation, human match confirmation (never auto-confirmed), and periodic verification/reappearance rechecks.
- Add **Disclosure Preview** (`DisclosurePreview.tsx`) and profile field minimization (`MINIMAL_FIELDS` = `name`, `email` by default; `PUT /api/v1/requests/{id}/minimize`) with automatic approval invalidation on material draft changes.
- Make **Broker Directory** and **Campaigns** exposure-aware: recommend confirmed exposures, filter by exposure status, and require explicit `acknowledge_unknown_exposure` acknowledgment before preparing proactive opt-out drafts.

## Unreleased — Flexible Selection, Email Safety, Onboarding & Help Center

- Add deterministic broker selection presets (`10`, `25`, `50`, `100`, `All eligible`, and custom count) with explainable eligibility counts, inline preview, and explicit distinction between local draft preparation and submitted messages.
- Enforce conservative email safety controls: SMTP sending and IMAP import remain disabled by default even when server credentials exist, require explicit risk acknowledgment in Settings, log sanitized `delivery_events` (schema v8), provide a prominent kill switch, and automatically suspend application SMTP delivery on provider rejections (`421`/`450`/`451`/`452`/`550`/`554` or quota/rate/policy errors) or `delivery_uncertain` failures until resolved and explicitly resumed.
- Add first-run responsible-use onboarding dialog (`OnboardingModal.tsx`), persistent Dashboard getting-started checklist, contextual `HelpTip` disclosures, pre-approval external disclosure warnings, searchable `Help Center` with curated external resources opened only on user click, and `docs/security/responsible-use.md`.

## Unreleased — Removal Campaigns & KITPro Identity

- Add named removal campaigns (`campaigns` table, schema v7) with encrypted campaign names and notes, profile-aware duplicate detection, jurisdiction/method/provenance/verification filters, multi-select broker directory, and individualized local draft preparation without bulk approval or unattended sending.
- Flag unverified contacts (`reported, with evidence` and generic mailboxes) prominently and exclude them from default campaign selection unless explicitly opted in.
- Adopt the KITPro "Working Record" design system (`DESIGN.md`, `KitproMark.tsx`, light/dark tokens, flat ruled surfaces, self-hosted Archivo / Noto Sans / JetBrains Mono fonts with zero external requests).
- Fix `.gitignore` (`data/` -> `/data/`) so `engine/fuck_data_brokers/data/*.json` is tracked in Git and included in source archives; fix `db.rotate_key()` handling of unencrypted empty `evidence`; add native upgrade/rollback guidance.

## Unreleased — Phase 3

- Harden SMTP/IMAP TLS (`KITPRO_MAIL_CA_FILE`), switch IMAP import to `UID SEARCH` / `UID FETCH` with `BODY.PEEK[]`, and add operator-evidence-backed `delivery_uncertain` recovery (`POST /api/v1/requests/{id}/resolve-uncertain`) without automatic retry.
- Add SQLite `-wal`/`-shm` sidecar guard, `PRAGMA integrity_check`, and `VACUUM` to `db.rotate_key()`; bound login rate-limiter memory.
- Qualify SMTP STARTTLS and IMAP4rev1-over-TLS against separate, isolated protocol server subprocesses (`tests/integration/mail_servers.py`, `tests/integration/test_mail_protocols.py`).
- Replace all browser `window.prompt()` calls with accessible dialogs (`EvidenceModal.tsx`), fix sign-out page/setup state reset, hide mobile drawer backdrop on desktop, add status guidance banners (`status.ts`), and expand Vitest unit tests (8) and Playwright E2E coverage across all 9 navigation destinations.
- Document broker registry provenance, expanded primary-source jurisdiction review, native systemd deployment guidance for private operators, a synthetic benchmark, and a manual ARM64 validation workflow.

## Unreleased — Phase 2

- Encrypt stored personal fields and authenticated database backups with an external operator key; require a private bootstrap token.
- Add operator-reviewed registry previews with provenance, duplicate warnings, stable-ID updates, and rollback.
- Add persistent local reminders, editable follow-up drafts, and manual-form progress/evidence records.
- Bound untrusted MIME parsing, hash imported Message-IDs, and support secret files for mail credentials.
- Expand synthetic workflow, security, restore, and browser qualification; refresh deployment and legal-wording guidance.

## 0.1.0 — Phase 1 baseline

- Initial local FastAPI, React, and SQLite application with the pinned upstream engine, request lifecycle, broker directory, inbox, reports, and Docker Compose deployment.


## [Phase 9] - Personal Privacy Intelligence Platform
- **Schema v11 (`backend/db.py`):** Added `breach_incidents`, `online_accounts`, `integration_secrets`, `exposures.exposed_categories`, and `exposures.removal_attempts`; registered all new sensitive fields in `SENSITIVE` for key rotation and encrypted backup.
- **Breach Monitoring (`backend/breaches.py`):** Added manual breach recording, XposedOrNot public metadata checks, and optional encrypted HIBP API v3 checks with explicit disclosure approval (`422` gate) and pinned-IP SSRF protections.
- **Community Discovery Adapters (`backend/adapters.py`):** Added versioned `DiscoveryAdapter` contract, strict domain allowlist enforcement, fixture qualification (`qualify_adapter`), and local zero-network username footprint previews.
- **Frontend & Design Evolution (`DESIGN.md`, `frontend/src/`):** Evolved KITPro UI with rounded `10px` panels, outcome KPI cards, horizontal observed-category bar charts, Unified Privacy Action Center, `BreachesPage.tsx`, `AccountsPage.tsx`, `ReportsPage.tsx`, HIBP key settings, and expanded Help Center.


## [Phase 10] - Completeness, Interface Parity, Coverage & Safe Backup/Restore
- **Operational Maintenance (`scripts/backup.py`):** Replaced static `privacy.sqlite3.pre-restore` with timestamped `.pre-restore-YYYYMMDDTHHMMSSZ` snapshots to prevent repeated-restore collisions, and added `python -m scripts.backup verify <path>` and `backup_bytes()`.
- **Frontend/Backend Parity (`backend/main.py`, `frontend/src/`):** Wired `POST /api/v1/campaigns/{id}/add-brokers` in `CampaignsPage.tsx`, profile filtering for Action Center in `DashboardPage.tsx` and Exposure Reports in `ReportsPage.tsx`, Request Ledger CSV link, `exposed_categories_list` + `removal_attempts` in `DiscoveryPage.tsx`, and `POST /api/v1/settings/backup` + `schema_version`/counts diagnostics in `Settings`.
- **Coverage & Qualification:** Added `tests/integration/test_phase10_parity_and_ops.py`, `frontend/src/phase10.test.tsx`, and Phase 10 Playwright E2E scenarios (`54` pytest, `21` Vitest, `4` Playwright E2E).


## [Phase 11] - Targeted Test Engineering & Quality Improvement
- **Frontend Interactive Component Tests (`frontend/src/testUtils.ts`, `pages-intelligence.test.tsx`, `pages-workflows.test.tsx`):** Added `jsdom` + `@testing-library/react` suites lifting Vitest coverage from `31.22%` / `22.78%` / `11.53%` to **`80.46%` statements, `68.48%` branches, `70.29%` functions, `82.14%` lines** (`31` passing tests).
- **Backend Security & Branch Tests (`tests/integration/test_phase11_security_and_coverage.py`):** Added CLI (`init_env.py`, `rotate_key.py`, `backup.py`), mailbox SSRF/error, breach/discovery/adapter negative branches, approval invalidation, and `delivery_uncertain` resume guard tests (`58` passing tests, **`83%` combined / `86.0%` backend statement coverage**).
- **Browser E2E & V8 Coverage (`frontend/tests/e2e/z-phase11.spec.ts`):** Added independent negative login, breach disclosure gate, sensitive export toggle, and `KITPROBK1` backup download verification (`5/5` Playwright tests passing).
