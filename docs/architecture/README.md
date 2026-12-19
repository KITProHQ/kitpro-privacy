# Architecture and upstream audit

## Components

The browser talks to versioned `/api/v1` routes on one FastAPI process. FastAPI serves the built frontend in production. SQLite is the single durable data store, with numbered migrations in `backend/db.py`. `backend/crypto.py` encrypts sensitive columns under an external key. `backend/registry_updates.py` owns reviewed import staging, provenance, duplicate detection, and rollback. `backend/reminders.py` identifies due requests locally. `backend/mail_import.py` bounds untrusted MIME parsing. One local user account controls all profiles; there is no multi-tenant separation. `backend/engine.py` converts application records to the pinned upstream function contracts. It calls upstream `registry.usable`, `registry.read_more`, `templates.first_letter`, `templates.reminder_letter`, `laws.PLACES`, and `replies.classify`. Upstream storage, CLI, mail senders, and automation are not invoked.

Request states: `draft` → `approved` → `sending` → `sent` → `responded` → `confirmed` or `rejected`. A failed/ambiguous SMTP attempt becomes `delivery_uncertain` and requires manual reconciliation; it cannot be retried through the API. Editing an approved draft returns it to `draft`. One request per profile and broker is enforced in SQLite. Persistent hourly local scans create reminders. Follow-up drafts and manual-form steps require explicit operator review; neither transmits by itself. `confirmed` means the user recorded evidence of a broker claim or independent check, not a cryptographic proof of deletion.

## Upstream audit

Revision: `26930d3a5a6e4f106cdb40789b8dee218d26d287`, retrieved 2026-12-16 from `gary23w/f-ck_data_brokers`. It is MIT licensed, dependency free, and organized as a Python package under `src/fuck_data_brokers`. Its bundled `brokers.json` is a key-indexed registry; `more_brokers.json` and `platforms.json` are lists. `registry.read_more` validates and keys supplemental records; `registry.usable` applies correction data. The engine also has CLI workflows, local JSON storage, SMTP/IMAP, pages, and laws. Those side-effecting interfaces are deliberately outside the application integration boundary. The app's own SQLite, auth, and mail workflows need their own qualification. The upstream author and contributors do not operate KITPro Privacy.

The bundled source includes broker contact details, geographic `only` restrictions for some entries, source strings, and external rights URLs. `coverage=[]` means the bundle does not specify exclusive coverage; it is not global coverage proof. The UI shows its import timestamp and source. A registry candidate is an operator-reviewed, validated JSON snapshot with source name, URL, revision, and digest. Preview and apply are separate; stale previews fail, similar names require acknowledgment, and only the latest applied import can be rolled back. Stable broker IDs retain request foreign keys. No live government registry fetch runs by default. Existing history survives a refresh; removed upstream entries are not deleted from the database. A user must verify a contact before sending.

## Sync procedure

1. Fetch upstream to a temporary clone and record its exact commit.
2. Review license, security advisories, dependencies, data formats, API contract changes, and source provenance.
3. Run upstream tests and compare broker IDs/contacts with the pinned bundle.
4. Copy the unmodified package and legal notices into `engine/`; update the pin and adapter only as needed.
5. Run KITPro integration, browser, audit, and Compose qualification. Preserve database rows by ID and test upgrade migrations.

Upstream source is not modified in this repository. The adapter is the compatibility boundary.
