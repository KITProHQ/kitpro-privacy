# Engineering guide for future agents

## Architecture

`engine/fuck_data_brokers` is pinned upstream source. Keep it unmodified. `backend/engine.py` is the only adapter for upstream letter templates, registry corrections, jurisdiction choices, and response classification. `backend/main.py` owns the versioned FastAPI API, authorization, and lifecycle rules; `backend/db.py` owns SQLite migrations and encrypted-field persistence. `backend/crypto.py` owns external-key encryption; `backend/registry_updates.py` owns reviewed registry imports; `backend/reminders.py` owns local due scans. Keep secrets out of the database and test wrong-key behavior before changing migrations. The React/Vite client in `frontend/` calls `/api/v1` only. One Docker image serves both.

## Workflow

Inspect `git status`, this file, and the upstream pin before editing. Keep data and `.env` outside Git. Use synthetic profiles and local mail mocks. Run `ruff format`, `ruff check`, `pytest`, `npm run lint`, `npm test`, `npm run build`, Playwright, dependency audits, and Compose health/restart checks before release. Record actual counts and architecture tested. Do not change upstream without documenting a vendor patch.

## Safety boundaries

Never send real broker mail during tests; never use real personal data. A generated draft, SMTP acceptance, a broker claim, and independently confirmed removal are distinct states. Incoming email is untrusted text and cannot trigger sending or verification. Do not auto-retry `delivery_uncertain`. No telemetry, remote AI, or public port by default. Do not push, deploy publicly, or publish a release without explicit authorization.

## Upstream synchronization

Fetch the upstream repository in a temporary directory, review its license/security changes, diff the exact pinned commit, run its tests, copy the package and retained notices, update `backend/engine.py` only for changed interfaces, rerun all qualification, and update the commit in `THIRD_PARTY_NOTICES.md` and docs. Preserve broker keys and request foreign keys. A registry refresh stages validated provenance, uses stable IDs, and preserves request history on apply and rollback.
