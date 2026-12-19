# Development

Use Python 3.12 or newer and Node 22. The pinned upstream package is vendored in `engine/` and requires no separate install. Create private local secrets once; the generated `.env` is ignored by Git.

```bash
python3 scripts/init_env.py
python -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
npm --prefix frontend ci
set -a; . ./.env; set +a
KITPRO_DATA_DIR=./data .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000
# In another terminal:
npm --prefix frontend run dev
```

Vite proxies `/api` to local FastAPI. Use synthetic profiles and mock mail only. The first account needs the private `KITPRO_SETUP_TOKEN` from `.env`. Do not share the token or data key.

```bash
.venv/bin/ruff format --check backend scripts tests/integration
.venv/bin/ruff check backend scripts tests/integration --select E4,E7,E9,F,I
.venv/bin/pytest -q tests/integration
.venv/bin/pip-audit -r backend/requirements.lock
npm --prefix frontend run lint
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend audit --audit-level=moderate
# With a clean loopback Compose project running:
cd frontend && ./node_modules/.bin/playwright test --config playwright.config.ts
```

The browser test reads the local synthetic `.env` setup token, uses Chromium, and writes screenshots to `docs/screenshots/`. Set `CHROMIUM_PATH` for a system Chromium or `PLAYWRIGHT_BASE_URL` for another loopback port. It expects a fresh database. `backend/db.py` migrations are ordered and applied at startup. Add a new migration version; never edit an already released migration. Test both fresh and Phase 1 upgrade paths, wrong-key behavior, and backup restore. Keep stable broker IDs and request history. A registry JSON file is untrusted operator input and needs validation and review.
