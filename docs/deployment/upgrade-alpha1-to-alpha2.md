# Upgrading from `v0.1.0-alpha.1` to `v0.1.0-alpha.2`

Upgrading from `v0.1.0-alpha.1` (schema 16) to `v0.1.0-alpha.2` (schema 17) preserves your existing user account, password, `.env` secrets (`KITPRO_DATA_KEY`), privacy profiles, exposures, breaches, accounts, and correspondence history. The upgrade adds **The Privacy Ledger** visual identity and seeds the independently sourced **316-organization** starter broker registry (`2026-12-23.1`, 227 corroborated channels, 0 automated broker lookups).

> **Always back up before upgrading.** Losing `KITPRO_DATA_KEY` makes encrypted database fields and `.kppbackup` archives permanently unrecoverable. Store `.env` separately from database backups.

---

## Docker Compose Upgrade (`linux/amd64`)

1. **Create and verify an encrypted backup** (using your running `alpha.1` container):
   ```bash
   umask 077
   docker compose exec -T kitpro-privacy python -m scripts.backup backup - > kitpro-privacy-pre-alpha2.kppbackup
   cat kitpro-privacy-pre-alpha2.kppbackup | docker compose exec -T kitpro-privacy python -m scripts.backup verify -
   ```
2. **Keep your existing `.env` and named volume (`kitpro_data`) intact**, and stop the container:
   ```bash
   docker compose stop kitpro-privacy
   ```
3. **Update the application source** to `v0.1.0-alpha.2` (either `git fetch --tags && git checkout v0.1.0-alpha.2` or extract the verified `kitpro-privacy-v0.1.0-alpha.2-source.tar.gz` into the project directory while preserving `.env`).
4. **Rebuild and start:**
   ```bash
   docker compose up --build -d
   docker compose ps
   curl -fsS http://127.0.0.1:8787/api/v1/health
   ```
   Expected response: `{"status":"ok","version":"0.1.0-alpha.2"}`.
5. **Verify in your browser:**
   - Sign in with your **existing** username and password.
   - Confirm your profiles and prior records are intact.
   - Open **Broker Directory** and confirm `316` organizations are available (any custom brokers you imported in `alpha.1` remain preserved alongside the starter registry).

---

## Native AMD64 Upgrade (Debian 13 / Python 3.13)

1. Verify your existing `/var/lib/kitpro-privacy/.env` backup and create an encrypted `.kppbackup` using the current installation:
   ```bash
   umask 077
   set -a; . /var/lib/kitpro-privacy/.env; set +a
   /opt/kitpro-privacy/.venv/bin/python -m scripts.backup backup - > /var/backups/kitpro-privacy-pre-alpha2.kppbackup
   ```
2. Stop the running `uvicorn` / `systemd` service.
3. Verify the downloaded `kitpro-privacy-v0.1.0-alpha.2-native-amd64.tar.gz` against `SHA256SUMS`.
4. Run `scripts/install_native.py` pointing to `--target /opt/kitpro-privacy`. It installs into a staging directory, relocates virtualenv shebangs, and preserves your previous installation directory as `/opt/kitpro-privacy.pre-upgrade-<timestamp>`.
5. Start the service against the same `KITPRO_DATA_DIR` and `.env`, check `/api/v1/health` returns `0.1.0-alpha.2`, and confirm your account, profiles, and 316-organization Broker Directory load cleanly.

---

## Global Automation Pause Behavior

If global automation is paused (either by operator choice or during a controlled initial setup), the topbar chip displays **Automation paused**. While paused:

- Queued authorized scans and scheduled checks remain waiting and **do not transmit externally**.
- Manual browsing, drafting, and local record management continue normally.
- To resume queued authorized scans, click **Resume automation** on the Dashboard banner, inside the **Auto-Discovery** panel, or on the **Automation** page (the topbar chip updates to **Automation active**).

---

## Rollback Procedure

Never run an older `alpha.1` binary against a database already migrated to schema 17. To roll back:

1. Stop the `alpha.2` service.
2. Restore the matching `alpha.1` application code (or `/opt/kitpro-privacy.pre-upgrade-<timestamp>`).
3. Restore your verified `kitpro-privacy-pre-alpha2.kppbackup` using `scripts.backup restore - --replace` while stopped.
4. Start the `alpha.1` service, verify `/api/v1/health` returns `0.1.0-alpha.1`, and confirm login and record counts.
