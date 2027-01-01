# Beginner Installation & First-Run Guide (Docker Compose, `linux/amd64`)

This guide walks through installing KITPro Privacy Community Edition on a Linux `amd64` machine with Docker Engine and Docker Compose v2 — no terminal expertise beyond copy-and-paste required.

> **Before you start:** You do **not** need an email SMTP account, a paid API key, or a domain name to install and explore KITPro Privacy.

---

## 1. Prerequisites

- A Linux `amd64` (`x86_64`) host or VM with:
  - Docker Engine + Docker Compose v2 (`docker compose version`)
  - Python 3 (`python3 --version`, used once to generate `.env` secrets)
  - At least `512 MiB` free RAM and `2 GiB` free disk space

## 2. Get the Release and Initialize Secrets

The official repository is `https://github.com/KITProHQ/kitpro-privacy`. For the exact alpha tag, clone it:

```bash
git clone --branch v0.1.0-alpha.2 --depth 1 https://github.com/KITProHQ/kitpro-privacy.git
cd kitpro-privacy
python3 scripts/init_env.py
```

Alternatively, download the source archive and `SHA256SUMS` from the tagged GitHub pre-release, check the archive hash with `sha256sum -c SHA256SUMS`, then extract it as shown below. The archive may be in your Downloads directory; run these commands from the directory containing both downloads.

From the verified release source archive (`kitpro-privacy-v0.1.0-alpha.2-source.tar.gz`):

```bash
mkdir -p ~/kitpro-privacy
tar -xzf kitpro-privacy-v0.1.0-alpha.2-source.tar.gz -C ~/kitpro-privacy
cd ~/kitpro-privacy
python3 scripts/init_env.py
```

This creates a private `.env` file (`mode 0600`) containing two freshly generated secrets:
- `KITPRO_DATA_KEY` — encrypts your sensitive profile fields and backups.
- `KITPRO_SETUP_TOKEN` — one-time token needed to create your first account.

**Save `.env` in a password manager.** Do not commit it to Git or share it.

If port `8787` is already in use, edit `KITPRO_PORT=8787` in `.env`.

## 3. Start the Application

```bash
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8787/api/v1/health
```

Expected response: `{"status":"ok","version":"0.1.0-alpha.2"}`.

## 4. Create Your First Account & Start the Privacy Journey

1. Open `http://127.0.0.1:8787` in your browser **on the Docker host**. (For remote access, use an SSH tunnel like `ssh -L 8787:127.0.0.1:8787 user@your-host` or place it behind an authenticated HTTPS reverse proxy with `KITPRO_COOKIE_SECURE=true`.)
2. View your one-time setup token privately:
   ```bash
   grep '^KITPRO_SETUP_TOKEN=' .env
   ```
3. Enter a username, a unique password (12+ characters), and the setup token.
4. Review the **Responsible Use** notice (you can skip optional steps and revisit them later in **Settings → Guided Privacy Journey**).
5. Create a **Privacy Profile**, then explore:
   - **Privacy Discovery** (review disclosure previews before any external lookup)
   - **Data Breaches** (optional public metadata check or manual recording)
   - **Broker Directory & Campaigns** (prepare minimized removal drafts or `.eml` exports)
   - **Online Accounts & Reports** (track account closures and redacted reports)
   - **Settings → Download Encrypted Backup** (save `.kppbackup` separately from `.env`)

`v0.1.0-alpha.2` seeds **316** independently sourced directory records (`2026-12-23.1`); **227** have an exactly corroborated organizational role email or rights URL. There are **0** qualified broker-specific automated lookups; the nine public profile/hash discovery adapters are separate from broker lookups. To add your own lawfully obtained contacts, follow the [local registry import guide](registry-import.md); it includes a synthetic example and a review step. Never assume a listing proves exposure.

If the topbar chip reads **Automation paused**, queued authorized scans remain waiting until you click **Resume automation** on the Dashboard, Auto-Discovery panel, or Automation page.

## 5. Back Up and Verify Your Data

```bash
umask 077
docker compose exec -T kitpro-privacy python -m scripts.backup backup - > kitpro-privacy.kppbackup
cat kitpro-privacy.kppbackup | docker compose exec -T kitpro-privacy python -m scripts.backup verify -
```

## 6. Upgrade Safely

Upgrading from `v0.1.0-alpha.1`? See the dedicated [Alpha.1 to Alpha.2 Upgrade Guide](upgrade-alpha1-to-alpha2.md).

1. Take and verify an encrypted backup (step 5) and confirm your `.env` backup is intact.
2. Stop the container: `docker compose stop kitpro-privacy`
3. Replace the source directory with the new verified release archive (keeping your `.env` and Docker volume `kitpro_data`).
4. Rebuild and start: `docker compose up --build -d`
5. Confirm `curl -fsS http://127.0.0.1:8787/api/v1/health` returns `ok`.

## 7. Uninstall Cleanly

To stop and remove the container and persistent data volume (**irreversible unless you kept a backup + `.env`**):

```bash
docker compose down -v
docker rmi kitpro-privacy:local
```

Then remove the extracted directory (`~/kitpro-privacy`) once you have confirmed any backups you want to keep are saved elsewhere.

## 8. Common Troubleshooting (Without Exposing PII)

| Symptom | Fix |
| --- | --- |
| `port is already allocated` | Change `KITPRO_PORT` in `.env` and run `docker compose up -d`. |
| Setup screen says invalid token | Confirm you copied the value after `KITPRO_SETUP_TOKEN=` with no spaces. |
| Container fails on startup after key change | `KITPRO_DATA_KEY` must match the key that encrypted `/data/privacy.sqlite3`. Restore your original `.env` key or run `scripts.rotate_key` offline. |
| Remote browser won't stay signed in over HTTP | Leave `KITPRO_COOKIE_SECURE=false` for local HTTP / SSH tunnel, or set `true` only behind HTTPS. |
| Need help? | Open a bug report with OS, Docker version, and `docker compose ps` output using synthetic `@example.com` data only. |
