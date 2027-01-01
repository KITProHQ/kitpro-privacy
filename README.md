# KITPro Privacy — Community Edition

**KITPro** is the software brand (`KITProHQ` is the GitHub organization namespace). Joshua Lacy founded and originally developed this project; KeepItTechie is his media and community outreach channel.

A **free, open-source, self-hosted** personal privacy workspace for investigating potential personal-data exposure, browsing a corroborated data broker directory, monitoring data breaches and online accounts, and managing your own removal requests.

The local React + FastAPI application uses **The Privacy Ledger** editorial visual identity with 100% self-hosted fonts, AES-256-GCM encrypted SQLite storage, and zero telemetry, remote AI, or commercial accounts required.

**Start here:** [Docker Compose quick start](#1-docker-compose-linuxamd64) · [Native AMD64 install](#2-native-amd64-installation-debian-13--python-313) · [Source development install](#3-source-based-development-installation) · [Upgrade from alpha.1](docs/deployment/upgrade-alpha1-to-alpha2.md) · [Latest pre-release (`v0.1.0-alpha.2`)](https://github.com/KITProHQ/kitpro-privacy/releases/tag/v0.1.0-alpha.2)

> **Current release:** `v0.1.0-alpha.2` (pre-release, `linux/amd64` qualified). `linux/arm64` is untested and unsupported. **A submitted request does not guarantee deletion or prevent future data collection. Templates are first-person starting points, not legal advice.**

![KITPro Privacy v0.1.0-alpha.2 Dashboard — The Privacy Ledger (synthetic demonstration data)](docs/screenshots/alpha2-dashboard.png)

*All screenshots show fictional demonstration data (`Alex Rivera`, `@example.com`). No real personal data or live broker correspondence is used.*

---

## Screenshots — The Privacy Ledger

| Light Theme — Privacy Discovery | Broker Directory (316 Organizations) |
| --- | --- |
| ![Privacy Discovery view](docs/screenshots/alpha2-discovery.png) | ![Broker Directory view](docs/screenshots/alpha2-brokers.png) |
| **Data Breaches & Remediation** | **Dark Theme (Obsidian Ledger)** |
| ![Data Breaches view](docs/screenshots/alpha2-breaches.png) | ![Dark mode Dashboard view](docs/screenshots/alpha2-dark-mode.png) |

<p align="center">
  <img src="docs/screenshots/alpha2-mobile.png" alt="Mobile interface with 5-slot bottom navigation" width="260" />
  <br />
  <em>Responsive mobile interface (&le;900px) with 5-slot bottom navigation (<code>&ge;44px</code> touch targets) and slide-over <code>More</code> drawer.</em>
</p>

---

## What It Actually Does (Honest Coverage & Limitations)

KITPro Privacy separates directory records, automated public-profile checks, breach metadata lookups, and manual actions:

| Capability | Current Scope (`v0.1.0-alpha.2`) | What It Does **Not** Do |
| --- | --- | --- |
| **Broker Directory** | **316** independently sourced organizations (registry `2026-12-23.1`); **227** have an exact corroborated role email or official rights URL; **89** are directory-only | A directory listing is **not** proof a broker holds your data; verify channels before use |
| **Automated Public Profile / Hash Adapters** | **`9`** reviewed read-only adapters (`github`, `gitlab`, `hackernews`, `keybase`, `reddit`, `npm`, `devto`, `wikimedia`, `gravatar` SHA-256-only) | Checks public developer/community profiles & Gravatar hash — **not** data broker listings |
| **Broker-Specific Automated Lookups** | **`0` qualified broker-specific automated lookups** | Does **not** bypass CAPTCHAs, Cloudflare, or logins; never auto-confirms broker listings |
| **Manual & Form-Guided Investigation** | Guided review across 316 organizations, custom exposure records, and reviewed local JSON registry import | Never submits web forms or automates identity verification |
| **Removal Request Preparation** | Minimized local drafts (`name`, `email` by default), first-person wording, `.eml` export, explicit approval | Never auto-sends mail on a schedule, never claims legal/counsel approval, never guarantees deletion |
| **Optional SMTP / IMAP Integration** | Guided TLS setup (Gmail, Google Workspace, Yahoo, iCloud, Proton Bridge, custom) | Outlook/M365 OAuth 2.0 is unsupported (use `.eml` export); disabled by default |
| **Data Breach Monitoring & Remediation** | Optional `XposedOrNot` / `HIBP` public metadata checks + manual incident tracking + persistent remediation checklists | Never claims complete breach coverage; never fetches, stores, or searches stolen password dumps |
| **Online Accounts & Reports** | Encrypted account inventory, official closure links, redacted-by-default JSON/CSV reports | Not a password manager; zero observed records never proves absence of third-party records |
| **Registry Updates** | Bundled offline starter registry; candidate signed-update client included | Production automatic registry updates are **disabled** pending signing-key custody and an official feed |

See [automated-discovery-capability-matrix.md](docs/development/automated-discovery-capability-matrix.md) and [registry provenance](docs/security/registry-provenance.md).

> **External transmission notice:** Authorized external lookups (public profile/hash discovery, breach metadata checks) and user-approved correspondence may transmit minimized user information (such as a username, email address, or SHA-256 email hash) to the selected external destination. The application previews every destination and identifier before execution.

---

## Supported Platforms & Prerequisites

| Platform | Status | Notes |
| --- | --- | --- |
| **`linux/amd64` (Docker Compose)** | **Qualified** | Recommended quick start (`Dockerfile` builds React + FastAPI) |
| **`linux/amd64` (Native Debian 13 / Python 3.13)** | **Qualified** | Uses `scripts/install_native.py` and `uvicorn` (optional `systemd`) |
| **`linux/arm64`** | **Unsupported / Untested** | No ARM64 runtime qualification has passed |
| **Windows / macOS** | **Unqualified** | Untested outside Linux `amd64` hosts |

- **Recommended minimum:** `1 vCPU`, `512 MiB` RAM (`~43–150 MiB` typical resident), `2 GiB` free disk.
- **No SMTP server, API key, or domain name is required** to install and use the application locally.

---

## Installation

### 1. Docker Compose (`linux/amd64`)

New to Docker? Follow the step-by-step [Beginner Installation Guide](docs/deployment/beginner-guide.md).

```bash
git clone --branch v0.1.0-alpha.2 --depth 1 https://github.com/KITProHQ/kitpro-privacy.git
cd kitpro-privacy
python3 scripts/init_env.py
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8787/api/v1/health
```

Expected health response: `{"status":"ok","version":"0.1.0-alpha.2"}`.

Or download `kitpro-privacy-v0.1.0-alpha.2-source.tar.gz` and `SHA256SUMS` from the [GitHub release](https://github.com/KITProHQ/kitpro-privacy/releases/tag/v0.1.0-alpha.2), verify with `sha256sum -c SHA256SUMS`, extract into a new directory, and run the same `init_env.py` + `docker compose up --build -d` commands.

### 2. Native AMD64 Installation (Debian 13 / Python 3.13)

Download `kitpro-privacy-v0.1.0-alpha.2-native-amd64.tar.gz` and `SHA256SUMS` from the [GitHub release](https://github.com/KITProHQ/kitpro-privacy/releases/tag/v0.1.0-alpha.2) and verify the checksum:

```bash
sha256sum -c SHA256SUMS
mkdir -p /tmp/kpp-installer && tar -xzf kitpro-privacy-v0.1.0-alpha.2-native-amd64.tar.gz -C /tmp/kpp-installer scripts/install_native.py
python3 /tmp/kpp-installer/scripts/install_native.py \
  --archive kitpro-privacy-v0.1.0-alpha.2-native-amd64.tar.gz \
  --target /opt/kitpro-privacy \
  --python /usr/bin/python3
rm -rf /tmp/kpp-installer

# Create private data directory and environment secrets (mode 0600)
sudo mkdir -p /var/lib/kitpro-privacy && sudo chmod 700 /var/lib/kitpro-privacy
umask 077
python3 -c 'import base64, os, secrets; print(f"KITPRO_DATA_KEY={base64.urlsafe_b64encode(os.urandom(32)).decode()}\nKITPRO_SETUP_TOKEN={secrets.token_urlsafe(24)}\nKITPRO_DATA_DIR=/var/lib/kitpro-privacy\nKITPRO_COOKIE_SECURE=false")' > /var/lib/kitpro-privacy/.env

# Start bound strictly to loopback
set -a; . /var/lib/kitpro-privacy/.env; set +a
/opt/kitpro-privacy/.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8787 --workers 1
```

For production-style local supervision, run the same `uvicorn` command as an unprivileged `systemd` service with `EnvironmentFile=/var/lib/kitpro-privacy/.env`. See [docs/deployment/README.md](docs/deployment/README.md).

### 3. Source-Based Development Installation

Requires Python 3.12+ and Node 22+:

```bash
git clone --branch v0.1.0-alpha.2 --depth 1 https://github.com/KITProHQ/kitpro-privacy.git
cd kitpro-privacy
python3 scripts/init_env.py
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
npm --prefix frontend ci
set -a; . ./.env; set +a
KITPRO_DATA_DIR=./data .venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000
# In a second terminal:
npm --prefix frontend run dev
```

---

## First-Run Walkthrough & Daily Use

1. **Safe local access:** Open `http://127.0.0.1:8787` **on the host machine** (for remote access, use `ssh -L 8787:127.0.0.1:8787 user@host` or an authenticated HTTPS reverse proxy with `KITPRO_COOKIE_SECURE=true`).
2. **Create your account:** Read `KITPRO_SETUP_TOKEN` privately from `.env` and create your local account (12+ character password). Acknowledge the Responsible Use notice.
3. **Create a privacy profile:** Open **Privacy Profiles** and add the identifiers you want to manage (e.g., name, email, jurisdiction). Sensitive fields are encrypted at rest with AES-256-GCM.
4. **Authorized privacy discovery:** Open **Privacy Discovery**, select from the 9 read-only public profile/hash adapters, inspect the exact disclosure preview, and confirm any match manually.
5. **Broker Directory:** Browse **316** independently sourced organizations, filter by jurisdiction, category, or contact verification tier (`227` exact corroborated channels), and inspect provenance and registration references. You can also preview and import custom JSON records locally ([registry import guide](docs/deployment/registry-import.md)).
6. **Exposure tracking & removal requests:** Record confirmed or possible exposures, review minimized first-person drafts, export `.eml` files, or configure optional TLS SMTP/IMAP. Drafts, sent requests, broker claims, and independently verified removals remain distinct states.
7. **Data breach monitoring & remediation:** Run optional public metadata checks or log notices manually, review `Credential Status Unknown` transparency indicators, and track persistent remediation checklists.
8. **Automation pause, resume, pacing & cooldowns:** The persistent topbar status chip shows **Automation active**, **Automation paused**, or **Status unavailable**. When global automation is paused, queued authorized scans remain waiting without transmitting externally. Click **Resume automation** on the Dashboard, Auto-Discovery panel, or **Automation** page to resume queued jobs. Built-in pacing limits and per-source cooldowns prevent aggressive polling.

---

## Upgrading from `v0.1.0-alpha.1`

Follow the full [Alpha.1 to Alpha.2 Upgrade Guide](docs/deployment/upgrade-alpha1-to-alpha2.md). Upgrading preserves your `.env` (`KITPRO_DATA_KEY`), user account, password, and workspace data while migrating the database from schema 16 to schema 17 and seeding the 316-organization starter registry.

---

## Local Storage, Backup & Recovery

All data lives in `/data` (Docker named volume `kitpro_data`) or `KITPRO_DATA_DIR` (native), encrypted with your external `KITPRO_DATA_KEY`. **Losing `KITPRO_DATA_KEY` makes encrypted fields and `.kppbackup` backups permanently unrecoverable — store `.env` separately from backups.**

```bash
# Encrypted backup (AES-256-GCM, KITPROBK1)
umask 077
docker compose exec -T kitpro-privacy python -m scripts.backup backup - > kitpro-privacy.kppbackup

# Verify integrity & active key without modifying the database
cat kitpro-privacy.kppbackup | docker compose exec -T kitpro-privacy python -m scripts.backup verify -

# Offline restore (stops app first, preserves prior DB as .pre-restore)
docker compose stop kitpro-privacy
cat kitpro-privacy.kppbackup | docker compose run --rm -T --no-deps kitpro-privacy python -m scripts.backup restore - --replace
docker compose start kitpro-privacy
```

See [docs/deployment/README.md](docs/deployment/README.md) for key rotation, troubleshooting, and clean uninstall steps.

---

## Reporting Bugs, Registry Corrections & Vulnerabilities

- **Security vulnerabilities:** Use **GitHub Private Vulnerability Reporting** on the [Security tab](https://github.com/KITProHQ/kitpro-privacy/security) or email `support@kitpro.us`. See [SECURITY.md](SECURITY.md).
- **Bugs, feature requests & broker registry corrections:** Use the [GitHub Issue Templates](.github/ISSUE_TEMPLATE/) with synthetic `@example.com` data only. **Never post real personal information, `.env`, `KITPRO_DATA_KEY`, `KITPRO_SETUP_TOKEN`, broker correspondence, or SQLite/backup files.**

---

## License, Registry Attribution & Third-Party Notices

Software source code and bundled registry data are licensed separately:

- **KITPro Privacy application source code:** [MIT License](LICENSE).
- **Starter Broker Registry (`registry/kitpro-broker-registry-v1.json`, `2026-12-23.1`):** Derived in part from the **Opt Out Rights Foundation broker directory**, commit [`144139007e98ba9baaca4d01e745333958ccd326`](https://github.com/OptOutRights/broker-directory/tree/144139007e98ba9baaca4d01e745333958ccd326), licensed under **[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)**. KITPro selected, normalized, deduplicated, and corroborated entries. California CPPA registration data was used strictly as a reference-only factual corroboration check and is not redistributed. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [registry provenance](docs/security/registry-provenance.md).
- **Upstream utilities (`engine/fuck_data_brokers`):** Unmodified MIT-licensed code from [gary23w/f-ck_data_brokers](https://github.com/gary23w/f-ck_data_brokers) at commit `26930d3a5a6e4f106cdb40789b8dee218d26d287`. Its broker dataset (`engine/fuck_data_brokers/data/`) is **excluded** from public distribution.
- **Self-hosted fonts (`frontend/public/fonts/`):** `Noto Serif` (SIL OFL 1.1), `Noto Sans` (Apache 2.0), `JetBrains Mono` (SIL OFL 1.1), and retained `Archivo` (SIL OFL 1.1). Complete license texts are included in `frontend/public/fonts/licenses/`.
- **SBOMs:** CycloneDX 1.5 inventories for Docker Python 3.12, native Python 3.13, npm dependencies, and bundled assets are published in `docs/release/` and attached to the GitHub release.
