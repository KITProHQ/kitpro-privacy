# KITPro Privacy — Community Edition

**KITPro** is the software brand. Joshua Lacy founded and originally developed this project; KeepItTechie is his media and community outreach channel.

A **free, open-source, self-hosted** personal privacy workspace for managing your own data broker investigations, breach monitoring, online account inventory, and removal requests.

The local React + FastAPI application uses AES-256-GCM encrypted SQLite storage, with zero telemetry, remote AI, or commercial accounts required. It retains attributed MIT-licensed upstream utilities from [f-ck_data_brokers](https://github.com/gary23w/f-ck_data_brokers), while excluding its broker dataset from this public alpha.

**Start here:** [Docker Compose quick start](#quick-start-docker-compose-linuxamd64) · [Beginner installation guide](docs/deployment/beginner-guide.md) · [Alpha release](https://github.com/KITProHQ/kitpro-privacy/releases/tag/v0.1.0-alpha.1)

> **Alpha Status (`v0.1.0-alpha.1`):** Qualified on `linux/amd64` Docker Compose (and native Debian 13 `systemd`). `linux/arm64` is untested and unsupported in this alpha. **A submitted request does not guarantee deletion or prevent future data collection. Templates are starting points, not legal advice.**

![KITPro Privacy dashboard with fictional demonstration data](docs/screenshots/community-alpha-dashboard.png)

*Fictional recording workspace. Broker contacts and external outcomes shown here are simulated; the public installation starts with zero broker contacts.*

---

## What It Actually Does (Honest Coverage Breakdown)

KITPro Privacy separates directory entries, automated checks, bounded lookups, and manual actions:

| Capability | Current Scope (`v0.1.0-alpha.1`) | What It Does **Not** Do |
| --- | --- | --- |
| **Broker Directory** | **0 preloaded contacts** in this public alpha; reviewed local JSON imports are supported | Import only records you may lawfully use; a directory entry is not proof a broker holds your data |
| **Automated Public Profile / Hash Adapters** | **`9`** reviewed read-only adapters (`github`, `gitlab`, `hackernews`, `keybase`, `reddit`, `npm`, `devto`, `wikimedia`, `gravatar` SHA-256-only) | Checks public developer/community profiles & Gravatar hash — **not** data broker listings |
| **Broker Public Lookups** | **0 preloaded broker lookups**; compatible lawful local imports may enable bounded lookup where the app classifies a public URL | Does **not** bypass CAPTCHAs, Cloudflare, or logins; zero auto-confirmation |
| **Manual / Form-Guided Investigation** | User-imported broker contacts and custom exposure records | Never submits web forms or automates identity verification |
| **Removal Request Preparation** | Minimized local drafts (`name`, `email` by default), `.eml` export, explicit approval | Never auto-sends mail on a schedule or guarantees deletion |
| **Optional SMTP / IMAP Integration** | Guided TLS setup (Gmail/Google Workspace/Yahoo/iCloud/Proton Bridge/custom) | Outlook/M365 OAuth 2.0 not supported (use `.eml` export); disabled by default |
| **Data Breach Intelligence** | Optional `XposedOrNot` / `HIBP` metadata checks + manual incident tracking + remediation checklists | Never fetches, stores, or searches stolen password dumps |
| **Online Accounts & Reports** | Encrypted account inventory, official closure links, redacted-by-default JSON/CSV reports | Not a password manager; zero-match results never prove absence of third-party records |

See [automated-discovery-capability-matrix.md](docs/development/automated-discovery-capability-matrix.md) for the exact adapter table.

**Bring your own broker contacts:** The [local registry import guide](docs/deployment/registry-import.md) documents the reviewed JSON workflow, stable IDs, provenance fields, and a wholly synthetic example. Confirm lawful use and the current privacy contact before importing or sending anything. The application does not fetch a broker list for you.

---

## Quick Start (Docker Compose, `linux/amd64`)

New to Docker? Follow the step-by-step [Beginner Installation Guide](docs/deployment/beginner-guide.md).

```bash
git clone --branch v0.1.0-alpha.1 --depth 1 https://github.com/KITProHQ/kitpro-privacy.git
cd kitpro-privacy
python3 scripts/init_env.py
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8787/api/v1/health
```

For a checksum-verified release archive, use the [beginner guide](docs/deployment/beginner-guide.md).

Open `http://127.0.0.1:8787` **on the Docker host** and enter the one-time `KITPRO_SETUP_TOKEN` from your private `.env` file to create your local account (minimum 12-character password).

> **Keep `.env` safe and separate from backups.** Losing `KITPRO_DATA_KEY` makes encrypted database fields and `.kppbackup` backups permanently unrecoverable.

---

## Supported Platforms & System Requirements

| Platform | Status | Notes |
| --- | --- | --- |
| **`linux/amd64` (Docker Compose)** | **Qualified** | Recommended quick start (`Dockerfile` serves React + FastAPI) |
| **`linux/amd64` (Native Debian 13 / `systemd`)** | **Qualified** | Python 3.13 + `scripts/install_native.py` |
| **`linux/arm64`** | **Unsupported / Untested** | Prepared CI workflow only; no ARM64 runtime qualification passed |
| **Windows / macOS** | **Unqualified** | Untested outside Linux `amd64` Docker hosts |

- **Recommended minimum:** `1 vCPU`, `512 MiB` RAM (`~43–150 MiB` typical resident), `2 GiB` free disk.
- **No SMTP, API key, or monitoring setup is required** to complete basic installation and the Privacy Journey.

---

## Security Model & Data Handling

- **Local-first & zero telemetry:** Loopback-bound (`127.0.0.1:8787`) by default, non-root container user, dropped Linux capabilities, read-only root filesystem, bounded container logs (`10m` × `3`). Zero analytics, tracking, or remote AI.
- **Encryption at rest:** Sensitive profile fields, exposure URLs/notes, request bodies, replies, follow-ups, mailbox credentials, HIBP API keys, and relationship notes are encrypted with **AES-256-GCM** using your external `KITPRO_DATA_KEY` (or `KITPRO_DATA_KEY_FILE`). Wrong/missing key fails closed.
- **Authentication & browser protections:** Salted `scrypt` password hashing, SHA-256-hashed 12-hour `HttpOnly` / `SameSite=Strict` session cookies (`KITPRO_COOKIE_SECURE=true` behind HTTPS), CSRF tokens, same-origin checks, strict CSP.
- **SSRF & DNS-rebinding defenses:** External discovery, breach, and mail connections validate DNS, block private/loopback/link-local/reserved IPs, pin resolved IPs, and ignore proxy env overrides.
- **Mail safety:** SMTP sending and IMAP read-only sync (`BODY.PEEK[]`) remain disabled by default, require explicit risk acknowledgment, never auto-retry `delivery_uncertain`, and auto-suspend on provider rejections.
- See [threat-model.md](docs/security/threat-model.md) and [responsible-use.md](docs/security/responsible-use.md) for full details and honest limitations (no MFA, no password recovery, host-admin trust boundary).

---

## Backup, Restore, Upgrade & Uninstall

```bash
# Encrypted backup (AES-256-GCM, KITPROBK1)
umask 077
docker compose exec -T kitpro-privacy python -m scripts.backup backup - > kitpro-privacy.kppbackup

# Verify integrity & active key without modifying DB
cat kitpro-privacy.kppbackup | docker compose exec -T kitpro-privacy python -m scripts.backup verify -

# Offline restore (stops app first, preserves prior DB as .pre-restore-*)
docker compose stop kitpro-privacy
cat kitpro-privacy.kppbackup | docker compose run --rm -T --no-deps kitpro-privacy python -m scripts.backup restore - --replace
docker compose start kitpro-privacy
```

See [deployment/README.md](docs/deployment/README.md) and [beginner-guide.md](docs/deployment/beginner-guide.md) for upgrade, rollback, key rotation, troubleshooting, and clean uninstall steps.

---

## Troubleshooting & Getting Help

- Check container health: `docker compose ps` and `docker compose logs --tail=50`.
- **Never post real personal data, `.env`, `KITPRO_DATA_KEY`, `KITPRO_SETUP_TOKEN`, broker replies, or SQLite files in public issues.**
- Report bugs or feature ideas using the [GitHub Issue Templates](.github/ISSUE_TEMPLATE/) with synthetic `@example.com` examples only.
- Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).

---

## Contributing, Upstream Attribution & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [docs/development/README.md](docs/development/README.md).
- **Upstream Attribution:** `engine/fuck_data_brokers` is an unmodified copy of [gary23w/f-ck_data_brokers](https://github.com/gary23w/f-ck_data_brokers) at commit `26930d3a5a6e4f106cdb40789b8dee218d26d287` (MIT). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [`engine/LICENSE`](engine/LICENSE).
- **Bundled Fonts:** Self-hosted `Archivo` (SIL OFL 1.1), `Noto Sans` (Apache 2.0), and `JetBrains Mono` (SIL OFL 1.1) — zero external font requests. License texts in `frontend/public/fonts/licenses/`.
- **SBOMs:** CycloneDX inventories in `docs/release/` cover Docker Python 3.12, native Python 3.13, npm dependencies, and bundled assets.
- **License:** KITPro Privacy is licensed under the [MIT License](LICENSE).
