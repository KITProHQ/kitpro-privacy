# GitHub pre-release notes — `v0.1.0-alpha.1`

GitHub repository: [KITPro Privacy](https://github.com/KITProHQ/kitpro-privacy). KITPro is the software brand; Joshua Lacy is its founder and original developer; KeepItTechie is the media and outreach channel.

KITPro Privacy Community Edition is a free, open-source, self-hosted workspace for investigating personal-data exposure, tracking data breaches and online accounts, and managing your own data broker requests. This alpha supports **`linux/amd64`** Docker Compose (and native Debian 13 `systemd`). No commercial service account, telemetry, or external AI provider is required.

## Highlights (Schema v16)

- **Operator-Controlled Broker Directory:** This public alpha starts with **zero** broker contacts because redistribution rights for the historical bundled dataset were not established. Users can preview and import compatible records locally with provenance; a listing is never proof a broker holds their data.
- **Privacy Discovery (`9` public profile/hash adapters):** Persistent discovery sessions with explicit disclosure previews, human match confirmation, and SSRF/DNS-rebinding defenses. There are **zero preloaded broker lookups**; imported records may support bounded lookups where classified.
- **Context-Aware Breach Intelligence & Remediation:** Organization classification (`data_broker`, `people_search`, `credential_collection`, `online_service`, etc.), `Credential Status Unknown` transparency, persistent remediation checklists, and zero-PII catalog caching.
- **Online Accounts, Campaigns & Correspondence:** Encrypted account inventory with closure links, minimized removal drafts, `.eml` export, optional TLS SMTP/IMAP with auto-suspend safeguards, follow-ups, reminders, and redacted JSON/CSV reports.
- **Encryption & Backups:** External 32-byte `KITPRO_DATA_KEY`, AES-256-GCM encrypted fields and authenticated `.kppbackup` backups (`KITPROBK1`), symlink refusal, truncation checks, and offline key rotation.
- **Clean Public Packaging:** `CODE_OF_CONDUCT.md`, GitHub issue templates, [beginner installation guide](../deployment/beginner-guide.md), and CycloneDX SBOMs. Historical screenshots showing the excluded dataset are not distributed.

## Important Limitations

- A generated draft, SMTP acceptance, broker claim, or missing public listing is **not** verified deletion or guarantee against future collection.
- `linux/arm64` is untested and unsupported in this alpha.
- Outlook.com / Microsoft 365 OAuth 2.0 is unsupported by built-in SMTP/IMAP (use `.eml` export).
- Single-operator local service with no MFA or password recovery; host/Docker admin is inside the trust boundary.
- Request drafts use first-person, non-statutory wording. Authorized-agent drafting is disabled. The 69 upstream jurisdiction-specific assertions are not used by the public alpha and have **not** received counsel sign-off. See [responsible use](../security/responsible-use.md).

## Quick Start (`linux/amd64` Docker Compose)

Verify the downloaded archive against `SHA256SUMS` / `MANIFEST.json`, extract, and run:

```bash
python3 scripts/init_env.py
docker compose up --build -d
curl -fsS http://127.0.0.1:8787/api/v1/health
```

Open `http://127.0.0.1:8787` on the Docker host and enter `KITPRO_SETUP_TOKEN` from `.env`. See the [beginner guide](../deployment/beginner-guide.md) and [deployment docs](../deployment/README.md).

## Upgrade & Rollback

Create and verify an encrypted backup first (`scripts.backup backup -` / `verify -`) and store `.env` separately. Stop the container, update source, rebuild, and start. Rollback requires restoring matching pre-upgrade code **and** database backup while stopped.

## Provenance & Security Reporting

- Upstream `f-ck_data_brokers`: `26930d3a5a6e4f106cdb40789b8dee218d26d287` (MIT).
- Bundled fonts: `Archivo` (OFL 1.1), `Noto Sans` (Apache 2.0), `JetBrains Mono` (OFL 1.1).
- Report vulnerabilities privately per [SECURITY.md](../../SECURITY.md).
