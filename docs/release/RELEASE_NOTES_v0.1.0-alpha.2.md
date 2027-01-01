# KITPro Privacy Community Edition `v0.1.0-alpha.2`

GitHub repository: [KITProHQ/kitpro-privacy](https://github.com/KITProHQ/kitpro-privacy). KITPro is the software brand; `KITProHQ` is the GitHub organization namespace; KeepItTechie is the media and community outreach channel.

KITPro Privacy Community Edition is a free, open-source, self-hosted workspace for investigating personal-data exposure, browsing a corroborated broker directory, tracking data breaches and online accounts, and managing your own removal requests. This pre-release supports **`linux/amd64`** Docker Compose and native Debian 13 (Python 3.13) installations with zero telemetry, remote AI, or commercial accounts required.

## Highlights (Schema v17)

- **The Privacy Ledger visual identity:** Warm editorial light theme and obsidian dark theme with 100% self-hosted typography (`Noto Serif`, `Noto Sans`, `JetBrains Mono`), hairline rules, clear provenance indicators (`Observed` → `Drafted`/`Approved` → `Sent`/`Claimed`/`Uncertain`/`Reappeared` → `Verified`), accessible contrast and focus rings, and zero external requests.
- **Persistent automation status & mobile navigation:** Topbar automation status chip driven by `/api/v1/automation/status` (`Automation active` / `Automation paused` / `Status unavailable`) and a responsive 5-slot mobile bottom navigation bar (`Overview`, `Discover`, `Brokers`, `Removals`, `More`) with `>=44px` touch targets.
- **Independent 316-organization starter broker registry (`2026-12-23.1`):** Derived from the [Opt Out Rights Foundation broker directory](https://github.com/OptOutRights/broker-directory/tree/144139007e98ba9baaca4d01e745333958ccd326) (CC BY 4.0) with California 2025/2026 reference-only registration corroboration. Includes **227** organizations with an exact corroborated role email or official rights URL and **89** directory-only entries. The excluded upstream dataset remains excluded.
- **Licensing & packaging fixes:** Complete copyright and SIL OFL 1.1 text in `NotoSerif-OFL.txt`, corrected frontend CycloneDX SBOM font licensing (`NotoSerif` -> `OFL-1.1`, `NotoSans` -> `Apache-2.0`), and removal of private operational handoff docs from the native AMD64 distribution archive.
- **Upgrade preservation:** Migrates smoothly from `v0.1.0-alpha.1` (schema 16 → 17) while preserving user accounts, `.env` keys, privacy profiles, and existing workspace data.

## Important Limitations

- **Zero qualified broker-specific automated lookups.** The 316 directory entries are not 316 automated scans or confirmed exposures. The 9 existing public profile/hash adapters are separate from broker lookups.
- **Production automatic registry updates are disabled** pending production signing-key custody and an official static distribution endpoint.
- A generated draft, SMTP acceptance, broker claim, or missing listing is **not** verified deletion or guarantee against future collection.
- `linux/arm64`, Windows, and macOS are untested and unsupported in this pre-release.
- Outlook.com / Microsoft 365 OAuth 2.0 is unsupported by built-in SMTP/IMAP (use `.eml` export).
- Single-operator local service with no MFA or password recovery; host/Docker admin is inside the trust boundary.
- Request drafts use conservative first-person, non-statutory wording. Authorized-agent drafting is disabled. No professional legal approval is claimed. See [responsible use](https://github.com/KITProHQ/kitpro-privacy/blob/v0.1.0-alpha.2/docs/security/responsible-use.md).

## Quick Start (`linux/amd64` Docker Compose)

Verify the downloaded archive against `SHA256SUMS` / `MANIFEST.json`, extract, and run:

```bash
python3 scripts/init_env.py
docker compose up --build -d
curl -fsS http://127.0.0.1:8787/api/v1/health
```

Open `http://127.0.0.1:8787` on the Docker host and enter `KITPRO_SETUP_TOKEN` from `.env`. See the [README](https://github.com/KITProHQ/kitpro-privacy/blob/v0.1.0-alpha.2/README.md) for Docker Compose, native AMD64 (`scripts/install_native.py`), and source-based development instructions.

## Upgrade from `v0.1.0-alpha.1` & Rollback

Create and verify an encrypted backup first (`scripts.backup backup -` / `verify -`) and store `.env` separately. Follow the [Alpha.1 to Alpha.2 Upgrade Guide](https://github.com/KITProHQ/kitpro-privacy/blob/v0.1.0-alpha.2/docs/deployment/upgrade-alpha1-to-alpha2.md). If global automation is paused, queued authorized scans wait until you click **Resume automation** on the Dashboard or Automation page. Rollback requires restoring matching pre-upgrade code **and** database backup while stopped.

## License, Attribution & Security Reporting

- **Application source code:** MIT License.
- **Starter broker registry (`2026-12-23.1`, SHA-256 `3e404bc53bb9d5ac44ce067ab2c40d559fc2bbc3c798909d3c38731ae5395a17`):** CC BY 4.0 attribution to the [Opt Out Rights Foundation broker directory](https://github.com/OptOutRights/broker-directory/tree/144139007e98ba9baaca4d01e745333958ccd326); California CPPA registration used for reference-only corroboration (raw CSV not redistributed).
- **Upstream `f-ck_data_brokers` code:** `26930d3a5a6e4f106cdb40789b8dee218d26d287` (MIT; dataset excluded).
- **Bundled self-hosted fonts:** `Noto Serif` (SIL OFL 1.1), `Noto Sans` (Apache 2.0), `JetBrains Mono` (SIL OFL 1.1), retained `Archivo` (SIL OFL 1.1).
- **Security reporting:** Use GitHub Private Vulnerability Reporting on the Security tab or email `support@kitpro.us`. See [SECURITY.md](https://github.com/KITProHQ/kitpro-privacy/blob/v0.1.0-alpha.2/SECURITY.md).
