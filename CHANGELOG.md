# Changelog

## v0.1.0-alpha.2 — Community Edition public pre-release

- Introduced **The Privacy Ledger** visual identity (warm editorial light theme, obsidian dark theme, 100% self-hosted `Noto Serif`, `Noto Sans`, and `JetBrains Mono` fonts, zero external requests, and accessible `>=44px` controls).
- Added a persistent topbar automation status chip (`Automation active`, `Automation paused`, `Status unavailable`) and a responsive 5-slot mobile bottom navigation bar (`Overview`, `Discover`, `Brokers`, `Removals`, `More`) with slide-over drawer access to all routes.
- Added an independent, attributed **316-organization** starter broker registry (`2026-12-23.1`) built from the Opt Out Rights Foundation CC BY 4.0 directory with California 2025/2026 reference-only registration corroboration. It includes **227** organizations with an exact corroborated role email or rights URL and **89** directory-only entries. The prior upstream broker dataset remains excluded.
- Added registry provenance, category, and contact verification details in the Broker Directory, plus a candidate signed data-only update client and local rollback. Automatic official updates remain **disabled** by default pending signing-key custody and an official static distribution endpoint.
- Preserved local/custom brokers and historical references during updates and schema 16 -> 17 migration from `v0.1.0-alpha.1`. Changes to a broker destination revoke outstanding request and follow-up approvals.
- Fixed `NotoSerif-OFL.txt` to include the complete copyright notice and verbatim SIL Open Font License Version 1.1 text, corrected frontend CycloneDX SBOM font licensing (`NotoSerif` -> `OFL-1.1`, `NotoSans` -> `Apache-2.0`), and excluded private operational handoff docs from the native AMD64 distribution archive.
- Registry coverage does not equal user exposure or automated discovery. **Zero** broker-specific automated lookup adapters are qualified; the nine existing public profile/hash adapters remain separate.

See [release notes](docs/release/RELEASE_NOTES_v0.1.0-alpha.2.md), [upgrade guide](docs/deployment/upgrade-alpha1-to-alpha2.md), [registry provenance](docs/security/registry-provenance.md), and [responsible use](docs/security/responsible-use.md).

## v0.1.0-alpha.1 — Community Edition public alpha

The first public release of KITPro Privacy provides a self-hosted privacy workspace for discovery, investigation, removal tracking, breach context, account inventory, and reporting.

### Included

- Local account setup, multiple privacy profiles, Guided Privacy Journey, and encrypted SQLite storage.
- Nine bounded public profile or hash-based discovery adapters. They are separate from data broker lookups.
- Reviewed local JSON broker import with provenance fields, preview, duplicate handling, apply, and rollback.
- Manual exposure evidence and confirmation, minimized first-person removal drafts, optional SMTP sending, optional read-only IMAP importing, and correspondence and recheck tracking.
- Optional breach metadata monitoring, contextual explanations, remediation checklists, online account tracking, dashboard reports, and encrypted backup and restore.
- Docker Compose and native Linux AMD64 installation paths, public documentation, issue templates, security policy, dependency inventories, and attributed upstream code.

### Public distribution limitations

- The public default broker registry has **zero contacts and zero preloaded broker lookups**. The private upstream snapshot's 1,009 usable contacts are excluded because redistribution rights for the combined dataset were not established. Users may import contacts they can lawfully use.
- Jurisdiction-specific statutory assertions and authorized-agent drafting are disabled in this alpha. Requests use conservative first-person wording and require user review.
- Linux ARM64, Windows, macOS, and broad distribution compatibility are not qualified. A request or reported removal never guarantees deletion.

See [release notes](docs/release/RELEASE_NOTES_DRAFT.md), [registry provenance](docs/security/registry-provenance.md), and [responsible use](docs/security/responsible-use.md).
