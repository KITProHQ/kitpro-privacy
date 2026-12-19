# Changelog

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
