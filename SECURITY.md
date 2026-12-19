# Security policy

The current public alpha release is `v0.1.0-alpha.1`.

## Private Vulnerability Reporting

Use **Private Vulnerability Reporting** on the [repository Security tab](https://github.com/KITProHQ/kitpro-privacy/security). Select **Report a vulnerability** to submit details privately. If that option is unavailable, email [support@kitpro.us](mailto:support@kitpro.us) with a brief description and arrange a private way to share sensitive details. Do not post exploit details in a public issue.

## What to Include (and Exclude)

- **Include:** affected version or commit hash, impact summary, and a minimal **synthetic** reproduction.
- **Never include:** real personal information, credentials, `.env` files, `KITPRO_DATA_KEY`, `KITPRO_SETUP_TOKEN`, broker correspondence, or raw SQLite/backup files.

Do not open a public issue with exploit details. Maintainers will triage privately and coordinate disclosure; no fixed SLA is promised.

See [threat model](docs/security/threat-model.md) for security controls, key management, and honest remaining limitations. Keep the host, container image, reverse proxy, backup media, and optional mail account patched and access controlled. A sent request does not establish that a broker removed data.
