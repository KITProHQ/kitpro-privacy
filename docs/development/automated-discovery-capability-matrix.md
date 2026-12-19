# Automated Discovery Capability Matrix (Phase 18)

KITPro Privacy strictly separates public username profile checks, email-hash checks, bounded people-search lookups, and manual-only portals (`GET /api/v1/discovery/capability-matrix`).

## 1. Automated Adapters (9 Reviewed Adapters)

| Adapter ID | Capability Tier | Result Semantics | Disclosed Field |
| :--- | :--- | :--- | :--- |
| `github_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `gitlab_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `hackernews_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `keybase_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `reddit_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `npm_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `devto_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `wikimedia_public_profile` | `automated_api` | `public_username_profile` | `username` |
| `gravatar_email_hash` | `automated_api` | `email_hash_profile` | `email_sha256` (never plaintext email) |

## 2. Explicit Limitations

- Public username adapters detect public developer/community profiles, **not** data broker listings.
- This public alpha preloads **zero** broker records, so no broker public lookups are available until the operator imports lawful records. The nine separate public profile/hash adapters remain available. Imported brokers are classified individually; a contact entry does not imply an automated lookup.
- All findings default to `candidate` / `possible_match` and require human confirmation.
