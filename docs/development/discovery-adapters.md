# Community Discovery Adapter Guide

KITPro Privacy supports a statically reviewed, declarative discovery adapter foundation in [`backend/adapters.py`](../../backend/adapters.py). This guide defines the contributor contract, security boundaries, and fixture qualification requirements.

## Core Principles

1. **No dynamic third-party code loading:** Adapters are Python `DiscoveryAdapter` definitions registered in `ADAPTER_REGISTRY` and reviewed before release. The server never downloads or executes untrusted plugins at runtime.
2. **Explicit disclosure approval:** Every adapter declares `required_fields` and `requires_disclosure_approval=True`. Users must preview and authorize any personal identifier before external transmission.
3. **Strict domain allowlisting:** Every target URL is checked against `adapter.allowed_domains` (exact host or subdomain match) and validated through `discovery.resolve_and_validate_ssrf_target()` (HTTPS-only, pinned IP, no private/loopback/link-local addresses).
4. **No auto-confirmation:** Shared usernames or candidate public URLs never automatically confirm that a record belongs to the user.

## Adapter Contract (`DiscoveryAdapter`)

| Field | Requirement |
| --- | --- |
| `id` | Unique lowercase identifier (`^[a-z0-9_]+$`). |
| `version` | Semantic version string (e.g., `"1.0.0"`). |
| `name` | Concise human-readable label. |
| `description` | Clear explanation of what the adapter checks and its limitations. |
| `capabilities` | Subset of `("public_lookup", "official_lookup", "username_preview", "manual_investigation")`. |
| `official_source_url` | Canonical `https://` documentation or lookup URL. |
| `required_fields` | Minimum profile fields needed (e.g., `("username",)` or `("name", "region")`). |
| `allowed_domains` | Explicit tuple of permitted hostnames. |
| `requires_disclosure_approval` | Must remain `True` for external lookups. |
| `review_status` | `"core_reviewed"` or `"example_reference"`. |

## Fixture Qualification

Before submitting a new adapter, validate it against synthetic fixtures using `adapters.qualify_adapter(adapter, fixture_payload)` in `tests/integration/`:

- Verify `official_source_url` uses `https://`.
- Verify `target_url` stays strictly within `allowed_domains`.
- Verify `disclosed_fields` is a subset of `required_fields`.
- Never include real personal data or live credentials in test fixtures.
