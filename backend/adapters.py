"""Reviewed, declarative discovery adapters: automated public APIs and zero-network previews."""

from __future__ import annotations

import email.utils
import hashlib
import json
import os
import re
import ssl
import urllib.parse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from . import discovery

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")
_MAX_ADAPTER_BYTES = 256 * 1024


@dataclass(frozen=True)
class DiscoveryAdapter:
    id: str
    version: str
    name: str
    description: str
    capabilities: tuple[str, ...]
    official_source_url: str
    required_fields: tuple[str, ...]
    allowed_domains: tuple[str, ...]
    requires_disclosure_approval: bool = True
    review_status: str = "core_reviewed"
    capability_tier: str = "manual_preview"
    provider_key: str = "generic"
    result_semantics: str = "public_username_profile"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_USERNAME_TARGETS: tuple[dict[str, str], ...] = (
    {
        "platform": "GitHub",
        "domain": "github.com",
        "url_template": "https://github.com/{username}",
        "note": "Public developer profile page (only if you maintain public repositories).",
    },
    {
        "platform": "GitLab",
        "domain": "gitlab.com",
        "url_template": "https://gitlab.com/{username}",
        "note": "Public GitLab user profile.",
    },
    {
        "platform": "Keybase",
        "domain": "keybase.io",
        "url_template": "https://keybase.io/{username}",
        "note": "Public cryptographic identity directory.",
    },
    {
        "platform": "Reddit",
        "domain": "www.reddit.com",
        "url_template": "https://www.reddit.com/user/{username}",
        "note": "Public Reddit profile page.",
    },
)


ADAPTER_REGISTRY: dict[str, DiscoveryAdapter] = {
    "github_public_profile": DiscoveryAdapter(
        id="github_public_profile",
        version="1.0.0",
        name="GitHub Public User API",
        description=(
            "Queries the official GitHub REST API for a public username and extracts exposed "
            "display name, bio, location, company, and website metadata."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://docs.github.com/en/rest/users/users",
        required_fields=("username",),
        allowed_domains=("api.github.com", "github.com"),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="github",
    ),
    "gitlab_public_profile": DiscoveryAdapter(
        id="gitlab_public_profile",
        version="1.0.0",
        name="GitLab Public User API",
        description=(
            "Queries the official GitLab v4 Users API for a public username and extracts profile "
            "visibility and public URL."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://docs.gitlab.com/ee/api/users.html",
        required_fields=("username",),
        allowed_domains=("gitlab.com",),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="gitlab",
    ),
    "hackernews_public_profile": DiscoveryAdapter(
        id="hackernews_public_profile",
        version="1.0.0",
        name="Hacker News Public User API",
        description=(
            "Queries the official Hacker News Firebase API for a public username and checks "
            "whether an account profile and bio exist."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://github.com/HackerNews/API",
        required_fields=("username",),
        allowed_domains=("hacker-news.firebaseio.com", "news.ycombinator.com"),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="hackernews",
    ),
    "keybase_public_profile": DiscoveryAdapter(
        id="keybase_public_profile",
        version="1.0.0",
        name="Keybase Public Directory API",
        description=(
            "Queries Keybase's public user lookup API for a username and extracts public full name, "
            "location, and bio if published."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://keybase.io/docs/api/1.0/call/user/lookup",
        required_fields=("username",),
        allowed_domains=("keybase.io",),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="keybase",
    ),
    "reddit_public_profile": DiscoveryAdapter(
        id="reddit_public_profile",
        version="1.0.0",
        name="Reddit Public Profile JSON",
        description=(
            "Checks Reddit's public user about.json endpoint for a username. Respects rate limits "
            "and access controls without bypassing restrictions."
        ),
        capabilities=("automated_public_profile", "username_lookup"),
        official_source_url="https://www.reddit.com/dev/api",
        required_fields=("username",),
        allowed_domains=("www.reddit.com", "reddit.com"),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_public_profile",
        provider_key="reddit",
    ),
    "gravatar_email_hash": DiscoveryAdapter(
        id="gravatar_email_hash",
        version="1.0.0",
        name="Gravatar Email-Hash Public Profile",
        description=(
            "Computes a local SHA-256 hash of your email address (never transmitting the plaintext "
            "email) and checks Gravatar for a public profile, display name, location, or linked accounts."
        ),
        capabilities=("automated_api", "email_hash_lookup"),
        official_source_url="https://docs.gravatar.com/api/profiles/json/",
        required_fields=("email_sha256",),
        allowed_domains=("gravatar.com", "www.gravatar.com"),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="gravatar",
        result_semantics="email_hash_profile",
    ),
    "npm_public_profile": DiscoveryAdapter(
        id="npm_public_profile",
        version="1.0.0",
        name="npm Public Maintainer Search",
        description=(
            "Queries the public npm registry search API for packages listing the username as a "
            "maintainer."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://github.com/npm/registry/blob/master/docs/REGISTRY-API.md",
        required_fields=("username",),
        allowed_domains=("registry.npmjs.org", "www.npmjs.com"),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="npm",
    ),
    "devto_public_profile": DiscoveryAdapter(
        id="devto_public_profile",
        version="1.0.0",
        name="DEV Community Public User API",
        description=(
            "Queries the public DEV.to REST API for a public username and checks whether a "
            "developer profile and bio are publicly listed."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://developers.forem.com/api/v1#tag/users/operation/getUser",
        required_fields=("username",),
        allowed_domains=("dev.to",),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="devto",
        result_semantics="public_username_profile",
    ),
    "wikimedia_public_profile": DiscoveryAdapter(
        id="wikimedia_public_profile",
        version="1.0.0",
        name="Wikipedia Public User API",
        description=(
            "Queries the public MediaWiki Action API on en.wikipedia.org to check whether a "
            "public editor username exists and its registration date."
        ),
        capabilities=("automated_api", "username_lookup"),
        official_source_url="https://www.mediawiki.org/wiki/API:Users",
        required_fields=("username",),
        allowed_domains=("en.wikipedia.org",),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="automated_api",
        provider_key="wikimedia",
        result_semantics="public_username_profile",
    ),
    "public_username_preview": DiscoveryAdapter(
        id="public_username_preview",
        version="1.0.0",
        name="Public Username Footprint Preview",
        description=(
            "Prepares user-reviewed public profile URLs across common public platforms for "
            "deliberate manual inspection. Never performs unattended background scraping or "
            "auto-confirms identity matches."
        ),
        capabilities=("username_preview", "manual_investigation"),
        official_source_url="https://github.com",
        required_fields=("username",),
        allowed_domains=("github.com", "gitlab.com", "keybase.io", "www.reddit.com"),
        requires_disclosure_approval=True,
        review_status="core_reviewed",
        capability_tier="manual_preview",
        provider_key="preview",
    ),
    "example_people_search_reference": DiscoveryAdapter(
        id="example_people_search_reference",
        version="1.0.0",
        name="Example People-Search Adapter (Reference)",
        description=(
            "Reference adapter demonstrating domain allowlisting, minimal field declarations, "
            "official source provenance, and fixture-based qualification for community contributors."
        ),
        capabilities=("public_lookup", "manual_investigation"),
        official_source_url="https://example.org/privacy-lookup",
        required_fields=("name", "region"),
        allowed_domains=("example.org", "lookup.example.org"),
        requires_disclosure_approval=True,
        review_status="example_reference",
        capability_tier="manual_preview",
        provider_key="reference",
    ),
}


def list_adapters() -> list[dict[str, Any]]:
    """Return metadata for all statically reviewed discovery adapters."""
    return [adapter.to_dict() for adapter in ADAPTER_REGISTRY.values()]


def list_automated_adapters() -> list[dict[str, Any]]:
    """Return adapters capable of genuine automated discovery."""
    return [
        adapter.to_dict()
        for adapter in ADAPTER_REGISTRY.values()
        if adapter.capability_tier in ("automated_api", "automated_public_profile")
    ]


def get_adapter(adapter_id: str) -> DiscoveryAdapter:
    adapter = ADAPTER_REGISTRY.get(adapter_id)
    if adapter is None:
        raise KeyError(f"Unknown discovery adapter: {adapter_id}")
    return adapter


def validate_adapter_url(adapter: DiscoveryAdapter, url: str) -> str:
    """Enforce adapter domain allowlist, scheme, and SSRF validation."""
    cleaned = discovery.validate_external_url(url)
    if not cleaned:
        raise ValueError("Adapter target URL cannot be empty")
    parsed = urllib.parse.urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    allowed = tuple(d.lower() for d in adapter.allowed_domains)
    if not any(host == dom or host.endswith(f".{dom}") for dom in allowed):
        raise ValueError(
            f"URL host '{host}' is not in adapter '{adapter.id}' allowed_domains"
        )
    discovery.resolve_and_validate_ssrf_target(cleaned)
    return cleaned


def build_username_discovery_preview(
    username: str, adapter_id: str = "public_username_preview"
) -> dict[str, Any]:
    """Generate a local, zero-network preview of candidate public username URLs."""
    cleaned = username.strip().lstrip("@")
    if not _USERNAME_RE.match(cleaned):
        raise ValueError(
            "Username must be 2-64 characters using letters, numbers, '.', '_', or '-'"
        )
    adapter = get_adapter(adapter_id)
    encoded = urllib.parse.quote(cleaned, safe="._-")
    targets: list[dict[str, str]] = []
    for item in _USERNAME_TARGETS:
        url = item["url_template"].format(username=encoded)
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if any(
            host == dom.lower() or host.endswith(f".{dom.lower()}")
            for dom in adapter.allowed_domains
        ):
            targets.append(
                {
                    "platform": item["platform"],
                    "domain": item["domain"],
                    "url": url,
                    "note": item["note"],
                }
            )
    return {
        "adapter_id": adapter.id,
        "adapter_version": adapter.version,
        "username": cleaned,
        "disclosed_fields": ["username"],
        "network_requests_sent": 0,
        "targets": targets,
        "warning": (
            "No external requests were sent. Opening a link transmits your browser request to that "
            "platform. Shared usernames do not prove an account belongs to you—verify before recording."
        ),
    }


def qualify_adapter(
    adapter: DiscoveryAdapter, fixture_payload: dict[str, Any]
) -> dict[str, Any]:
    """Validate an adapter definition and a synthetic fixture payload."""
    if not adapter.id or not adapter.version:
        raise ValueError("Adapter must declare id and version")
    if not adapter.allowed_domains:
        raise ValueError("Adapter must declare at least one allowed domain")
    if not adapter.official_source_url.startswith("https://"):
        raise ValueError("Adapter official_source_url must use https://")
    target_url = str(fixture_payload.get("target_url") or "").strip()
    if target_url:
        parsed = urllib.parse.urlparse(discovery.validate_external_url(target_url))
        host = (parsed.hostname or "").lower()
        if not any(
            host == d.lower() or host.endswith(f".{d.lower()}")
            for d in adapter.allowed_domains
        ):
            raise ValueError(
                f"Fixture target host '{host}' is outside adapter allowed_domains"
            )
    disclosed = set(fixture_payload.get("disclosed_fields") or [])
    undeclared = disclosed - set(adapter.required_fields)
    if undeclared:
        raise ValueError(f"Fixture discloses undeclared fields: {sorted(undeclared)}")
    return {
        "adapter_id": adapter.id,
        "version": adapter.version,
        "qualified": True,
        "allowed_domains": list(adapter.allowed_domains),
        "required_fields": list(adapter.required_fields),
    }


def parse_retry_after(header_value: str | None) -> int | None:
    """Parse HTTP Retry-After header (seconds or HTTP-date) into bounded seconds."""
    if not header_value:
        return None
    cleaned = header_value.strip()
    if not cleaned:
        return None
    if cleaned.isdigit():
        return max(1, min(int(cleaned), 86400))
    try:
        dt = email.utils.parsedate_to_datetime(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = int((dt - datetime.now(timezone.utc)).total_seconds())
        return max(1, min(delta, 86400))
    except Exception:
        return None


def adapter_target_url(adapter_id: str, identifier: str) -> tuple[str, str, str]:
    """Return (request_url, disclosed_label, disclosed_value) for an automated adapter."""
    override_base = os.getenv("KITPRO_ADAPTER_API_BASE_URL", "").strip().rstrip("/")
    cleaned = identifier.strip().lstrip("@")
    if adapter_id == "gravatar_email_hash":
        email_clean = identifier.strip().lower()
        if not email_clean or "@" not in email_clean:
            raise ValueError("Gravatar check requires a valid profile email address")
        digest = hashlib.sha256(email_clean.encode("utf-8")).hexdigest()
        url = (
            f"{override_base}/gravatar/{digest}.json"
            if override_base
            else f"https://gravatar.com/{digest}.json"
        )
        return url, "email_sha256", digest

    if not _USERNAME_RE.match(cleaned):
        raise ValueError(
            "Username must be 2-64 characters using letters, numbers, '.', '_', or '-'"
        )
    encoded = urllib.parse.quote(cleaned, safe="._-")
    if adapter_id == "github_public_profile":
        url = (
            f"{override_base}/github/users/{encoded}"
            if override_base
            else f"https://api.github.com/users/{encoded}"
        )
        return url, "username", cleaned
    if adapter_id == "gitlab_public_profile":
        url = (
            f"{override_base}/gitlab/users?username={encoded}"
            if override_base
            else f"https://gitlab.com/api/v4/users?username={encoded}"
        )
        return url, "username", cleaned
    if adapter_id == "hackernews_public_profile":
        url = (
            f"{override_base}/hackernews/user/{encoded}.json"
            if override_base
            else f"https://hacker-news.firebaseio.com/v0/user/{encoded}.json"
        )
        return url, "username", cleaned
    if adapter_id == "keybase_public_profile":
        url = (
            f"{override_base}/keybase/user/lookup.json?usernames={encoded}"
            if override_base
            else f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={encoded}"
        )
        return url, "username", cleaned
    if adapter_id == "reddit_public_profile":
        url = (
            f"{override_base}/reddit/user/{encoded}/about.json"
            if override_base
            else f"https://www.reddit.com/user/{encoded}/about.json"
        )
        return url, "username", cleaned
    if adapter_id == "npm_public_profile":
        url = (
            f"{override_base}/npm/search?text=maintainer:{encoded}&size=5"
            if override_base
            else f"https://registry.npmjs.org/-/v1/search?text=maintainer:{encoded}&size=5"
        )
        return url, "username", cleaned
    if adapter_id == "devto_public_profile":
        url = (
            f"{override_base}/devto/users/by_username?url={encoded}"
            if override_base
            else f"https://dev.to/api/users/by_username?url={encoded}"
        )
        return url, "username", cleaned
    if adapter_id == "wikimedia_public_profile":
        url = (
            f"{override_base}/wikimedia/users?username={encoded}"
            if override_base
            else (
                f"https://en.wikipedia.org/w/api.php?action=query&list=users"
                f"&ususers={encoded}&usprop=registration|editcount&format=json"
            )
        )
        return url, "username", cleaned
    raise ValueError(f"Adapter '{adapter_id}' does not support automated execution")


def _fetch_adapter_json(url: str) -> tuple[int, dict[str, str], Any]:
    """Perform a pinned-IP, proxy-free, SSRF-validated GET request returning JSON."""
    parsed, pinned_ip, port = discovery.resolve_and_validate_ssrf_target(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn = None
    try:
        if parsed.scheme == "https":
            conn = discovery._PinnedHTTPSConnection(
                parsed.hostname or "",
                pinned_ip,
                port,
                timeout=10,
                context=ssl.create_default_context(),
            )
        else:
            conn = discovery._PinnedHTTPConnection(
                parsed.hostname or "",
                pinned_ip,
                port,
                timeout=10,
            )
        conn.request(
            "GET",
            path,
            headers={
                "Host": parsed.netloc,
                "User-Agent": "KITPro-Privacy/1.0 (self-hosted privacy discovery)",
                "Accept": "application/json",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        raw = resp.read(_MAX_ADAPTER_BYTES + 1)
        if len(raw) > _MAX_ADAPTER_BYTES:
            return 413, headers, None
        text = raw.decode("utf-8", errors="replace")
        low = text.lower()
        if any(m in low for m in discovery.BLOCKED_CONTENT_MARKERS) and resp.status in (
            403,
            429,
            503,
        ):
            return resp.status, headers, {"_blocked_marker": True}
        if resp.status >= 400:
            return resp.status, headers, None
        try:
            payload = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            payload = None
        return resp.status, headers, payload
    finally:
        if conn is not None:
            conn.close()


def _parse_adapter_payload(
    adapter_id: str, identifier: str, payload: Any
) -> dict[str, Any] | None:
    """Extract structured candidate fields and exposed categories from provider JSON."""
    cleaned = identifier.strip().lstrip("@")
    if adapter_id == "github_public_profile" and isinstance(payload, dict):
        login = str(payload.get("login") or "").strip()
        if not login:
            return None
        fields: dict[str, Any] = {"login": login}
        cats = ["username"]
        for src_key, dst_key, cat in (
            ("name", "display_name", "name"),
            ("location", "location", "address"),
            ("company", "company", "employment"),
            ("bio", "bio", "other"),
            ("blog", "website", "other"),
        ):
            val = str(payload.get(src_key) or "").strip()
            if val:
                fields[dst_key] = val
                if cat not in cats:
                    cats.append(cat)
        if payload.get("public_repos") is not None:
            fields["public_repos"] = int(payload["public_repos"])
        html_url = str(payload.get("html_url") or f"https://github.com/{login}")
        return {
            "source_url": html_url,
            "matched_identifier": login,
            "summary": f"Public GitHub profile '{login}' found ({', '.join(fields.keys())}).",
            "extracted_fields": fields,
            "exposed_categories": cats,
        }

    if adapter_id == "gitlab_public_profile" and isinstance(payload, list):
        if not payload or not isinstance(payload[0], dict):
            return None
        user = payload[0]
        uname = str(user.get("username") or "").strip()
        if not uname:
            return None
        fields = {"username": uname}
        cats = ["username"]
        if str(user.get("name") or "").strip():
            fields["display_name"] = str(user["name"]).strip()
            cats.append("name")
        if str(user.get("state") or "").strip():
            fields["state"] = str(user["state"]).strip()
        return {
            "source_url": str(user.get("web_url") or f"https://gitlab.com/{uname}"),
            "matched_identifier": uname,
            "summary": f"Public GitLab user '{uname}' found.",
            "extracted_fields": fields,
            "exposed_categories": cats,
        }

    if adapter_id == "hackernews_public_profile" and isinstance(payload, dict):
        uid = str(payload.get("id") or "").strip()
        if not uid:
            return None
        fields = {"username": uid}
        if payload.get("karma") is not None:
            fields["karma"] = int(payload["karma"])
        if str(payload.get("about") or "").strip():
            fields["about"] = str(payload["about"]).strip()[:300]
        return {
            "source_url": f"https://news.ycombinator.com/user?id={urllib.parse.quote(uid)}",
            "matched_identifier": uid,
            "summary": f"Public Hacker News account '{uid}' found.",
            "extracted_fields": fields,
            "exposed_categories": ["username"],
        }

    if adapter_id == "keybase_public_profile" and isinstance(payload, dict):
        them = payload.get("them")
        if not isinstance(them, list) or not them or not isinstance(them[0], dict):
            return None
        entry = them[0]
        basics = entry.get("basics") or {}
        profile = entry.get("profile") or {}
        uname = str(basics.get("username") or cleaned).strip()
        if not uname:
            return None
        fields = {"username": uname}
        cats = ["username"]
        if str(profile.get("full_name") or "").strip():
            fields["full_name"] = str(profile["full_name"]).strip()
            cats.append("name")
        if str(profile.get("location") or "").strip():
            fields["location"] = str(profile["location"]).strip()
            cats.append("address")
        if str(profile.get("bio") or "").strip():
            fields["bio"] = str(profile["bio"]).strip()[:300]
        return {
            "source_url": f"https://keybase.io/{urllib.parse.quote(uname)}",
            "matched_identifier": uname,
            "summary": f"Public Keybase directory profile '{uname}' found.",
            "extracted_fields": fields,
            "exposed_categories": cats,
        }

    if adapter_id == "reddit_public_profile" and isinstance(payload, dict):
        data = payload.get("data")
        if not isinstance(data, dict) or not data.get("name"):
            return None
        uname = str(data["name"]).strip()
        fields = {"username": uname}
        if data.get("created_utc"):
            fields["created_utc"] = int(data["created_utc"])
        return {
            "source_url": f"https://www.reddit.com/user/{urllib.parse.quote(uname)}",
            "matched_identifier": uname,
            "summary": f"Public Reddit user profile 'u/{uname}' found.",
            "extracted_fields": fields,
            "exposed_categories": ["username"],
        }

    if adapter_id == "gravatar_email_hash" and isinstance(payload, dict):
        entries = payload.get("entry")
        if (
            not isinstance(entries, list)
            or not entries
            or not isinstance(entries[0], dict)
        ):
            return None
        ent = entries[0]
        fields = {
            "email_sha256": hashlib.sha256(
                identifier.strip().lower().encode()
            ).hexdigest()
        }
        cats = ["email"]
        if str(ent.get("displayName") or "").strip():
            fields["display_name"] = str(ent["displayName"]).strip()
            cats.append("name")
        if str(ent.get("currentLocation") or "").strip():
            fields["location"] = str(ent["currentLocation"]).strip()
            cats.append("address")
        if str(ent.get("aboutMe") or "").strip():
            fields["about"] = str(ent["aboutMe"]).strip()[:300]
        accounts = ent.get("accounts")
        if isinstance(accounts, list) and accounts:
            fields["linked_accounts"] = [
                str(a.get("shortname") or a.get("domain") or "")
                for a in accounts[:8]
                if isinstance(a, dict)
            ]
            if "username" not in cats:
                cats.append("username")
        return {
            "source_url": str(
                ent.get("profileUrl")
                or f"https://gravatar.com/{fields['email_sha256']}"
            ),
            "matched_identifier": fields["email_sha256"][:16] + "...",
            "summary": "Public Gravatar profile matched email SHA-256 hash.",
            "extracted_fields": fields,
            "exposed_categories": cats,
        }

    if adapter_id == "npm_public_profile" and isinstance(payload, dict):
        total = int(payload.get("total") or 0)
        objs = payload.get("objects") or []
        if total <= 0 or not objs:
            return None
        pkgs = [
            str((o.get("package") or {}).get("name") or "")
            for o in objs[:5]
            if isinstance(o, dict)
        ]
        pkgs = [p for p in pkgs if p]
        if not pkgs:
            return None
        return {
            "source_url": f"https://www.npmjs.com/~{urllib.parse.quote(cleaned)}",
            "matched_identifier": cleaned,
            "summary": f"Found {total} public npm package(s) listing maintainer '{cleaned}'.",
            "extracted_fields": {
                "username": cleaned,
                "total_packages": total,
                "packages": pkgs,
            },
            "exposed_categories": ["username", "other"],
        }

    if adapter_id == "devto_public_profile" and isinstance(payload, dict):
        uname = str(payload.get("username") or "").strip()
        if not uname:
            return None
        fields: dict[str, Any] = {"username": uname}
        cats = ["username"]
        if str(payload.get("name") or "").strip():
            fields["display_name"] = str(payload["name"]).strip()
            cats.append("name")
        if str(payload.get("location") or "").strip():
            fields["location"] = str(payload["location"]).strip()
            cats.append("address")
        return {
            "source_url": f"https://dev.to/{urllib.parse.quote(uname)}",
            "matched_identifier": uname,
            "summary": f"Public DEV.to profile '@{uname}' found.",
            "extracted_fields": fields,
            "exposed_categories": cats,
        }

    if adapter_id == "wikimedia_public_profile" and isinstance(payload, dict):
        users = ((payload.get("query") or {}).get("users")) or []
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            return None
        u = users[0]
        if u.get("missing") is not None or not u.get("userid"):
            return None
        uname = str(u.get("name") or cleaned).strip()
        fields = {"username": uname, "editcount": int(u.get("editcount") or 0)}
        if u.get("registration"):
            fields["registration"] = str(u["registration"])
        return {
            "source_url": f"https://en.wikipedia.org/wiki/User:{urllib.parse.quote(uname)}",
            "matched_identifier": uname,
            "summary": f"Public Wikipedia user account '{uname}' found ({fields['editcount']} edits).",
            "extracted_fields": fields,
            "exposed_categories": ["username"],
        }

    return None


def execute_adapter_check(
    adapter_id: str, profile: dict[str, Any], identifier: str = ""
) -> dict[str, Any]:
    """Execute a single SSRF-validated, rate-limit-aware automated adapter check."""
    adapter = get_adapter(adapter_id)
    eff_identifier = identifier.strip()
    if not eff_identifier:
        if adapter_id == "gravatar_email_hash":
            eff_identifier = str(profile.get("email") or "").strip()
        else:
            raw_unames = str(profile.get("usernames") or "").strip()
            eff_identifier = raw_unames.split(",")[0].strip() if raw_unames else ""
    try:
        url, _disclosed_field, disclosed_val = adapter_target_url(
            adapter_id, eff_identifier
        )
    except ValueError as exc:
        return {
            "outcome": "invalid_input",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": str(exc),
            "http_status": 0,
        }

    try:
        status, headers, payload = _fetch_adapter_json(url)
    except ValueError as exc:
        return {
            "outcome": "invalid_input",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": f"Security validation blocked target: {exc}",
            "http_status": 0,
        }
    except Exception:
        return {
            "outcome": "transient_error",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": "Network connection failed or timed out.",
            "http_status": 0,
        }

    if status == 429 or (status == 503 and "retry-after" in headers):
        retry_after = parse_retry_after(headers.get("retry-after")) or 60
        return {
            "outcome": "rate_limited",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": retry_after,
            "summary": f"Provider requested rate-limit backoff (HTTP {status}, Retry-After {retry_after}s).",
            "http_status": status,
        }
    if status in (401, 403) or (
        isinstance(payload, dict) and payload.get("_blocked_marker")
    ):
        return {
            "outcome": "access_blocked",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": f"Provider returned access restriction (HTTP {status}); stopped without bypassing.",
            "http_status": status,
        }
    if status == 404:
        return {
            "outcome": "no_public_match",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": f"No public record returned for '{disclosed_val}'.",
            "http_status": status,
        }
    if status >= 500:
        return {
            "outcome": "transient_error",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": f"Provider returned transient server error (HTTP {status}).",
            "http_status": status,
        }
    if status >= 400:
        return {
            "outcome": "access_blocked",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "summary": f"Provider returned HTTP {status}; manual inspection required.",
            "http_status": status,
        }

    parsed_hit = _parse_adapter_payload(adapter_id, eff_identifier, payload)
    if parsed_hit:
        return {
            "outcome": "candidate_found",
            "adapter_id": adapter.id,
            "source_name": adapter.name,
            "provider_key": adapter.provider_key,
            "retry_after_seconds": None,
            "provenance": adapter.capability_tier,
            "http_status": status,
            **parsed_hit,
        }

    return {
        "outcome": "no_public_match",
        "adapter_id": adapter.id,
        "source_name": adapter.name,
        "provider_key": adapter.provider_key,
        "retry_after_seconds": None,
        "summary": f"No public match found in {adapter.name} response.",
        "http_status": status,
    }


def build_discovery_capability_matrix(conn) -> dict[str, Any]:
    """Return an honest breakdown of automated adapters and bundled broker discovery capabilities."""
    rows = conn.execute(
        "SELECT id, name, website, email, rights_url, delete_url, export_url, active FROM brokers WHERE active=1"
    ).fetchall()
    broker_counts: dict[str, int] = {
        "public_lookup": 0,
        "official_lookup": 0,
        "manual_investigation": 0,
        "no_public_lookup": 0,
        "unsupported": 0,
    }
    for row in rows:
        cap = discovery.classify_broker_discovery(dict(row))["discovery_capability"]
        broker_counts[cap] = broker_counts.get(cap, 0) + 1

    return {
        "automated_adapters": list_automated_adapters(),
        "manual_preview_adapters": [
            a.to_dict()
            for a in ADAPTER_REGISTRY.values()
            if a.capability_tier == "manual_preview"
        ],
        "broker_directory_total": len(rows),
        "broker_capability_counts": broker_counts,
        "limitations": [
            "Automated username adapters detect public developer/community profiles, not data broker listings.",
            f"Only {broker_counts['public_lookup']} of {len(rows)} active brokers expose a bounded public people-search endpoint.",
            "Official privacy portals and CAPTCHA-protected brokers require guided human investigation without bypassing access controls.",
        ],
    }
