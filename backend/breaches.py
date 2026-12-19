"""Modular data breach monitoring with explicit disclosure approval and SSRF protections."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from . import breach_intelligence, discovery, privacy_intelligence

EXPOSURE_CATEGORIES: tuple[str, ...] = (
    "name",
    "email",
    "phone",
    "address",
    "employment",
    "family",
    "username",
    "other",
)

CATEGORY_LABELS: dict[str, str] = {
    "name": "Full names",
    "email": "Email addresses",
    "phone": "Phone numbers",
    "address": "Physical addresses",
    "employment": "Employment & job info",
    "family": "Family & relatives",
    "username": "Usernames & handles",
    "other": "Other attributes",
}

BREACH_SOURCES: tuple[str, ...] = ("manual", "xposedornot", "hibp")
BREACH_STATUSES: tuple[str, ...] = ("open", "in_progress", "resolved", "dismissed")

_MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap for breach metadata responses
_MAX_CATALOG_BYTES = 2 * 1024 * 1024  # 2 MiB cap for public catalog metadata


class BreachRateLimitError(ValueError):
    """Raised when a breach provider returns HTTP 429 with an optional Retry-After."""

    def __init__(self, message: str, retry_after_seconds: int = 60) -> None:
        super().__init__(message)
        self.retry_after_seconds = max(1, int(retry_after_seconds))


_CLASS_MAP: dict[str, str] = {
    "name": "name",
    "names": "name",
    "full names": "name",
    "email": "email",
    "email addresses": "email",
    "emails": "email",
    "phone": "phone",
    "phone numbers": "phone",
    "telephone numbers": "phone",
    "address": "address",
    "physical addresses": "address",
    "geographic locations": "address",
    "employment": "employment",
    "employers": "employment",
    "job titles": "employment",
    "occupations": "employment",
    "family": "family",
    "family structure": "family",
    "relatives": "family",
    "username": "username",
    "usernames": "username",
    "social media profiles": "username",
}


def normalize_categories(raw_classes: list[str] | tuple[str, ...] | None) -> list[str]:
    """Map raw breach data classes or category keys onto canonical EXPOSURE_CATEGORIES."""
    if not raw_classes:
        return []
    seen: list[str] = []
    for item in raw_classes:
        cleaned = str(item or "").strip()
        if not cleaned:
            continue
        low = cleaned.lower()
        mapped = _CLASS_MAP.get(low)
        if mapped is None:
            if low in EXPOSURE_CATEGORIES:
                mapped = low
            elif "email" in low:
                mapped = "email"
            elif "phone" in low or "mobile" in low or "sms" in low:
                mapped = "phone"
            elif "address" in low or "location" in low or "city" in low or "zip" in low:
                mapped = "address"
            elif "job" in low or "employ" in low or "company" in low or "work" in low:
                mapped = "employment"
            elif "family" in low or "relative" in low:
                mapped = "family"
            elif "user" in low or "handle" in low or "nick" in low:
                mapped = "username"
            elif "name" in low:
                mapped = "name"
            else:
                mapped = "other"
        if mapped not in seen:
            seen.append(mapped)
    return seen


def remediation_guidance_for(categories: list[str]) -> str:
    """Return practical, non-alarmist remediation guidance based on exposed data classes."""
    steps: list[str] = []
    if "email" in categories or "username" in categories:
        steps.append(
            "Change the password on any account using this email/username if it was ever reused, and enable multi-factor authentication."
        )
    if "phone" in categories:
        steps.append(
            "Watch for SMS phishing or SIM-swap attempts; prefer app-based or hardware MFA over SMS."
        )
    if "address" in categories or "name" in categories:
        steps.append(
            "Check data broker listings via Privacy Discovery for re-published contact details."
        )
    if not steps:
        steps.append(
            "Review the source service's official breach notice, rotate any reused credentials, and monitor for phishing."
        )
    return " ".join(steps)


def _breach_endpoint(source: str, email: str) -> tuple[str, str]:
    encoded_email = urllib.parse.quote(email.strip(), safe="")
    override_base = os.getenv("KITPRO_BREACH_API_BASE_URL", "").strip().rstrip("/")
    if source == "xposedornot":
        if override_base:
            return (
                f"{override_base}/v1/check-email/{encoded_email}",
                "XposedOrNot (local test fixture)",
            )
        return (
            f"https://api.xposedornot.com/v1/check-email/{encoded_email}",
            "XposedOrNot Public API v1",
        )
    if source == "hibp":
        if override_base:
            return (
                f"{override_base}/api/v3/breachedaccount/{encoded_email}?truncateResponse=false",
                "Have I Been Pwned API v3 (local test fixture)",
            )
        return (
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded_email}?truncateResponse=false",
            "Have I Been Pwned API v3",
        )
    raise ValueError(f"Unsupported external breach source: {source}")


def preview_breach_check(
    profile: dict[str, Any], source: str, hibp_configured: bool = False
) -> dict[str, Any]:
    """Build an explicit disclosure preview before transmitting an email address externally."""
    if source not in ("xposedornot", "hibp"):
        raise ValueError("External check preview supports 'xposedornot' or 'hibp'")
    email = str(profile.get("email") or "").strip()
    if not email:
        raise ValueError("Selected profile does not have a primary email address")
    destination_url, provider_label = _breach_endpoint(source, email)
    ready = True
    blocker = ""
    if source == "hibp" and not hibp_configured:
        ready = False
        blocker = "Have I Been Pwned API v3 requires a user-supplied HIBP API key configured in Settings."
    return {
        "profile_id": profile["id"],
        "profile_name": profile["name"],
        "source": source,
        "provider_label": provider_label,
        "destination_url": destination_url,
        "disclosed_fields": ["email"],
        "disclosed_values": {"email": email},
        "ready": ready,
        "blocker": blocker,
        "caveat": (
            "Checking an email address transmits only that address to the selected breach metadata service. "
            "No passwords or stolen records are retrieved. Absence of reported breaches does not prove "
            "an email address has never been compromised."
        ),
    }


def _fetch_breach_json(
    url: str, headers: dict[str, str], max_bytes: int = _MAX_RESPONSE_BYTES
) -> tuple[int, Any]:
    """Perform a single SSRF-validated, pinned-IP HTTP(S) GET without redirects."""
    parsed, pinned_ip, port = discovery.resolve_and_validate_ssrf_target(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn = None
    try:
        if parsed.scheme == "https":
            ssl_ctx = ssl.create_default_context()
            conn = discovery._PinnedHTTPSConnection(
                parsed.hostname or "",
                pinned_ip,
                port,
                timeout=10,
                context=ssl_ctx,
            )
        else:
            conn = discovery._PinnedHTTPConnection(
                parsed.hostname or "",
                pinned_ip,
                port,
                timeout=10,
            )
        req_headers = {
            "User-Agent": "KITPro-Privacy/1.0 (self-hosted breach metadata check)",
            "Accept": "application/json",
            "Connection": "close",
            **headers,
        }
        conn.request("GET", path, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            mib = max(1, max_bytes // (1024 * 1024))
            raise ValueError(
                f"Breach provider response exceeded {mib} MiB safety limit"
            )
        if resp.status == 404:
            return 404, None
        if resp.status in (401, 403):
            raise ValueError(
                "Breach provider rejected authentication (check HIBP API key)"
            )
        if resp.status == 429:
            ra_raw = resp.getheader("Retry-After") or "60"
            try:
                ra = max(1, min(3600, int(ra_raw.strip())))
            except ValueError:
                ra = 60
            raise BreachRateLimitError(
                f"Breach provider rate limit reached; retry after {ra}s",
                retry_after_seconds=ra,
            )
        if resp.status >= 400:
            raise ValueError(f"Breach provider returned HTTP {resp.status}")
        payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        return resp.status, payload
    finally:
        if conn is not None:
            conn.close()


def _parse_xposedornot(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    if payload.get("Error") == "Not found":
        return []
    exposed = payload.get("ExposedBreaches") or {}
    details = exposed.get("breaches_details") if isinstance(exposed, dict) else None
    incidents: list[dict[str, Any]] = []
    if isinstance(details, list) and details:
        for item in details:
            if not isinstance(item, dict):
                continue
            name = str(item.get("breach") or "").strip()
            if not name:
                continue
            raw_data = str(item.get("xposed_data") or "")
            raw_classes = [c.strip() for c in raw_data.split(";") if c.strip()]
            cats = normalize_categories(raw_classes)
            verified_flag = 1 if item.get("verified", True) else 0
            refs_raw = str(item.get("references") or "").strip()
            disclosures: list[dict[str, str]] = []
            if refs_raw.startswith("https://"):
                disclosures.append({"label": "Source reference", "url": refs_raw})
            pwn_raw = item.get("xposed_records") or 0
            try:
                pwn_count = max(0, int(pwn_raw))
            except (TypeError, ValueError):
                pwn_count = 0
            base = {
                "source": "xposedornot",
                "breach_name": name,
                "affected_service": name,
                "breach_domain": str(item.get("domain") or "").strip(),
                "breach_date": str(item.get("xposed_date") or "").strip(),
                "discovery_date": str(item.get("addedDate") or "").strip(),
                "data_classes": cats,
                "raw_data_classes": raw_classes,
                "password_risk": str(item.get("password_risk") or "").strip(),
                "pwn_count": pwn_count,
                "description": str(item.get("details") or "").strip(),
                "remediation_notes": remediation_guidance_for(cats),
                "is_verified": verified_flag,
                "verification_status": (
                    "source_reported" if verified_flag else "source_unverified"
                ),
                "official_disclosures": disclosures,
                "source_attribution": "XposedOrNot Public API v1",
                "source_limitations": (
                    "XposedOrNot aggregates public breach metadata. Reported data types reflect "
                    "the overall breach and may not all apply to your specific account."
                ),
                "enrichment_status": "enriched"
                if raw_classes and item.get("details")
                else "pending",
            }
            incidents.append(
                breach_intelligence.enrich_incident_fields(
                    base, enrichment_sources=["xposedornot_email_check"]
                )
            )
        return incidents
    # Fallback for simplified XposedOrNot array shape: {"breaches": [["Name1", "Name2"]]}
    breaches_list = payload.get("breaches")
    if isinstance(breaches_list, list):
        flat = (
            breaches_list[0]
            if breaches_list and isinstance(breaches_list[0], list)
            else breaches_list
        )
        for name in flat:
            cleaned = str(name or "").strip()
            if cleaned:
                base = {
                    "source": "xposedornot",
                    "breach_name": cleaned,
                    "affected_service": cleaned,
                    "breach_domain": "",
                    "breach_date": "",
                    "discovery_date": "",
                    "data_classes": ["email"],
                    "raw_data_classes": [],
                    "password_risk": "",
                    "pwn_count": 0,
                    "description": "Reported by XposedOrNot public breach index.",
                    "remediation_notes": remediation_guidance_for(["email"]),
                    "is_verified": 1,
                    "verification_status": "source_reported",
                    "official_disclosures": [],
                    "source_attribution": "XposedOrNot Public API v1 (index summary)",
                    "source_limitations": (
                        "Initial index summary returned only the breach name. Public catalog "
                        "enrichment can retrieve additional incident metadata without sending your email."
                    ),
                    "enrichment_status": "pending",
                }
                incidents.append(
                    breach_intelligence.enrich_incident_fields(
                        base, enrichment_sources=["xposedornot_email_check"]
                    )
                )
    return incidents


def _parse_hibp_item(item: dict[str, Any]) -> dict[str, Any] | None:
    name = str(item.get("Name") or item.get("Title") or "").strip()
    if not name:
        return None
    raw_classes = [
        str(c).strip() for c in (item.get("DataClasses") or []) if str(c).strip()
    ]
    cats = normalize_categories(raw_classes)
    verified_flag = 1 if item.get("IsVerified") else 0
    try:
        pwn_count = max(0, int(item.get("PwnCount") or 0))
    except (TypeError, ValueError):
        pwn_count = 0
    base = {
        "source": "hibp",
        "breach_name": name,
        "affected_service": str(item.get("Title") or name).strip(),
        "breach_domain": str(item.get("Domain") or "").strip(),
        "breach_date": str(item.get("BreachDate") or "").strip(),
        "discovery_date": str(item.get("AddedDate") or "").strip(),
        "data_classes": cats,
        "raw_data_classes": raw_classes,
        "password_risk": "",
        "pwn_count": pwn_count,
        "description": str(item.get("Description") or "").strip(),
        "remediation_notes": remediation_guidance_for(cats),
        "is_verified": verified_flag,
        "verification_status": (
            "source_reported" if verified_flag else "source_unverified"
        ),
        "official_disclosures": [],
        "source_attribution": "Have I Been Pwned API v3",
        "source_limitations": (
            "HIBP metadata describes the overall incident and reported data classes; not every "
            "category necessarily applied to every affected address."
        ),
        "enrichment_status": "enriched" if raw_classes else "partial",
    }
    return breach_intelligence.enrich_incident_fields(
        base, enrichment_sources=["hibp_api_v3"]
    )


def _parse_hibp(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        return []
    incidents: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        parsed = _parse_hibp_item(item)
        if parsed:
            incidents.append(parsed)
    return incidents


def _catalog_endpoints(breach_name: str) -> tuple[str, str]:
    override_base = os.getenv("KITPRO_BREACH_API_BASE_URL", "").strip().rstrip("/")
    encoded = urllib.parse.quote(breach_name.strip(), safe="")
    if override_base:
        return (
            f"{override_base}/api/v3/breach/{encoded}",
            f"{override_base}/v1/breaches",
        )
    return (
        f"https://haveibeenpwned.com/api/v3/breach/{encoded}",
        "https://api.xposedornot.com/v1/breaches",
    )


def fetch_hibp_public_breach_metadata(breach_name: str) -> dict[str, Any] | None:
    """Fetch zero-PII public breach metadata for a catalog-validated breach slug."""
    slug = privacy_intelligence.validate_catalog_identifier(breach_name, "hibp")
    if not slug:
        return None
    url, _ = _catalog_endpoints(slug)
    status_code, payload = _fetch_breach_json(
        url, headers={}, max_bytes=_MAX_CATALOG_BYTES
    )
    if status_code == 404 or not isinstance(payload, dict):
        return None
    parsed = _parse_hibp_item(payload)
    if parsed:
        parsed["enrichment_sources"] = ["hibp_public_catalog"]
    return parsed


def fetch_xposedornot_public_catalog() -> list[dict[str, Any]]:
    """Fetch zero-PII public breach catalog from XposedOrNot /v1/breaches."""
    _, url = _catalog_endpoints("catalog")
    status_code, payload = _fetch_breach_json(
        url, headers={}, max_bytes=_MAX_CATALOG_BYTES
    )
    if status_code == 404 or not isinstance(payload, dict):
        return []
    raw_list = payload.get("exposedBreaches") or payload.get("ExposedBreaches") or []
    if isinstance(raw_list, dict):
        raw_list = raw_list.get("breaches_details") or []
    if not isinstance(raw_list, list):
        return []
    results: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        name = str(item.get("breachID") or item.get("breach") or "").strip()
        if not name:
            continue
        raw_classes = item.get("exposedData") or []
        if isinstance(raw_classes, str):
            raw_classes = [c.strip() for c in raw_classes.split(";") if c.strip()]
        else:
            raw_classes = [str(c).strip() for c in raw_classes if str(c).strip()]
        try:
            pwn_count = max(
                0, int(item.get("exposedRecords") or item.get("xposed_records") or 0)
            )
        except (TypeError, ValueError):
            pwn_count = 0
        refs_raw = str(item.get("referenceURL") or item.get("references") or "").strip()
        disclosures = (
            [{"label": "Official reference", "url": refs_raw}]
            if refs_raw.startswith("https://")
            else []
        )
        results.append(
            {
                "breach_name": name,
                "affected_service": name,
                "breach_domain": str(item.get("domain") or "").strip(),
                "breach_date": str(
                    item.get("breachedDate") or item.get("xposed_date") or ""
                ).strip(),
                "discovery_date": str(item.get("addedDate") or "").strip(),
                "raw_data_classes": raw_classes,
                "data_classes": normalize_categories(raw_classes),
                "password_risk": str(
                    item.get("passwordRisk") or item.get("password_risk") or ""
                ).strip(),
                "pwn_count": pwn_count,
                "description": str(
                    item.get("exposureDescription") or item.get("details") or ""
                ).strip(),
                "official_disclosures": disclosures,
                "enrichment_sources": ["xposedornot_public_catalog"],
            }
        )
    return results


def resolve_public_catalog_metadata(
    conn,
    breach_name: str,
    breach_domain: str = "",
    allow_network: bool = True,
    pace_fn: Callable[[str], None] | None = None,
    source: str = "xposedornot",
    catalog_identifier: str = "",
) -> dict[str, Any]:
    """Resolve zero-PII public breach metadata from local cache or catalog-controlled endpoints."""
    if "@" in str(breach_name or ""):
        return {
            "catalog_entry": None,
            "enrichment_sources": [],
            "from_cache": False,
            "rate_limited": False,
            "retry_after_seconds": 0,
        }
    safe_slug = privacy_intelligence.validate_catalog_identifier(
        catalog_identifier
        or (breach_name if source in ("xposedornot", "hibp") else ""),
        source,
    )
    norm_name = re.sub(r"[^a-z0-9]+", "", str(breach_name or "").lower())
    norm_dom = breach_intelligence.normalize_domain(breach_domain)
    now_iso = datetime.now(timezone.utc).isoformat()

    cached = conn.execute(
        "SELECT payload_json, source, expires_at FROM breach_metadata_cache "
        "WHERE (normalized_name=? OR (domain!='' AND domain=?)) AND expires_at>? "
        "ORDER BY fetched_at DESC LIMIT 1",
        (norm_name, norm_dom, now_iso),
    ).fetchone()
    if cached:
        try:
            payload = json.loads(str(cached["payload_json"] or "{}"))
            return {
                "catalog_entry": payload,
                "enrichment_sources": payload.get("enrichment_sources")
                or [str(cached["source"])],
                "from_cache": True,
                "rate_limited": False,
                "retry_after_seconds": 0,
            }
        except json.JSONDecodeError:
            pass

    if not allow_network:
        return {
            "catalog_entry": None,
            "enrichment_sources": [],
            "from_cache": False,
            "rate_limited": False,
            "retry_after_seconds": 0,
        }

    expires_iso = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()

    # 1. Try HIBP zero-PII public single-breach metadata ONLY for catalog-validated identifiers
    if safe_slug:
        try:
            if pace_fn:
                pace_fn("hibp_public_catalog")
            hibp_entry = fetch_hibp_public_breach_metadata(safe_slug)
            if hibp_entry:
                cache_key = f"hibp:{norm_name}"
                conn.execute(
                    "INSERT INTO breach_metadata_cache(cache_key,source,breach_name,normalized_name,domain,payload_json,fetched_at,expires_at) "
                    "VALUES (?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cache_key) DO UPDATE SET payload_json=excluded.payload_json, fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
                    (
                        cache_key,
                        "hibp_public_catalog",
                        hibp_entry["breach_name"],
                        norm_name,
                        breach_intelligence.normalize_domain(
                            hibp_entry.get("breach_domain", "")
                        ),
                        json.dumps(hibp_entry),
                        now_iso,
                        expires_iso,
                    ),
                )
                return {
                    "catalog_entry": hibp_entry,
                    "enrichment_sources": ["hibp_public_catalog"],
                    "from_cache": False,
                    "rate_limited": False,
                    "retry_after_seconds": 0,
                }
        except BreachRateLimitError as exc:
            return {
                "catalog_entry": None,
                "enrichment_sources": [],
                "from_cache": False,
                "rate_limited": True,
                "retry_after_seconds": exc.retry_after_seconds,
            }
        except (ValueError, OSError):
            pass

    # 2. Fallback to XposedOrNot public catalog endpoint (/v1/breaches)
    try:
        if pace_fn:
            pace_fn("xposedornot_public_catalog")
        xon_entries = fetch_xposedornot_public_catalog()
        matched_entry = None
        for entry in xon_entries:
            enorm = re.sub(
                r"[^a-z0-9]+", "", str(entry.get("breach_name") or "").lower()
            )
            edom = breach_intelligence.normalize_domain(
                str(entry.get("breach_domain") or "")
            )
            ck = f"xon:{enorm}"
            conn.execute(
                "INSERT INTO breach_metadata_cache(cache_key,source,breach_name,normalized_name,domain,payload_json,fetched_at,expires_at) "
                "VALUES (?,?,?,?,?,?,?,?) "
                "ON CONFLICT(cache_key) DO UPDATE SET payload_json=excluded.payload_json, fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
                (
                    ck,
                    "xposedornot_public_catalog",
                    entry["breach_name"],
                    enorm,
                    edom,
                    json.dumps(entry),
                    now_iso,
                    expires_iso,
                ),
            )
            if enorm == norm_name or (norm_dom and edom == norm_dom):
                matched_entry = entry
        if matched_entry:
            return {
                "catalog_entry": matched_entry,
                "enrichment_sources": ["xposedornot_public_catalog"],
                "from_cache": False,
                "rate_limited": False,
                "retry_after_seconds": 0,
            }
    except BreachRateLimitError as exc:
        return {
            "catalog_entry": None,
            "enrichment_sources": [],
            "from_cache": False,
            "rate_limited": True,
            "retry_after_seconds": exc.retry_after_seconds,
        }
    except (ValueError, OSError):
        pass

    return {
        "catalog_entry": None,
        "enrichment_sources": [],
        "from_cache": False,
        "rate_limited": False,
        "retry_after_seconds": 0,
    }


def execute_breach_check(
    profile: dict[str, Any], source: str, hibp_key: str = ""
) -> dict[str, Any]:
    """Execute a user-approved breach metadata lookup against the chosen provider."""
    email = str(profile.get("email") or "").strip()
    if not email:
        raise ValueError("Selected profile does not have a primary email address")
    if source == "hibp" and not hibp_key.strip():
        raise ValueError("Have I Been Pwned API key is not configured")
    url, provider_label = _breach_endpoint(source, email)
    headers: dict[str, str] = {}
    if source == "hibp":
        headers["hibp-api-key"] = hibp_key.strip()
    status_code, payload = _fetch_breach_json(url, headers=headers)
    if status_code == 404 or payload is None:
        incidents: list[dict[str, Any]] = []
    elif source == "xposedornot":
        incidents = _parse_xposedornot(payload)
    elif source == "hibp":
        incidents = _parse_hibp(payload)
    else:
        incidents = []
    return {
        "source": source,
        "provider_label": provider_label,
        "incidents": incidents,
        "checked_email": email,
        "note": (
            "Zero reported breaches does not prove no compromise; some breaches are private or unreported."
            if not incidents
            else f"Found {len(incidents)} breach metadata record(s) from {provider_label}."
        ),
    }
