"""Modular privacy discovery, exposure classification, SSRF-hardened lookup, and minimization."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.parse

EXPOSURE_STATES = (
    "not_investigated",
    "investigation_pending",
    "possible_match",
    "confirmed_exposure",
    "no_public_match",
    "lookup_unavailable",
    "removal_requested",
    "broker_reported_removal",
    "verified_removal",
    "reappeared",
)

DISCOVERY_CAPABILITIES = (
    "public_lookup",
    "official_lookup",
    "manual_investigation",
    "no_public_lookup",
    "unsupported",
)

VERIFICATION_OUTCOMES = (
    "listing_still_present",
    "listing_not_found",
    "broker_reports_deletion",
    "verification_unavailable",
    "reappeared",
)

PUBLIC_LOOKUP_DOMAINS = frozenset(
    {
        "whitepages.com",
        "spokeo.com",
        "beenverified.com",
        "truthfinder.com",
        "intelius.com",
        "radaris.com",
        "peoplefinder.com",
        "peoplefinders.com",
        "fastpeoplesearch.com",
        "truepeoplesearch.com",
        "mylife.com",
        "peekyou.com",
        "instantcheckmate.com",
        "usphonebook.com",
        "familytreenow.com",
        "nuwber.com",
        "clustrmaps.com",
        "thatsthem.com",
        "publicrecordsnow.com",
        "checkpeople.com",
        "neighborwho.com",
        "peoplelooker.com",
        "smartbackgroundchecks.com",
        "searchpeoplefree.com",
        "veripages.com",
    }
)

MINIMAL_FIELDS = ("name", "email")
OPTIONAL_FIELDS = ("email2", "city", "region", "country")
ALL_PROFILE_FIELDS = MINIMAL_FIELDS + OPTIONAL_FIELDS

BLOCKED_CONTENT_MARKERS = (
    "captcha",
    "verify you are human",
    "cloudflare",
    "access denied",
    "forbidden",
    "rate limit",
    "too many requests",
)


def _extract_candidate_urls(raw: str) -> list[str]:
    """Split semicolon/comma-separated URLs and normalize bare hostnames to https://."""
    urls: list[str] = []
    for part in str(raw or "").split(";"):
        cleaned = part.strip()
        if not cleaned or " " in cleaned:
            continue
        if not cleaned.startswith(("http://", "https://")):
            cleaned = f"https://{cleaned}"
        parsed = urllib.parse.urlparse(cleaned)
        if parsed.hostname and "." in parsed.hostname:
            urls.append(cleaned)
    return urls


def _domain_of(url: str) -> str:
    if not url:
        return ""
    cleaned = url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    parsed = urllib.parse.urlparse(cleaned)
    host = (parsed.hostname or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def classify_broker_discovery(broker: dict) -> dict:
    """Classify a broker's discovery capability from its bundled registry metadata."""
    broker_id = str(broker.get("id", ""))
    if broker_id.startswith("app-"):
        return {
            "discovery_capability": "unsupported",
            "lookup_url": "",
            "discovery_note": "Platform accounts require manual in-account review; discovery is unsupported.",
        }

    if broker.get("official_registry"):
        # A corroborated registration or privacy portal is not a qualified
        # machine-query endpoint. Official records need explicit adapter review.
        metadata = json.loads(broker.get("registry_metadata_json") or "{}")
        if not metadata.get("automated_broker_lookup"):
            return {
                "discovery_capability": "manual_investigation",
                "lookup_url": str(broker.get("website") or ""),
                "discovery_note": "Official organization entry; no automated broker lookup is qualified. Investigate manually before disclosing information.",
            }

    website = str(broker.get("website") or "")
    rights_url = str(broker.get("rights_url") or "")
    delete_url = str(broker.get("delete_url") or "")
    export_url = str(broker.get("export_url") or "")
    email = str(broker.get("email") or "")

    website_urls = _extract_candidate_urls(website)
    rights_urls = _extract_candidate_urls(rights_url)
    delete_urls = _extract_candidate_urls(delete_url)
    export_urls = _extract_candidate_urls(export_url)

    for candidate in [*website_urls, *rights_urls, *delete_urls]:
        host = _domain_of(candidate)
        if any(
            host == dom or host.endswith("." + dom) for dom in PUBLIC_LOOKUP_DOMAINS
        ):
            return {
                "discovery_capability": "public_lookup",
                "lookup_url": candidate,
                "discovery_note": "Public people-search site; inspect manually or run a user-approved minimal lookup.",
            }

    official_url = (
        (export_urls[0] if export_urls else "")
        or (delete_urls[0] if delete_urls else "")
        or (rights_urls[0] if rights_urls else "")
    )
    if official_url:
        return {
            "discovery_capability": "official_lookup",
            "lookup_url": official_url,
            "discovery_note": "Official broker privacy/rights portal; review their lookup or verification instructions.",
        }

    if website_urls or website:
        return {
            "discovery_capability": "manual_investigation",
            "lookup_url": website_urls[0] if website_urls else website,
            "discovery_note": "Website listed without a dedicated lookup tool; manual investigation required.",
        }

    if email:
        return {
            "discovery_capability": "no_public_lookup",
            "lookup_url": "",
            "discovery_note": "Email contact only; no known public lookup. Proactive opt-outs disclose your email.",
        }

    return {
        "discovery_capability": "unsupported",
        "lookup_url": "",
        "discovery_note": "No lookup URL or contact method recorded in the registry.",
    }


def validate_external_url(url: str) -> str:
    """Validate an operator-provided external evidence or lookup URL."""
    cleaned = url.strip()
    if not cleaned:
        return ""
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("URL cannot contain control characters")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must use http:// or https:// with a valid hostname")
    if parsed.username or parsed.password:
        raise ValueError("URL cannot embed credentials")
    return cleaned


def _allowed_test_hosts() -> set[str]:
    raw = os.getenv("KITPRO_ALLOW_TEST_DISCOVERY_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _is_restricted_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_and_validate_ssrf_target(
    url: str,
) -> tuple[urllib.parse.ParseResult, str, int]:
    """Enforce HTTPS, validate all resolved IPv4/IPv6 addresses, and return a pinned IP."""
    cleaned = validate_external_url(url)
    if not cleaned:
        raise ValueError("Lookup URL is required")
    parsed = urllib.parse.urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    allow_test = _allowed_test_hosts()
    if parsed.scheme != "https" and host not in allow_test:
        raise ValueError("Controlled lookups require https://")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if host in allow_test:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            pinned = infos[0][4][0].split("%")[0] if infos else host
        except socket.gaierror:
            pinned = host
        return parsed, pinned, port
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Lookup hostname could not be resolved") from exc
    if not infos:
        raise ValueError("Lookup hostname resolved to no addresses")
    pinned_ip = ""
    for info in infos:
        ip_str = info[4][0].split("%")[0]
        if _is_restricted_ip(ip_str):
            raise ValueError("Lookup target resolves to a restricted network address")
        if not pinned_ip:
            pinned_ip = ip_str
    return parsed, pinned_ip, port


def validate_ssrf_target(url: str) -> str:
    """Validate URL and resolved addresses, returning the cleaned URL."""
    cleaned = validate_external_url(url)
    resolve_and_validate_ssrf_target(cleaned)
    return cleaned


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float = 5):
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), timeout=self.timeout
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        pinned_ip: str,
        port: int,
        timeout: float = 5,
        context: ssl.SSLContext | None = None,
    ):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self):
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port), timeout=self.timeout
        )
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def minimize_profile(
    profile: dict, included_fields: list[str] | None = None
) -> tuple[dict, list[str]]:
    """Return a copy of profile retaining only minimal + user-selected optional fields."""
    requested = set(included_fields or [])
    normalized = [
        field
        for field in ALL_PROFILE_FIELDS
        if field in MINIMAL_FIELDS or field in requested
    ]
    minimized = dict(profile)
    for field in OPTIONAL_FIELDS:
        if field not in normalized:
            minimized[field] = ""
    return minimized, normalized


def parse_included_fields(raw: str | None) -> list[str]:
    if not raw:
        return list(ALL_PROFILE_FIELDS)
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [f for f in ALL_PROFILE_FIELDS if f in parsed or f in MINIMAL_FIELDS]
    except json.JSONDecodeError:
        pass
    return list(ALL_PROFILE_FIELDS)


def disclosure_digest(target_url: str, disclosed_values: dict[str, str]) -> str:
    """Bind lookup authorization to exact destination URL and disclosed fields/values."""
    payload = json.dumps(
        {
            "target_url": (target_url or "").strip(),
            "disclosed_values": dict(disclosed_values or {}),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_lookup_preview(
    profile: dict,
    broker: dict,
    included_fields: list[str] | None = None,
    target_url: str | None = None,
) -> dict:
    """Prepare a local disclosure preview for a user-initiated public search."""
    cap = classify_broker_discovery(broker)
    eff_target = (target_url or "").strip() or cap["lookup_url"]
    allowed = {"name", "city", "region", "country"}
    chosen = [
        f
        for f in (included_fields or ["name"])
        if f in allowed and str(profile.get(f) or "").strip()
    ]
    if "name" not in chosen and str(profile.get("name") or "").strip():
        chosen.insert(0, "name")
    query_terms = [str(profile[f]).strip() for f in chosen]
    disclosed = {f: str(profile[f]).strip() for f in chosen}
    return {
        "broker_id": broker.get("id", ""),
        "broker_name": broker.get("name", ""),
        "discovery_capability": cap["discovery_capability"],
        "target_url": eff_target,
        "suggested_query": " ".join(query_terms),
        "included_fields": chosen,
        "disclosed_values": disclosed,
        "disclosure_digest": disclosure_digest(eff_target, disclosed),
        "purpose": "Check whether a public listing already exists before sending a removal request.",
        "warning": (
            "Searching a public site discloses the query terms above to that website and its network logs. "
            "Use the minimum terms needed, and never auto-confirm a match without reviewing it yourself."
        ),
    }


def _strip_html(raw_bytes: bytes) -> str:
    text = raw_bytes.decode("utf-8", errors="replace")
    text = re.sub(
        r"<(script|style)[^>]*>.*?</\1>", " ", text, flags=re.IGNORECASE | re.DOTALL
    )
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def execute_controlled_lookup(
    url: str, profile: dict, included_fields: list[str] | None = None
) -> dict:
    """Perform a pinned-IP, proxy-free, bounded GET lookup with zero auto-confirmation."""
    current_url = validate_external_url(url)
    preview = build_lookup_preview(profile, {"website": current_url}, included_fields)
    ssl_ctx = ssl.create_default_context()
    status_code = 0
    raw = b""
    for _hop in range(4):
        try:
            parsed, pinned_ip, port = resolve_and_validate_ssrf_target(current_url)
        except ValueError:
            return {
                "status": "lookup_unavailable",
                "summary": "Lookup target or redirect failed security validation.",
                "included_fields": preview["included_fields"],
            }
        host = parsed.hostname or ""
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        conn = (
            _PinnedHTTPSConnection(host, pinned_ip, port, timeout=5, context=ssl_ctx)
            if parsed.scheme == "https"
            else _PinnedHTTPConnection(host, pinned_ip, port, timeout=5)
        )
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Host": parsed.netloc,
                    "User-Agent": "KITPro-Privacy-LocalCheck/0.1",
                    "Accept": "text/html,text/plain;q=0.9",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status_code = resp.status
            if status_code in (301, 302, 303, 307, 308):
                location = resp.getheader("Location") or ""
                if not location:
                    return {
                        "status": "lookup_unavailable",
                        "summary": "Redirect missing Location header; manual inspection required.",
                        "included_fields": preview["included_fields"],
                    }
                next_url = urllib.parse.urljoin(current_url, location)
                next_scheme = urllib.parse.urlparse(next_url).scheme
                if parsed.scheme == "https" and next_scheme != "https":
                    return {
                        "status": "lookup_unavailable",
                        "summary": "Blocked insecure redirect downgrade from HTTPS.",
                        "included_fields": preview["included_fields"],
                    }
                current_url = next_url
                continue
            raw = resp.read(256 * 1024)
            break
        except Exception:
            return {
                "status": "lookup_unavailable",
                "summary": "Lookup connection failed or timed out; absence is not proof of no data.",
                "included_fields": preview["included_fields"],
            }
        finally:
            conn.close()
    else:
        return {
            "status": "lookup_unavailable",
            "summary": "Too many redirects; manual inspection required.",
            "included_fields": preview["included_fields"],
        }

    if status_code in (401, 403, 429) or status_code >= 400:
        return {
            "status": "lookup_unavailable",
            "summary": f"Site returned HTTP {status_code}; manual inspection required.",
            "included_fields": preview["included_fields"],
        }

    plain = _strip_html(raw).lower()
    if any(marker in plain for marker in BLOCKED_CONTENT_MARKERS):
        return {
            "status": "lookup_unavailable",
            "summary": "Access check or CAPTCHA detected; KITPro Privacy does not bypass anti-bot gates.",
            "included_fields": preview["included_fields"],
        }

    name = str(profile.get("name") or "").strip().lower()
    if name and name in plain:
        return {
            "status": "possible_match",
            "summary": "Potential name match found in retrieved page; human confirmation is required.",
            "included_fields": preview["included_fields"],
        }

    return {
        "status": "no_public_match",
        "summary": "No public match found in retrieved page; non-public broker records may still exist.",
        "included_fields": preview["included_fields"],
    }


def build_disclosure_preview(
    request_row: dict,
    profile_row: dict,
    broker_row: dict,
    exposure_row: dict | None,
    contact_meta: dict,
) -> dict:
    """Summarize exact outbound PII disclosure (including manual edits) and exposure evidence."""
    declared = parse_included_fields(request_row.get("included_fields"))
    outbound_text = (
        f"{request_row.get('subject') or ''}\n{request_row.get('body') or ''}"
    ).lower()
    included_values: dict[str, str] = {}
    for field in ALL_PROFILE_FIELDS:
        val = str(profile_row.get(field) or "").strip()
        if val and val.lower() in outbound_text:
            included_values[field] = val
    actual_fields = list(included_values.keys())
    declared_non_empty = {
        field for field in declared if str(profile_row.get(field) or "").strip()
    }
    manually_edited = set(actual_fields) != declared_non_empty
    omitted = [field for field in OPTIONAL_FIELDS if field not in included_values]
    exp_status = exposure_row["status"] if exposure_row else "not_investigated"
    exposure_known = exp_status in (
        "confirmed_exposure",
        "reappeared",
        "possible_match",
    )
    unknown_warning = (
        ""
        if exp_status in ("confirmed_exposure", "reappeared")
        else (
            "Exposure is not confirmed. Submitting a request when exposure is unknown or unconfirmed "
            "may provide this broker with personal information it did not previously possess."
        )
    )
    return {
        "request_id": request_row["id"],
        "ref": request_row["ref"],
        "destination": broker_row["name"],
        "recipient": request_row["recipient"],
        "method": request_row["method"],
        "contact_quality": contact_meta.get("contact_quality", "registry_listed"),
        "contact_warning": contact_meta.get("contact_warning", ""),
        "exposure_status": exp_status,
        "exposure_known": exposure_known,
        "exposure_evidence": (exposure_row["evidence_notes"] if exposure_row else ""),
        "exposure_source_url": (exposure_row["source_url"] if exposure_row else ""),
        "unknown_exposure_warning": unknown_warning,
        "purpose": (
            "Exercise statutory data deletion / opt-out right for confirmed exposure"
            if exp_status in ("confirmed_exposure", "reappeared")
            else "Proactive opt-out / deletion request (exposure not yet confirmed)"
        ),
        "declared_fields": declared,
        "manually_edited": manually_edited,
        "included_fields": actual_fields,
        "included_values": included_values,
        "omitted_fields": omitted,
        "additional_info_requested": (
            "None by default; provide verification only if legally required and manually reviewed."
        ),
        "outbound_subject": request_row["subject"],
        "outbound_body": request_row["body"],
    }
