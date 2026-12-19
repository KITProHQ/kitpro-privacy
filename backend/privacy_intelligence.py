"""Reusable, zero-network context-aware privacy intelligence and organization classification."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

PRIVACY_INTELLIGENCE_CONTRACT_VERSION = "privacy-intelligence.v1"

ORGANIZATION_TYPES: tuple[str, ...] = (
    "data_broker",
    "people_search",
    "data_aggregator",
    "credential_collection",
    "scraped_dataset",
    "online_service",
    "social_media",
    "retailer",
    "financial_service",
    "public_directory",
    "breach_provider",
    "unknown",
)

ORGANIZATION_TYPE_LABELS: dict[str, str] = {
    "data_broker": "Data Broker",
    "people_search": "People-Search Service",
    "data_aggregator": "Data Aggregator",
    "credential_collection": "Credential Collection / Combo List",
    "scraped_dataset": "Scraped Public Dataset",
    "online_service": "Online Service Provider",
    "social_media": "Social Media Platform",
    "retailer": "Retail / E-Commerce",
    "financial_service": "Financial Service",
    "public_directory": "Public Directory",
    "breach_provider": "Breach Metadata Provider",
    "unknown": "Unclassified / Ambiguous Organization",
}

_NON_ACCOUNT_ORG_TYPES = frozenset(
    {
        "data_broker",
        "people_search",
        "data_aggregator",
        "credential_collection",
        "scraped_dataset",
        "public_directory",
        "breach_provider",
    }
)

_KNOWN_BROKERS_OR_AGGREGATORS: dict[str, tuple[str, str]] = {
    "peopledatalabs": (
        "data_aggregator",
        "Known B2B/consumer data aggregator (People Data Labs).",
    ),
    "exactis": ("data_aggregator", "Known marketing data aggregator (Exactis)."),
    "apollo": ("data_aggregator", "Known B2B contact data aggregator (Apollo.io)."),
    "lusha": ("data_aggregator", "Known contact intelligence aggregator (Lusha)."),
    "zoominfo": ("data_aggregator", "Known B2B data broker/aggregator (ZoomInfo)."),
    "acxiom": ("data_broker", "Known consumer data broker (Acxiom)."),
    "lexisnexis": (
        "data_broker",
        "Known data broker and risk-intelligence aggregator (LexisNexis).",
    ),
    "nationalpublicdata": (
        "people_search",
        "Known background/people-search aggregator (National Public Data).",
    ),
    "whitepages": ("people_search", "Known people-search directory (Whitepages)."),
    "spokeo": ("people_search", "Known people-search service (Spokeo)."),
    "beenverified": ("people_search", "Known people-search service (BeenVerified)."),
    "intelius": ("people_search", "Known people-search service (Intelius)."),
    "radaris": ("people_search", "Known people-search directory (Radaris)."),
    "verificationsio": (
        "data_aggregator",
        "Known email/marketing validation aggregator (Verifications.io).",
    ),
    "gravatar": ("public_directory", "Public avatar/profile directory (Gravatar)."),
}

_CREDENTIAL_COLLECTION_MARKERS: tuple[str, ...] = (
    "collection #1",
    "collection1",
    "combolist",
    "combo list",
    "stealer log",
    "stealer",
    "antipublic",
    "naz.api",
    "nazapi",
    "exploit.in",
    "cit0day",
    "redline",
    "credential stuffing",
)

_SCRAPED_DATASET_MARKERS: tuple[str, ...] = (
    "scrape",
    "scraped",
    "public profile",
    "publicly accessible",
    "open elasticsearch",
    "unsecured database",
)

_SOCIAL_MEDIA_DOMAINS = frozenset(
    {
        "facebook.com",
        "instagram.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "reddit.com",
        "tiktok.com",
        "pinterest.com",
        "snapchat.com",
        "discord.com",
    }
)

_FINANCIAL_MARKERS = (
    "bank",
    "credit",
    "finance",
    "lending",
    "mortgage",
    "crypto",
    "coinbase",
    "paypal",
    "venmo",
)
_RETAIL_MARKERS = (
    "shop",
    "store",
    "retail",
    "market",
    "ecommerce",
    "ticket",
    "hotel",
    "airline",
)
_LEGAL_SUFFIX_RE = re.compile(
    r"\b(inc|incorporated|llc|ltd|limited|corp|corporation|co|company|gmbh|plc|sa|bv)\b\.?",
    re.IGNORECASE,
)
_CATALOG_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]{2,80}$")


def contract_descriptor() -> dict[str, Any]:
    """Return the versioned, machine-readable privacy-intelligence.v1 contract descriptor."""
    return {
        "contract_version": PRIVACY_INTELLIGENCE_CONTRACT_VERSION,
        "compatible_contracts": ["breach-intelligence.v1"],
        "organization_types": list(ORGANIZATION_TYPES),
        "capabilities": [
            "normalize_domain",
            "normalize_organization_key",
            "classify_organization",
            "match_organization_to_brokers",
            "validate_catalog_identifier",
        ],
        "non_goals": [
            "never_assumes_account_ownership_from_broker_or_collection_breach",
            "never_sends_uncontrolled_manual_titles_to_external_catalogs",
            "never_fabricates_numeric_risk_scores",
            "never_auto_confirms_identity_or_broker_exposure",
        ],
        "limitations": [
            "Organization classification is deterministic and heuristic; ambiguous entries default to 'unknown'.",
            "Broker matching uses exact normalized domains or normalized organization names, never fuzzy person matching.",
        ],
    }


def normalize_domain(domain_or_url: str) -> str:
    """Normalize a domain or URL to a lowercase host without leading www."""
    raw = str(domain_or_url or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        host = (urllib.parse.urlparse(raw).hostname or "").lower()
    else:
        host = raw.split("/")[0].split(":")[0].strip()
    if host.startswith("www."):
        host = host[4:]
    return host if "." in host else ""


def _normalize_domain(domain_or_url: str) -> str:
    return normalize_domain(domain_or_url)


def _normalize_name_slug(name: str) -> str:
    cleaned = _LEGAL_SUFFIX_RE.sub("", str(name or "").lower())
    return re.sub(r"[^a-z0-9]+", "", cleaned)


def normalize_organization_key(name: str, domain: str = "") -> str:
    """Return a stable deterministic key for an organization without conflating unrelated ones."""
    dom = _normalize_domain(domain)
    if dom:
        return f"org:domain:{dom}"
    slug = _normalize_name_slug(name)
    if not slug:
        return "org:unknown"
    return f"org:name:{slug}"


def validate_catalog_identifier(identifier: str, source: str) -> str:
    """Allow only catalog-controlled public identifiers for external catalog path lookups."""
    if source not in ("xposedornot", "hibp"):
        return ""
    cleaned = str(identifier or "").strip()
    if not cleaned or "@" in cleaned:
        return ""
    if not _CATALOG_SLUG_RE.match(cleaned):
        return ""
    return cleaned


def match_organization_to_brokers(
    name: str, domain: str, brokers_list: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Match an organization against bundled brokers by exact normalized domain or normalized name."""
    target_dom = _normalize_domain(domain)
    target_slug = _normalize_name_slug(name)
    matches: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for broker in brokers_list:
        bid = str(broker.get("id") or "")
        if not bid or bid in seen_ids:
            continue
        bname = str(broker.get("name") or "")
        bweb = _normalize_domain(str(broker.get("website") or ""))
        b_rights = _normalize_domain(str(broker.get("rights_url") or ""))
        bslug = _normalize_name_slug(bname)

        if target_dom and (target_dom == bweb or target_dom == b_rights):
            seen_ids.add(bid)
            matches.append(
                {
                    "broker_id": bid,
                    "broker_name": bname,
                    "website": str(broker.get("website") or ""),
                    "confidence": "likely",
                    "match_reason": f"Exact normalized domain match ({target_dom})",
                }
            )
        elif target_slug and len(target_slug) >= 5 and bslug == target_slug:
            seen_ids.add(bid)
            matches.append(
                {
                    "broker_id": bid,
                    "broker_name": bname,
                    "website": str(broker.get("website") or ""),
                    "confidence": "possible",
                    "match_reason": f"Exact normalized organization name match ({bname})",
                }
            )
    return matches[:5]


def classify_organization(
    name: str,
    domain: str = "",
    description: str = "",
    raw_classes: list[str] | tuple[str, ...] | None = None,
    broker_match: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically classify an organization and whether it implies an end-user account."""
    dom = _normalize_domain(domain)
    slug = _normalize_name_slug(name)
    low_name = str(name or "").lower()
    low_desc = str(description or "").lower()
    combined = f"{low_name} {dom} {low_desc}"
    org_key = normalize_organization_key(name, dom)

    org_type = "unknown"
    confidence = "inferred"
    rationale = "Organization type could not be determined from available metadata."

    if broker_match:
        org_type = "data_broker"
        confidence = str(broker_match.get("confidence") or "possible")
        rationale = f"Matched broker registry entry: {broker_match.get('match_reason', broker_match.get('broker_name', ''))}."
    elif any(k in slug for k in _KNOWN_BROKERS_OR_AGGREGATORS):
        matched_key = next(k for k in _KNOWN_BROKERS_OR_AGGREGATORS if k in slug)
        org_type, rationale = _KNOWN_BROKERS_OR_AGGREGATORS[matched_key]
        confidence = "known_catalog"
    elif any(m in combined for m in _CREDENTIAL_COLLECTION_MARKERS):
        org_type = "credential_collection"
        confidence = "known_pattern"
        rationale = "Metadata indicates an aggregated credential dump or stealer-log collection rather than a single service."
    elif any(m in combined for m in _SCRAPED_DATASET_MARKERS):
        org_type = "scraped_dataset"
        confidence = "known_pattern"
        rationale = "Metadata describes a scraped public dataset rather than a compromised login database."
    elif dom in _SOCIAL_MEDIA_DOMAINS:
        org_type = "social_media"
        confidence = "known_domain"
        rationale = f"Recognized social media domain ({dom})."
    elif any(
        m in combined
        for m in ("people search", "people-search", "background check", "data broker")
    ):
        org_type = "people_search"
        confidence = "inferred"
        rationale = "Description references people-search or data-broker aggregation."
    elif any(m in combined for m in _FINANCIAL_MARKERS):
        org_type = "financial_service"
        confidence = "inferred"
        rationale = "Name or description references financial services."
    elif any(m in combined for m in _RETAIL_MARKERS):
        org_type = "retailer"
        confidence = "inferred"
        rationale = "Name or description references retail or commerce."
    elif dom or raw_classes:
        org_type = "online_service"
        confidence = "inferred"
        rationale = (
            "Service domain or account metadata suggests an online service provider."
        )

    implies_account = org_type not in _NON_ACCOUNT_ORG_TYPES
    if org_type in ("data_broker", "people_search", "data_aggregator"):
        pathway = "privacy_discovery"
        uncertainty = (
            "Inclusion in a broker or aggregator dataset does not mean you created an account there; "
            "investigate via Privacy Discovery before submitting removal requests."
        )
    elif org_type == "credential_collection":
        pathway = "password_reuse_review"
        uncertainty = "Credential collections aggregate passwords from multiple sources; no single service login is implied."
    elif org_type == "scraped_dataset":
        pathway = "privacy_settings_and_discovery"
        uncertainty = "Scraped datasets typically collect public profile fields rather than passwords."
    else:
        pathway = "account_security_review"
        uncertainty = "Verify whether you still hold an account with this organization before taking account actions."

    return {
        "organization_type": org_type,
        "label": ORGANIZATION_TYPE_LABELS[org_type],
        "organization_key": org_key,
        "confidence": confidence,
        "rationale": rationale,
        "implies_user_account": implies_account,
        "recommended_pathway": pathway,
        "uncertainty_note": uncertainty,
    }
