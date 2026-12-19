"""Reusable, zero-network breach intelligence, plain-language explanation, and personalized remediation."""

from __future__ import annotations

import html
import re
import urllib.parse
from html.parser import HTMLParser
from typing import Any

from . import privacy_intelligence

CONTRACT_VERSION = "breach-intelligence.v1"

CREDENTIAL_EXPOSURE_STATES: tuple[str, ...] = (
    "plaintext_or_weak",
    "hashed_or_encrypted",
    "passwords_reported",
    "no_passwords_reported",
    "unknown",
)

CREDENTIAL_EXPOSURE_LABELS: dict[str, str] = {
    "plaintext_or_weak": "Plaintext or weakly protected passwords reported",
    "hashed_or_encrypted": "Hashed or encrypted passwords reported",
    "passwords_reported": "Passwords or auth credentials reported",
    "no_passwords_reported": "No passwords reported in breach metadata",
    "unknown": "Credential exposure status unknown",
}

VERIFICATION_STATUSES: tuple[str, ...] = (
    "source_reported",
    "source_unverified",
    "user_confirmed_affected",
    "user_disputed_or_not_affected",
)

VERIFICATION_LABELS: dict[str, str] = {
    "source_reported": "Source-reported breach",
    "source_unverified": "Unverified source report",
    "user_confirmed_affected": "User confirmed affected account",
    "user_disputed_or_not_affected": "User disputed / not affected",
}

CURATED_SERVICE_RESOURCES: dict[str, dict[str, str]] = {
    "google.com": {
        "service_name": "Google",
        "security_url": "https://myaccount.google.com/security",
        "password_url": "https://myaccount.google.com/signinoptions/password",
        "mfa_url": "https://myaccount.google.com/signinoptions/twosv",
        "sessions_url": "https://myaccount.google.com/device-activity",
        "closure_url": "https://myaccount.google.com/delete-services-or-account",
    },
    "apple.com": {
        "service_name": "Apple",
        "security_url": "https://account.apple.com/account/manage/section/security",
        "closure_url": "https://privacy.apple.com",
    },
    "microsoft.com": {
        "service_name": "Microsoft",
        "security_url": "https://account.microsoft.com/security",
        "closure_url": "https://account.live.com/closeaccount.aspx",
    },
    "live.com": {
        "service_name": "Microsoft",
        "security_url": "https://account.microsoft.com/security",
        "closure_url": "https://account.live.com/closeaccount.aspx",
    },
    "github.com": {
        "service_name": "GitHub",
        "security_url": "https://github.com/settings/security",
        "sessions_url": "https://github.com/settings/sessions",
        "closure_url": "https://github.com/settings/admin",
    },
    "linkedin.com": {
        "service_name": "LinkedIn",
        "security_url": "https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security",
        "closure_url": "https://www.linkedin.com/mypreferences/d/close-account",
    },
    "facebook.com": {
        "service_name": "Meta (Facebook)",
        "security_url": "https://accountscenter.meta.com/password_and_security",
        "closure_url": "https://accountscenter.meta.com/personal_info/account_ownership_and_control",
    },
    "instagram.com": {
        "service_name": "Meta (Instagram)",
        "security_url": "https://accountscenter.meta.com/password_and_security",
        "closure_url": "https://accountscenter.meta.com/personal_info/account_ownership_and_control",
    },
    "adobe.com": {
        "service_name": "Adobe",
        "security_url": "https://account.adobe.com/security",
    },
    "dropbox.com": {
        "service_name": "Dropbox",
        "security_url": "https://www.dropbox.com/account/security",
    },
    "yahoo.com": {
        "service_name": "Yahoo",
        "security_url": "https://login.yahoo.com/myaccount/security/",
    },
    "reddit.com": {
        "service_name": "Reddit",
        "security_url": "https://www.reddit.com/settings/account",
    },
    "discord.com": {
        "service_name": "Discord",
        "security_url": "https://support.discord.com/hc/en-us/articles/219576828-Setting-up-Multi-Factor-Authentication",
    },
    "canva.com": {
        "service_name": "Canva",
        "security_url": "https://www.canva.com/settings/login-and-security",
    },
    "atlassian.com": {
        "service_name": "Atlassian",
        "security_url": "https://id.atlassian.com/manage-profile/security",
    },
    "x.com": {
        "service_name": "X",
        "security_url": "https://x.com/settings/security_and_account_access",
    },
    "twitter.com": {
        "service_name": "X (Twitter)",
        "security_url": "https://x.com/settings/security_and_account_access",
    },
}

OFFICIAL_IDENTITY_RESOURCES: list[dict[str, str]] = [
    {
        "label": "FTC IdentityTheft.gov Recovery Guide",
        "url": "https://www.identitytheft.gov/",
        "region": "us",
    },
    {
        "label": "CISA Account & MFA Guidance",
        "url": "https://www.cisa.gov/secure-our-world",
        "region": "us",
    },
    {
        "label": "UK NCSC Data Breach Guidance",
        "url": "https://www.ncsc.gov.uk/guidance/data-breaches-guidance-for-individuals-and-families",
        "region": "uk",
    },
    {
        "label": "Canadian Anti-Fraud Centre",
        "url": "https://antifraudcentre-centreantifraude.ca/protect-yourself-protegez-vous/index-eng.htm",
        "region": "ca",
    },
    {
        "label": "EU Data Protection Authorities (EDPB)",
        "url": "https://www.edpb.europa.eu/about-edpb/about-edpb/members_en",
        "region": "eu",
    },
]


class _AnchorExtractor(HTMLParser):
    """Extract plain text and HTTPS anchor links from provider HTML descriptions."""

    def __init__(self) -> None:
        super().__init__()
        self.text_parts: list[str] = []
        self.links: list[dict[str, str]] = []
        self._current_href: str = ""
        self._current_label: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            href = dict(attrs).get("href") or ""
            if _is_safe_https_url(href):
                self._current_href = href.strip()
                self._current_label = []

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href:
            label = " ".join("".join(self._current_label).split()).strip()
            self.links.append(
                {
                    "label": label or "Official reference",
                    "url": self._current_href,
                }
            )
            self._current_href = ""
            self._current_label = []

    def handle_data(self, data: str) -> None:
        self.text_parts.append(data)
        if self._current_href:
            self._current_label.append(data)


def _is_safe_https_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
    except ValueError:
        return False
    return parsed.scheme.lower() == "https" and bool(parsed.netloc)


def contract_capabilities() -> dict[str, Any]:
    """Return the versioned capability contract for commercial platform reuse."""
    return {
        "contract_version": CONTRACT_VERSION,
        "supported_sources": ["xposedornot", "hibp", "manual"],
        "enrichment_sources": ["hibp_public_catalog", "xposedornot_public_catalog"],
        "credential_exposure_values": list(CREDENTIAL_EXPOSURE_STATES),
        "verification_status_values": list(VERIFICATION_STATUSES),
        "non_goals": [
            "never_retrieves_compromised_passwords",
            "never_downloads_stolen_databases",
            "never_fabricates_missing_incident_dates_or_counts",
            "never_fabricates_risk_scores",
            "never_claims_remediation_deletes_historical_breach_records",
        ],
        "limitations": [
            "Provider metadata describes the overall incident, not proof that every listed category applied to a specific user.",
            "Zero reported breaches does not prove an email address was never compromised.",
            "User-reported remediation completion is tracked separately from independently verified security outcomes.",
        ],
    }


def sanitize_description(raw_html_or_text: str) -> tuple[str, list[dict[str, str]]]:
    """Strip HTML tags safely and extract validated HTTPS disclosure links."""
    raw = str(raw_html_or_text or "").strip()
    if not raw:
        return "", []
    parser = _AnchorExtractor()
    parser.feed(raw)
    parser.close()
    text = html.unescape("".join(parser.text_parts))
    clean_text = re.sub(r"\s+", " ", text).strip()
    seen_urls: set[str] = set()
    links: list[dict[str, str]] = []
    for item in parser.links:
        u = item["url"]
        if u not in seen_urls and len(links) < 8:
            seen_urls.add(u)
            links.append(item)
    return clean_text, links


def normalize_domain(domain_or_url: str) -> str:
    """Normalize a domain or URL to a lowercase bare hostname without www."""
    raw = str(domain_or_url or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "").lower()
    else:
        host = raw.split("/")[0].split(":")[0].strip()
    if host.startswith("www."):
        host = host[4:]
    return host if "." in host else ""


def _extract_year(date_str: str) -> str:
    m = re.search(r"\b(19\d{2}|20\d{2})\b", str(date_str or ""))
    return m.group(1) if m else ""


def normalize_overlap_key(
    breach_name: str, breach_domain: str = "", breach_date: str = ""
) -> str:
    """Compute a deterministic key to detect overlapping incidents across providers."""
    domain = normalize_domain(breach_domain)
    year = _extract_year(breach_date)
    if domain:
        return f"domain:{domain}|{year}" if year else f"domain:{domain}"
    slug = re.sub(r"[^a-z0-9]+", "", str(breach_name or "").lower())
    if not slug:
        return ""
    return f"name:{slug}|{year}" if year else f"name:{slug}"


def classify_credential_exposure(
    raw_classes: list[str] | tuple[str, ...] | None, password_risk: str = ""
) -> dict[str, str]:
    """Classify reported credential exposure without assuming unconfirmed compromise."""
    risk = str(password_risk or "").strip().lower()
    classes = [
        str(c or "").strip().lower()
        for c in (raw_classes or [])
        if str(c or "").strip()
    ]
    joined = " | ".join(classes)

    if (
        any(tok in risk for tok in ("plaintext", "easytocrack", "weak"))
        or "plaintext password" in joined
    ):
        status = "plaintext_or_weak"
    elif any(
        tok in risk
        for tok in ("hardtocrack", "hash", "bcrypt", "argon", "scrypt", "pbkdf2")
    ) or any(tok in joined for tok in ("hashed password", "encrypted password")):
        status = "hashed_or_encrypted"
    elif any(
        tok in joined
        for tok in (
            "password",
            "auth token",
            "security question",
            "credential",
            "secret key",
            "pin",
        )
    ):
        status = "passwords_reported"
    elif classes:
        status = "no_passwords_reported"
    else:
        status = "unknown"

    summaries = {
        "plaintext_or_weak": (
            "Provider metadata reports plaintext or weakly protected passwords in this breach. "
            "Treat any reused password as high priority to change."
        ),
        "hashed_or_encrypted": (
            "Provider metadata reports hashed or encrypted passwords. Strong unique passwords "
            "resist cracking, but rotating reused passwords and enabling MFA is still recommended."
        ),
        "passwords_reported": (
            "Provider metadata reports passwords or authentication credentials among the breach categories."
        ),
        "no_passwords_reported": (
            "Provider metadata does not list passwords for this incident, though exposed contact or "
            "profile details can still be used for phishing or impersonation."
        ),
        "unknown": (
            "Provider metadata does not specify whether passwords were included. Review the source "
            "notice and avoid reusing passwords across services."
        ),
    }
    return {
        "status": status,
        "label": CREDENTIAL_EXPOSURE_LABELS[status],
        "summary": summaries[status],
    }


def resolve_official_resources(
    affected_service: str,
    breach_domain: str,
    raw_classes: list[str] | tuple[str, ...] | None,
    credential_exposure: str,
    place: str = "default",
) -> list[dict[str, str]]:
    """Return validated HTTPS security and identity resources relevant to the incident."""
    resources: list[dict[str, str]] = []
    seen_urls: set[str] = set()

    def _add(label: str, url: str, kind: str) -> None:
        if _is_safe_https_url(url) and url not in seen_urls:
            seen_urls.add(url)
            resources.append({"label": label, "url": url, "kind": kind})

    domain = normalize_domain(breach_domain)
    curated = CURATED_SERVICE_RESOURCES.get(domain)
    if not curated and domain:
        # Check parent domain match (e.g. accounts.google.com -> google.com)
        parts = domain.split(".")
        if len(parts) >= 2:
            curated = CURATED_SERVICE_RESOURCES.get(".".join(parts[-2:]))

    if curated:
        svc = curated.get("service_name") or affected_service or domain
        if curated.get("security_url"):
            _add(
                f"{svc} Security Settings", curated["security_url"], "account_security"
            )
        if curated.get("password_url"):
            _add(f"{svc} Password Settings", curated["password_url"], "password")
        if curated.get("mfa_url"):
            _add(f"{svc} Two-Factor Authentication", curated["mfa_url"], "mfa")
        if curated.get("sessions_url"):
            _add(f"{svc} Active Sessions", curated["sessions_url"], "sessions")
        if curated.get("closure_url"):
            _add(f"{svc} Account Deletion / Closure", curated["closure_url"], "closure")

    joined = " ".join(str(c or "").lower() for c in (raw_classes or []))
    high_identity_sensitivity = any(
        k in joined
        for k in (
            "social security",
            "ssn",
            "government",
            "passport",
            "driver",
            "tax",
            "credit card",
            "bank",
            "financial",
            "national id",
        )
    )
    if high_identity_sensitivity or credential_exposure == "plaintext_or_weak":
        place_low = str(place or "").lower()
        for item in OFFICIAL_IDENTITY_RESOURCES:
            region = item["region"]
            if region == "us" or region in place_low or place_low in ("", "default"):
                if len(resources) < 8:
                    _add(item["label"], item["url"], "identity_protection")

    return resources


def build_plain_language_explanation(incident: dict[str, Any]) -> str:
    """Build a calm, non-alarmist explanation separating source metadata from verified facts."""
    service = str(
        incident.get("affected_service")
        or incident.get("breach_name")
        or "this service"
    ).strip()
    domain = normalize_domain(str(incident.get("breach_domain") or ""))
    bdate = str(incident.get("breach_date") or "").strip()
    source = str(incident.get("source") or "breach index").strip()
    raw_classes = incident.get("raw_data_classes") or incident.get("data_classes") or []
    cred_status = str(incident.get("credential_exposure") or "unknown")
    cred_info = classify_credential_exposure(
        raw_classes, str(incident.get("password_risk") or "")
    )
    if cred_status in CREDENTIAL_EXPOSURE_LABELS:
        cred_sentence = cred_info["summary"]
    else:
        cred_sentence = CREDENTIAL_EXPOSURE_LABELS["unknown"]

    when_part = f" (reported incident date: {bdate})" if bdate else ""
    domain_part = f" ({domain})" if domain else ""
    classes_part = (
        f" Reported data types include: {', '.join(str(c) for c in raw_classes[:8])}."
        if raw_classes
        else " Specific exposed data categories were not provided by the source."
    )

    org = privacy_intelligence.classify_organization(
        service,
        domain,
        str(incident.get("description") or ""),
        raw_classes,
    )
    return (
        f"{source} reported a historical data breach involving {service}{domain_part}{when_part}.{classes_part} "
        f"{cred_sentence} "
        f"Organization context ({org['label']}): {org['uncertainty_note']} "
        "Important context: breach index metadata describes the overall incident, not a guarantee that every "
        "listed category applied to your specific account. Completing remediation steps protects your accounts "
        "going forward, but cannot erase historical third-party breach records."
    )


def generate_remediation_checklist(
    incident: dict[str, Any], linked_account: dict[str, Any] | None = None
) -> list[dict[str, str]]:
    """Generate personalized, actionable remediation steps based on reported breach context."""
    service = str(
        incident.get("affected_service")
        or incident.get("breach_name")
        or "this service"
    ).strip()
    domain = normalize_domain(str(incident.get("breach_domain") or ""))
    cred_status = str(incident.get("credential_exposure") or "unknown")
    raw_classes = [str(c) for c in (incident.get("raw_data_classes") or [])]
    norm_classes = [str(c) for c in (incident.get("data_classes") or [])]
    joined_raw = " ".join(raw_classes).lower()

    curated = CURATED_SERVICE_RESOURCES.get(domain) or {}
    security_url = curated.get("security_url", "")
    password_url = curated.get("password_url", "") or security_url
    mfa_url = curated.get("mfa_url", "") or security_url
    sessions_url = curated.get("sessions_url", "") or security_url
    closure_url = (
        (linked_account or {}).get("closure_url") or curated.get("closure_url") or ""
    )

    steps: list[dict[str, str]] = []
    org_type = str(incident.get("organization_type") or "")
    if not org_type or org_type == "unknown":
        org_info = privacy_intelligence.classify_organization(
            service, domain, str(incident.get("description") or ""), raw_classes
        )
        org_type = org_info["organization_type"]

    has_creds = cred_status in (
        "plaintext_or_weak",
        "hashed_or_encrypted",
        "passwords_reported",
    )

    if org_type in ("data_broker", "people_search", "data_aggregator"):
        steps.append(
            {
                "step_key": "broker_exposure_assessment",
                "category": "brokers",
                "priority": "high",
                "title": f"Assess {service} in Privacy Discovery",
                "description": (
                    f"{service} is classified as a data broker/aggregator, so inclusion does not imply you created an account there. "
                    "Investigate whether your details are currently listed and prepare a minimized opt-out request if confirmed."
                ),
                "rationale": "Data brokers collect and resell personal data without requiring user registration.",
                "resource_url": "",
                "resource_label": "",
            }
        )
    elif org_type == "credential_collection":
        steps.append(
            {
                "step_key": "review_password_reuse",
                "category": "credentials",
                "priority": "high",
                "title": "Audit password reuse across primary email, banking, and key accounts",
                "description": (
                    f"{service} is an aggregated credential collection rather than a single service login. "
                    "Ensure your email, financial, and important accounts each use a unique password."
                ),
                "rationale": "Credential collections combine leaked passwords from multiple historical sources.",
                "resource_url": "",
                "resource_label": "",
            }
        )
        steps.append(
            {
                "step_key": "enable_mfa",
                "category": "authentication",
                "priority": "high",
                "title": "Confirm MFA is enabled on your primary email and financial accounts",
                "description": (
                    "Prefer authenticator apps or hardware security keys over SMS."
                ),
                "rationale": "MFA blocks automated credential-stuffing attacks.",
                "resource_url": "",
                "resource_label": "",
            }
        )
    elif org_type == "scraped_dataset":
        steps.append(
            {
                "step_key": "review_privacy_settings",
                "category": "privacy",
                "priority": "medium",
                "title": "Tighten public profile visibility on social and professional networks",
                "description": (
                    f"{service} appears to be a scraped public dataset. Limit public phone, email, and address visibility."
                ),
                "rationale": "Scraped datasets harvest publicly visible profile fields.",
                "resource_url": "",
                "resource_label": "",
            }
        )
    elif has_creds:
        steps.append(
            {
                "step_key": "change_password",
                "category": "credentials",
                "priority": "high",
                "title": f"Change your {service} password (if you have an account)",
                "description": (
                    f"Set a new, unique password for {service} using a password manager. "
                    "Skip this step if you never held an account or already closed it."
                ),
                "rationale": CREDENTIAL_EXPOSURE_LABELS.get(cred_status, ""),
                "resource_url": password_url,
                "resource_label": f"Open {service} Password Settings"
                if password_url
                else "",
            }
        )
        steps.append(
            {
                "step_key": "review_password_reuse",
                "category": "credentials",
                "priority": "high",
                "title": "Check for password reuse on other accounts",
                "description": (
                    "If you ever used the same or a similar password on banking, email, shopping, "
                    "or work accounts, replace those passwords immediately."
                ),
                "rationale": "Credential stuffing attacks test leaked passwords against unrelated services.",
                "resource_url": "",
                "resource_label": "",
            }
        )
        steps.append(
            {
                "step_key": "enable_mfa",
                "category": "authentication",
                "priority": "high",
                "title": f"Enable app-based or hardware MFA on {service}",
                "description": (
                    "Turn on multi-factor authentication (authenticator app or passkey/hardware key preferred over SMS)."
                ),
                "rationale": "MFA blocks most unauthorized logins even when a password is known.",
                "resource_url": mfa_url,
                "resource_label": f"Open {service} MFA Settings" if mfa_url else "",
            }
        )
        steps.append(
            {
                "step_key": "review_active_sessions",
                "category": "sessions",
                "priority": "medium",
                "title": "Review active sessions and connected apps",
                "description": (
                    "Sign out of unrecognized devices, revoke unused third-party app permissions, and check forwarding rules."
                ),
                "rationale": "Revoking sessions ensures older tokens cannot remain active.",
                "resource_url": sessions_url,
                "resource_label": f"Open {service} Sessions" if sessions_url else "",
            }
        )
        steps.append(
            {
                "step_key": "check_account_recovery",
                "category": "recovery",
                "priority": "medium",
                "title": "Verify account recovery email, phone, and security questions",
                "description": (
                    "Confirm recovery methods belong only to you and replace guessable security questions."
                ),
                "rationale": "Attackers sometimes target recovery channels or leaked security answers.",
                "resource_url": security_url,
                "resource_label": f"Open {service} Security" if security_url else "",
            }
        )
    else:
        steps.append(
            {
                "step_key": "review_password_reuse",
                "category": "credentials",
                "priority": "medium",
                "title": f"Verify your {service} login uses a unique password and MFA (if applicable)",
                "description": (
                    "Even when passwords are not listed in breach metadata, confirming a unique password and MFA reduces risk."
                ),
                "rationale": "Source metadata may be incomplete for older or partial breaches.",
                "resource_url": security_url,
                "resource_label": f"Open {service} Security" if security_url else "",
            }
        )

    if "phone" in norm_classes or "phone" in joined_raw or "sms" in joined_raw:
        steps.append(
            {
                "step_key": "sms_and_sim_protection",
                "category": "phone",
                "priority": "high",
                "title": "Protect against SMS phishing and SIM-swap attempts",
                "description": (
                    "Add a carrier account PIN/port-out lock and prefer authenticator apps over SMS codes."
                ),
                "rationale": "Phone numbers were reported in this breach.",
                "resource_url": "",
                "resource_label": "",
            }
        )

    if "email" in norm_classes or "username" in norm_classes or not norm_classes:
        steps.append(
            {
                "step_key": "phishing_awareness",
                "category": "phishing",
                "priority": "medium",
                "title": f"Watch for targeted phishing referencing {service}",
                "description": (
                    "Be cautious of unexpected password-reset or invoice emails mentioning this service; navigate directly rather than clicking email links."
                ),
                "rationale": "Exposed email addresses are frequently used for targeted phishing.",
                "resource_url": "",
                "resource_label": "",
            }
        )

    high_identity = any(
        k in joined_raw
        for k in (
            "social security",
            "ssn",
            "government",
            "passport",
            "driver",
            "credit card",
            "bank",
            "financial",
        )
    )
    if high_identity or "address" in norm_classes or "name" in norm_classes:
        steps.append(
            {
                "step_key": "broker_exposure_check",
                "category": "brokers",
                "priority": "medium",
                "title": "Check data brokers for republished contact details",
                "description": (
                    "Use Privacy Discovery to check whether leaked name, address, or phone details appear on public people-search sites."
                ),
                "rationale": "Breached contact records often circulate into public data-broker listings.",
                "resource_url": "",
                "resource_label": "",
            }
        )

    if high_identity:
        steps.append(
            {
                "step_key": "identity_theft_resources",
                "category": "identity",
                "priority": "high",
                "title": "Review official identity theft and credit freeze guidance",
                "description": (
                    "Consider placing credit freezes with major bureaus and reviewing official government identity recovery steps."
                ),
                "rationale": "Sensitive government or financial identifiers were reported in this breach.",
                "resource_url": "https://www.identitytheft.gov/",
                "resource_label": "Open FTC IdentityTheft.gov",
            }
        )

    if org_type not in (
        "data_broker",
        "people_search",
        "data_aggregator",
        "credential_collection",
        "scraped_dataset",
    ):
        steps.append(
            {
                "step_key": "review_privacy_settings",
                "category": "privacy",
                "priority": "low",
                "title": f"Review {service} privacy and data-sharing settings",
                "description": (
                    "Limit public profile visibility, marketing opt-ins, and unnecessary stored personal details."
                ),
                "rationale": "Data minimization reduces future breach impact.",
                "resource_url": security_url,
                "resource_label": f"Open {service} Settings" if security_url else "",
            }
        )
        steps.append(
            {
                "step_key": "consider_account_closure",
                "category": "account_lifecycle",
                "priority": "low",
                "title": f"Close your {service} account if no longer needed",
                "description": (
                    "Only if you still hold an account here and no longer use it: export needed data first, then request account deletion."
                ),
                "rationale": "Closing unused accounts reduces your ongoing attack surface.",
                "resource_url": closure_url,
                "resource_label": f"Open {service} Account Closure"
                if closure_url
                else "",
            }
        )
    return steps


def match_breach_to_accounts(
    incident: dict[str, Any], accounts: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Identify candidate Online Account links for explicit user confirmation."""
    breach_domain = normalize_domain(str(incident.get("breach_domain") or ""))
    breach_name = (
        str(incident.get("affected_service") or incident.get("breach_name") or "")
        .strip()
        .lower()
    )
    breach_slug = re.sub(r"[^a-z0-9]+", "", breach_name)

    candidates: list[dict[str, Any]] = []
    for acc in accounts:
        acc_domain = normalize_domain(
            str(acc.get("website") or acc.get("closure_url") or "")
        )
        acc_name = str(acc.get("service_name") or "").strip().lower()
        acc_slug = re.sub(r"[^a-z0-9]+", "", acc_name)

        if (
            breach_domain
            and acc_domain
            and (
                breach_domain == acc_domain
                or breach_domain.endswith("." + acc_domain)
                or acc_domain.endswith("." + breach_domain)
            )
        ):
            candidates.append(
                {
                    "account_id": acc["id"],
                    "confidence": "likely",
                    "match_reason": f"Matching domain ({breach_domain})",
                }
            )
        elif (
            breach_slug
            and acc_slug
            and len(acc_slug) >= 3
            and (
                breach_slug == acc_slug
                or acc_slug in breach_slug
                or breach_slug in acc_slug
            )
        ):
            candidates.append(
                {
                    "account_id": acc["id"],
                    "confidence": "possible",
                    "match_reason": f"Similar service name ({acc.get('service_name')})",
                }
            )
    return candidates


def suggest_account_from_breach(incident: dict[str, Any]) -> dict[str, str]:
    """Build prefilled Online Account fields from a breach incident (requires user confirmation)."""
    domain = normalize_domain(str(incident.get("breach_domain") or ""))
    curated = CURATED_SERVICE_RESOURCES.get(domain) or {}
    service_name = (
        curated.get("service_name")
        or str(
            incident.get("affected_service") or incident.get("breach_name") or ""
        ).strip()
    )
    website = f"https://{domain}" if domain else ""
    closure_url = curated.get("closure_url", "")
    return {
        "service_name": service_name,
        "website": website,
        "closure_url": closure_url,
        "notes": f"Added from breach record: {incident.get('breach_name', '')}".strip(),
    }


def enrich_incident_fields(
    incident: dict[str, Any],
    catalog_entry: dict[str, Any] | None = None,
    place: str = "default",
    enrichment_sources: list[str] | None = None,
) -> dict[str, Any]:
    """Merge verified catalog metadata into an incident without fabricating missing details."""
    merged = dict(incident)
    if catalog_entry:
        for field in (
            "affected_service",
            "breach_domain",
            "breach_date",
            "discovery_date",
            "password_risk",
        ):
            if (
                not str(merged.get(field) or "").strip()
                and str(catalog_entry.get(field) or "").strip()
            ):
                merged[field] = str(catalog_entry[field]).strip()
        if not merged.get("pwn_count") and catalog_entry.get("pwn_count"):
            merged["pwn_count"] = int(catalog_entry["pwn_count"])
        if not merged.get("raw_data_classes") and catalog_entry.get("raw_data_classes"):
            merged["raw_data_classes"] = list(catalog_entry["raw_data_classes"])
        if not merged.get("data_classes") and catalog_entry.get("data_classes"):
            merged["data_classes"] = list(catalog_entry["data_classes"])
        if (
            not str(merged.get("description") or "").strip()
            and str(catalog_entry.get("description") or "").strip()
        ):
            merged["description"] = str(catalog_entry["description"]).strip()
        if catalog_entry.get("official_disclosures"):
            existing_disc = list(merged.get("official_disclosures") or [])
            seen = {d.get("url") for d in existing_disc if isinstance(d, dict)}
            for d in catalog_entry["official_disclosures"]:
                if isinstance(d, dict) and d.get("url") and d["url"] not in seen:
                    existing_disc.append(d)
                    seen.add(d["url"])
            merged["official_disclosures"] = existing_disc

    clean_desc, extracted_links = sanitize_description(
        str(merged.get("description") or "")
    )
    if clean_desc:
        merged["description"] = clean_desc
    existing_disc = list(merged.get("official_disclosures") or [])
    seen_disc = {d.get("url") for d in existing_disc if isinstance(d, dict)}
    for link in extracted_links:
        if link["url"] not in seen_disc:
            existing_disc.append(link)
            seen_disc.add(link["url"])
    merged["official_disclosures"] = existing_disc

    raw_classes = list(merged.get("raw_data_classes") or [])
    if (
        not raw_classes
        and not catalog_entry
        and merged.get("enrichment_status") != "pending"
    ):
        raw_classes = list(merged.get("data_classes") or [])
    cred = classify_credential_exposure(
        raw_classes, str(merged.get("password_risk") or "")
    )
    if (
        catalog_entry is not None
        or not str(merged.get("credential_exposure") or "").strip()
        or merged.get("credential_exposure") == "unknown"
    ):
        merged["credential_exposure"] = cred["status"]

    affected_service = str(
        merged.get("affected_service") or merged.get("breach_name") or ""
    ).strip()
    merged["affected_service"] = affected_service
    org_info = privacy_intelligence.classify_organization(
        affected_service,
        str(merged.get("breach_domain") or ""),
        str(merged.get("description") or ""),
        raw_classes,
    )
    merged["organization_type"] = org_info["organization_type"]
    merged["organization_key"] = org_info["organization_key"]
    merged["classification_rationale"] = org_info["rationale"]
    merged["implies_user_account"] = 1 if org_info["implies_user_account"] else 0
    src = str(merged.get("source") or "manual")
    if not str(merged.get("catalog_identifier") or "").strip():
        merged["catalog_identifier"] = privacy_intelligence.validate_catalog_identifier(
            str(merged.get("breach_name") or ""), src
        )
    merged["overlap_group_key"] = normalize_overlap_key(
        str(merged.get("breach_name") or ""),
        str(merged.get("breach_domain") or ""),
        str(merged.get("breach_date") or ""),
    )
    merged["official_resources"] = resolve_official_resources(
        affected_service,
        str(merged.get("breach_domain") or ""),
        raw_classes,
        str(merged.get("credential_exposure") or "unknown"),
        place=place,
    )
    merged["explanation_summary"] = build_plain_language_explanation(merged)
    if not str(merged.get("source_attribution") or "").strip():
        src = str(merged.get("source") or "manual")
        merged["source_attribution"] = (
            "User-recorded breach notice"
            if src == "manual"
            else f"Reported by {src} breach metadata service"
        )
    if not str(merged.get("source_limitations") or "").strip():
        merged["source_limitations"] = (
            "Provider metadata describes the overall breach; it does not prove every listed category "
            "was exposed for this specific email address, and absence of results does not prove no exposure."
        )
    if enrichment_sources is not None:
        merged["enrichment_sources"] = list(enrichment_sources)
    return merged
