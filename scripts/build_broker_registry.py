"""Build a reviewable, independent KITPro registry from licensed facts and official corroboration.

The Opt Out Rights CC BY 4.0 CSV supplies redistributable factual fields. The
CPPA file is reference-only: its legal name/domain and privacy channel fields
are used to corroborate, never distributed as a raw data table. Input snapshots
are pinned by SHA-256 and must be updated through an explicit source review.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

SOURCE_REVISION = "144139007e98ba9baaca4d01e745333958ccd326"
SOURCE_SHA256 = "21c1ecf4b560d0ba6244cfc537f8e64684439db54b4a8a1439c3d48148693bb2"
REFERENCE_SHA256 = "836a4b1cceacf2ce1d07dff1b4de3eaa24af8d55dc860ad0b7ad6e46b81b37ef"
REFERENCE_2026_SHA256 = (
    "9a465f1104a55eec20fd733d7f7fa395b10f87d8c974ef7f291e553a567b870d"
)
SOURCE_URL = f"https://github.com/OptOutRights/broker-directory/blob/{SOURCE_REVISION}/data/brokers.csv"
SOURCE_DOWNLOAD = f"https://raw.githubusercontent.com/OptOutRights/broker-directory/{SOURCE_REVISION}/data/brokers.csv"
REFERENCE_URL = "https://www.cppa.ca.gov/data_broker_registry/registry2025.csv"
REFERENCE_2026_URL = "https://www.cppa.ca.gov/data_broker_registry/registry.csv"
ROLE_MAILBOX = re.compile(
    r"^(?:privacy|data|consumer|support|help|legal|compliance|info|contact|"
    r"ccpa|dpo|optout|opt-out|dsar|rights|unsubscribe|admin|customer|"
    r"requests|dataprotection|service|usprivacy|onlineops|trust-and-safety|"
    r"yourprivacy|california-opt-out)[a-z0-9._+-]*$",
    re.IGNORECASE,
)
CATEGORIES = {
    "Marketing",
    "People Search",
    "Recruitment",
    "Financial",
    "Risk Mitigation",
    "Health",
    "Real Estate",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def host(value: str) -> str:
    raw = value.strip()
    parsed = urlsplit(raw if "://" in raw else "https://" + raw)
    return (parsed.hostname or "").lower().removeprefix("www.")


def clean_https(value: str) -> str:
    parsed = urlsplit(value.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        return ""
    if any(ord(char) < 32 for char in value):
        return ""
    return value.strip()


def url_key(value: str) -> str:
    parsed = urlsplit(value.strip().lower())
    if not parsed.hostname:
        return ""
    return parsed.hostname.removeprefix("www.") + (parsed.path or "/").rstrip("/")


def slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:70]


def build(source: Path, reference: Path, reference_2026: Path) -> dict:
    src_bytes, ref_bytes = source.read_bytes(), reference.read_bytes()
    ref_2026_bytes = reference_2026.read_bytes()
    if (
        sha(src_bytes) != SOURCE_SHA256
        or sha(ref_bytes) != REFERENCE_SHA256
        or sha(ref_2026_bytes) != REFERENCE_2026_SHA256
    ):
        raise ValueError(
            "Source snapshot hash changed; review terms and data before updating pins"
        )
    source_rows = list(csv.DictReader(src_bytes.decode("utf-8-sig").splitlines()))
    ca_rows = list(csv.reader(ref_bytes.decode("utf-8-sig").splitlines()))[2:]
    ca_2026_rows = list(csv.DictReader(ref_2026_bytes.decode("utf-8-sig").splitlines()))
    official: dict[str, tuple[int, list[str]]] = {}
    for line_number, row in enumerate(ca_rows, 3):
        if len(row) > 14 and host(row[2]):
            official[host(row[2])] = (line_number, row)
    official_2026: dict[str, tuple[int, dict[str, str]]] = {}
    for line_number, row in enumerate(ca_2026_rows, 2):
        domain = host(row["Data broker primary website:"])
        if domain and domain not in official:
            official_2026[domain] = (line_number, row)
    selected: dict[str, dict] = {}
    duplicate_rows = 0
    excluded = {
        "no_official_domain_match": 0,
        "unsafe_website": 0,
        "duplicate_legal_organization": 0,
    }
    for line_number, row in enumerate(source_rows, 2):
        domain = host(row["Website"])
        if domain not in official and domain not in official_2026:
            excluded["no_official_domain_match"] += 1
            continue
        website = clean_https(row["Website"])
        if not website or not domain or domain.endswith(".invalid"):
            excluded["unsafe_website"] += 1
            continue
        if domain in official:
            ca_line, ca = official[domain]
            legal_name = ca[0].strip()
            reference_legal_name = ca[0]
            official_email = ca[3].strip().lower()
            official_rights_url = ca[14]
            reference_website = ca[2]
            reference_url = REFERENCE_URL
            reference_year = "2025"
        else:
            ca_line, ca_2026 = official_2026[domain]
            legal_name = ca_2026["Data broker name:"].strip()
            reference_legal_name = ca_2026["Data broker name:"]
            official_email = (
                ca_2026["Data broker primary contact email address:"].strip().lower()
            )
            official_rights_url = ca_2026[
                "Data broker's primary website that contains details on how consumers can exercise their CA Consumer Privacy rights:"
            ]
            reference_website = ca_2026["Data broker primary website:"]
            reference_url = REFERENCE_2026_URL
            reference_year = "2026"
        if not legal_name or len(legal_name) > 200:
            excluded["unsafe_website"] += 1
            continue
        email = row["Privacy Support Email"].strip().lower()
        if (
            email != official_email
            or not email
            or not ROLE_MAILBOX.fullmatch(email.split("@")[0])
        ):
            email = ""
        rights_url = clean_https(row["Opt-Out URL"])
        if not rights_url or url_key(rights_url) != url_key(official_rights_url):
            rights_url = ""
        category = row[
            "Category (People Search / Marketing / Recruitment / Financial / Risk Mitigation / Health / Real Estate)"
        ].strip()
        if category not in CATEGORIES:
            category = "Other"
        record = {
            "id": "kitpro-" + slug(legal_name) + "-" + sha(domain.encode())[:8],
            "name": row["Name"].strip()[:200],
            "email": email,
            "website": website,
            "rights_url": rights_url,
            "source": "KITPro registry: Opt Out Rights / California registration",
            "coverage": ["california"],
            "metadata": {
                "schema": "broker-registry.v1",
                "legal_name": legal_name,
                "domain": domain,
                "organization_type": category.lower().replace(" ", "_"),
                "registration_jurisdictions": ["california"],
                "registration_period": reference_year,
                "current_operating_status": "unknown",
                "verification_tier": "A" if email or rights_url else "B",
                "identity_qualification": "official_registration_domain_match",
                "privacy_channel_qualification": "official_registration_exact_match"
                if email or rights_url
                else "unverified",
                "discovery_capability": "manual_investigation",
                "automated_broker_lookup": False,
                "source_license": "CC-BY-4.0",
                "redistribution_class": "attribution_required",
                "primary_source_url": f"{SOURCE_URL}#L{line_number}",
                "official_reference_url": reference_url,
                "source_row": line_number,
                "official_reference_row": ca_line,
                "evidence_sha256": sha(
                    (
                        row["Name"]
                        + "|"
                        + domain
                        + "|"
                        + row["Opt-Out URL"]
                        + "|"
                        + row["Privacy Support Email"]
                        + "|"
                        + reference_legal_name
                        + "|"
                        + reference_website
                    ).encode()
                ),
                "last_verified_date": "2026-12-22"
                if reference_year == "2025"
                else "2026-12-23",
                "limitations": "Registration and channel corroboration do not establish a personal exposure or current link availability.",
            },
        }
        key = slug(legal_name)
        previous = selected.get(key)
        if previous:
            duplicate_rows += 1
            excluded["duplicate_legal_organization"] += 1

            # Prefer the record with more independently corroborated channels.
            def rank(value):
                return (
                    bool(value["rights_url"]) + bool(value["email"]),
                    value["metadata"]["domain"],
                )

            if rank(record) <= rank(previous):
                continue
        selected[key] = record
    brokers = sorted(selected.values(), key=lambda item: item["id"])
    if len({b["id"] for b in brokers}) != len(brokers):
        raise ValueError("Broker ID collision")
    return {
        "schema": "broker-registry.v1",
        "source_name": "KITPro independent broker registry",
        "source_url": "https://github.com/KITProHQ/kitpro-privacy",
        "revision": "2026-12-23.1",
        "license": "Derived factual records from Opt Out Rights Foundation CC BY 4.0 with attribution; California registration used as reference-only corroboration.",
        "source_snapshots": [
            {
                "url": SOURCE_URL,
                "sha256": SOURCE_SHA256,
                "reuse": "attribution_required",
            },
            {
                "url": REFERENCE_URL,
                "sha256": REFERENCE_SHA256,
                "reuse": "reference_only",
            },
            {
                "url": REFERENCE_2026_URL,
                "sha256": REFERENCE_2026_SHA256,
                "reuse": "reference_only",
            },
        ],
        "counts": {
            "source_rows": len(source_rows),
            "official_reference_rows": len(ca_rows),
            "official_reference_2026_rows": len(ca_2026_rows),
            "unique_organizations": len(brokers),
            "tier_a": sum(b["metadata"]["verification_tier"] == "A" for b in brokers),
            "tier_b": sum(b["metadata"]["verification_tier"] == "B" for b in brokers),
            "verified_email": sum(bool(b["email"]) for b in brokers),
            "verified_rights_url": sum(bool(b["rights_url"]) for b in brokers),
            "duplicates_removed": duplicate_rows,
            "excluded": excluded,
        },
        "brokers": brokers,
    }


def fetch_snapshots(cache_dir: Path) -> tuple[Path, Path, Path]:
    """Acquire the reviewed, pinned public CSV sources without profiles."""
    from backend.registry_delivery import fetch_bytes

    cache_dir.mkdir(parents=True, exist_ok=True)
    source = cache_dir / "optoutrights-pinned.csv"
    reference = cache_dir / "cppa-2025-reference.csv"
    reference_2026 = cache_dir / "cppa-2026-reference.csv"
    for url, path, expected in (
        (SOURCE_DOWNLOAD, source, SOURCE_SHA256),
        (REFERENCE_URL, reference, REFERENCE_SHA256),
        (REFERENCE_2026_URL, reference_2026, REFERENCE_2026_SHA256),
    ):
        body = fetch_bytes(url, 1_000_000)
        if sha(body) != expected:
            raise ValueError(f"Source snapshot changed: {url}; stop and review")
        path.write_bytes(body)
    return source, reference, reference_2026


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--reference-2026", type=Path)
    parser.add_argument(
        "--fetch", action="store_true", help="Fetch reviewed pinned source snapshots"
    )
    parser.add_argument(
        "--cache-dir", type=Path, default=Path("dist/registry-source-cache")
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.fetch:
        source, reference, reference_2026 = fetch_snapshots(args.cache_dir)
    elif args.source and args.reference and args.reference_2026:
        source, reference, reference_2026 = (
            args.source,
            args.reference,
            args.reference_2026,
        )
    else:
        parser.error("Supply --fetch or --source, --reference, and --reference-2026")
    candidate = build(source, reference, reference_2026)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(candidate, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(candidate["counts"], indent=2))


if __name__ == "__main__":
    main()
