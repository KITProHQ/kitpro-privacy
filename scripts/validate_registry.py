"""Validate the data-only public KITPro broker registry for release and CI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

from backend.registry_updates import RegistryCandidate

DEFAULT = (
    Path(__file__).resolve().parents[1] / "registry/kitpro-broker-registry-v1.json"
)


def validate(path: Path) -> dict[str, int]:
    raw = path.read_bytes()
    if len(raw) > 3_000_000:
        raise ValueError("Registry exceeds application update limit")
    data = json.loads(raw)
    if data.get("schema") != "broker-registry.v1":
        raise ValueError("Unsupported registry schema")
    candidate = RegistryCandidate.model_validate(data)
    ids: set[str] = set()
    legal_names: set[str] = set()
    domains: set[str] = set()
    tier_a = 0
    for broker in candidate.brokers:
        meta = broker.metadata
        legal_name = str(meta.get("legal_name", "")).strip().casefold()
        domain = str(meta.get("domain", "")).strip().lower()
        if not legal_name or not domain:
            raise ValueError(f"Incomplete organization identity: {broker.id}")
        if broker.id in ids or legal_name in legal_names or domain in domains:
            raise ValueError(f"Duplicate organization: {broker.id}")
        ids.add(broker.id)
        legal_names.add(legal_name)
        domains.add(domain)
        if urlsplit(broker.website).scheme != "https":
            raise ValueError(f"Official website must be HTTPS: {broker.id}")
        if meta.get("redistribution_class") not in {
            "redistribution_qualified",
            "attribution_required",
        }:
            raise ValueError(f"Unqualified redistribution status: {broker.id}")
        if not meta.get("primary_source_url") or not meta.get("evidence_sha256"):
            raise ValueError(f"Missing source evidence: {broker.id}")
        if meta.get("automated_broker_lookup") is not False:
            raise ValueError(f"Unsupported automated lookup claim: {broker.id}")
        if meta.get("verification_tier") not in {"A", "B"}:
            raise ValueError(f"Unqualified verification tier: {broker.id}")
        tier_a += meta["verification_tier"] == "A"
    return {"organizations": len(ids), "tier_a": tier_a}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", type=Path, default=DEFAULT)
    args = parser.parse_args()
    print(json.dumps(validate(args.path), sort_keys=True))


if __name__ == "__main__":
    main()
