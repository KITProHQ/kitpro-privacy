"""Build and verify CycloneDX inventories for the AMD64 source release."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "docs" / "release"
VERSION = "0.1.0-alpha.2"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def file_component(path: Path, license_name: str) -> dict:
    relative = path.relative_to(ROOT).as_posix()
    return {
        "type": "file",
        "name": relative,
        "bom-ref": f"file:{relative}",
        "hashes": [{"alg": "SHA-256", "content": sha(path)}],
        "licenses": [{"license": {"name": license_name}}],
    }


def python_packages(filename: str = "python-amd64-resolved.json") -> list[dict]:
    inventory = json.loads((RELEASE / filename).read_text())
    if "linux/amd64" not in inventory["target"]:
        raise ValueError("Python inventory target changed")
    package_names = {p["name"] for p in inventory["packages"]}
    lock_names = {
        line.split("==", 1)[0]
        for line in (ROOT / "backend" / "requirements.lock").read_text().splitlines()
        if line and not line.startswith(("#", "-"))
    }
    direct_names = {
        line.split("==", 1)[0].split("[", 1)[0]
        for line in (ROOT / "backend" / "requirements.txt").read_text().splitlines()
        if line and not line.startswith("#")
    }
    if package_names != lock_names | direct_names:
        raise ValueError("Python lock and resolved inventory disagree")
    return inventory["packages"]


def verify_report(path: Path, filename: str = "python-amd64-resolved.json") -> None:
    report = json.loads(path.read_text())
    resolved = {
        (
            item["metadata"]["name"].lower().replace("_", "-"),
            item["metadata"]["version"],
        )
        for item in report["install"]
    }
    expected = {(p["name"], p["version"]) for p in python_packages(filename)}
    if resolved != expected:
        raise ValueError(
            f"Resolved Python inventory differs: missing={expected - resolved}, extra={resolved - expected}"
        )


def backend_sbom(filename: str = "python-amd64-resolved.json") -> dict:
    upstream = ROOT / "engine" / "fuck_data_brokers"
    digest = hashlib.sha256()
    for path in sorted(
        p
        for p in upstream.rglob("*")
        if p.is_file()
        and "data" not in p.relative_to(upstream).parts
        and "__pycache__" not in p.parts
    ):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(bytes.fromhex(sha(path)))
    components = [
        {
            "type": "library",
            "name": "fuck_data_brokers",
            "version": "26930d3a5a6e4f106cdb40789b8dee218d26d287",
            "bom-ref": "upstream:f-ck_data_brokers",
            "purl": "pkg:github/gary23w/f-ck_data_brokers@26930d3a5a6e4f106cdb40789b8dee218d26d287",
            "hashes": [{"alg": "SHA-256", "content": digest.hexdigest()}],
            "licenses": [{"license": {"id": "MIT"}}],
        }
    ]
    for pkg in python_packages(filename):
        components.append(
            {
                "type": "library",
                "name": pkg["name"],
                "version": pkg["version"],
                "bom-ref": f"pypi:{pkg['name']}@{pkg['version']}",
                "purl": f"pkg:pypi/{pkg['name']}@{pkg['version']}",
                "hashes": [{"alg": "SHA-256", "content": pkg["wheel_sha256"]}],
                "licenses": [{"license": {"name": pkg["license"]}}],
            }
        )
    components.append(
        file_component(ROOT / "registry/kitpro-broker-registry-v1.json", "CC-BY-4.0")
    )
    result = document("kitpro-privacy-backend", components)
    result["metadata"]["properties"] = [
        {"name": "kitpro:python-target", "value": filename}
    ]
    return result


def frontend_sbom() -> dict:
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text())
    components = []
    seen = set()
    for path, info in sorted(lock["packages"].items()):
        if not path or not info.get("version"):
            continue
        name = info.get("name") or path.split("node_modules/")[-1]
        key = (name, info["version"])
        if key in seen:
            continue
        seen.add(key)
        component = {
            "type": "library",
            "name": name,
            "version": info["version"],
            "bom-ref": f"npm:{name}@{info['version']}",
            "purl": f"pkg:npm/{quote(name, safe='/')}@{info['version']}",
            "licenses": [
                {"license": {"name": info.get("license", "See package metadata")}}
            ],
            "properties": [
                {
                    "name": "kitpro:dependency-scope",
                    "value": "build" if info.get("dev") else "runtime",
                },
                {
                    "name": "kitpro:optional",
                    "value": str(bool(info.get("optional"))).lower(),
                },
            ],
            **(
                {
                    "externalReferences": [
                        {"type": "distribution", "url": info["resolved"]}
                    ]
                }
                if info.get("resolved", "").startswith("https://")
                else {}
            ),
        }
        integrity = info.get("integrity", "")
        if integrity.startswith("sha512-"):
            component["hashes"] = [
                {"alg": "SHA-512", "content": base64.b64decode(integrity[7:]).hex()}
            ]
        components.append(component)
    fonts = ROOT / "frontend" / "public" / "fonts"
    for path in sorted(fonts.rglob("*")):
        if not path.is_file():
            continue
        name = path.name.lower()
        license_name = "Apache-2.0" if "notosans" in name else "OFL-1.1"
        components.append(file_component(path, license_name))
    dist = ROOT / "frontend" / "dist"
    if not dist.is_dir():
        raise FileNotFoundError(
            "Build frontend/dist before generating the release SBOM"
        )
    for path in sorted(p for p in dist.rglob("*") if p.is_file()):
        components.append(
            file_component(
                path,
                "MIT"
                if "fonts/" not in path.as_posix()
                else "See bundled font license",
            )
        )
    return document("kitpro-privacy-frontend", components)


def document(name: str, components: list[dict]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": name,
                "version": VERSION,
                "licenses": [{"license": {"id": "MIT"}}],
            }
        },
        "components": components,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--verify-report", type=Path)
    parser.add_argument("--verify-native-report", type=Path)
    args = parser.parse_args()
    if args.verify_report:
        verify_report(args.verify_report)
    if args.verify_native_report:
        verify_report(args.verify_native_report, "python-amd64-py313-resolved.json")
    for name, builder in (
        ("sbom-backend.cdx.json", backend_sbom),
        (
            "sbom-backend-native.cdx.json",
            lambda: backend_sbom("python-amd64-py313-resolved.json"),
        ),
        ("sbom-frontend.cdx.json", frontend_sbom),
    ):
        target = RELEASE / name
        body = json.dumps(builder(), indent=2, ensure_ascii=False) + "\n"
        if args.check:
            if not target.exists() or target.read_text() != body:
                raise ValueError(f"Stale SBOM: {target}")
        else:
            target.write_text(body)
        print(f"{name}: {len(json.loads(body)['components'])} components")


if __name__ == "__main__":
    main()
