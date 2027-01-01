"""Create deterministic, allowlisted public source and private native runtime archives."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "release"
VERSION = "v0.1.0-alpha.2"
ROOT_FILES = {
    ".dockerignore",
    ".env.example",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "Dockerfile",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "docker-compose.yml",
    "pytest.ini",
}
PUBLIC_PREFIXES = (
    "backend/",
    "engine/",
    "frontend/",
    "scripts/",
    "tests/",
    ".github/workflows/",
    ".github/ISSUE_TEMPLATE/",
    "examples/",
    "registry/",
)
PUBLIC_DOCS = {
    "docs/architecture/README.md",
    "docs/architecture/broker-registry-contract.md",
    "docs/architecture/registry-update-architecture.md",
    "docs/deployment/README.md",
    "docs/deployment/beginner-guide.md",
    "docs/deployment/upgrade-alpha1-to-alpha2.md",
    "docs/deployment/registry-import.md",
    "docs/deployment/registry-update-runbook.md",
    "docs/development/README.md",
    "docs/development/automated-discovery-capability-matrix.md",
    "docs/development/discovery-adapters.md",
    "docs/development/release.md",
    "docs/development/broker-source-adapter-guide.md",
    "docs/development/broker-registry-contribution-guide.md",
    "docs/security/registry-provenance.md",
    "docs/security/registry-supply-chain-threat-model.md",
    "docs/security/registry-signing-and-key-custody.md",
    "docs/security/responsible-use.md",
    "docs/security/threat-model.md",
    "docs/release/python-amd64-resolved.json",
    "docs/release/python-amd64-py313-resolved.json",
    "docs/release/sbom-backend.cdx.json",
    "docs/release/sbom-backend-native.cdx.json",
    "docs/release/sbom-frontend.cdx.json",
    "docs/release/RELEASE_NOTES_DRAFT.md",
    "docs/release/RELEASE_NOTES_v0.1.0-alpha.2.md",
}
PUBLIC_SCREENSHOTS = {
    "docs/screenshots/alpha2-dashboard.png",
    "docs/screenshots/alpha2-discovery.png",
    "docs/screenshots/alpha2-brokers.png",
    "docs/screenshots/alpha2-breaches.png",
    "docs/screenshots/alpha2-dark-mode.png",
    "docs/screenshots/alpha2-mobile.png",
}
RUNTIME_ROOT = {
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "CHANGELOG.md",
    "README.md",
    "docs/deployment/README.md",
    "docs/deployment/beginner-guide.md",
    "docs/deployment/upgrade-alpha1-to-alpha2.md",
    "docs/security/threat-model.md",
}


def tracked() -> list[str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    return sorted(path.decode() for path in raw.split(b"\0") if path)


PRIVATE_MAINTAINER_SCRIPTS = {
    "scripts/prepare_public_repo.py",
    "scripts/seed_video_demo.py",
}

UNCLEARED_UPSTREAM_DATA = "engine/fuck_data_brokers/data/"


def public_paths(paths: list[str]) -> list[str]:
    return [
        p
        for p in paths
        if (
            p in ROOT_FILES
            or p in PUBLIC_DOCS
            or p in PUBLIC_SCREENSHOTS
            or p.startswith(PUBLIC_PREFIXES)
        )
        and p not in PRIVATE_MAINTAINER_SCRIPTS
        and not p.startswith(UNCLEARED_UPSTREAM_DATA)
        and (
            not p.startswith("frontend/tests/e2e/")
            or p == "frontend/tests/e2e/release-alpha.spec.ts"
        )
    ]


def runtime_paths(paths: list[str]) -> list[str]:
    return [
        p
        for p in paths
        if p in RUNTIME_ROOT
        or (
            p.startswith(("backend/", "engine/", "registry/"))
            and not p.startswith(UNCLEARED_UPSTREAM_DATA)
        )
        or p
        in {
            "scripts/backup.py",
            "scripts/rotate_key.py",
            "scripts/install_native.py",
            "scripts/prepare_clean_privacy_db.py",
        }
    ]


def archive(path: Path, entries: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with (
        path.open("wb") as output,
        gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar,
    ):
        for name, body in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            info.mode = 0o644
            info.mtime = info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(body))


def bytes_for(paths: list[str]) -> dict[str, bytes]:
    return {p: (ROOT / p).read_bytes() for p in paths}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Require a clean committed tree"
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=OUT,
        help="Output directory for release archives, manifest, and checksums",
    )
    args = parser.parse_args()
    out_dir = args.out_dir.resolve()
    if args.check and subprocess.check_output(
        ["git", "status", "--porcelain"], cwd=ROOT
    ):
        raise RuntimeError("Commit and clean the worktree before packaging")
    paths = tracked()
    missing = (ROOT_FILES | PUBLIC_DOCS) - set(paths)
    if missing:
        raise RuntimeError(f"Required public release files missing: {sorted(missing)}")
    public = bytes_for(public_paths(paths))
    runtime = bytes_for(runtime_paths(paths))
    dist = ROOT / "frontend" / "dist"
    if not dist.is_dir():
        raise RuntimeError("Run npm ci && npm run build before packaging")
    for path in sorted(p for p in dist.rglob("*") if p.is_file()):
        runtime[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    public_archive = out_dir / f"kitpro-privacy-{VERSION}-source.tar.gz"
    private_archive = out_dir / f"kitpro-privacy-{VERSION}-native-amd64.tar.gz"
    archive(public_archive, public)
    archive(private_archive, runtime)
    registry_source = ROOT / "registry/kitpro-broker-registry-v1.json"
    registry_revision = json.loads(registry_source.read_text())["revision"]
    registry_artifact = out_dir / f"kitpro-broker-registry-{registry_revision}.json"
    shutil.copyfile(registry_source, registry_artifact)
    manifest = {
        "version": VERSION,
        "platform": "linux/amd64 qualified; linux/arm64 untested",
        "archives": [
            {"file": p.name, "sha256": digest(p), "files": len(items)}
            for p, items in ((public_archive, public), (private_archive, runtime))
        ],
        "registry": {
            "file": registry_artifact.name,
            "sha256": digest(registry_artifact),
            "bytes": registry_artifact.stat().st_size,
            "signed_update_status": "candidate only; no production trust root",
        },
        "sboms": [
            {"file": p.relative_to(ROOT).as_posix(), "sha256": digest(p)}
            for p in (
                ROOT / "docs/release/sbom-backend.cdx.json",
                ROOT / "docs/release/sbom-backend-native.cdx.json",
                ROOT / "docs/release/sbom-frontend.cdx.json",
            )
        ],
    }
    (out_dir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sums = [f"{item['sha256']}  {item['file']}" for item in manifest["archives"]]
    sums.append(f"{manifest['registry']['sha256']}  {registry_artifact.name}")
    (out_dir / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    for item in manifest["archives"] + manifest["sboms"]:
        print(item["sha256"], item["file"])
    print(manifest["registry"]["sha256"], registry_artifact.name)


if __name__ == "__main__":
    main()
