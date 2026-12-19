"""Create deterministic, allowlisted public source and private native runtime archives."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "release"
VERSION = "v0.1.0-alpha.1"
ROOT_FILES = {
    ".dockerignore",
    ".env.example",
    "AGENTS.md",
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
)
PUBLIC_DOCS = {
    "docs/architecture/README.md",
    "docs/deployment/README.md",
    "docs/deployment/beginner-guide.md",
    "docs/deployment/registry-import.md",
    "docs/development/README.md",
    "docs/development/automated-discovery-capability-matrix.md",
    "docs/development/discovery-adapters.md",
    "docs/development/release.md",
    "docs/security/registry-provenance.md",
    "docs/security/responsible-use.md",
    "docs/security/threat-model.md",
    "docs/release/python-amd64-resolved.json",
    "docs/release/python-amd64-py313-resolved.json",
    "docs/release/sbom-backend.cdx.json",
    "docs/release/sbom-backend-native.cdx.json",
    "docs/release/sbom-frontend.cdx.json",
    "docs/release/RELEASE_NOTES_DRAFT.md",
}
PUBLIC_SCREENSHOTS = {"docs/screenshots/community-alpha-dashboard.png"}
RUNTIME_ROOT = {
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "CHANGELOG.md",
    "README.md",
    "docs/deployment/README.md",
    "docs/deployment/private-release-handoff.md",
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
            p.startswith(("backend/", "engine/"))
            and not p.startswith(UNCLEARED_UPSTREAM_DATA)
        )
        or p
        in {"scripts/backup.py", "scripts/rotate_key.py", "scripts/install_native.py"}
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
    args = parser.parse_args()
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
    public_archive = OUT / f"kitpro-privacy-{VERSION}-source.tar.gz"
    private_archive = OUT / f"kitpro-privacy-{VERSION}-native-amd64.tar.gz"
    archive(public_archive, public)
    archive(private_archive, runtime)
    manifest = {
        "version": VERSION,
        "platform": "linux/amd64 qualified; linux/arm64 untested",
        "archives": [
            {"file": p.name, "sha256": digest(p), "files": len(items)}
            for p, items in ((public_archive, public), (private_archive, runtime))
        ],
        "sboms": [
            {"file": p.relative_to(ROOT).as_posix(), "sha256": digest(p)}
            for p in (
                ROOT / "docs/release/sbom-backend.cdx.json",
                ROOT / "docs/release/sbom-backend-native.cdx.json",
                ROOT / "docs/release/sbom-frontend.cdx.json",
            )
        ],
    }
    (OUT / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sums = [f"{item['sha256']}  {item['file']}" for item in manifest["archives"]]
    (OUT / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    for item in manifest["archives"] + manifest["sboms"]:
        print(item["sha256"], item["file"])


if __name__ == "__main__":
    main()
