"""Packaging and upstream data-bundle integrity checks."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from backend import engine
from scripts import build_release, generate_sbom


def test_public_default_excludes_uncleared_upstream_brokers():
    brokers = engine.bundled_brokers()
    assert brokers == {}
    selected = build_release.public_paths(build_release.tracked())
    assert not any(
        path.startswith("engine/fuck_data_brokers/data/") for path in selected
    )


def test_gitignore_does_not_ignore_engine_data_bundle():
    root = Path(__file__).resolve().parents[2]
    res = subprocess.run(
        [
            "git",
            "check-ignore",
            "engine/fuck_data_brokers/data/brokers.json",
        ],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1
    res_data = subprocess.run(
        ["git", "check-ignore", "data/privacy.sqlite3"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert res_data.returncode == 0


def test_public_distribution_boundary_excludes_private_runbooks():
    selected = build_release.public_paths(build_release.tracked())
    native = build_release.runtime_paths(build_release.tracked())
    assert "THIRD_PARTY_NOTICES.md" in selected
    assert "CODE_OF_CONDUCT.md" in selected
    assert ".github/ISSUE_TEMPLATE/config.yml" in selected
    assert "docs/deployment/beginner-guide.md" in selected
    assert "docs/deployment/upgrade-alpha1-to-alpha2.md" in selected
    assert "docs/release/RELEASE_NOTES_v0.1.0-alpha.2.md" in selected
    assert "engine/LICENSE" in selected
    assert "frontend/public/fonts/licenses/Archivo-OFL.txt" in selected
    assert "frontend/public/fonts/licenses/NotoSerif-OFL.txt" in selected
    assert "scripts/prepare_clean_privacy_db.py" in native
    assert not any("private-release-handoff" in path for path in native)
    assert not any("private-release-handoff" in path for path in selected)
    for shot in (
        "docs/screenshots/alpha2-dashboard.png",
        "docs/screenshots/alpha2-discovery.png",
        "docs/screenshots/alpha2-brokers.png",
        "docs/screenshots/alpha2-breaches.png",
        "docs/screenshots/alpha2-dark-mode.png",
        "docs/screenshots/alpha2-mobile.png",
    ):
        assert shot in selected
    root = Path(__file__).resolve().parents[2]
    noto_serif_lic = (
        root / "frontend/public/fonts/licenses/NotoSerif-OFL.txt"
    ).read_text(encoding="utf-8")
    assert "SIL OPEN FONT LICENSE Version 1.1" in noto_serif_lic
    assert "Copyright 2022 The Noto Project Authors" in noto_serif_lic
    assert not any(path.endswith("upgrade-runbook.md") for path in selected)
    assert not any("login-alpha1-deployed" in path for path in selected)
    assert not any("prepare_public_repo.py" in path for path in selected)
    assert "docs/development/phase-4-report.md" not in selected
    assert not any(
        path.startswith(("data/", "frontend/node_modules/")) for path in selected
    )


def test_release_sboms_cover_resolved_dependencies_and_bundled_assets():
    root = Path(__file__).resolve().parents[2]
    backend = json.loads((root / "docs/release/sbom-backend.cdx.json").read_text())
    native = json.loads(
        (root / "docs/release/sbom-backend-native.cdx.json").read_text()
    )
    frontend = json.loads((root / "docs/release/sbom-frontend.cdx.json").read_text())
    python_names = {p["name"] for p in generate_sbom.python_packages()}
    bom_python = {
        p["name"] for p in backend["components"] if p["bom-ref"].startswith("pypi:")
    }
    assert python_names == bom_python
    native_names = {
        p["name"]
        for p in generate_sbom.python_packages("python-amd64-py313-resolved.json")
    }
    assert native_names == {
        p["name"] for p in native["components"] if p["bom-ref"].startswith("pypi:")
    }
    lock = json.loads((root / "frontend/package-lock.json").read_text())
    npm_names = {
        (v.get("name") or k.split("node_modules/")[-1], v["version"])
        for k, v in lock["packages"].items()
        if k and v.get("version")
    }
    bom_npm = {
        (p["name"], p["version"])
        for p in frontend["components"]
        if p["bom-ref"].startswith("npm:")
    }
    assert npm_names == bom_npm
    backend_files = {p["name"] for p in backend["components"] if p["type"] == "file"}
    frontend_files = {p["name"] for p in frontend["components"] if p["type"] == "file"}
    assert "engine/fuck_data_brokers/data/brokers.json" not in backend_files
    assert "registry/kitpro-broker-registry-v1.json" in backend_files
    assert "frontend/public/fonts/Archivo-variable.ttf" in frontend_files
    assert any(path.startswith("frontend/dist/assets/") for path in frontend_files)
    by_name = {p["name"]: p for p in frontend["components"] if p["type"] == "file"}
    assert by_name["frontend/public/fonts/NotoSerif-Regular.ttf"]["licenses"] == [
        {"license": {"name": "OFL-1.1"}}
    ]
    assert by_name["frontend/public/fonts/NotoSans-Regular.ttf"]["licenses"] == [
        {"license": {"name": "Apache-2.0"}}
    ]


def test_native_install_relocates_venv_shebangs_and_supports_rollback(tmp_path):
    import sys
    import tarfile
    import venv

    from scripts import install_native

    # 1. Build a minimal synthetic release tarball
    src = tmp_path / "src"
    (src / "backend").mkdir(parents=True)
    (src / "backend" / "__init__.py").write_text("", encoding="utf-8")
    (src / "backend" / "main.py").write_text(
        'APP_VERSION = "0.1.0-alpha.1"\n', encoding="utf-8"
    )
    (src / "backend" / "requirements.txt").write_text("", encoding="utf-8")
    tar_path = tmp_path / "release.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tar:
        tar.add(src / "backend", arcname="backend")

    target_dir = tmp_path / "opt" / "kitpro-privacy"
    stage_dir = tmp_path / "opt" / "kitpro-privacy.staging"

    # 2. Verify relocate_venv rewrites staging shebangs & activate scripts cleanly
    pre_stage = tmp_path / "pre_stage"
    venv.create(pre_stage / ".venv", with_pip=False)
    fake_cli = pre_stage / ".venv" / "bin" / "uvicorn"
    fake_cli.write_text(
        f"#!{pre_stage / '.venv' / 'bin' / 'python'}\nprint('uvicorn-relocated-ok')\n",
        encoding="utf-8",
    )
    fake_cli.chmod(0o755)
    rewritten = install_native.relocate_venv(pre_stage, target_dir)
    assert rewritten >= 1
    assert str(target_dir / ".venv") in fake_cli.read_text(encoding="utf-8")
    assert str(pre_stage / ".venv") not in fake_cli.read_text(encoding="utf-8")

    # 3. Full install_or_upgrade + second upgrade creating rollback backup
    r1 = install_native.install_or_upgrade(
        tar_path, target_dir, stage_dir, sys.executable, skip_pip=True
    )
    assert r1["backup"] == ""
    assert not stage_dir.exists()
    assert (target_dir / ".venv" / "bin" / "python").exists()

    r2 = install_native.install_or_upgrade(
        tar_path, target_dir, stage_dir, sys.executable, skip_pip=True
    )
    assert r2["backup"] != ""
    assert Path(r2["backup"]).is_dir()
