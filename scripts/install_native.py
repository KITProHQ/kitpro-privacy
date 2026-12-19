"""Install or upgrade a native AMD64 KITPro Privacy tarball with safe virtualenv relocation."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timezone
from pathlib import Path

SHEBANG_RE = re.compile(rb"^#!\s*([^\r\n]+)")


def relocate_venv(stage_dir: Path, final_dir: Path) -> int:
    """Rewrite staging virtualenv shebangs and activate paths to point at final_dir."""
    stage_venv = str(stage_dir.resolve() / ".venv")
    final_venv = str(final_dir.resolve() / ".venv")
    bin_dir = stage_dir / ".venv" / "bin"
    if not bin_dir.is_dir():
        raise RuntimeError(f"Virtualenv bin directory not found: {bin_dir}")

    rewritten = 0
    for entry in sorted(bin_dir.iterdir()):
        if entry.is_dir() or entry.is_symlink():
            continue
        raw = entry.read_bytes()
        updated = raw
        if raw.startswith(b"#!") and stage_venv.encode("utf-8") in raw.splitlines()[0]:
            first, sep, rest = raw.partition(b"\n")
            updated = (
                first.replace(stage_venv.encode("utf-8"), final_venv.encode("utf-8"))
                + sep
                + rest
            )
        elif entry.name.startswith("activate") and stage_venv.encode("utf-8") in raw:
            updated = raw.replace(
                stage_venv.encode("utf-8"), final_venv.encode("utf-8")
            )
        if updated != raw:
            entry.write_bytes(updated)
            rewritten += 1

    # Assert zero remaining staging-path references in .venv/bin
    needle = stage_venv.encode("utf-8")
    for entry in sorted(bin_dir.iterdir()):
        if entry.is_dir() or entry.is_symlink():
            continue
        if needle in entry.read_bytes():
            raise RuntimeError(f"Unrelocated staging path remains in {entry}")
    return rewritten


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:gz") as tar:
        for member in tar.getmembers():
            target = (dest_resolved / member.name).resolve()
            if (
                not str(target).startswith(str(dest_resolved) + os.sep)
                and target != dest_resolved
            ):
                raise RuntimeError(f"Unsafe tar member path: {member.name}")
        tar.extractall(dest_resolved)


def install_or_upgrade(
    archive_path: Path,
    target_dir: Path,
    stage_dir: Path,
    python_exe: str,
    requirements: str = "",
    skip_pip: bool = False,
) -> dict:
    target_dir = target_dir.resolve()
    stage_dir = stage_dir.resolve()
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    safe_extract_tar(archive_path, stage_dir)

    venv_dir = stage_dir / ".venv"
    subprocess.run([python_exe, "-m", "venv", str(venv_dir)], check=True)
    stage_py = str(venv_dir / "bin" / "python")
    if not skip_pip:
        req_file = (
            Path(requirements)
            if requirements
            else (stage_dir / "backend" / "requirements.txt")
        )
        if not req_file.is_file():
            raise RuntimeError(f"Requirements file not found: {req_file}")
        subprocess.run(
            [
                stage_py,
                "-m",
                "pip",
                "install",
                "--no-cache-dir",
                "-q",
                "-r",
                str(req_file),
            ],
            check=True,
        )
        subprocess.run([stage_py, "-m", "pip", "check"], check=True)

    rewritten = relocate_venv(stage_dir, target_dir)

    backup_dir: Path | None = None
    if target_dir.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir = target_dir.parent / f"{target_dir.name}.pre-upgrade-{stamp}"
        shutil.move(str(target_dir), str(backup_dir))

    try:
        shutil.move(str(stage_dir), str(target_dir))
        final_py = str(target_dir / ".venv" / "bin" / "python")
        subprocess.run(
            [final_py, "-c", "import backend.main; print(backend.main.APP_VERSION)"],
            cwd=str(target_dir),
            check=True,
            capture_output=True,
            text=True,
        )
    except Exception:
        if target_dir.exists():
            shutil.rmtree(target_dir)
        if backup_dir and backup_dir.exists():
            shutil.move(str(backup_dir), str(target_dir))
        raise

    return {
        "target": str(target_dir),
        "backup": str(backup_dir) if backup_dir else "",
        "rewritten_scripts": rewritten,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--stage", type=Path, default=None)
    parser.add_argument("--python", default="python3")
    parser.add_argument("--requirements", default="")
    parser.add_argument("--skip-pip", action="store_true")
    args = parser.parse_args()
    stage = args.stage or args.target.parent / f"{args.target.name}.staging"
    res = install_or_upgrade(
        archive_path=args.archive,
        target_dir=args.target,
        stage_dir=stage,
        python_exe=args.python,
        requirements=args.requirements,
        skip_pip=args.skip_pip,
    )
    print(
        f"Installed to {res['target']} (relocated {res['rewritten_scripts']} scripts)"
    )


if __name__ == "__main__":
    main()
