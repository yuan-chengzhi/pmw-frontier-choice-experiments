"""Prepare isolated per-life research workspaces from a neutral template."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from typing import Mapping, Sequence


_LIFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


class WorkspaceError(RuntimeError):
    pass


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1_048_576):
            digest.update(chunk)
    return digest.hexdigest()


def _template_files(template: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(template.rglob("*"), key=lambda item: item.relative_to(template).as_posix()):
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not (
            stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)
        ):
            raise WorkspaceError("UNSAFE_WORKSPACE_TEMPLATE")
        if stat.S_ISREG(metadata.st_mode):
            files.append(path)
    return files


def _git_head(path: Path) -> str:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(path), "rev-parse", "HEAD"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=20,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
    )
    if completed.returncode != 0:
        raise WorkspaceError("MATHLIB_SOURCE_UNAVAILABLE")
    return completed.stdout.decode("ascii", errors="strict").strip()


def prepare_workspaces(
    *,
    root: Path,
    life_ids: Sequence[str],
    template: Path,
    package_source: Path,
    mathlib_commit: str,
    compute_kit_identity: Mapping[str, object],
) -> tuple[dict[str, Path], dict[str, object]]:
    root = Path(root)
    template = Path(template)
    package_source = Path(package_source)
    if (
        not root.is_absolute()
        or root.exists()
        or not life_ids
        or len(life_ids) != len(set(life_ids))
        or any(_LIFE_ID.fullmatch(item) is None for item in life_ids)
        or not template.is_absolute()
        or not template.is_dir()
        or template.is_symlink()
        or not package_source.is_absolute()
        or not package_source.is_dir()
        or package_source.is_symlink()
        or _COMMIT.fullmatch(mathlib_commit) is None
        or type(compute_kit_identity) is not dict
        or compute_kit_identity.get("schema") != "PMW_FRONTIER_COMPUTE_KIT_PIN_1"
        or type(compute_kit_identity.get("manifest_sha256")) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", compute_kit_identity["manifest_sha256"])
        or type(compute_kit_identity.get("runtime_tree_sha256")) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", compute_kit_identity["runtime_tree_sha256"])
    ):
        raise ValueError("invalid workspace configuration")
    files = _template_files(template)
    mathlib = package_source / "mathlib"
    if _git_head(mathlib) != mathlib_commit:
        raise WorkspaceError("MATHLIB_COMMIT_DRIFT")
    dependencies = sorted(
        item for item in package_source.iterdir()
        if item.is_dir() and not item.is_symlink()
    )
    expected = {
        "Cli", "LeanSearchClient", "Qq", "aesop", "batteries",
        "importGraph", "mathlib", "plausible", "proofwidgets",
    }
    if {item.name for item in dependencies} != expected:
        raise WorkspaceError("LEAN_PACKAGE_SET_DRIFT")

    root.mkdir(mode=0o700)
    workspaces: dict[str, Path] = {}
    for life_id in life_ids:
        workspace = root / life_id
        workspace.mkdir(mode=0o700)
        for source in files:
            relative = source.relative_to(template)
            target = workspace / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target, follow_symlinks=False)
            os.chmod(target, source.stat().st_mode & 0o777)
        packages = workspace / ".lake" / "packages"
        packages.mkdir(parents=True, mode=0o700)
        for dependency in dependencies:
            (packages / dependency.name).symlink_to(
                dependency.resolve(strict=True), target_is_directory=True
            )
        # Compiler, Swift, XDG and pi-lean-tools caches are deliberately not
        # workspace state.  The runtime provisions them under a separate
        # per-life cache root with its own sandbox and quota authority.
        for name in ("artifacts", "downloads", "scratch"):
            (workspace / name).mkdir(mode=0o700, exist_ok=True)
        workspaces[life_id] = workspace

    template_bindings = [
        {
            "path": path.relative_to(template).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": _sha(path),
        }
        for path in files
    ]
    receipt = {
        "schema": "PMW_FRONTIER_WORKSPACE_PREPARATION_2",
        "life_ids": list(life_ids),
        "template_files": template_bindings,
        "package_names": sorted(expected),
        "package_source": str(package_source),
        "mathlib_commit": mathlib_commit,
        "compute_kit": dict(compute_kit_identity),
        "workspace_roots": {key: str(value) for key, value in workspaces.items()},
    }
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return workspaces, receipt
