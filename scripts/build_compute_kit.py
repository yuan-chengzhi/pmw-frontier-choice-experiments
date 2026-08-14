#!/usr/bin/env python3
"""Materialize the exact campaign-local compute kit without pip installation."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from host.compute_kit import ComputeKitError, load_compute_kit, load_manifest
from host.pi_session import sha256_file, sha256_tree


def _relative(value: object) -> PurePosixPath:
    if type(value) is not str:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "layout path")
    selected = PurePosixPath(value)
    if selected.is_absolute() or any(part in {"", ".", ".."} for part in selected.parts):
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "layout path")
    return selected


def _download(*, url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".download", dir=target.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        completed = subprocess.run(
            [
                "/usr/bin/curl", "--fail", "--location", "--silent",
                "--show-error", "--proto", "=https", "--tlsv1.2",
                "--output", str(temporary), url,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=300,
            check=False,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
        if completed.returncode != 0:
            detail = completed.stderr[:4096].decode("utf-8", errors="replace")
            raise ComputeKitError("COMPUTE_KIT_DOWNLOAD_FAILED", detail)
        os.replace(temporary, target)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def _wheel_path(cache: Path, package: dict[str, object], *, allow_download: bool) -> Path:
    target = cache / str(package["wheel_filename"])
    if not target.exists():
        if not allow_download:
            raise ComputeKitError("COMPUTE_KIT_WHEEL_MISSING", target.name)
        _download(url=str(package["wheel_url"]), target=target)
    try:
        metadata = target.lstat()
    except OSError as exc:
        raise ComputeKitError("COMPUTE_KIT_WHEEL_MISSING", target.name) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_size != package["wheel_bytes"]
        or sha256_file(target) != package["wheel_sha256"]
    ):
        raise ComputeKitError("COMPUTE_KIT_WHEEL_DRIFT", target.name)
    return target


def _mapped_wheel_path(name: str) -> PurePosixPath | None:
    selected = PurePosixPath(name)
    if (
        selected.is_absolute()
        or any(part in {"", ".", ".."} for part in selected.parts)
        or "\\" in name
        or "\x00" in name
    ):
        raise ComputeKitError("COMPUTE_KIT_WHEEL_UNSAFE", name)
    data_index = next(
        (index for index, part in enumerate(selected.parts) if part.endswith(".data")),
        None,
    )
    if data_index is None:
        return selected
    suffix = selected.parts[data_index + 1 :]
    if len(suffix) < 2 or suffix[0] not in {"purelib", "platlib"}:
        return None
    return PurePosixPath(*suffix[1:])


def _extract_wheels(*, wheel_paths: list[Path], site_packages: Path) -> None:
    written: dict[str, str] = {}
    site_packages.mkdir(parents=True, mode=0o755)
    for wheel in wheel_paths:
        try:
            archive = zipfile.ZipFile(wheel)
        except (OSError, zipfile.BadZipFile) as exc:
            raise ComputeKitError("COMPUTE_KIT_WHEEL_UNSAFE", wheel.name) from exc
        with archive:
            names: set[str] = set()
            for info in archive.infolist():
                if info.filename in names:
                    raise ComputeKitError("COMPUTE_KIT_WHEEL_UNSAFE", "duplicate member")
                names.add(info.filename)
                unix_mode = (info.external_attr >> 16) & 0xFFFF
                if unix_mode and stat.S_ISLNK(unix_mode):
                    raise ComputeKitError("COMPUTE_KIT_WHEEL_UNSAFE", "symlink")
                mapped = _mapped_wheel_path(info.filename)
                if mapped is None or info.is_dir():
                    continue
                target = site_packages.joinpath(*mapped.parts)
                try:
                    raw = archive.read(info)
                except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    raise ComputeKitError("COMPUTE_KIT_WHEEL_UNSAFE", wheel.name) from exc
                digest = hashlib.sha256(raw).hexdigest()
                relative = mapped.as_posix()
                if relative in written:
                    if written[relative] != digest:
                        raise ComputeKitError("COMPUTE_KIT_WHEEL_COLLISION", relative)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                target.write_bytes(raw)
                os.chmod(target, 0o644)
                written[relative] = digest


def _write_wrappers(*, bin_path: Path, python_path: str) -> None:
    bin_path.mkdir(parents=True, mode=0o755)
    # -S prevents mutable global site-packages from silently expanding the
    # apparatus.  The runtime supplies the one pinned site-packages directory
    # through PYTHONPATH.
    body = f'#!/bin/sh\nexec {python_path!r} -S "$@"\n'.encode("utf-8")
    for name in ("pmw-python", "python", "python3"):
        target = bin_path / name
        target.write_bytes(body)
        os.chmod(target, 0o755)


def _make_read_only(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        metadata = path.lstat()
        if stat.S_ISREG(metadata.st_mode):
            os.chmod(path, 0o555 if path.parent.name == "bin" else 0o444)
        elif stat.S_ISDIR(metadata.st_mode):
            os.chmod(path, 0o555)
        else:
            raise ComputeKitError("COMPUTE_KIT_RUNTIME_UNSAFE")
    os.chmod(root, 0o555)


def _materialize(
    campaign_root: Path,
    *,
    allow_download: bool,
    enforce_expected_tree: bool,
) -> str:
    root = Path(campaign_root).resolve(strict=True)
    manifest, _pin = load_manifest(root)
    layout = manifest["layout"]
    packages = manifest["packages"]
    host = manifest["host"]
    assert type(layout) is dict and type(packages) is list and type(host) is dict
    runtime = root.joinpath(*_relative(layout["runtime_relative_path"]).parts)
    cache = root.joinpath(*_relative(layout["cache_relative_path"]).parts)
    if runtime.exists() or runtime.is_symlink():
        raise ComputeKitError("COMPUTE_KIT_RUNTIME_ALREADY_EXISTS", str(runtime))
    wheels = [
        _wheel_path(cache, item, allow_download=allow_download)
        for item in packages
        if type(item) is dict
    ]
    temporary = Path(tempfile.mkdtemp(prefix=".compute-kit-build-", dir=root))
    try:
        site_packages = temporary.joinpath(
            *_relative(layout["site_packages_relative_path"]).parts
        )
        bin_path = temporary.joinpath(*_relative(layout["bin_relative_path"]).parts)
        _extract_wheels(wheel_paths=wheels, site_packages=site_packages)
        _write_wrappers(bin_path=bin_path, python_path=str(host["python_executable"]))
        _make_read_only(temporary)
        observed = sha256_tree(temporary)
        if enforce_expected_tree and observed != layout["runtime_tree_sha256"]:
            raise ComputeKitError(
                "COMPUTE_KIT_BUILD_NOT_REPRODUCIBLE",
                f"expected={layout['runtime_tree_sha256']} observed={observed}",
            )
        os.replace(temporary, runtime)
        return observed
    except BaseException:
        try:
            if temporary.exists():
                os.chmod(temporary, 0o700)
                for path in temporary.rglob("*"):
                    try:
                        os.chmod(path, 0o700 if path.is_dir() else 0o600)
                    except OSError:
                        pass
                shutil.rmtree(temporary)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--offline", action="store_true",
        help="fail rather than download a missing hash-pinned wheel",
    )
    parser.add_argument(
        "--verify-only", action="store_true",
        help="verify the existing kit and run imports/SAT smoke",
    )
    arguments = parser.parse_args()
    if arguments.verify_only:
        kit = load_compute_kit(ROOT, run_smoke=True)
        print(kit.identity)
        return 0
    tree = _materialize(
        ROOT,
        allow_download=not arguments.offline,
        enforce_expected_tree=True,
    )
    kit = load_compute_kit(ROOT, run_smoke=True)
    if kit.tree_sha256 != tree:
        raise ComputeKitError("COMPUTE_KIT_IDENTITY_DRIFT")
    print(kit.identity)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
