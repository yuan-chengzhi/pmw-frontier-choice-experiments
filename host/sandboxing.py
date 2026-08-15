"""macOS Seatbelt profiles for route-neutral research tools and verifiers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import stat
import subprocess
from typing import Iterable, Mapping, Sequence


class SandboxError(RuntimeError):
    pass


def runtime_cache_environment_bindings(runtime_cache: Path) -> dict[str, str]:
    """Return the one frozen environment projection of a life-local cache root."""

    selected = Path(runtime_cache).resolve(strict=True)
    home = selected / "home"
    temporary = selected / "tmp"
    return {
        "HOME": str(home),
        "TMPDIR": str(temporary),
        "XDG_CACHE_HOME": str(selected / "xdg"),
        "CLANG_MODULE_CACHE_PATH": str(selected / "clang-module-cache"),
        "SWIFT_MODULECACHE_PATH": str(selected / "swift-module-cache"),
        "SWIFTPM_MODULECACHE_OVERRIDE": str(selected / "swiftpm-module-cache"),
        "PI_LEAN_TOOLS_CACHE_DIR": str(selected / "pi-lean-tools"),
        "PMW_RUNTIME_CACHE_ROOT": str(selected),
        "PMW_BASH_HOME": str(home),
        "PMW_BASH_TMPDIR": str(temporary),
    }


def _literal(value: Path | str) -> str:
    return json.dumps(os.fspath(value), ensure_ascii=False)


def seatbelt_profile(
    *,
    write_roots: Iterable[Path],
    denied_write_roots: Iterable[Path] = (),
    denied_read_roots: Iterable[Path],
    protected_read_roots: Iterable[Path] = (),
    allowed_read_roots: Iterable[Path] = (),
    network: bool,
) -> str:
    writes = tuple(dict.fromkeys(Path(item).resolve(strict=True) for item in write_roots))
    denied_writes = tuple(dict.fromkeys(
        Path(item).resolve(strict=True) for item in denied_write_roots
    ))
    denied = tuple(dict.fromkeys(Path(item).resolve(strict=False) for item in denied_read_roots))
    protected = tuple(dict.fromkeys(
        Path(item).resolve(strict=True) for item in protected_read_roots
    ))
    allowed = tuple(dict.fromkeys(
        Path(item).resolve(strict=True) for item in allowed_read_roots
    ))
    if not writes:
        raise ValueError("at least one write root is required")
    write_rules = "\n".join(f"      (subpath {_literal(item)})" for item in writes)
    denied_write_rules = "\n".join(
        f"(deny file-write* (subpath {_literal(item)}))" for item in denied_writes
    )
    read_rules = "\n".join(f"(deny file-read* (subpath {_literal(item)}))" for item in denied)
    allowed_rules = "\n".join(
        f"        (subpath {_literal(item)})" for item in allowed
    )
    protected_rules = []
    for selected in protected:
        if allowed:
            protected_rules.append(f"""(deny file-read*
  (require-all
    (subpath {_literal(selected)})
    (require-not
      (require-any
{allowed_rules}))))""")
        else:
            protected_rules.append(
                f"(deny file-read* (subpath {_literal(selected)}))"
            )
    protected_read_rules = "\n".join(protected_rules)
    network_rule = "" if network else "(deny network*)"
    return f"""(version 1)
(allow default)
(deny signal (require-not (target same-sandbox)))
{read_rules}
{protected_read_rules}
{denied_write_rules}
(deny file-write*
  (require-not
    (require-any
{write_rules}
      (literal \"/dev/null\")
      (literal \"/dev/zero\")
      (literal \"/dev/tty\"))))
{network_rule}
"""


def write_profile(
    path: Path,
    *,
    write_roots: Iterable[Path],
    denied_write_roots: Iterable[Path] = (),
    denied_read_roots: Iterable[Path],
    protected_read_roots: Iterable[Path] = (),
    allowed_read_roots: Iterable[Path] = (),
    network: bool,
) -> Path:
    path = Path(path)
    if not path.is_absolute() or path.exists():
        raise SandboxError("sandbox profile path must be new and absolute")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    body = seatbelt_profile(
        write_roots=write_roots,
        denied_write_roots=denied_write_roots,
        denied_read_roots=denied_read_roots,
        protected_read_roots=protected_read_roots,
        allowed_read_roots=allowed_read_roots,
        network=network,
    ).encode("utf-8")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return path


def research_environment(
    *,
    workspace: Path,
    runtime_cache: Path,
    compute_kit_root: Path | None = None,
    compute_kit_site_packages: Path | None = None,
) -> dict[str, str]:
    workspace = Path(workspace).resolve(strict=True)
    raw_cache_root = Path(runtime_cache)
    try:
        cache_metadata = raw_cache_root.lstat()
        selected_cache_root = raw_cache_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SandboxError("runtime cache root is unavailable") from exc
    if (
        not raw_cache_root.is_absolute()
        or stat.S_ISLNK(cache_metadata.st_mode)
        or not stat.S_ISDIR(cache_metadata.st_mode)
        or cache_metadata.st_uid != os.getuid()
        or stat.S_IMODE(cache_metadata.st_mode) != 0o700
        or selected_cache_root == workspace
        or selected_cache_root.is_relative_to(workspace)
        or workspace.is_relative_to(selected_cache_root)
    ):
        raise SandboxError("runtime cache must be isolated from workspace")
    cache_environment = runtime_cache_environment_bindings(selected_cache_root)
    for key in (
        "HOME", "TMPDIR", "PI_LEAN_TOOLS_CACHE_DIR", "XDG_CACHE_HOME",
        "CLANG_MODULE_CACHE_PATH", "SWIFT_MODULECACHE_PATH",
        "SWIFTPM_MODULECACHE_OVERRIDE",
    ):
        selected = Path(cache_environment[key])
        selected.mkdir(mode=0o700, exist_ok=True)
        os.chmod(selected, 0o700)
    if (compute_kit_root is None) != (compute_kit_site_packages is None):
        raise SandboxError("compute kit root and site-packages must be supplied together")
    path = "/Users/ycz/.elan/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    python_environment: dict[str, str] = {}
    if compute_kit_root is not None and compute_kit_site_packages is not None:
        kit = Path(compute_kit_root).resolve(strict=True)
        site_packages = Path(compute_kit_site_packages).resolve(strict=True)
        if (
            not kit.is_dir()
            or kit.is_symlink()
            or not site_packages.is_dir()
            or site_packages.is_symlink()
            or site_packages.parent != kit
            or not (kit / "bin" / "python3").is_file()
        ):
            raise SandboxError("compute kit layout is invalid")
        path = f"{kit / 'bin'}:{path}"
        python_environment = {
            "PYTHONPATH": str(site_packages),
            "PYTHONNOUSERSITE": "1",
            "PYTHONSAFEPATH": "1",
            "PMW_COMPUTE_KIT_ROOT": str(kit),
        }
    return {
        **cache_environment,
        "PATH": path,
        "ELAN_HOME": "/Users/ycz/.elan",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PI_LEAN_TOOLS_LOOGLE_BIN": "/Users/ycz/Documents/loogle/.lake/build/bin/loogle",
        "PI_LEAN_TOOLS_LOOGLE_REMOTE": "off",
        "WORKSPACE": str(workspace),
        "LEAN_PROJECT": str(workspace),
        **python_environment,
    }


def run_sandboxed_probe(
    *,
    sandbox_exec: Path,
    profile: Path,
    command: Sequence[str],
    cwd: Path,
    environment: Mapping[str, str],
    timeout_seconds: int = 60,
    output_cap: int = 1_048_576,
) -> dict[str, object]:
    process = subprocess.Popen(
        [str(sandbox_exec), "-f", str(profile), *map(str, command)],
        cwd=cwd,
        env=dict(environment),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            stdout, stderr = process.communicate(timeout=2)
    return {
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "stdout": stdout[:output_cap].decode("utf-8", errors="replace"),
        "stderr": stderr[:output_cap].decode("utf-8", errors="replace"),
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "output_truncated": len(stdout) > output_cap or len(stderr) > output_cap,
    }
