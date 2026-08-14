"""macOS Seatbelt profiles for route-neutral research tools and verifiers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
from typing import Iterable, Mapping, Sequence


class SandboxError(RuntimeError):
    pass


def _literal(value: Path | str) -> str:
    return json.dumps(os.fspath(value), ensure_ascii=False)


def seatbelt_profile(
    *,
    write_roots: Iterable[Path],
    denied_read_roots: Iterable[Path],
    protected_read_roots: Iterable[Path] = (),
    allowed_read_roots: Iterable[Path] = (),
    network: bool,
) -> str:
    writes = tuple(dict.fromkeys(Path(item).resolve(strict=True) for item in write_roots))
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
    compute_kit_root: Path | None = None,
    compute_kit_site_packages: Path | None = None,
) -> dict[str, str]:
    workspace = Path(workspace).resolve(strict=True)
    home = workspace / ".home"
    temporary = workspace / ".tmp"
    cache = workspace / ".pi-lean-tools-cache"
    for selected in (home, temporary, cache):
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
        "HOME": str(home),
        "TMPDIR": str(temporary),
        "PATH": path,
        "ELAN_HOME": "/Users/ycz/.elan",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PI_LEAN_TOOLS_CACHE_DIR": str(cache),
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
