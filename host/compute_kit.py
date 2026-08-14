"""Pinned, campaign-local mathematical Python compute kit.

The runtime tree is deliberately outside Git while its complete construction
contract is tracked.  Exact wheel bytes are expanded by the dedicated builder;
this module verifies the resulting tree and the host interpreter before any
research session can be assembled.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
from typing import Mapping

from host.pi_session import FilePin, sha256_file, sha256_tree


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$")
MANIFEST_RELATIVE_PATH = PurePosixPath("compute-kit/manifest.json")
EXPECTED_SCHEMA = "PMW_FRONTIER_COMPUTE_KIT_1"
EXPECTED_EXTRACTION_POLICY = "SAFE_WHEEL_ROOT_AND_PURELIB_PLATLIB_ONLY_V1"
TOP_LEVEL_FIELDS = {"schema", "kit_id", "host", "layout", "packages", "smoke_contract"}
HOST_FIELDS = {
    "system", "machine", "python_implementation", "python_version",
    "python_tag", "python_soabi", "python_executable",
    "python_executable_sha256",
}
LAYOUT_FIELDS = {
    "runtime_relative_path", "cache_relative_path",
    "site_packages_relative_path", "bin_relative_path",
    "runtime_tree_sha256", "extraction_policy",
}
PACKAGE_FIELDS = {
    "distribution", "version", "imports", "wheel_filename", "wheel_bytes",
    "wheel_sha256", "wheel_url", "source_url", "license_expression",
    "license_file", "license_sha256",
}
SMOKE_FIELDS = {"networkx", "sympy", "python_sat"}
EXPECTED_DISTRIBUTION_IMPORTS = {
    "mpmath": ("mpmath",),
    "networkx": ("networkx",),
    "python-sat": ("pysat",),
    "six": ("six",),
    "sympy": ("sympy",),
}


class ComputeKitError(RuntimeError):
    """Stable fail-closed compute-kit validation error."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class ComputeKit:
    campaign_root: Path
    root: Path
    site_packages: Path
    bin_path: Path
    manifest: FilePin
    python: FilePin
    tree_sha256: str
    kit_id: str
    package_versions: Mapping[str, str]

    @property
    def identity(self) -> dict[str, object]:
        return {
            "schema": "PMW_FRONTIER_COMPUTE_KIT_PIN_1",
            "kit_id": self.kit_id,
            "manifest_path": self.manifest.path.relative_to(
                self.campaign_root
            ).as_posix(),
            "manifest_sha256": self.manifest.sha256,
            "runtime_path": str(self.root),
            "runtime_tree_sha256": self.tree_sha256,
            "python_path": str(self.python.path),
            "python_sha256": self.python.sha256,
            "site_packages_path": str(self.site_packages),
            "package_versions": dict(sorted(self.package_versions.items())),
        }

    def assert_identity(self, *, run_smoke: bool = False) -> None:
        observed = load_compute_kit(self.campaign_root, run_smoke=run_smoke)
        if observed.identity != self.identity:
            raise ComputeKitError("COMPUTE_KIT_IDENTITY_DRIFT")


def _strict_json(path: Path) -> tuple[dict[str, object], bytes]:
    try:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise ComputeKitError("COMPUTE_KIT_MANIFEST_UNSAFE")
        raw = path.read_bytes()
        if not raw or len(raw) > 1_048_576:
            raise ComputeKitError("COMPUTE_KIT_MANIFEST_UNSAFE")

        def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for key, value in items:
                if key in result:
                    raise ValueError("duplicate key")
                result[key] = value
            return result

        value = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError("float")),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("constant")),
        )
    except ComputeKitError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID") from exc
    if type(value) is not dict:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID")
    return value, raw


def _safe_relative(value: object, *, field: str) -> PurePosixPath:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", field)
    selected = PurePosixPath(value)
    if selected.is_absolute() or any(part in {"", ".", ".."} for part in selected.parts):
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", field)
    return selected


def load_manifest(campaign_root: Path) -> tuple[dict[str, object], FilePin]:
    root = Path(campaign_root)
    if not root.is_absolute() or not root.is_dir() or root.is_symlink():
        raise ComputeKitError("COMPUTE_KIT_CAMPAIGN_ROOT_INVALID")
    root = root.resolve(strict=True)
    path = root.joinpath(*MANIFEST_RELATIVE_PATH.parts)
    value, raw = _strict_json(path)
    if set(value) != TOP_LEVEL_FIELDS or value.get("schema") != EXPECTED_SCHEMA:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "top-level")
    if type(value.get("kit_id")) is not str or SAFE_NAME_RE.fullmatch(value["kit_id"]) is None:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "kit_id")

    host = value.get("host")
    layout = value.get("layout")
    packages = value.get("packages")
    smoke = value.get("smoke_contract")
    if (
        type(host) is not dict or set(host) != HOST_FIELDS
        or type(layout) is not dict or set(layout) != LAYOUT_FIELDS
        or type(packages) is not list or not packages
        or type(smoke) is not dict or set(smoke) != SMOKE_FIELDS
        or any(type(item) is not str or not item for item in smoke.values())
    ):
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "shape")
    assert type(host) is dict and type(layout) is dict and type(packages) is list
    if (
        host.get("system") != "Darwin"
        or host.get("machine") != "arm64"
        or host.get("python_implementation") != "CPython"
        or host.get("python_tag") != "cp311"
        or type(host.get("python_version")) is not str
        or type(host.get("python_soabi")) is not str
        or type(host.get("python_executable")) is not str
        or not Path(host["python_executable"]).is_absolute()
        or type(host.get("python_executable_sha256")) is not str
        or SHA256_RE.fullmatch(host["python_executable_sha256"]) is None
        or layout.get("extraction_policy") != EXPECTED_EXTRACTION_POLICY
        or type(layout.get("runtime_tree_sha256")) is not str
        or SHA256_RE.fullmatch(layout["runtime_tree_sha256"]) is None
    ):
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "host/layout")
    for field in (
        "runtime_relative_path", "cache_relative_path",
        "site_packages_relative_path", "bin_relative_path",
    ):
        _safe_relative(layout.get(field), field=field)

    names: list[str] = []
    wheels: list[str] = []
    for item in packages:
        if type(item) is not dict or set(item) != PACKAGE_FIELDS:
            raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "package shape")
        name = item.get("distribution")
        imports = item.get("imports")
        filename = item.get("wheel_filename")
        if (
            type(name) is not str or SAFE_NAME_RE.fullmatch(name) is None
            or type(item.get("version")) is not str or not item["version"]
            or type(imports) is not list or not imports
            or any(type(entry) is not str or SAFE_NAME_RE.fullmatch(entry) is None for entry in imports)
            or type(filename) is not str or SAFE_NAME_RE.fullmatch(filename) is None
            or not filename.endswith(".whl")
            or type(item.get("wheel_bytes")) is not int or item["wheel_bytes"] <= 0
            or type(item.get("wheel_sha256")) is not str
            or SHA256_RE.fullmatch(item["wheel_sha256"]) is None
            or type(item.get("wheel_url")) is not str
            or not item["wheel_url"].startswith("https://files.pythonhosted.org/")
            or type(item.get("source_url")) is not str
            or not item["source_url"].startswith("https://pypi.org/project/")
            or type(item.get("license_expression")) is not str
            or not item["license_expression"]
            or type(item.get("license_file")) is not str
            or type(item.get("license_sha256")) is not str
            or SHA256_RE.fullmatch(item["license_sha256"]) is None
        ):
            raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "package value")
        _safe_relative(item["license_file"], field="license_file")
        names.append(name)
        wheels.append(filename)
    if names != sorted(names) or len(names) != len(set(names)) or len(wheels) != len(set(wheels)):
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "package ordering")
    observed_imports = {
        item["distribution"]: tuple(item["imports"])
        for item in packages
        if type(item) is dict
    }
    if observed_imports != EXPECTED_DISTRIBUTION_IMPORTS:
        raise ComputeKitError("COMPUTE_KIT_MANIFEST_INVALID", "frozen package set")

    pin = FilePin(path.resolve(strict=True), hashlib.sha256(raw).hexdigest())
    return value, pin


def _assert_read_only_tree(root: Path) -> None:
    entries = (root, *sorted(root.rglob("*")))
    for path in entries:
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not (
            stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)
        ):
            raise ComputeKitError("COMPUTE_KIT_RUNTIME_UNSAFE")
        if metadata.st_mode & 0o222:
            raise ComputeKitError("COMPUTE_KIT_RUNTIME_WRITABLE", str(path))


def _host_probe(python: FilePin) -> dict[str, str]:
    script = (
        "import json,platform,sys,sysconfig;"
        "print(json.dumps({'system':platform.system(),'machine':platform.machine(),"
        "'implementation':platform.python_implementation(),"
        "'version':platform.python_version(),'tag':f'cp{sys.version_info.major}{sys.version_info.minor}',"
        "'soabi':sysconfig.get_config_var('SOABI')},sort_keys=True))"
    )
    try:
        completed = subprocess.run(
            [str(python.path), "-I", "-S", "-c", script],
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        value = json.loads(completed.stdout.decode("utf-8", errors="strict"))
    except (OSError, subprocess.TimeoutExpired, UnicodeError, json.JSONDecodeError) as exc:
        raise ComputeKitError("COMPUTE_KIT_PYTHON_PROBE_FAILED") from exc
    if completed.returncode != 0 or type(value) is not dict:
        raise ComputeKitError("COMPUTE_KIT_PYTHON_PROBE_FAILED")
    return value


def smoke_compute_kit(kit: ComputeKit) -> None:
    script = r'''
import json, sys
assert sys.flags.no_site == 1
sys.path.insert(0, sys.argv[1])
expected = json.loads(sys.argv[2])
import mpmath
import networkx as nx
import pysat
import six
import sympy as sp
from pysat.solvers import Solver
assert {
    "mpmath": mpmath.__version__,
    "networkx": nx.__version__,
    "python-sat": pysat.__version__,
    "six": six.__version__,
    "sympy": sp.__version__,
} == expected
triangle = nx.cycle_graph(3)
assert (triangle.number_of_nodes(), triangle.number_of_edges()) == (3, 3)
x = sp.symbols("x")
assert sp.factor(x**2 - 1) == (x - 1) * (x + 1)
with Solver(name="glucose4", bootstrap_with=[[1], [-1]]) as solver:
    assert solver.solve() is False
with Solver(name="glucose4", bootstrap_with=[[1, 2], [-1]]) as solver:
    assert solver.solve() is True and solver.get_model() is not None
print(json.dumps({"networkx": nx.__version__, "sympy": sp.__version__, "sat": "PASS"}, sort_keys=True))
'''
    try:
        completed = subprocess.run(
            [
                str(kit.bin_path / "python3"), "-I", "-c", script,
                str(kit.site_packages),
                json.dumps(dict(kit.package_versions), sort_keys=True),
            ],
            env={
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ComputeKitError("COMPUTE_KIT_SMOKE_FAILED") from exc
    if completed.returncode != 0:
        detail = completed.stderr[:4096].decode("utf-8", errors="replace")
        raise ComputeKitError("COMPUTE_KIT_SMOKE_FAILED", detail)


def load_compute_kit(campaign_root: Path, *, run_smoke: bool = True) -> ComputeKit:
    root = Path(campaign_root).resolve(strict=True)
    manifest, manifest_pin = load_manifest(root)
    host = manifest["host"]
    layout = manifest["layout"]
    packages = manifest["packages"]
    assert type(host) is dict and type(layout) is dict and type(packages) is list
    python_path = Path(host["python_executable"]).resolve(strict=True)
    python_pin = FilePin(python_path, host["python_executable_sha256"])
    try:
        python_pin.verify()
    except (OSError, ValueError) as exc:
        raise ComputeKitError("COMPUTE_KIT_PYTHON_DRIFT") from exc
    if not os.access(python_path, os.X_OK):
        raise ComputeKitError("COMPUTE_KIT_PYTHON_DRIFT")
    probe = _host_probe(python_pin)
    expected_probe = {
        "system": host["system"],
        "machine": host["machine"],
        "implementation": host["python_implementation"],
        "version": host["python_version"],
        "tag": host["python_tag"],
        "soabi": host["python_soabi"],
    }
    if probe != expected_probe or platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ComputeKitError("COMPUTE_KIT_HOST_DRIFT")

    runtime_relative = _safe_relative(
        layout["runtime_relative_path"], field="runtime_relative_path"
    )
    runtime = root.joinpath(*runtime_relative.parts)
    if not runtime.is_dir() or runtime.is_symlink() or runtime.resolve(strict=True) != runtime:
        raise ComputeKitError("COMPUTE_KIT_RUNTIME_UNAVAILABLE")
    _assert_read_only_tree(runtime)
    try:
        observed_tree = sha256_tree(runtime)
    except (OSError, ValueError) as exc:
        raise ComputeKitError("COMPUTE_KIT_TREE_INVALID") from exc
    if observed_tree != layout["runtime_tree_sha256"]:
        raise ComputeKitError("COMPUTE_KIT_TREE_DRIFT")
    site_relative = _safe_relative(
        layout["site_packages_relative_path"], field="site_packages_relative_path"
    )
    bin_relative = _safe_relative(layout["bin_relative_path"], field="bin_relative_path")
    site_packages = runtime.joinpath(*site_relative.parts)
    bin_path = runtime.joinpath(*bin_relative.parts)
    if not site_packages.is_dir() or not bin_path.is_dir():
        raise ComputeKitError("COMPUTE_KIT_LAYOUT_DRIFT")
    wrapper = bin_path / "python3"
    if not wrapper.is_file() or wrapper.is_symlink() or not os.access(wrapper, os.X_OK):
        raise ComputeKitError("COMPUTE_KIT_LAYOUT_DRIFT")
    versions = {
        item["distribution"]: item["version"]
        for item in packages
        if type(item) is dict
    }
    for item in packages:
        assert type(item) is dict
        license_path = site_packages.joinpath(
            *_safe_relative(item["license_file"], field="license_file").parts
        )
        if (
            not license_path.is_file()
            or license_path.is_symlink()
            or sha256_file(license_path) != item["license_sha256"]
        ):
            raise ComputeKitError("COMPUTE_KIT_LICENSE_DRIFT", item["distribution"])
    kit = ComputeKit(
        campaign_root=root,
        root=runtime,
        site_packages=site_packages,
        bin_path=bin_path,
        manifest=manifest_pin,
        python=python_pin,
        tree_sha256=observed_tree,
        kit_id=manifest["kit_id"],
        package_versions=versions,
    )
    if run_smoke:
        smoke_compute_kit(kit)
    return kit
