#!/usr/bin/env python3
"""Offline authorization controls and one-shot frontier treatment entrypoint.

``consent-template``, ``authorize``, and ``preflight`` make zero network and
zero model calls.  ``run`` is the sole charged path and requires both an exact
owner-held billing-consent file and a separate command-line consumption
confirmation.  There is no retry or replacement command.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from host.launch import (  # noqa: E402
    LaunchError,
    LaunchSpec,
    build_authorization,
    consent_template,
    launch_authorized_treatment,
    preflight_authorized_launch,
    write_authorization,
)
from host.pi_session import FilePin, sha256_file, sha256_tree  # noqa: E402
from host.predecessor_import import (  # noqa: E402
    PREDECESSORS,
    load_predecessor_import,
)
from host.runtime_setup import (  # noqa: E402
    GitSourcePin,
    PiRuntimeInputs,
    RuntimeSetupSpec,
    assemble_zero_model_runtime,
)


def _pretty(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _load_manifest() -> dict[str, Any]:
    try:
        value = json.loads((ROOT / "campaign.json").read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise LaunchError("CAMPAIGN_LAUNCH_CONTRACT_INVALID") from exc
    if type(value) is not dict:
        raise LaunchError("CAMPAIGN_LAUNCH_CONTRACT_INVALID")
    return value


def _path(value: object, *, label: str) -> Path:
    if type(value) is not str or not value:
        raise LaunchError("RUNTIME_INPUT_MANIFEST_INCOMPLETE", label)
    selected = Path(value)
    if not selected.is_absolute():
        raise LaunchError("RUNTIME_INPUT_MANIFEST_INCOMPLETE", label)
    return selected


def _pin(path: Path, *, owner_only: bool = False) -> FilePin:
    try:
        return FilePin(path.resolve(strict=True), sha256_file(path), owner_only=owner_only)
    except (OSError, ValueError) as exc:
        raise LaunchError("RUNTIME_INPUT_UNAVAILABLE", path.name) from exc


def _runtime_factory(spec: LaunchSpec):
    manifest = _load_manifest()
    runtime = manifest.get("runtime")
    if type(runtime) is not dict:
        raise LaunchError("RUNTIME_INPUT_MANIFEST_INCOMPLETE", "runtime")
    required = {
        "node_path",
        "pi_resolved_cli_path",
        "pi_config_dir",
        "sandbox_exec_path",
        "loogle_bin_path",
        "lean_package_source",
        "mathlib_git_commit",
    }
    missing = sorted(required - set(runtime))
    if missing:
        raise LaunchError(
            "RUNTIME_INPUT_MANIFEST_INCOMPLETE", ",".join(missing)
        )
    node = _path(runtime["node_path"], label="node_path")
    pi_cli = _path(runtime["pi_resolved_cli_path"], label="pi_resolved_cli_path")
    pi_root = pi_cli.parent.parent
    config = _path(runtime["pi_config_dir"], label="pi_config_dir")
    sandbox = _path(runtime["sandbox_exec_path"], label="sandbox_exec_path")
    loogle = _path(runtime["loogle_bin_path"], label="loogle_bin_path")
    packages = _path(runtime["lean_package_source"], label="lean_package_source")
    mathlib_commit = runtime["mathlib_git_commit"]
    if type(mathlib_commit) is not str:
        raise LaunchError("RUNTIME_INPUT_MANIFEST_INCOMPLETE", "mathlib_git_commit")
    try:
        installation_hash = sha256_tree(pi_root)
    except (OSError, ValueError) as exc:
        raise LaunchError("RUNTIME_INPUT_UNAVAILABLE", "Pi installation") from exc
    inputs = PiRuntimeInputs(
        node=_pin(node),
        pi_installation_root=pi_root.resolve(strict=True),
        pi_installation_tree_sha256=installation_hash,
        settings=_pin(config / "settings.json", owner_only=True),
        models=tuple(
            _pin(config / name, owner_only=True)
            for name in ("models-store.json", "models.json")
        ),
        credential=_pin(config / "auth.json", owner_only=True),
        pi_config_dir=config.resolve(strict=True),
        sandbox_exec=_pin(sandbox),
        loogle_bin=_pin(loogle),
        lean_package_source=packages.resolve(strict=True),
        mathlib_commit=mathlib_commit,
    )
    preflight = preflight_authorized_launch(spec)
    spec.run_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(spec.run_root.parent, 0o700)
    context_safety = _pin(spec.context_safety_path, owner_only=False)
    predecessor_records = None
    if spec.treatment in PREDECESSORS:
        predecessor_records = tuple(
            load_predecessor_import(ROOT, spec.treatment)["records"]
        )
    runtime_spec = RuntimeSetupSpec(
        campaign=GitSourcePin(ROOT.resolve(strict=True), preflight["campaign_git_head"]),
        run_root=spec.run_root,
        life_ids=tuple(preflight["life_ids"]),
        runtime=inputs,
        context_safety_manifest=context_safety,
        eligible_target_ids=(
            (str(preflight["fixed_target_id"]),)
            if preflight["fixed_target_id"] is not None
            else None
        ),
        barrier_id=f"s0-barrier/{spec.treatment.lower()}",
        predecessor_records=predecessor_records,
    )
    return assemble_zero_model_runtime(runtime_spec)


def _confirmation(treatment: str) -> str:
    maximum = 516 if treatment == "C0" else 2_064
    return (
        f"CONSUME-{treatment}-ONCE-UP-TO-{maximum}-"
        "PRE-HTTP-GENERATION-REQUEST-ATTEMPTS"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("consent-template", "authorize", "preflight", "run"):
        child = subparsers.add_parser(name)
        child.add_argument("treatment", choices=("C0", "M01", "M02", "M03", "M04"))
        if name == "authorize":
            child.add_argument("--write", action="store_true")
        if name == "run":
            child.add_argument("--confirmation", required=True)
    args = parser.parse_args(argv)
    try:
        launch_spec = LaunchSpec.from_manifest(ROOT, args.treatment)
        if args.command == "consent-template":
            value = consent_template(launch_spec)
            print(_pretty(value), end="")
            print(
                f"Template is non-authorizing. After explicit approval, set the acknowledgement to true and save mode 0600 at {launch_spec.billing_consent_path}.",
                file=sys.stderr,
            )
            return 0
        if args.command == "authorize":
            value = (
                write_authorization(launch_spec)
                if args.write
                else build_authorization(launch_spec)
            )
            print(_pretty(value), end="")
            return 0
        if args.command == "preflight":
            print(_pretty(preflight_authorized_launch(launch_spec)), end="")
            return 0
        expected = _confirmation(args.treatment)
        if args.confirmation != expected:
            raise LaunchError(
                "LAUNCH_CONSUMPTION_CONFIRMATION_INVALID",
                f"required exact value: {expected}",
            )
        settlement = asyncio.run(
            launch_authorized_treatment(
                launch_spec,
                runtime_factory=lambda: _runtime_factory(launch_spec),
            )
        )
        print(_pretty(settlement), end="")
        return 0
    except LaunchError as exc:
        print(json.dumps({
            "schema": "PMW_FRONTIER_EXPERIMENT_COMMAND_FAILURE_1",
            "status": "BLOCKED",
            "zero_model_calls_before_authorized_run": True,
            "code": exc.code,
            "detail": exc.detail,
        }, ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("BLOCKED: interrupted; inspect consumption and settlement markers", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
