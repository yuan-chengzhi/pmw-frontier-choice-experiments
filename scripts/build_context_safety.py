#!/usr/bin/env python3
"""Build the owner-held runtime context-safety binding after a passed canary.

This command is local and makes no network or model call.  It refuses to write
unless the committed campaign-bound capability receipt passes the same strict
validator used by readiness.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
READINESS_PATH = ROOT / "scripts" / "readiness.py"
CHECKPOINT_TOKENS = 280_000
FINALIZE_TOKENS = 300_000
HARD_STOP_TOKENS = 325_000
EXPECTED_CAPABILITY = "OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_ULTRA_EFFORT"


def _readiness_module():
    spec = importlib.util.spec_from_file_location(
        "frontier_choice_readiness_for_safety", READINESS_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("readiness validator is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def canonical(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def build() -> tuple[Path, bytes]:
    readiness = _readiness_module()
    manifest = readiness.load_json(ROOT / "campaign.json")
    blockers: list[dict[str, str]] = []
    if not readiness._context_receipt(manifest, blockers):
        codes = ",".join(item["code"] for item in blockers)
        raise RuntimeError(f"trusted context receipt unavailable: {codes}")
    runtime = manifest["runtime"]
    receipt_value = runtime["context_capability_receipt_path"]
    output_value = runtime["context_safety_manifest_path"]
    receipt_path = (ROOT / receipt_value).resolve()
    output_path = (ROOT / output_value).resolve()
    receipt_path.relative_to(ROOT.resolve())
    output_path.relative_to(ROOT.resolve())
    receipt_raw = receipt_path.read_bytes()
    value = {
        "schema": "PMW_CONTEXT_SAFETY_MANIFEST_1",
        "thresholds": {
            "checkpoint_tokens": CHECKPOINT_TOKENS,
            "finalize_tokens": FINALIZE_TOKENS,
            "hard_stop_tokens": HARD_STOP_TOKENS,
        },
        "capability_receipt": {
            "path": os.path.relpath(receipt_path, output_path.parent),
            "sha256": hashlib.sha256(receipt_raw).hexdigest(),
            "expected_capability": EXPECTED_CAPABILITY,
        },
    }
    return output_path, canonical(value)


def write_exclusive_or_identical(path: Path, raw: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.read_bytes() != raw:
            raise RuntimeError("context safety output already exists with different bytes")
        os.chmod(path, 0o600)
        return
    descriptor, temporary = tempfile.mkstemp(prefix=".context-safety.", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    try:
        path, raw = build()
        if args.write:
            write_exclusive_or_identical(path, raw)
            print(f"wrote {path} sha256={hashlib.sha256(raw).hexdigest()}")
        else:
            print(raw.decode("utf-8"), end="")
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
