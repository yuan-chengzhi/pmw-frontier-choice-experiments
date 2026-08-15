#!/usr/bin/env python3
"""Reproduce the tracked context-safety policy from its catalog authority.

This command is offline.  It neither probes the ChatGPT account route nor
turns the public model catalog into a route-capacity observation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from host.context_authority import (  # noqa: E402
    AUTHORITY_RELATIVE_PATH,
    SAFETY_RELATIVE_PATH,
    SAFETY_SCHEMA,
    THRESHOLD_DERIVATION,
    load_context_authority,
)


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
    authority = load_context_authority(ROOT)
    value = {
        "schema": SAFETY_SCHEMA,
        "context_authority": {
            "path": AUTHORITY_RELATIVE_PATH,
            "sha256": authority.authority_sha256,
        },
        "threshold_derivation": THRESHOLD_DERIVATION,
        "thresholds": {
            "checkpoint_tokens": authority.thresholds.checkpoint_tokens,
            "finalize_tokens": authority.thresholds.finalize_tokens,
            "hard_stop_tokens": authority.thresholds.hard_stop_tokens,
        },
    }
    return ROOT / SAFETY_RELATIVE_PATH, canonical(value)


def write_exclusive_or_identical(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.read_bytes() != raw:
            raise RuntimeError("tracked context safety differs from derived bytes")
        return
    descriptor, temporary = tempfile.mkstemp(prefix=".context-safety.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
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
            print(f"verified {path} sha256={hashlib.sha256(raw).hexdigest()}")
        else:
            print(raw.decode("utf-8"), end="")
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
