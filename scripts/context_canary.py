#!/usr/bin/env python3
"""Explicit command boundary for the one direct-provider context canary."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from host.context_canary import (  # noqa: E402
    ContextCanaryError,
    ContextCanarySpec,
    preflight_context_canary,
    run_context_canary,
)
from host.context_probe import ContextProbeError  # noqa: E402


EXECUTION_CONFIRMATION = "EXECUTE_EXACTLY_ONE_CHARGED_CONTEXT_CANARY"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Preflight or consume the separately consented one-count/one-generation "
            "direct-OpenAI context canary."
        )
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser(
        "preflight",
        help="perform local checks only; makes zero network and model calls",
    )
    execute = subcommands.add_parser(
        "execute",
        help="consume the one authorized charged attempt with no retry",
    )
    execute.add_argument(
        "--confirm",
        required=True,
        help=f"must equal {EXECUTION_CONFIRMATION}",
    )
    arguments = parser.parse_args()
    try:
        spec = ContextCanarySpec.from_manifest(ROOT)
        if arguments.command == "preflight":
            result = preflight_context_canary(spec)
        else:
            if arguments.confirm != EXECUTION_CONFIRMATION:
                raise ContextCanaryError("charged-canary confirmation string mismatch")
            result = run_context_canary(spec)
    except (ContextCanaryError, ContextProbeError, OSError, ValueError) as exc:
        print(
            json.dumps(
                {
                    "schema": "PMW_CONTEXT_CANARY_COMMAND_RESULT_1",
                    "status": "BLOCKED_OR_FAILED",
                    "error": str(exc),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
