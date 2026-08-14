#!/usr/bin/env python3
"""Explicit command boundary for the one Pi/OpenAI-Codex OAuth canary."""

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
    context_canary_consent_template,
    preflight_context_canary,
    run_context_canary,
)
from host.context_probe import ContextProbeError  # noqa: E402


EXECUTION_CONFIRMATION = "EXECUTE_EXACTLY_ONE_OAUTH_CONTEXT_CANARY"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Preflight or consume the separately consented one-generation "
            "Pi RPC OpenAI-Codex OAuth context canary."
        )
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser(
        "preflight",
        help="perform local checks only; makes zero network and model calls",
    )
    consent = subcommands.add_parser(
        "consent-template",
        help="print an exact local template; makes zero network and model calls",
    )
    consent.add_argument(
        "--acknowledge-chatgpt-account-usage",
        action="store_true",
        help="set the explicit account-usage acknowledgement in printed JSON",
    )
    execute = subcommands.add_parser(
        "execute",
        help="consume the one authorized OAuth-account attempt with no retry",
    )
    execute.add_argument(
        "--confirm",
        required=True,
        help=f"must equal {EXECUTION_CONFIRMATION}",
    )
    arguments = parser.parse_args()
    try:
        spec = ContextCanarySpec.from_manifest(ROOT)
        if arguments.command == "consent-template":
            result = context_canary_consent_template(
                spec,
                acknowledges_chatgpt_account_usage=(
                    arguments.acknowledge_chatgpt_account_usage
                ),
            )
        elif arguments.command == "preflight":
            result = preflight_context_canary(spec)
        else:
            if arguments.confirm != EXECUTION_CONFIRMATION:
                raise ContextCanaryError("OAuth-canary confirmation string mismatch")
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
