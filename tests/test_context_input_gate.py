from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension" / "context-status.ts"
PI_PACKAGE = Path(
    "/Users/ycz/.local/lib/node_modules/@earendil-works/pi-coding-agent"
)


def compact_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


NODE_PRELUDE = r"""
import { pathToFileURL } from "node:url";
import { join } from "node:path";

const [extensionPath, piPackage, workspace] = process.argv.slice(2);
const loader = await import(pathToFileURL(join(
  piPackage, "dist", "core", "extensions", "loader.js",
)).href);
const model = {
  provider: "openai-codex",
  id: "gpt-5.6-sol",
  api: "openai-codex-responses",
  baseUrl: "https://chatgpt.com/backend-api",
};
const toolNames = ["context_status", "bash", "pmw_get"];
const toolDefinitions = toolNames.map((name) => ({
  name,
  description: `fixed ${name}`,
  parameters: {type: "object", properties: {}, additionalProperties: false},
  promptGuidelines: [],
  sourceInfo: {source: "extension", path: extensionPath},
}));
const loaded = await loader.loadExtensions([extensionPath], workspace);
if (loaded.errors.length !== 0 || loaded.extensions.length !== 1) {
  throw new Error(JSON.stringify(loaded.errors));
}
const extension = loaded.extensions[0];
const contextStatusTool = new Map(extension.tools).get("context_status")?.definition;
if (contextStatusTool === undefined) throw new Error("context_status tool missing");
const entries = [];
loaded.runtime.appendEntry = (customType, data) => entries.push({customType, data});
loaded.runtime.getActiveTools = () => toolNames;
loaded.runtime.getAllTools = () => toolDefinitions;
const one = (event) => {
  const handlers = extension.handlers.get(event) ?? [];
  if (handlers.length !== 1) throw new Error(`handler mismatch ${event}`);
  return handlers[0];
};
let abortCalls = 0;
let usedTokens = 10;
let contextWindow = 1050000;
let fetchCalls = 0;
globalThis.fetch = async () => {
  fetchCalls += 1;
  throw new Error("network forbidden in offline context-gate tests");
};
const ctx = {
  cwd: workspace,
  model,
  getContextUsage: () => ({
    tokens: usedTokens,
    contextWindow,
    percent: usedTokens / contextWindow * 100,
  }),
  getSystemPrompt: () => "fixed system prompt",
  abort: () => { abortCalls += 1; },
};
const setUsage = (tokens, window = 1050000) => {
  usedTokens = tokens;
  contextWindow = window;
};
const user = {
  role: "user",
  content: [{type: "text", text: "证明 λ，中文 🧮"}],
  timestamp: 1,
};
const payload = {
  model: "gpt-5.6-sol",
  reasoning: {effort: "max"},
  instructions: "fixed system prompt",
  input: [{role: "user", content: "证明 λ，中文 🧮"}],
  tools: toolDefinitions.map((tool) => ({
    type: "function",
    name: tool.name,
    description: tool.description,
    parameters: tool.parameters,
    strict: null,
  })),
  stream: true,
};
const providerStaticBytes = Buffer.byteLength(JSON.stringify({
  instructions: payload.instructions,
  tools: payload.tools,
}), "utf8");
const initialStructuralMargin = 8192 + payload.input.length * 1024;
const fullPayloadBytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
const assistant = (overrides = {}) => ({
  role: "assistant",
  provider: "openai-codex",
  api: "openai-codex-responses",
  model: "gpt-5.6-sol",
  content: [{type: "text", text: "result"}],
  stopReason: "stop",
  usage: {
    input: 100,
    cacheRead: 0,
    cacheWrite: 0,
    output: 100,
    totalTokens: 200,
    cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
  },
  timestamp: 2,
  ...overrides,
});
"""


class ContextInputAuthorityGateTests(unittest.TestCase):
    def _run(
        self,
        body: str,
        *,
        authority_overrides: dict[str, object] | None = None,
        snapshot_overrides: dict[str, object] | None = None,
        safety_overrides: dict[str, object] | None = None,
        expected_returncode: int = 0,
    ) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            claim_scope = (
                "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_"
                "OAUTH_ROUTE_ACCEPTANCE"
            )
            snapshot: dict[str, object] = {
                "schema": "PMW_OPENAI_OFFICIAL_MODEL_SPEC_SNAPSHOT_1",
                "publisher": "OpenAI",
                "source_url": (
                    "https://developers.openai.com/api/docs/models/gpt-5.6-sol"
                ),
                "retrieved_on": "2026-08-15",
                "model_id": "gpt-5.6-sol",
                "limits": {
                    "context_window_tokens": 1_050_000,
                    "maximum_input_tokens": 922_000,
                    "maximum_output_tokens": 128_000,
                },
                "supported_reasoning_efforts": [
                    "none", "low", "medium", "high", "xhigh", "max"
                ],
                "claim_scope": claim_scope,
            }
            snapshot.update(snapshot_overrides or {})
            snapshot_raw = compact_json(snapshot)
            snapshot_path = (
                root / "evidence" / "openai-model-spec"
                / "gpt-5.6-sol-2026-08-15.json"
            )
            snapshot_path.parent.mkdir(parents=True)
            snapshot_path.write_bytes(snapshot_raw)
            authority: dict[str, object] = {
                "schema": "PMW_CONTEXT_AUTHORITY_1",
                "authority_kind": "OPENAI_PUBLIC_MODEL_CATALOG_SPEC",
                "catalog_snapshot": {
                    "path": (
                        "evidence/openai-model-spec/"
                        "gpt-5.6-sol-2026-08-15.json"
                    ),
                    "sha256": hashlib.sha256(snapshot_raw).hexdigest(),
                },
                "claim_scope": claim_scope,
                "model": {
                    "publisher": "OpenAI",
                    "model_id": "gpt-5.6-sol",
                    "limits": {
                        "context_window_tokens": 1_050_000,
                        "maximum_input_tokens": 922_000,
                        "maximum_output_tokens": 128_000,
                    },
                    "required_reasoning_effort": "max",
                },
                "route_capacity": {
                    "route": "CHATGPT_ACCOUNT_OAUTH_OPENAI_CODEX_RESPONSES",
                    "capacity_canary_required": False,
                    "capacity_canary_observed": False,
                    "acceptance_claimed": False,
                    "risk_disposition": "EXPLICIT_LAUNCH_CONSENT_REQUIRED",
                    "observed_route_evidence": {
                        "v6_canary_accepted_input_tokens": 345_000,
                        "m02_last_accepted_provider_input_tokens": 367_188,
                        "m02_next_request_rejected": (
                            "PROVIDER_REPORTED_INPUT_EXCEEDS_MODEL_CONTEXT_"
                            "WINDOW"
                        ),
                        "evidence_scope": (
                            "POINT_OBSERVATIONS_NOT_A_GUARANTEED_STABLE_CEILING"
                        ),
                    },
                    "operational_input_ceiling_tokens": 360_000,
                },
            }
            authority.update(authority_overrides or {})
            authority_raw = compact_json(authority)
            authority_path = root / "policy" / "context-authority.json"
            authority_path.parent.mkdir(parents=True)
            authority_path.write_bytes(authority_raw)
            safety = {
                "schema": "PMW_CONTEXT_SAFETY_MANIFEST_2",
                "context_authority": {
                    "path": "policy/context-authority.json",
                    "sha256": hashlib.sha256(authority_raw).hexdigest(),
                },
                "threshold_derivation": (
                    "CHECKPOINT_OPERATIONAL_INPUT_MINUS_RESERVE_FINALIZE_"
                    "MINUS_HALF_RESERVE_HARD_OPERATIONAL_INPUT_FROM_MEASURED_"
                    "ROUTE_EVIDENCE"
                ),
                "thresholds": {
                    "checkpoint_tokens": 300_000,
                    "finalize_tokens": 330_000,
                    "hard_stop_tokens": 360_000,
                },
            }
            safety.update(safety_overrides or {})
            safety_raw = compact_json(safety)
            safety_path = root / "policy" / "context-safety.json"
            safety_path.write_bytes(safety_raw)
            auth_raw = compact_json({
                "openai-codex": {
                    "type": "oauth",
                    "access": "fixture-access",
                    "refresh": "fixture-refresh",
                    "expires": 4_102_444_800_000,
                    "accountId": "fixture-account",
                }
            })
            auth_path = root / "auth.json"
            auth_path.write_bytes(auth_raw)
            auth_path.chmod(0o600)
            env = {
                **os.environ,
                "NODE_NO_WARNINGS": "1",
                "PMW_CONTEXT_SAFETY_MANIFEST": str(safety_path),
                "PMW_CONTEXT_SAFETY_MANIFEST_SHA256": hashlib.sha256(
                    safety_raw
                ).hexdigest(),
                "PMW_CONTEXT_AUTHORITY_PATH": str(authority_path),
                "PMW_CONTEXT_AUTHORITY_SHA256": hashlib.sha256(
                    authority_raw
                ).hexdigest(),
                "PI_CODING_AGENT_DIR": str(root),
                "PMW_PI_AUTH_FILE_PATH": str(auth_path),
                "PMW_PI_AUTH_FILE_SHA256": hashlib.sha256(auth_raw).hexdigest(),
            }
            probe = subprocess.run(
                [
                    "/usr/local/bin/node",
                    "--input-type=module",
                    "-",
                    str(EXTENSION),
                    str(PI_PACKAGE),
                    str(root),
                ],
                cwd=ROOT,
                env=env,
                input=NODE_PRELUDE + body,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
            if probe.returncode != expected_returncode:
                self.fail(f"OAuth context-gate probe failed: {probe.stderr}")
            if expected_returncode != 0:
                return {
                    "returncode": probe.returncode,
                    "stdout": probe.stdout,
                    "stderr": probe.stderr,
                }
            return json.loads(probe.stdout)

    def test_context_status_reports_authority_scope_without_route_claim(self) -> None:
        result = self._run(
            r"""
setUsage(300000);
const toolResult = await contextStatusTool.execute(
  "status-call", {}, undefined, undefined, ctx,
);
console.log(toolResult.content[0].text);
"""
        )
        self.assertEqual(result["schema"], "PMW_CONTEXT_STATUS_2")
        self.assertEqual(result["status"], "CHECKPOINT_NOW")
        self.assertEqual(result["used_tokens"], 300_000)
        self.assertEqual(result["context_window_tokens"], 1_050_000)
        self.assertTrue(result["context_authority_trusted"])
        self.assertEqual(
            result["context_authority_claim_scope"],
            "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_"
            "OAUTH_ROUTE_ACCEPTANCE",
        )
        self.assertFalse(result["route_capacity_acceptance_claimed"])
        self.assertEqual(
            result["thresholds"],
            {
                "checkpoint_tokens": 300_000,
                "finalize_tokens": 330_000,
                "hard_stop_tokens": 360_000,
            },
        )
        self.assertEqual(result["configuration_source"], "TRACKED_CONTEXT_AUTHORITY")

    def test_initial_request_adds_static_upper_bound_and_persists_usage(self) -> None:
        result = self._run(
            r"""
setUsage(100);
const contextResult = await one("context")({type: "context", messages: [user]}, ctx);
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
console.log(JSON.stringify({
  contextResult: contextResult ?? null,
  payloadResult: payloadResult ?? null,
  entries,
  abortCalls,
  fetchCalls,
  providerStaticBytes,
  fullPayloadBytes,
  initialStructuralMargin,
}));
"""
        )
        self.assertIsNone(result["contextResult"])
        self.assertIsNone(result["payloadResult"])
        self.assertEqual(result["abortCalls"], 0)
        self.assertEqual(result["fetchCalls"], 0)
        self.assertEqual(
            [row["customType"] for row in result["entries"]],
            ["pmw-context-input-proof", "pmw-context-provider-usage-proof"],
        )
        estimate = result["entries"][0]["data"]
        self.assertEqual(estimate["pi_context_usage_tokens"], 100)
        self.assertEqual(
            estimate["provider_static_surface_utf8_bytes"],
            result["providerStaticBytes"],
        )
        self.assertEqual(
            estimate["full_provider_payload_utf8_bytes"],
            result["fullPayloadBytes"],
        )
        self.assertIsNone(estimate["baseline_provider_input_tokens"])
        self.assertEqual(estimate["appended_input_items"], 1)
        self.assertEqual(
            estimate["structural_margin_tokens"],
            result["initialStructuralMargin"],
        )
        self.assertEqual(
            estimate["conservative_input_upper_bound_tokens"],
            result["fullPayloadBytes"] + result["initialStructuralMargin"],
        )
        self.assertEqual(
            estimate["method"],
            "FULL_PROVIDER_PAYLOAD_UTF8_PLUS_STRUCTURAL_MARGIN",
        )
        self.assertRegex(estimate["authority_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            estimate["context_authority_claim_scope"],
            "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_"
            "OAUTH_ROUTE_ACCEPTANCE",
        )
        self.assertFalse(estimate["route_capacity_acceptance_claimed"])
        self.assertNotIn("capability_receipt_sha256", estimate)
        usage = result["entries"][1]["data"]
        self.assertEqual(usage["provider_input_tokens"], 100)
        self.assertEqual(
            usage["status"], "WITHIN_CAP_AND_PRE_DISPATCH_BOUND"
        )
        self.assertLessEqual(
            usage["provider_input_minus_pre_dispatch_upper_bound_tokens"], 0
        )
        self.assertEqual(
            usage["measurement_authority"],
            "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
        )
        self.assertEqual(usage["authority_sha256"], estimate["authority_sha256"])
        self.assertFalse(usage["route_capacity_acceptance_claimed"])

    def test_later_request_uses_exact_provider_baseline_without_double_count(self) -> None:
        result = self._run(
            r"""
setUsage(100);
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
setUsage(359999);
await one("context")({type: "context", messages: [user]}, ctx);
const advanced = {
  ...payload,
  input: [
    ...payload.input,
    {role: "assistant", content: [{type: "output_text", text: "result"}]},
  ],
};
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload: advanced}, ctx,
);
console.log(JSON.stringify({payloadResult: payloadResult ?? null, entries, abortCalls}));
"""
        )
        self.assertIsNone(result["payloadResult"])
        self.assertEqual(result["abortCalls"], 0)
        estimate = result["entries"][-1]["data"]
        self.assertEqual(estimate["pi_context_usage_tokens"], 359_999)
        self.assertEqual(estimate["baseline_provider_input_tokens"], 100)
        self.assertEqual(estimate["appended_input_items"], 1)
        self.assertGreater(estimate["appended_input_utf8_bytes"], 0)
        self.assertEqual(estimate["structural_margin_tokens"], 5_120)
        self.assertEqual(
            estimate["replayed_provider_output_reserve_tokens"], 100
        )
        self.assertEqual(
            estimate["conservative_input_upper_bound_tokens"],
            100 + 100 + estimate["appended_input_utf8_bytes"] + 5_120,
        )
        self.assertEqual(
            estimate["method"],
            "PROVIDER_INPUT_BASELINE_PLUS_MONOTONE_SUFFIX_UTF8_AND_MARGIN",
        )

    def test_initial_full_payload_bound_blocks_independently_of_pi_estimate(self) -> None:
        result = self._run(
            r"""
setUsage(10);
await one("context")({type: "context", messages: [user]}, ctx);
const boundaryTemplate = {
  ...payload,
  input: [{role: "user", content: ""}],
};
const fillBytes = 360000 - 8192 - 1024
  - Buffer.byteLength(JSON.stringify(boundaryTemplate), "utf8");
const exactBoundary = {
  ...boundaryTemplate,
  input: [{role: "user", content: "!".repeat(fillBytes)}],
};
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload: exactBoundary}, ctx,
);
console.log(JSON.stringify({payloadResult, entries, abortCalls, fetchCalls}));
"""
        )
        self.assertEqual(
            result["payloadResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["stage"], "CONSERVATIVE_CONTEXT_ESTIMATE")
        self.assertEqual(
            gate["reason_code"],
            "CONSERVATIVE_CONTEXT_ESTIMATE_LIMIT_REACHED",
        )
        self.assertEqual(gate["maximum_input_tokens"], 360_000)
        self.assertEqual(gate["conservative_token_upper_bound"], 360_000)

    def test_provider_instruction_drift_fails_closed(self) -> None:
        result = self._run(
            r"""
setUsage(10);
await one("context")({type: "context", messages: [user]}, ctx);
const drifted = {...payload, instructions: "different system prompt"};
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload: drifted}, ctx,
);
console.log(JSON.stringify({payloadResult, entries, abortCalls, fetchCalls}));
"""
        )
        self.assertEqual(
            result["payloadResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["status"], "UNTRUSTED")
        self.assertEqual(gate["stage"], "PROVIDER_PAYLOAD")
        self.assertEqual(gate["reason_code"], "CONTEXT_INPUT_PROVIDER_PREFIX_DRIFT")

    def test_provider_tool_surface_drift_after_usage_fails_closed(self) -> None:
        result = self._run(
            r"""
setUsage(100);
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
await one("context")({type: "context", messages: [user]}, ctx);
const drifted = {
  ...payload,
  tools: payload.tools.map((tool, index) => index === 0
    ? {...tool, description: "changed provider tool"}
    : tool),
};
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload: drifted}, ctx,
);
console.log(JSON.stringify({payloadResult, entries, abortCalls, fetchCalls}));
"""
        )
        self.assertEqual(
            result["payloadResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["status"], "UNTRUSTED")
        self.assertEqual(
            gate["reason_code"], "CONTEXT_INPUT_PROVIDER_STATIC_SURFACE_DRIFT"
        )

    def test_runtime_window_or_authority_drift_fails_closed(self) -> None:
        wrong_window = self._run(
            r"""
setUsage(10, 1049999);
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
"""
        )
        self.assertGreaterEqual(wrong_window["abortCalls"], 1)
        self.assertEqual(wrong_window["entries"][-1]["data"]["status"], "UNTRUSTED")

        wrong_kind = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            authority_overrides={"authority_kind": "ACCOUNT_ROUTE_CANARY"},
        )
        self.assertGreaterEqual(wrong_kind["abortCalls"], 1)
        self.assertEqual(wrong_kind["entries"][-1]["data"]["status"], "UNTRUSTED")

        wrong_effort = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            authority_overrides={
                "model": {
                    "publisher": "OpenAI",
                    "model_id": "gpt-5.6-sol",
                    "limits": {
                        "context_window_tokens": 1_050_000,
                        "maximum_input_tokens": 922_000,
                        "maximum_output_tokens": 128_000,
                    },
                    "required_reasoning_effort": "ultra",
                }
            },
        )
        self.assertGreaterEqual(wrong_effort["abortCalls"], 1)
        self.assertEqual(wrong_effort["entries"][-1]["data"]["status"], "UNTRUSTED")

        route_claim = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            authority_overrides={
                "route_capacity": {
                    "route": "CHATGPT_ACCOUNT_OAUTH_OPENAI_CODEX_RESPONSES",
                    "capacity_canary_required": False,
                    "capacity_canary_observed": False,
                    "acceptance_claimed": True,
                    "risk_disposition": "EXPLICIT_LAUNCH_CONSENT_REQUIRED",
                    "observed_route_evidence": {
                        "v6_canary_accepted_input_tokens": 345_000,
                        "m02_last_accepted_provider_input_tokens": 367_188,
                        "m02_next_request_rejected": (
                            "PROVIDER_REPORTED_INPUT_EXCEEDS_MODEL_CONTEXT_"
                            "WINDOW"
                        ),
                        "evidence_scope": (
                            "POINT_OBSERVATIONS_NOT_A_GUARANTEED_STABLE_CEILING"
                        ),
                    },
                    "operational_input_ceiling_tokens": 360_000,
                }
            },
        )
        self.assertGreaterEqual(route_claim["abortCalls"], 1)
        self.assertEqual(
            route_claim["entries"][-1]["data"]["status"], "UNTRUSTED"
        )

        legacy_authority = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            authority_overrides={"schema": "PMW_CONTEXT_AUTHORITY_0"},
        )
        self.assertGreaterEqual(legacy_authority["abortCalls"], 1)
        self.assertEqual(
            legacy_authority["entries"][-1]["data"]["status"], "UNTRUSTED"
        )

        overstated_snapshot = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            snapshot_overrides={"claim_scope": "ACCOUNT_ROUTE_ACCEPTANCE"},
        )
        self.assertGreaterEqual(overstated_snapshot["abortCalls"], 1)
        self.assertEqual(
            overstated_snapshot["entries"][-1]["data"]["status"], "UNTRUSTED"
        )

    def test_malformed_provider_usage_is_untrusted(self) -> None:
        result = self._run(
            r"""
setUsage(100);
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
const malformed = assistant({usage: {
  input: 1, cacheRead: 2, cacheWrite: 3, output: 4, totalTokens: 999,
  cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
}});
await one("message_end")({type: "message_end", message: malformed}, ctx);
console.log(JSON.stringify({entries, abortCalls, fetchCalls}));
"""
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["stage"], "PROVIDER_USAGE")
        self.assertEqual(gate["reason_code"], "PROVIDER_USAGE_TOTAL_INVALID")

    def test_provider_usage_cannot_invalidate_the_pre_dispatch_upper_bound(self) -> None:
        result = self._run(
            r"""
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
const aboveBound = assistant({usage: {
  input: 50000, cacheRead: 0, cacheWrite: 0, output: 1,
  totalTokens: 50001,
  cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
}});
await one("message_end")({type: "message_end", message: aboveBound}, ctx);
console.log(JSON.stringify({entries, abortCalls}));
"""
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(
            [row["customType"] for row in result["entries"]],
            ["pmw-context-input-proof", "pmw-context-input-hard-gate"],
        )
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["status"], "UNTRUSTED")
        self.assertEqual(gate["stage"], "PROVIDER_USAGE")
        self.assertEqual(
            gate["reason_code"],
            "PROVIDER_INPUT_EXCEEDED_CONSERVATIVE_BOUND",
        )

    def test_zero_usage_and_nonfinal_stop_cannot_create_a_baseline(self) -> None:
        for stop_reason in ("stop", "aborted", "error", "deferred"):
            with self.subTest(stop_reason=stop_reason):
                result = self._run(
                    rf"""
await one("context")({{type: "context", messages: [user]}}, ctx);
await one("before_provider_request")(
  {{type: "before_provider_request", payload}}, ctx,
);
const invalid = assistant({{
  stopReason: "{stop_reason}",
  usage: {{
    input: 0, cacheRead: 0, cacheWrite: 0, output: 0, totalTokens: 0,
    cost: {{input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0}},
  }},
}});
await one("message_end")({{type: "message_end", message: invalid}}, ctx);
console.log(JSON.stringify({{entries, abortCalls}}));
"""
                )
                self.assertGreaterEqual(result["abortCalls"], 1)
                self.assertEqual(
                    result["entries"][-1]["customType"],
                    "pmw-context-input-hard-gate",
                )
                self.assertEqual(
                    result["entries"][-1]["data"]["stage"],
                    "PROVIDER_USAGE",
                )

    def test_cumulative_multi_item_suffix_is_bounded_before_dispatch(self) -> None:
        result = self._run(
            r"""
const baselinePayload = {
  ...payload,
  input: [{role: "user", content: "a".repeat(250000)}],
};
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload: baselinePayload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant({usage: {
  input: 250000, cacheRead: 0, cacheWrite: 0, output: 1,
  totalTokens: 250001,
  cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
}})}, ctx);
await one("context")({type: "context", messages: [user]}, ctx);
const nextPayload = {
  ...baselinePayload,
  input: [
    ...baselinePayload.input,
    ...Array.from({length: 4}, (_, index) => ({
      type: "function_call_output",
      call_id: `call-${index}`,
      output: "!".repeat(30000),
    })),
  ],
};
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload: nextPayload}, ctx,
);
console.log(JSON.stringify({payloadResult, entries, abortCalls, fetchCalls}));
"""
        )
        self.assertEqual(
            result["payloadResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["status"], "HARD_STOP")
        self.assertGreaterEqual(
            gate["conservative_token_upper_bound"], 360_000
        )

    def test_provider_input_history_must_be_an_exact_monotone_prefix(self) -> None:
        result = self._run(
            r"""
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
await one("context")({type: "context", messages: [user]}, ctx);
const rewritten = {
  ...payload,
  input: [{role: "user", content: "rewritten history"}],
};
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload: rewritten}, ctx,
);
console.log(JSON.stringify({payloadResult, entries, abortCalls, fetchCalls}));
"""
        )
        self.assertEqual(
            result["payloadResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        self.assertEqual(
            result["entries"][-1]["data"]["reason_code"],
            "CONTEXT_INPUT_PROVIDER_HISTORY_NOT_MONOTONE",
        )

    def test_provider_input_history_must_advance_between_requests(self) -> None:
        result = self._run(
            r"""
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
await one("context")({type: "context", messages: [user]}, ctx);
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
console.log(JSON.stringify({payloadResult, entries, abortCalls, fetchCalls}));
"""
        )
        self.assertEqual(
            result["payloadResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(result["fetchCalls"], 0)
        self.assertEqual(
            result["entries"][-1]["data"]["reason_code"],
            "CONTEXT_INPUT_PROVIDER_HISTORY_DID_NOT_ADVANCE",
        )

    def test_provider_full_input_usage_may_not_regress(self) -> None:
        result = self._run(
            r"""
const baselinePayload = {
  ...payload,
  input: [{role: "user", content: "a".repeat(20000)}],
};
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload: baselinePayload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant({usage: {
  input: 15000, cacheRead: 0, cacheWrite: 0, output: 1,
  totalTokens: 15001,
  cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
}})}, ctx);
await one("context")({type: "context", messages: [user]}, ctx);
const advanced = {
  ...baselinePayload,
  input: [...baselinePayload.input, {role: "user", content: "next"}],
};
await one("before_provider_request")(
  {type: "before_provider_request", payload: advanced}, ctx,
);
await one("message_end")({type: "message_end", message: assistant({usage: {
  input: 14999, cacheRead: 0, cacheWrite: 0, output: 1,
  totalTokens: 15000,
  cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
}})}, ctx);
console.log(JSON.stringify({entries, abortCalls}));
"""
        )
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(
            result["entries"][-1]["data"]["reason_code"],
            "PROVIDER_INPUT_BASELINE_REGRESSED",
        )

    def test_oauth_credential_drift_is_checked_at_all_three_hooks(self) -> None:
        context = self._run(
            r"""
const {writeFileSync} = await import("node:fs");
writeFileSync(process.env.PMW_PI_AUTH_FILE_PATH, "{\"drift\":1}");
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
"""
        )
        self.assertGreaterEqual(context["abortCalls"], 1)
        self.assertEqual(
            context["entries"][-1]["data"]["reason_code"],
            "OAUTH_CREDENTIAL_SHA256_MISMATCH",
        )

        before_provider = self._run(
            r"""
const {writeFileSync} = await import("node:fs");
await one("context")({type: "context", messages: [user]}, ctx);
writeFileSync(process.env.PMW_PI_AUTH_FILE_PATH, "{\"drift\":2}");
const result = await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
console.log(JSON.stringify({result, entries, abortCalls}));
"""
        )
        self.assertEqual(
            before_provider["result"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertEqual(
            before_provider["entries"][-1]["data"]["reason_code"],
            "OAUTH_CREDENTIAL_SHA256_MISMATCH",
        )

        message_end = self._run(
            r"""
const {writeFileSync} = await import("node:fs");
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
writeFileSync(process.env.PMW_PI_AUTH_FILE_PATH, "{\"drift\":3}");
await one("message_end")({type: "message_end", message: assistant()}, ctx);
console.log(JSON.stringify({entries, abortCalls}));
"""
        )
        self.assertEqual(
            [row["customType"] for row in message_end["entries"]],
            ["pmw-context-input-proof", "pmw-context-input-hard-gate"],
        )
        self.assertEqual(
            message_end["entries"][-1]["data"]["reason_code"],
            "OAUTH_CREDENTIAL_SHA256_MISMATCH",
        )

        unsafe_mode = self._run(
            r"""
const {chmodSync} = await import("node:fs");
chmodSync(process.env.PMW_PI_AUTH_FILE_PATH, 0o644);
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
"""
        )
        self.assertEqual(
            unsafe_mode["entries"][-1]["data"]["reason_code"],
            "OAUTH_CREDENTIAL_FILE_UNSAFE",
        )

    def test_each_critical_entry_persistence_failure_exits_process(self) -> None:
        cases = {
            "pmw-context-input-proof": r"""
loaded.runtime.appendEntry = (customType, data) => {
  if (customType === "pmw-context-input-proof") throw new Error("disk failure");
  entries.push({customType, data});
};
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
""",
            "pmw-context-provider-usage-proof": r"""
loaded.runtime.appendEntry = (customType, data) => {
  if (customType === "pmw-context-provider-usage-proof") {
    throw new Error("disk failure");
  }
  entries.push({customType, data});
};
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
""",
            "pmw-context-input-hard-gate": r"""
loaded.runtime.appendEntry = (customType, data) => {
  if (customType === "pmw-context-input-hard-gate") {
    throw new Error("disk failure");
  }
  entries.push({customType, data});
};
setUsage(10);
await one("context")({type: "context", messages: [user]}, ctx);
const oversized = {
  ...payload,
  input: [{role: "user", content: "!".repeat(360000)}],
};
await one("before_provider_request")(
  {type: "before_provider_request", payload: oversized}, ctx,
);
""",
        }
        for custom_type, body in cases.items():
            with self.subTest(custom_type=custom_type):
                result = self._run(body, expected_returncode=86)
                self.assertEqual(result["returncode"], 86)
                self.assertIn("PMW_CONTEXT_PERSISTENCE_FATAL:", result["stderr"])

    def test_extension_contains_no_direct_count_or_api_key_dependency(self) -> None:
        source = EXTENSION.read_text(encoding="utf-8")
        self.assertNotIn("/responses/input_tokens", source)
        self.assertNotIn("OPENAI_API_KEY", source)
        self.assertNotIn("PMW_INPUT_TOKEN_COUNT", source)
        self.assertNotIn("modelRegistry.getApiKeyAndHeaders", source)
        self.assertNotIn("PMW_CONTEXT_CAPABILITY_RECEIPT", source)
        self.assertNotIn("capability_receipt_sha256", source)
        self.assertIn("PMW_CONTEXT_AUTHORITY_PATH", source)
        self.assertIn("authority_sha256", source)


if __name__ == "__main__":
    unittest.main()
