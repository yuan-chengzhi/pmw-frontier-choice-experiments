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
let contextWindow = 372000;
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
const setUsage = (tokens, window = 372000) => {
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
const assistant = (overrides = {}) => ({
  role: "assistant",
  provider: "openai-codex",
  api: "openai-codex-responses",
  model: "gpt-5.6-sol",
  content: [{type: "text", text: "result"}],
  stopReason: "stop",
  usage: {
    input: 100,
    cacheRead: 324800,
    cacheWrite: 0,
    output: 100,
    totalTokens: 325000,
    cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0},
  },
  timestamp: 2,
  ...overrides,
});
"""


class ContextInputOAuthGateTests(unittest.TestCase):
    def _run(
        self,
        body: str,
        *,
        receipt_overrides: dict[str, object] | None = None,
        expected_returncode: int = 0,
    ) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            receipt: dict[str, object] = {
                "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_6",
                "status": "PASS",
                "capability": (
                    "OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_MAX_EFFORT"
                ),
                "provider": "openai-codex",
                "model": "gpt-5.6-sol",
                "api": "openai-codex-responses",
                "base_url": "https://chatgpt.com/backend-api",
                "auth_type": "oauth",
                "configured_context_window_tokens": 372_000,
                "operational_input_cap_tokens": 325_000,
                "probe_thinking_level": "max",
                "thinking_level_mapping": "PI_MAX_TO_PROVIDER_MAX_IDENTITY",
                "observed_input_tokens": 350_000,
                "provider_reported_output_tokens": 3,
                "provider_reported_total_tokens": 350_003,
                "posthoc_output_token_limit": 512,
                "posthoc_output_token_limit_passed": True,
                "generation_transport": "PI_RPC_OPENAI_CODEX_OAUTH_SSE",
                "measurement_authority": "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
                "claim_scope": "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
                "one_million_context_claimed": False,
                "all_sentinels_exact": True,
                "sentinel_count": 3,
                "input_token_count_request_count": 0,
                "model_call_count": 1,
                "provider_response_count": 1,
                "retry_count": 0,
                "tool_call_count": 0,
                "oauth_refresh_during_canary": False,
                "automatic_compaction": False,
                "session_reuse": False,
                "isolated_owner_only_cwd": True,
                "campaign_project_pi_absent": True,
                "transport_audit_schema": "PMW_CANARY_TRANSPORT_AUDIT_EVENT_4",
                "node_file_sha256": "a" * 64,
                "pi_installation_tree_sha256": "b" * 64,
                "pi_models_sha256": "c" * 64,
                "pi_models_store_sha256": "d" * 64,
                "transport_audit_extension_sha256": "e" * 64,
                "transport_audit_sha256": "f" * 64,
                "before_provider_request_count": 1,
                "provider_reasoning_effort": "max",
                "provider_reasoning_effort_validated": True,
                "after_provider_response_count": 1,
                "raw_http_event_count": 7,
                "raw_http_request_count": 3,
                "provider_application_request_count": 1,
                "provider_application_send_headers_count": 1,
                "provider_application_response_headers_count": 1,
                "provider_application_response_status": 200,
                "provider_application_post_response_error_count": 0,
                "provider_application_method": "POST",
                "provider_application_origin": "https://chatgpt.com",
                "provider_application_path": "/backend-api/codex/responses",
                "proxy_connect_request_count": 2,
                "proxy_connect_send_headers_count": 2,
                "proxy_connect_response_headers_count": 0,
                "proxy_connect_request_error_count": 0,
                "proxy_connect_request_maximum": 8,
                "proxy_connect_method": "CONNECT",
                "proxy_connect_origin": "http://127.0.0.1:7890",
                "proxy_connect_path": "chatgpt.com:443",
                "disallowed_raw_http_request_count": 0,
                "campaign_state_unchanged": True,
            }
            receipt.update(receipt_overrides or {})
            receipt_raw = compact_json(receipt)
            receipt_path = root / "context-receipt.json"
            receipt_path.write_bytes(receipt_raw)
            receipt_path.chmod(0o600)
            safety = {
                "schema": "PMW_CONTEXT_SAFETY_MANIFEST_1",
                "thresholds": {
                    "checkpoint_tokens": 280_000,
                    "finalize_tokens": 300_000,
                    "hard_stop_tokens": 325_000,
                },
                "capability_receipt": {
                    "path": receipt_path.name,
                    "sha256": hashlib.sha256(receipt_raw).hexdigest(),
                    "expected_capability": (
                        "OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_MAX_EFFORT"
                    ),
                },
            }
            safety_raw = compact_json(safety)
            safety_path = root / "context-safety.json"
            safety_path.write_bytes(safety_raw)
            safety_path.chmod(0o600)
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
            estimate["provider_static_surface_token_upper_bound"],
            result["providerStaticBytes"],
        )
        self.assertEqual(
            estimate["provider_static_surface_upper_bound_applied_tokens"],
            result["providerStaticBytes"],
        )
        self.assertFalse(
            estimate["authoritative_provider_prefix_observed_before_request"]
        )
        self.assertEqual(
            estimate["conservative_input_upper_bound_tokens"],
            100 + result["providerStaticBytes"],
        )
        self.assertEqual(
            estimate["method"],
            "PI_ESTIMATE_PLUS_INITIAL_PROVIDER_STATIC_UTF8_UPPER_BOUND",
        )
        usage = result["entries"][1]["data"]
        self.assertEqual(usage["provider_input_tokens"], 324_900)
        self.assertEqual(
            usage["measurement_authority"],
            "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
        )

    def test_later_request_does_not_double_count_static_provider_prefix(self) -> None:
        result = self._run(
            r"""
setUsage(100);
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
await one("message_end")({type: "message_end", message: assistant()}, ctx);
setUsage(324999);
await one("context")({type: "context", messages: [user]}, ctx);
const payloadResult = await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
);
console.log(JSON.stringify({payloadResult: payloadResult ?? null, entries, abortCalls}));
"""
        )
        self.assertIsNone(result["payloadResult"])
        self.assertEqual(result["abortCalls"], 0)
        estimate = result["entries"][-1]["data"]
        self.assertEqual(estimate["pi_context_usage_tokens"], 324_999)
        self.assertEqual(
            estimate["provider_static_surface_upper_bound_applied_tokens"], 0
        )
        self.assertTrue(
            estimate["authoritative_provider_prefix_observed_before_request"]
        )
        self.assertEqual(
            estimate["conservative_input_upper_bound_tokens"], 324_999
        )

    def test_initial_static_upper_bound_can_block_below_pi_limit(self) -> None:
        result = self._run(
            r"""
setUsage(325000 - providerStaticBytes);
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
        gate = result["entries"][-1]["data"]
        self.assertEqual(gate["stage"], "CONSERVATIVE_CONTEXT_ESTIMATE")
        self.assertEqual(
            gate["reason_code"],
            "CONSERVATIVE_CONTEXT_ESTIMATE_LIMIT_REACHED",
        )
        self.assertEqual(gate["maximum_input_tokens"], 325_000)
        self.assertEqual(gate["conservative_token_upper_bound"], 325_000)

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

    def test_runtime_window_or_receipt_route_drift_fails_closed(self) -> None:
        wrong_window = self._run(
            r"""
setUsage(10, 371999);
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
"""
        )
        self.assertGreaterEqual(wrong_window["abortCalls"], 1)
        self.assertEqual(wrong_window["entries"][-1]["data"]["status"], "UNTRUSTED")

        wrong_receipt = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            receipt_overrides={"provider": "openai"},
        )
        self.assertGreaterEqual(wrong_receipt["abortCalls"], 1)
        self.assertEqual(wrong_receipt["entries"][-1]["data"]["status"], "UNTRUSTED")

        wrong_effort = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            receipt_overrides={"provider_reasoning_effort": "ultra"},
        )
        self.assertGreaterEqual(wrong_effort["abortCalls"], 1)
        self.assertEqual(wrong_effort["entries"][-1]["data"]["status"], "UNTRUSTED")

        retried_receipt = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            receipt_overrides={"raw_http_request_count": 2},
        )
        self.assertGreaterEqual(retried_receipt["abortCalls"], 1)
        self.assertEqual(
            retried_receipt["entries"][-1]["data"]["status"], "UNTRUSTED"
        )

        legacy_receipt = self._run(
            r"""
const result = await one("context")({type: "context", messages: [user]}, ctx);
console.log(JSON.stringify({result, entries, abortCalls}));
""",
            receipt_overrides={"schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_4"},
        )
        self.assertGreaterEqual(legacy_receipt["abortCalls"], 1)
        self.assertEqual(
            legacy_receipt["entries"][-1]["data"]["status"], "UNTRUSTED"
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
setUsage(325000 - providerStaticBytes);
await one("context")({type: "context", messages: [user]}, ctx);
await one("before_provider_request")(
  {type: "before_provider_request", payload}, ctx,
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


if __name__ == "__main__":
    unittest.main()
