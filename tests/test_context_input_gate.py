from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension" / "context-status.ts"
PI_PACKAGE = Path(
    "/Users/ycz/.local/lib/node_modules/@earendil-works/pi-coding-agent"
)
CA_BUNDLE = Path("/etc/ssl/cert.pem")
AUDIT_DOMAIN = b"PMW_PI_INPUT_TOKEN_COUNT_AUDIT_1\0"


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
  provider: "openai",
  id: "gpt-5.6-sol",
  api: "openai-responses",
  baseUrl: "https://api.openai.com/v1",
};
const toolNames = ["context_status", ...Array.from({length: 32}, (_, i) => `tool_${i}`)];
const toolDefinitions = toolNames.map((name) => ({
  name,
  description: `fixed ${name}`,
  parameters: {type: "object", properties: {}, additionalProperties: false},
  promptGuidelines: [],
  sourceInfo: {source: "extension", path: extensionPath},
}));
const providerTools = toolNames.map((name) => ({
  type: "function", name, description: `工具 ${name}`,
  parameters: {type: "object", properties: {}, additionalProperties: false},
  strict: true,
}));

const isBlocked = (value) => value?.model === "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED"
  && Array.isArray(value?.input) && value.input.length === 0;

async function loadCase(name, requestCap = 8) {
  process.env.PMW_INPUT_TOKEN_COUNT_AUDIT_PATH = join(workspace, `${name}.audit.jsonl`);
  process.env.PMW_INPUT_TOKEN_COUNT_REQUEST_CAP = String(requestCap);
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
  const ctx = {
    cwd: workspace,
    model,
    modelRegistry: {
      getApiKeyAndHeaders: async () => ({ok: true, apiKey: "offline-secret-fixture"}),
    },
    getContextUsage: () => ({tokens: 10, contextWindow: 1_050_000, percent: 0.001}),
    getSystemPrompt: () => "fixed system prompt",
    abort: () => { abortCalls += 1; },
  };
  await one("agent_start")({type: "agent_start"}, ctx);
  return {
    entries,
    ctx,
    onContext: one("context"),
    onPayload: one("before_provider_request"),
    onMessageEnd: one("message_end"),
    shutdown: async () => await one("session_shutdown")({type: "session_shutdown"}, ctx),
    abortCalls: () => abortCalls,
  };
}

const user = {
  role: "user",
  content: [{type: "text", text: "证明 λ，中文 🧮 and JSON {}[],:\\\""}],
  timestamp: 1,
};
const basePayload = () => ({
  model: "gpt-5.6-sol",
  input: [
    {role: "developer", content: "system"},
    {role: "user", content: "证明 λ，中文 🧮"},
    {type: "function_call", call_id: "call-1", name: "tool_0", arguments: "{}"},
    {type: "function_call_output", call_id: "call-1", output: "结果 ✓"},
  ],
  stream: true,
  store: false,
  max_output_tokens: 128_000,
  reasoning: {effort: "max", summary: "auto"},
  include: ["reasoning.encrypted_content"],
  tools: providerTools,
});
"""


class ContextInputExactCountGateTests(unittest.TestCase):
    def _run(self, body: str, *, timeout: int = 30) -> tuple[dict, Path, list[dict]]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            receipt = {
                "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_1",
                "status": "PASS",
                "provider": "openai",
                "model": "gpt-5.6-sol",
                "api": "openai-responses",
                "base_url": "https://api.openai.com/v1",
                "context_window_tokens": 1_050_000,
                "generation_transport": "DIRECT_OPENAI_RESPONSES_HOST_V1",
                "measurement_authority": "OPENAI_RESPONSES_PROVIDER_REPORTED_USAGE",
                "input_token_count_matches_generation": True,
                "all_sentinels_exact": True,
                "sentinel_count": 3,
                "model_call_count": 1,
                "retry_count": 0,
                "tool_call_count": 0,
                "automatic_compaction": False,
                "session_reuse": False,
                "campaign_state_unchanged": True,
            }
            receipt_raw = compact_json(receipt)
            receipt_path = root / "context-receipt.json"
            receipt_path.write_bytes(receipt_raw)
            safety = {
                "schema": "PMW_CONTEXT_SAFETY_MANIFEST_1",
                "thresholds": {
                    "checkpoint_tokens": 800_000,
                    "finalize_tokens": 880_000,
                    "hard_stop_tokens": 922_000,
                },
                "capability_receipt": {
                    "path": receipt_path.name,
                    "sha256": hashlib.sha256(receipt_raw).hexdigest(),
                    "expected_capability": "DIRECT_OPENAI_1M_SERVER_ATTESTED",
                },
            }
            safety_raw = compact_json(safety)
            safety_path = root / "context-safety.json"
            safety_path.write_bytes(safety_raw)
            profile = root / "pi-profile"
            profile.mkdir()
            credential = profile / "auth.json"
            credential.write_bytes(
                b'{"openai":{"type":"api_key","key":"offline-secret-fixture"}}'
            )
            credential.chmod(stat.S_IRUSR | stat.S_IWUSR)
            ca_raw = CA_BUNDLE.read_bytes()
            env = {
                **os.environ,
                "NODE_NO_WARNINGS": "1",
                "PI_CODING_AGENT_DIR": str(profile),
                "PMW_CONTEXT_SAFETY_MANIFEST": str(safety_path),
                "PMW_CONTEXT_SAFETY_MANIFEST_SHA256": hashlib.sha256(
                    safety_raw
                ).hexdigest(),
                "PMW_PI_AUTH_FILE_SHA256": hashlib.sha256(
                    credential.read_bytes()
                ).hexdigest(),
                "PMW_INPUT_COUNT_TLS_CA_BUNDLE": str(CA_BUNDLE),
                "PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256": hashlib.sha256(
                    ca_raw
                ).hexdigest(),
                "PMW_PI_INSTALLATION_ROOT": str(PI_PACKAGE),
                "PMW_LIFE_ID": "offline-life",
                "PMW_CAMPAIGN_ID": "offline-campaign",
                "PMW_INPUT_TOKEN_COUNT_AUDIT_PATH": str(root / "initial.audit.jsonl"),
                "PMW_INPUT_TOKEN_COUNT_REQUEST_CAP": "8",
                "HTTP_PROXY": "http://127.0.0.1:7890",
                "HTTPS_PROXY": "http://127.0.0.1:7890",
                "NO_PROXY": "127.0.0.1,localhost",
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
                timeout=timeout,
                check=False,
            )
            if probe.returncode != 0:
                self.fail(f"exact-count probe failed: {probe.stderr}")
            result = json.loads(probe.stdout)
            audit_name = result.get("auditName")
            audit = []
            if isinstance(audit_name, str):
                audit = [
                    json.loads(line)
                    for line in (root / audit_name).read_text().splitlines()
                ]
            # Return a stable dummy path; callers consume the copied audit rows.
            return result, ROOT, audit

    def _assert_audit_chain(self, rows: list[dict]) -> None:
        previous = "0" * 64
        for sequence, row in enumerate(rows):
            self.assertEqual(row["sequence"], sequence)
            self.assertEqual(row["previous_record_sha256"], previous)
            claimed = row["record_sha256"]
            core = {key: value for key, value in row.items() if key != "record_sha256"}
            actual = hashlib.sha256(AUDIT_DOMAIN + compact_json(core)).hexdigest()
            self.assertEqual(claimed, actual)
            previous = claimed

    def test_exact_921999_passes_and_922000_blocks_before_generation(self) -> None:
        result, _, audit = self._run(r"""
const counts = [921_999, 922_000];
const countBodies = [];
const countRequests = [];
globalThis.fetch = async (url, options) => {
  countRequests.push({url: String(url), redirect: options.redirect, method: options.method});
  countBodies.push(JSON.parse(options.body));
  return new Response(JSON.stringify({
    object: "response.input_tokens", input_tokens: counts.shift(),
  }), {status: 200, headers: {"content-type": "application/json"}});
};
const run = await loadCase("threshold");
await run.onContext({type: "context", messages: [user]}, run.ctx);
const payload1 = basePayload();
const effective1 = await run.onPayload(
  {type: "before_provider_request", payload: payload1}, run.ctx,
);
let generationHookCalls = 0;
if (!isBlocked(effective1)) generationHookCalls += 1;
if (!Object.isFrozen(effective1) || !Object.isFrozen(effective1.input)) {
  throw new Error("counted generation payload was not frozen");
}
if (effective1.truncation !== "disabled") {
  throw new Error("generation truncation was not explicitly disabled");
}
const assistant = {
  role: "assistant", content: [{type: "text", text: "first"}],
  api: "openai-responses", provider: "openai", model: "gpt-5.6-sol",
  usage: {input: 921_999, output: 1, cacheRead: 0, cacheWrite: 0,
    totalTokens: 922_000, cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0}},
  stopReason: "stop", timestamp: 2,
};
await run.onMessageEnd({type: "message_end", message: assistant}, run.ctx);
const user2 = {role: "user", content: [{type: "text", text: "continue"}], timestamp: 3};
await run.onContext({type: "context", messages: [user, assistant, user2]}, run.ctx);
const payload2 = basePayload();
payload2.input.push({role: "user", content: "continue"});
const effective2 = await run.onPayload(
  {type: "before_provider_request", payload: payload2}, run.ctx,
);
if (!isBlocked(effective2)) generationHookCalls += 1;
await run.shutdown();
process.stdout.write(JSON.stringify({
  auditName: "threshold.audit.jsonl", countBodies, countRequests,
  generationHookCalls, secondBlocked: isBlocked(effective2),
  abortCalls: run.abortCalls(), entries: run.entries,
}));
""")
        self.assertEqual(result["generationHookCalls"], 1)
        self.assertTrue(result["secondBlocked"])
        self.assertGreaterEqual(result["abortCalls"], 1)
        self.assertEqual(len(result["countRequests"]), 2)
        self.assertTrue(
            all(row["redirect"] == "manual" for row in result["countRequests"])
        )
        first_body = result["countBodies"][0]
        self.assertEqual(first_body["truncation"], "disabled")
        self.assertEqual(len(first_body["tools"]), 33)
        self.assertNotIn("stream", first_body)
        self.assertNotIn("max_output_tokens", first_body)
        proofs = [
            row["data"]
            for row in result["entries"]
            if row["customType"] == "pmw-context-input-proof"
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0]["exact_input_tokens"], 921_999)
        gates = [
            row["data"]
            for row in result["entries"]
            if row["customType"] == "pmw-context-input-hard-gate"
        ]
        self.assertEqual(gates[-1]["reason_code"], "PROVIDER_EXACT_INPUT_LIMIT_REACHED")
        self.assertEqual(gates[-1]["conservative_token_upper_bound"], 922_000)
        self.assertEqual(
            [row["event"] for row in audit],
            [
                "AUDIT_OPEN",
                "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT",
                "RESPONSE",
                "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT",
                "RESPONSE",
            ],
        )
        self._assert_audit_chain(audit)

    def test_usage_mismatch_latches_untrusted_before_next_count(self) -> None:
        result, _, audit = self._run(r"""
let fetchCalls = 0;
globalThis.fetch = async () => {
  fetchCalls += 1;
  return new Response(JSON.stringify({object: "response.input_tokens", input_tokens: 100}),
    {status: 200});
};
const run = await loadCase("mismatch");
await run.onContext({type: "context", messages: [user]}, run.ctx);
const effective = await run.onPayload(
  {type: "before_provider_request", payload: basePayload()}, run.ctx,
);
if (isBlocked(effective)) throw new Error("initial request blocked");
const assistant = {
  role: "assistant", content: [{type: "text", text: "mismatch"}],
  api: "openai-responses", provider: "openai", model: "gpt-5.6-sol",
  usage: {input: 101, output: 1, cacheRead: 0, cacheWrite: 0,
    totalTokens: 102, cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0}},
  stopReason: "stop", timestamp: 2,
};
await run.onMessageEnd({type: "message_end", message: assistant}, run.ctx);
const blockedContext = await run.onContext(
  {type: "context", messages: [user, assistant]}, run.ctx,
);
const blockedPayload = await run.onPayload(
  {type: "before_provider_request", payload: basePayload()}, run.ctx,
);
await run.shutdown();
process.stdout.write(JSON.stringify({
  auditName: "mismatch.audit.jsonl", fetchCalls,
  blockedContext: Array.isArray(blockedContext?.messages),
  blockedPayload: isBlocked(blockedPayload), entries: run.entries,
}));
""")
        self.assertEqual(result["fetchCalls"], 1)
        self.assertTrue(result["blockedContext"])
        self.assertTrue(result["blockedPayload"])
        mismatch = [row for row in audit if row["event"] == "GENERATION_USAGE_MISMATCH"]
        self.assertEqual(len(mismatch), 1)
        self.assertEqual(mismatch[0]["reported_input_tokens"], 100)
        self.assertEqual(mismatch[0]["provider_reported_generation_input_tokens"], 101)
        gates = [
            row["data"]
            for row in result["entries"]
            if row["customType"] == "pmw-context-input-hard-gate"
        ]
        self.assertEqual(gates[-1]["reason_code"], "COUNT_GENERATION_USAGE_MISMATCH")
        self._assert_audit_chain(audit)

    def test_adversarial_fail_closed_and_payload_mutation_isolated(self) -> None:
        result, _, _ = self._run(r"""
const kinds = ["unknown", "accessor", "credential_mismatch", "redirect", "bad_json", "extra_response", "duplicate_response",
  "fetch_error", "over", "mutation"];
const results = [];
for (const kind of kinds) {
  let fetchCalls = 0;
  let originalPayload;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    if (kind === "fetch_error") throw new Error("offline transport failure");
    if (kind === "redirect") return new Response("redirect", {status: 307});
    if (kind === "bad_json") return new Response("{", {status: 200});
    if (kind === "extra_response") return new Response(JSON.stringify({
      object: "response.input_tokens", input_tokens: 100, extra: true,
    }), {status: 200});
    if (kind === "duplicate_response") return new Response(
      '{"object":"response.input_tokens","input_tokens":100,"input_tokens":101}',
      {status: 200},
    );
    if (kind === "mutation") originalPayload.input[0].content = "MUTATED";
    const count = kind === "over" ? 922_001 : 100;
    return new Response(JSON.stringify({object: "response.input_tokens", input_tokens: count}),
      {status: 200});
  };
  const run = await loadCase(kind);
  await run.onContext({type: "context", messages: [user]}, run.ctx);
  originalPayload = basePayload();
  if (kind === "unknown") originalPayload.unknown_future_input_field = "unsafe";
  if (kind === "accessor") {
    Object.defineProperty(originalPayload, "model", {
      enumerable: true, get: () => "gpt-5.6-sol",
    });
  }
  if (kind === "credential_mismatch") {
    run.ctx.modelRegistry.getApiKeyAndHeaders = async () => ({
      ok: true, apiKey: "different-offline-secret",
    });
  }
  const effective = await run.onPayload(
    {type: "before_provider_request", payload: originalPayload}, run.ctx,
  );
  const gate = run.entries.filter(
    (entry) => entry.customType === "pmw-context-input-hard-gate",
  ).at(-1)?.data ?? null;
  results.push({
    kind, fetchCalls, blocked: isBlocked(effective), gate,
    isolated: kind !== "mutation" || effective.input[0].content === "system",
  });
  await run.shutdown();
}
process.stdout.write(JSON.stringify({results}));
""")
        by_kind = {row["kind"]: row for row in result["results"]}
        for kind in (
            "unknown",
            "accessor",
            "credential_mismatch",
            "redirect",
            "bad_json",
            "extra_response",
            "duplicate_response",
            "fetch_error",
            "over",
        ):
            self.assertTrue(by_kind[kind]["blocked"], by_kind[kind])
        self.assertEqual(by_kind["unknown"]["fetchCalls"], 0)
        self.assertEqual(by_kind["accessor"]["fetchCalls"], 0)
        self.assertEqual(by_kind["credential_mismatch"]["fetchCalls"], 0)
        self.assertEqual(by_kind["unknown"]["gate"]["reason_code"], "PROVIDER_PAYLOAD_UNKNOWN_FIELD")
        self.assertEqual(by_kind["accessor"]["gate"]["reason_code"], "PROVIDER_PAYLOAD_ACCESSOR_INVALID")
        self.assertEqual(by_kind["over"]["gate"]["status"], "HARD_STOP")
        self.assertFalse(by_kind["mutation"]["blocked"])
        self.assertTrue(by_kind["mutation"]["isolated"])

    def test_count_budget_is_independent_and_blocks_second_generation(self) -> None:
        result, _, audit = self._run(r"""
let fetchCalls = 0;
globalThis.fetch = async () => {
  fetchCalls += 1;
  return new Response(JSON.stringify({object: "response.input_tokens", input_tokens: 100}),
    {status: 200});
};
const run = await loadCase("cap", 1);
await run.onContext({type: "context", messages: [user]}, run.ctx);
const first = await run.onPayload({type: "before_provider_request", payload: basePayload()}, run.ctx);
const assistant = {
  role: "assistant", content: [{type: "text", text: "ok"}],
  api: "openai-responses", provider: "openai", model: "gpt-5.6-sol",
  usage: {input: 100, output: 1, cacheRead: 0, cacheWrite: 0,
    totalTokens: 101, cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0}},
  stopReason: "stop", timestamp: 2,
};
await run.onMessageEnd({type: "message_end", message: assistant}, run.ctx);
await run.onContext({type: "context", messages: [user, assistant]}, run.ctx);
const second = await run.onPayload({type: "before_provider_request", payload: basePayload()}, run.ctx);
await run.shutdown();
process.stdout.write(JSON.stringify({
  auditName: "cap.audit.jsonl", fetchCalls,
  firstBlocked: isBlocked(first), secondBlocked: isBlocked(second),
}));
""")
        self.assertFalse(result["firstBlocked"])
        self.assertTrue(result["secondBlocked"])
        self.assertEqual(result["fetchCalls"], 1)
        self.assertEqual([row["event"] for row in audit][-1], "BUDGET_BLOCKED")
        self.assertEqual(audit[-1]["request_ordinal"], 2)
        self._assert_audit_chain(audit)

    def test_real_pinned_payload_builder_orders_count_before_generation_fetch(self) -> None:
        result, _, audit = self._run(r"""
const PiAI = await import(pathToFileURL(join(
  piPackage, "node_modules", "@earendil-works", "pi-ai", "dist", "compat.js",
)).href);
const Messages = await import(pathToFileURL(join(
  piPackage, "dist", "core", "messages.js",
)).href);
const order = [];
globalThis.fetch = async (_url, options) => {
  order.push("count");
  const body = JSON.parse(options.body);
  if (body.truncation !== "disabled" || body.model !== "gpt-5.6-sol") {
    throw new Error("count projection mismatch");
  }
  return new Response(JSON.stringify({object: "response.input_tokens", input_tokens: 100}),
    {status: 200});
};
const run = await loadCase("real_builder");
await run.onContext({type: "context", messages: [user]}, run.ctx);
const runtimeModel = {
  ...model, name: "offline", reasoning: true, input: ["text"],
  cost: {input: 0, output: 0, cacheRead: 0, cacheWrite: 0},
  contextWindow: 1_050_000, maxTokens: 128_000,
};
const controller = new AbortController();
const stream = PiAI.streamSimpleOpenAIResponses(
  runtimeModel,
  {systemPrompt: "fixed system prompt", messages: Messages.convertToLlm([user]), tools: []},
  {
    apiKey: "offline-fixture", maxRetries: 0, maxTokens: 128_000,
    reasoningEffort: "max", reasoningSummary: "auto",
    signal: controller.signal,
    onPayload: async (payload) => {
      return await run.onPayload({type: "before_provider_request", payload}, run.ctx);
    },
    fetch: async () => {
      order.push("generation");
      throw new Error("OFFLINE_GENERATION_FETCH_STOP");
    },
  },
);
for await (const _event of stream) { /* consume deterministic error */ }
await run.shutdown();
process.stdout.write(JSON.stringify({auditName: "real_builder.audit.jsonl", order}));
""")
        self.assertEqual(result["order"], ["count", "generation"])
        self.assertEqual(
            [row["event"] for row in audit],
            ["AUDIT_OPEN", "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", "RESPONSE"],
        )
        self._assert_audit_chain(audit)


if __name__ == "__main__":
    unittest.main()
