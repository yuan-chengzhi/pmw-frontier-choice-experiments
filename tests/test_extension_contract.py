from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest

from host.compute_kit import load_compute_kit
from host.tool_broker import FrontierToolBroker


ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension" / "frontier-tools.ts"
CONTEXT_EXTENSION = ROOT / "extension" / "context-status.ts"
LEAN_EXTENSION = Path("/Users/ycz/Documents/pi-lean-tools/extensions/lean-tools.ts")
PI_PACKAGE = Path(
    "/Users/ycz/.local/lib/node_modules/@earendil-works/pi-coding-agent"
)

REMOTE_TOOLS = {
    "commit_route",
    "long_job_cancel",
    "long_job_start",
    "long_job_status",
    "pivot",
    "pmw_get",
    "pmw_graph_ancestors",
    "pmw_graph_children",
    "pmw_graph_descendants",
    "pmw_list",
    "pmw_propose",
    "pmw_query_relations",
    "pmw_search",
    "pmw_updates_since",
    "portfolio_list",
    "publish_update",
    "read_released_ballots",
    "seal_selection",
    "submit_artifact",
    "target_get",
    "verifier_feedback",
    "web_download",
    "web_fetch",
    "web_search",
}
LEAN_TOOLS = {
    "lean_scout_check_names",
    "lean_scout_check_snippet",
    "lean_scout_decl_search",
    "lean_scout_error_explain",
    "lean_scout_premise_search",
    "lean_scout_loogle",
    "lean_scout_try_tactics",
}
EXPECTED_TOOLS = REMOTE_TOOLS | {"bash", "context_status", "output_read"} | LEAN_TOOLS


class FrontierExtensionContractTests(unittest.TestCase):
    def test_action_deadlines_preserve_slow_submit_and_at_most_once_replay(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="pmw-dl-", dir="/tmp"
        ) as raw:
            root = Path(raw).resolve()
            workspace = root / "workspace"
            workspace.mkdir()
            runtime_cache = root / "runtime-cache"
            runtime_cache.mkdir()
            for name in ("home", "tmp"):
                (runtime_cache / name).mkdir()
            (workspace / ".pmw-tool-output").mkdir()
            profile = root / "sandbox.sb"
            profile.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
            counts = {"pmw_search": 0, "submit_artifact": 0}
            lock = threading.Lock()

            def slow(action: str):
                def invoke(_life_id: str, _arguments: dict[str, object]):
                    with lock:
                        counts[action] += 1
                    time.sleep(0.12)
                    return {"action": action, "execution": counts[action]}
                return invoke

            broker = FrontierToolBroker(
                socket_root=root / "sockets",
                observation_log=root / "observations.jsonl",
                life_handlers={"life-a": {
                    "pmw_search": slow("pmw_search"),
                    "submit_artifact": slow("submit_artifact"),
                }},
                maximum_calls_per_life=8,
                quiescence_timeout_seconds=2,
            )
            endpoint = broker.start()["life-a"]
            token = root / "token"
            token.write_text(endpoint.channel_token, encoding="ascii")
            deadlines = {
                action: (500 if action == "submit_artifact" else 50)
                for action in REMOTE_TOOLS
            }
            try:
                completed = subprocess.run(
                    [
                        "/usr/local/bin/node", "--input-type=module", "-",
                        str(EXTENSION), str(PI_PACKAGE), str(workspace),
                        str(runtime_cache),
                        str(profile), str(token), str(endpoint.socket_path),
                        endpoint.channel_ref,
                        ",".join(sorted(REMOTE_TOOLS | {"bash", "output_read"})),
                        json.dumps(deadlines, separators=(",", ":"), sort_keys=True),
                    ],
                    cwd=ROOT,
                    env={**os.environ, "NODE_NO_WARNINGS": "1"},
                    input=r"""
import {openSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
const [extensionPath, piPackage, workspace, runtimeCache, profile, tokenPath, socketPath, channelRef, allowlist, deadlines] = process.argv.slice(2);
Object.assign(process.env, {
  PMW_TOOL_TOKEN_FD: String(openSync(tokenPath, "r")),
  PMW_TOOL_SOCKET: socketPath,
  PMW_TOOL_CHANNEL_REF: channelRef,
  PMW_TOOL_ALLOWLIST: allowlist,
  PMW_REMOTE_ACTION_DEADLINES_JSON: deadlines,
  PMW_WORKSPACE_ROOT: workspace,
  PMW_SANDBOX_PROFILE: profile,
  PMW_BASH_HOME: join(runtimeCache, "home"),
  PMW_BASH_TMPDIR: join(runtimeCache, "tmp"),
  PMW_RUNTIME_CACHE_ROOT: runtimeCache,
  PMW_LEAN_PROJECT: workspace,
  PMW_COMPUTE_KIT_BIN: "/usr/bin",
  PMW_COMPUTE_KIT_SITE_PACKAGES: "/usr/lib",
  PMW_BASH_TIMEOUT_DEFAULT_MS: "1000",
  PMW_BASH_TIMEOUT_MAX_MS: "1000",
  PMW_BASH_OUTPUT_CAP: "1048576",
  PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE: "67108864",
  PMW_BASH_PROJECTION_BYTES_PER_STREAM: "4096",
  PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES: "16384",
  PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES: "32768",
  PMW_TOOL_RESULT_CONTEXT_RESERVE_TOKENS: "8192",
  PMW_TOOL_RESULT_HARD_STOP_TOKENS: "360000",
  PMW_WORKSPACE_MAXIMUM_FILE_BYTES: "67108864",
  PMW_TOOL_OUTPUT_DIR: join(workspace, ".pmw-tool-output"),
  PMW_TOOL_OUTPUT_AUDIT_PATH: join(workspace, "..", "tool-output-capture.jsonl"),
  PMW_LIFE_ID: "life-a",
  PMW_CAMPAIGN_ID: "deadline-integration",
  PMW_PROVIDER_TRANSPORT_AUDIT_PATH: join(workspace, "provider.jsonl"),
  PMW_PROVIDER_REQUEST_ATTEMPT_CAP: "10",
  PMW_EXPECTED_PROVIDER_REASONING_EFFORT: "max",
});
const loader = await import(pathToFileURL(join(piPackage, "dist", "core", "extensions", "loader.js")).href);
const loaded = await loader.loadExtensions([extensionPath], workspace);
if (loaded.errors.length || loaded.extensions.length !== 1) throw new Error(JSON.stringify(loaded.errors));
const tools = new Map(loaded.extensions[0].tools);
let ordinaryError = null;
try { await tools.get("pmw_search").definition.execute("ordinary", {query: "x", limit: 1}, undefined); }
catch (error) { ordinaryError = error?.message ?? String(error); }
const args = {path:"candidate.json", submission_kind:"TARGET_CANDIDATE", claim_kind:"CERTIFICATE", statement:"scaled integration"};
const first = await tools.get("submit_artifact").definition.execute("same-submit", args, undefined);
const replay = await tools.get("submit_artifact").definition.execute("same-submit", args, undefined);
process.stdout.write(JSON.stringify({ordinaryError, first:JSON.parse(first.content[0].text), replay:JSON.parse(replay.content[0].text)}));
""",
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                    check=False,
                )
            finally:
                broker.stop()
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["ordinaryError"], "TIMEOUT")
            self.assertEqual(result["first"], result["replay"])
            self.assertEqual(result["first"]["action"], "submit_artifact")
            self.assertEqual(counts, {"pmw_search": 1, "submit_artifact": 1})

    def run_probe(
        self, *, provider_cap: int = 516, force_over_cap: bool = False
    ) -> dict[str, object]:
        self.assertTrue((PI_PACKAGE / "dist/core/extensions/loader.js").is_file())
        compute_kit = load_compute_kit(ROOT, run_smoke=True)
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "workspace"
            workspace.mkdir()
            runtime_cache = Path(temporary) / "runtime-cache"
            runtime_cache.mkdir()
            for name in (
                "home", "tmp", "xdg", "clang-module-cache",
                "swift-module-cache", "swiftpm-module-cache", "pi-lean-tools",
            ):
                (runtime_cache / name).mkdir()
            (workspace / ".pmw-tool-output").mkdir()
            profile = workspace / "sandbox.sb"
            profile.write_text(
                '(version 1)\n(allow default)\n(deny network*)\n',
                encoding="utf-8",
            )
            token = workspace / "channel-token"
            token.write_text(
                "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
                encoding="ascii",
            )
            probe = subprocess.run(
                [
                    "/usr/local/bin/node",
                    "--input-type=module",
                    "-",
                    str(EXTENSION),
                    str(CONTEXT_EXTENSION),
                    str(LEAN_EXTENSION),
                    str(PI_PACKAGE),
                    str(workspace),
                    str(runtime_cache),
                    str(token),
                    ",".join(sorted(EXPECTED_TOOLS)),
                ],
                cwd=ROOT,
                env={
                    **os.environ,
                    "NODE_NO_WARNINGS": "1",
                    "PMW_TEST_COMPUTE_KIT_BIN": str(compute_kit.bin_path),
                    "PMW_TEST_COMPUTE_KIT_SITE_PACKAGES": str(
                        compute_kit.site_packages
                    ),
                    "PMW_TEST_PROVIDER_CAP": str(provider_cap),
                    "PMW_TEST_FORCE_OVER_CAP": "1" if force_over_cap else "0",
                    "PMW_TEST_REMOTE_DEADLINES": json.dumps(
                        {name: 30_000 for name in REMOTE_TOOLS},
                        separators=(",", ":"),
                        sort_keys=True,
                    ),
                },
                input=r"""
import { createHash } from "node:crypto";
import { fstatSync, mkdirSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [extensionPath, contextExtensionPath, leanExtensionPath, piPackage, workspace, runtimeCache, tokenPath, allowlist] = process.argv.slice(2);
const tokenFd = openSync(tokenPath, "r");
const claimScope = "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_OAUTH_ROUTE_ACCEPTANCE";
const snapshotDirectory = join(workspace, "evidence", "openai-model-spec");
const policyDirectory = join(workspace, "policy");
mkdirSync(snapshotDirectory, {recursive: true});
mkdirSync(policyDirectory, {recursive: true});
const contextSnapshotPath = join(snapshotDirectory, "gpt-5.6-sol-2026-08-15.json");
const contextSnapshot = JSON.stringify({
  schema: "PMW_OPENAI_OFFICIAL_MODEL_SPEC_SNAPSHOT_1",
  publisher: "OpenAI",
  source_url: "https://developers.openai.com/api/docs/models/gpt-5.6-sol",
  retrieved_on: "2026-08-15",
  model_id: "gpt-5.6-sol",
  limits: {
    context_window_tokens: 1050000,
    maximum_input_tokens: 922000,
    maximum_output_tokens: 128000,
  },
  supported_reasoning_efforts: ["none", "low", "medium", "high", "xhigh", "max"],
  claim_scope: claimScope,
});
writeFileSync(contextSnapshotPath, contextSnapshot, {encoding: "utf8"});
const contextSnapshotSha256 = createHash("sha256")
  .update(contextSnapshot, "utf8").digest("hex");
const contextAuthorityPath = join(policyDirectory, "context-authority.json");
const contextAuthority = JSON.stringify({
  schema: "PMW_CONTEXT_AUTHORITY_1",
  authority_kind: "OPENAI_PUBLIC_MODEL_CATALOG_SPEC",
  catalog_snapshot: {
    path: "evidence/openai-model-spec/gpt-5.6-sol-2026-08-15.json",
    sha256: contextSnapshotSha256,
  },
  claim_scope: claimScope,
  model: {
    publisher: "OpenAI",
    model_id: "gpt-5.6-sol",
    limits: {
      context_window_tokens: 1050000,
      maximum_input_tokens: 922000,
      maximum_output_tokens: 128000,
    },
    required_reasoning_effort: "max",
  },
  route_capacity: {
    route: "CHATGPT_ACCOUNT_OAUTH_OPENAI_CODEX_RESPONSES",
    capacity_canary_required: false,
    capacity_canary_observed: false,
    acceptance_claimed: false,
    risk_disposition: "EXPLICIT_LAUNCH_CONSENT_REQUIRED",
    observed_route_evidence: {
      v6_canary_accepted_input_tokens: 345000,
      m02_last_accepted_provider_input_tokens: 367188,
      m02_next_request_rejected: "PROVIDER_REPORTED_INPUT_EXCEEDS_MODEL_CONTEXT_WINDOW",
      evidence_scope: "POINT_OBSERVATIONS_NOT_A_GUARANTEED_STABLE_CEILING",
    },
    operational_input_ceiling_tokens: 360000,
  },
});
writeFileSync(contextAuthorityPath, contextAuthority, {encoding: "utf8"});
const contextAuthoritySha256 = createHash("sha256")
  .update(contextAuthority, "utf8").digest("hex");
const contextSafetyPath = join(policyDirectory, "context-safety.json");
const contextSafety = JSON.stringify({
  schema: "PMW_CONTEXT_SAFETY_MANIFEST_2",
  context_authority: {
    path: "policy/context-authority.json",
    sha256: contextAuthoritySha256,
  },
  threshold_derivation: "CHECKPOINT_OPERATIONAL_INPUT_MINUS_RESERVE_FINALIZE_MINUS_HALF_RESERVE_HARD_OPERATIONAL_INPUT_FROM_MEASURED_ROUTE_EVIDENCE",
  thresholds: {
    checkpoint_tokens: 300000,
    finalize_tokens: 330000,
    hard_stop_tokens: 360000,
  },
});
writeFileSync(contextSafetyPath, contextSafety, {encoding: "utf8"});
const contextSafetySha256 = createHash("sha256")
  .update(contextSafety, "utf8").digest("hex");
const authPath = join(workspace, "auth.json");
const authBytes = JSON.stringify({"openai-codex": {
  type: "oauth", access: "fixture-access", refresh: "fixture-refresh",
  expires: 4102444800000, accountId: "fixture-account",
}});
writeFileSync(authPath, authBytes, {encoding: "utf8", mode: 0o600});
const authSha256 = createHash("sha256").update(authBytes, "utf8").digest("hex");
Object.assign(process.env, {
  PI_CODING_AGENT_DIR: workspace,
  PMW_PI_AUTH_FILE_PATH: authPath,
  PMW_PI_AUTH_FILE_SHA256: authSha256,
  PMW_TOOL_TOKEN_FD: String(tokenFd),
  PMW_TOOL_SOCKET: join(workspace, "absent.sock"),
  PMW_TOOL_CHANNEL_REF: "channel/pmw-frontier/contract-test",
  PMW_TOOL_ALLOWLIST: allowlist,
  PMW_WORKSPACE_ROOT: workspace,
  PMW_SANDBOX_PROFILE: join(workspace, "sandbox.sb"),
  PMW_BASH_HOME: join(runtimeCache, "home"),
  PMW_BASH_TMPDIR: join(runtimeCache, "tmp"),
  PMW_RUNTIME_CACHE_ROOT: runtimeCache,
  PMW_LEAN_PROJECT: workspace,
  PMW_COMPUTE_KIT_BIN: process.env.PMW_TEST_COMPUTE_KIT_BIN,
  PMW_COMPUTE_KIT_SITE_PACKAGES: process.env.PMW_TEST_COMPUTE_KIT_SITE_PACKAGES,
  PMW_BASH_TIMEOUT_DEFAULT_MS: "120000",
  PMW_BASH_TIMEOUT_MAX_MS: "900000",
  PMW_BASH_OUTPUT_CAP: "1048576",
  PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE: "67108864",
  PMW_BASH_PROJECTION_BYTES_PER_STREAM: "4096",
  PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES: "16384",
  PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES: "32768",
  PMW_TOOL_RESULT_CONTEXT_RESERVE_TOKENS: "8192",
  PMW_TOOL_RESULT_HARD_STOP_TOKENS: "360000",
  PMW_WORKSPACE_MAXIMUM_FILE_BYTES: "67108864",
  PMW_TOOL_OUTPUT_DIR: join(workspace, ".pmw-tool-output"),
  PMW_TOOL_OUTPUT_AUDIT_PATH: join(workspace, "..", "tool-output-capture.jsonl"),
  PMW_REMOTE_ACTION_DEADLINES_JSON: process.env.PMW_TEST_REMOTE_DEADLINES,
  PMW_CONTEXT_SAFETY_MANIFEST: contextSafetyPath,
  PMW_CONTEXT_SAFETY_MANIFEST_SHA256: contextSafetySha256,
  PMW_CONTEXT_AUTHORITY_PATH: contextAuthorityPath,
  PMW_CONTEXT_AUTHORITY_SHA256: contextAuthoritySha256,
  PMW_LIFE_ID: "contract-life",
  PMW_CAMPAIGN_ID: "contract-campaign",
  PMW_PROVIDER_TRANSPORT_AUDIT_PATH: join(workspace, "provider-transport.jsonl"),
  PMW_PROVIDER_REQUEST_ATTEMPT_CAP: process.env.PMW_TEST_PROVIDER_CAP,
  PMW_EXPECTED_PROVIDER_REASONING_EFFORT: "max",
  PI_LEAN_TOOLS_ROUTE_NEUTRAL: "1",
  PI_LEAN_TOOLS_STRIP_HOST_CONTROL_ENV: "1",
  PI_LEAN_TOOLS_PROJECT_ROOT: workspace,
  PI_LEAN_TOOLS_ALLOWED_PROJECT_ROOT: workspace,
});

const loader = await import(pathToFileURL(join(
  piPackage, "dist", "core", "extensions", "loader.js",
)).href);
const RunnerModule = await import(pathToFileURL(join(
  piPackage, "dist", "core", "extensions", "runner.js",
)).href);
const TypeboxValue = await import(pathToFileURL(join(
  piPackage, "node_modules", "typebox", "build", "value", "index.mjs",
)).href);
const AgentCore = await import(pathToFileURL(join(
  piPackage, "node_modules", "@earendil-works", "pi-agent-core", "dist", "index.js",
)).href);
const Faux = await import(pathToFileURL(join(
  piPackage, "node_modules", "@earendil-works", "pi-ai", "dist", "providers", "faux.js",
)).href);
const loaded = await loader.loadExtensions(
  [contextExtensionPath, extensionPath, leanExtensionPath], workspace,
);
if (loaded.errors.length !== 0 || loaded.extensions.length !== 3) {
  throw new Error(JSON.stringify(loaded.errors));
}
const tools = new Map();
const commands = new Map();
for (const extension of loaded.extensions) {
  for (const [name, value] of extension.tools) tools.set(name, value);
  for (const [name, value] of extension.commands) commands.set(name, value);
}
const frontierExtension = loaded.extensions.find((extension) => extension.path === extensionPath);
if (!frontierExtension) throw new Error("frontier extension missing");
let providerAbortCount = 0;
const invokeHook = async (name, event) => {
  const handlers = frontierExtension.handlers.get(name) ?? [];
  if (handlers.length !== 1) throw new Error(`hook mismatch: ${name}`);
  return await handlers[0](event, {abort: () => { providerAbortCount += 1; }});
};
await invokeHook("agent_start", {type: "agent_start"});
const contextBlockedResult = await invokeHook("before_provider_request", {
  type: "before_provider_request",
  payload: {model: "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED", input: [], stream: true, store: false},
});
const reasoningBlockedResult = await invokeHook("before_provider_request", {
  type: "before_provider_request",
  payload: {
    model: "gpt-5.6-sol", input: [], stream: true, store: false,
    reasoning: {effort: "ultra", summary: "auto"},
  },
});
await invokeHook("before_provider_request", {
  type: "before_provider_request",
  payload: {
    model: "gpt-5.6-sol", input: [], stream: true, store: false,
    reasoning: {effort: "max", summary: "auto"},
  },
});
await invokeHook("after_provider_response", {type: "after_provider_response", status: 200, headers: {}});
let capBlockedResult = null;
if (process.env.PMW_TEST_FORCE_OVER_CAP === "1") {
  capBlockedResult = await invokeHook("before_provider_request", {
    type: "before_provider_request",
    payload: {
      model: "gpt-5.6-sol", input: [], stream: true, store: false,
      reasoning: {effort: "max", summary: "auto"},
    },
  });
}
await invokeHook("agent_end", {type: "agent_end", messages: []});
const auditRowsBeforeContextChain = readFileSync(
  join(workspace, "provider-transport.jsonl"), "utf8",
).trimEnd().split("\n").length;

// Exercise Pi's real transform-chain semantics in the frozen load order.  The
// context hard gate must return the exact sentinel recognized by the following
// frontier audit hook, so no PRE_HTTP attempt is appended after the abort.
const runnerEntries = [];
const runnerErrors = [];
let runnerAbortCount = 0;
const extensionRunner = new RunnerModule.ExtensionRunner(
  loaded.extensions,
  loaded.runtime,
  workspace,
  {},
  {registerProvider: () => {}, unregisterProvider: () => {}},
);
extensionRunner.onError((error) => runnerErrors.push(error));
const toolInfo = [...tools.values()].map(({definition, sourceInfo}) => ({
  name: definition.name,
  description: definition.description,
  parameters: definition.parameters,
  promptGuidelines: definition.promptGuidelines,
  sourceInfo,
}));
extensionRunner.bindCore({
  sendMessage: () => {},
  sendUserMessage: () => {},
  appendEntry: (customType, data) => runnerEntries.push({customType, data}),
  setSessionName: () => {},
  getSessionName: () => undefined,
  setLabel: () => {},
  getActiveTools: () => [...tools.keys()].sort(),
  getAllTools: () => toolInfo,
  setActiveTools: () => {},
  refreshTools: () => {},
  getCommands: () => [],
  setModel: async () => false,
  getThinkingLevel: () => "max",
  setThinkingLevel: () => {},
}, {
  getModel: () => ({
    provider: "openai-codex",
    id: "gpt-5.6-sol",
    api: "openai-codex-responses",
    baseUrl: "https://chatgpt.com/backend-api",
  }),
  getScopedModels: () => [],
  isIdle: () => true,
  isProjectTrusted: () => true,
  getSignal: () => undefined,
  abort: () => { runnerAbortCount += 1; },
  hasPendingMessages: () => false,
  shutdown: () => {},
  getContextUsage: () => ({tokens: 300000, contextWindow: 1050000, percent: 28.57}),
  compact: () => {},
  getSystemPrompt: () => "fixed system prompt",
});
await extensionRunner.emit({type: "agent_start"});
await extensionRunner.emitContext([{
  role: "user",
  content: [{type: "text", text: "offline hard-gate chain"}],
  timestamp: 1,
}]);
const chainedBlockedResult = await extensionRunner.emitBeforeProviderRequest({
  model: "gpt-5.6-sol",
  input: [{role: "user", content: "offline hard-gate chain"}],
  stream: true,
  store: false,
});
await extensionRunner.emit({type: "agent_end", messages: []});
const providerAudit = readFileSync(join(workspace, "provider-transport.jsonl"), "utf8")
  .trimEnd().split("\n").map((line) => JSON.parse(line));
let tokenFdClosed = false;
try { fstatSync(tokenFd); } catch (error) { tokenFdClosed = error?.code === "EBADF"; }

const publish = tools.get("publish_update").definition;
const relationRef = `admission/sha256/${"1".repeat(64)}`;
const base = {
  update_kind: "CHECKPOINT",
  title: "Contract check",
  summary: "A bounded update.",
  body: "Exact authored research content.",
  modality: "NATURAL_MATHEMATICS",
  evidence_status: "ARGUED",
  claim_ceiling: "Agent argument only.",
  relations: [{ref: relationRef, kind: "USES", note: "Exact prior record."}],
  artifact_submission_refs: [],
  next_needs: [],
};
const check = (value) => TypeboxValue.Check(publish.parameters, value);
const {
  artifact_submission_refs: ignoredArtifactSubmissionRefs,
  ...baseWithoutArtifactSubmissionRefs
} = base;
const submit = tools.get("submit_artifact").definition;
const submitCheck = (value) => TypeboxValue.Check(submit.parameters, value);
const targetCandidateSubmission = {
  path: "candidate.json",
  submission_kind: "TARGET_CANDIDATE",
  claim_kind: "CERTIFICATE",
  statement: "Exact bytes in the frozen target-candidate format.",
};
const auxiliarySubmission = {
  path: "proof.lean",
  submission_kind: "AUXILIARY",
  claim_kind: "LEAN",
  statement: "Auxiliary lemma only; no target closure is claimed.",
};
const verifierFeedback = tools.get("verifier_feedback").definition;
const feedbackCheck = (value) => TypeboxValue.Check(
  verifierFeedback.parameters, value,
);
let brokerError = null;
try { await publish.execute("contract-call", base, undefined); }
catch (error) { brokerError = error?.message ?? String(error); }
const bash = tools.get("bash").definition;
const bashEnvelope = await bash.execute(
  "compute-kit-call",
  {command: `python3 -c 'import networkx,sympy; from pysat.solvers import Solver; s=Solver(name="glucose4",bootstrap_with=[[1],[-1]]); print(networkx.__version__,sympy.__version__,s.solve()); s.delete()'`, timeout_ms: 30000},
  undefined,
);
const bashResult = JSON.parse(bashEnvelope.content[0].text);
const outputRead = tools.get("output_read").definition;
const outputReadEnvelope = await outputRead.execute(
  "output-read-call",
  {output_ref: bashResult.stdout_ref, offset_bytes: 0, maximum_bytes: 16384, encoding: "utf8"},
  undefined,
);
const outputReadResult = JSON.parse(outputReadEnvelope.content[0].text);
const executionModes = Object.fromEntries(
  [...tools.entries()].map(([name, value]) => [name, value.definition.executionMode ?? null]),
);

// Exercise the pinned real pi-agent-core scheduler without any provider or
// network call.  Two sibling calls inherit the exact mode exposed by the
// loaded campaign extensions; a parallel scheduler would make maxActive=2
// and emit two starts before either end, which is incompatible with the host
// workspace watchdog.
const faux = Faux.createFauxCore({tokensPerSecond: 1_000_000});
faux.setResponses([
  Faux.fauxAssistantMessage([
    Faux.fauxToolCall("sequential_a", {}, {id: "call-a"}),
    Faux.fauxToolCall("sequential_b", {}, {id: "call-b"}),
  ], {stopReason: "toolUse"}),
  Faux.fauxAssistantMessage("done"),
]);
let active = 0;
let maxActive = 0;
const executionOrder = [];
const eventOrder = [];
const inheritedMode = tools.get("context_status").definition.executionMode;
const makeSequentialTool = (name) => ({
  name,
  label: name,
  description: "offline scheduler fixture",
  parameters: tools.get("context_status").definition.parameters,
  executionMode: inheritedMode,
  execute: async () => {
    executionOrder.push(`start:${name}`);
    active += 1;
    maxActive = Math.max(maxActive, active);
    await new Promise((resolve) => setTimeout(resolve, 20));
    active -= 1;
    executionOrder.push(`end:${name}`);
    return {content: [{type: "text", text: name}], details: {name}};
  },
});
const agent = new AgentCore.Agent({
  initialState: {
    systemPrompt: "offline scheduler fixture",
    model: faux.getModel(),
    thinkingLevel: "off",
    tools: [makeSequentialTool("sequential_a"), makeSequentialTool("sequential_b")],
    messages: [],
  },
  streamFn: faux.streamSimple,
});
agent.subscribe((event) => {
  if (event.type === "tool_execution_start") eventOrder.push(`start:${event.toolName}`);
  if (event.type === "tool_execution_end") eventOrder.push(`end:${event.toolName}`);
});
await agent.prompt("run the two fixture tools");

process.stdout.write(JSON.stringify({
  extensionOrder: loaded.extensions.map((extension) => extension.path),
  tools: [...tools.keys()].sort(),
  toolDescriptions: Object.fromEntries(
    [...tools.entries()].map(([name, value]) => [name, value.definition.description]),
  ),
  commands: [...commands.keys()].sort(),
  tokenFdClosed,
  publishChecks: {
    agentArgument: check(base),
    hostVerifiedRejected: !check({...base, evidence_status: "HOST_VERIFIED"}),
    independentlyReviewedRejected: !check({...base, evidence_status: "INDEPENDENTLY_REVIEWED"}),
    extraFieldRejected: !check({...base, life_id: "forged"}),
    legacyCandidateRefsRejected: !check({
      ...baseWithoutArtifactSubmissionRefs, candidate_refs: [],
    }),
  },
  submissionKindChecks: {
    targetCandidateAccepted: submitCheck(targetCandidateSubmission),
    auxiliaryAccepted: submitCheck(auxiliarySubmission),
    missingRejected: !submitCheck({
      path: "proof.lean",
      claim_kind: "LEAN",
      statement: "Missing submission_kind must fail closed.",
    }),
    illegalRejected: !submitCheck({
      ...auxiliarySubmission, submission_kind: "NATURAL_ARGUMENT",
    }),
  },
  artifactReferenceChecks: {
    verifierNeutralNameAccepted: feedbackCheck({
      artifact_submission_ref: relationRef,
    }),
    verifierLegacyCandidateNameRejected: !feedbackCheck({
      candidate_ref: relationRef,
    }),
  },
  brokerError,
  bashResult,
  bashToolResultBytes: Buffer.byteLength(bashEnvelope.content[0].text, "utf8"),
  outputReadResult,
  executionModes,
  sequentialScheduler: {
    providerCalls: faux.state.callCount,
    maxActive,
    executionOrder,
    eventOrder,
  },
  providerAudit: {
    hookNames: [...frontierExtension.handlers.keys()].filter((name) => [
      "agent_start", "agent_end", "before_provider_request", "after_provider_response",
      "message_end", "tool_result",
    ].includes(name)).sort(),
    rows: providerAudit,
    providerAbortCount,
    contextBlockedResult,
    reasoningBlockedResult,
    capBlockedResult,
    contextFrontierChain: {
      extensionOrder: extensionRunner.getExtensionPaths(),
      blockedResult: chainedBlockedResult,
      abortCount: runnerAbortCount,
      entryTypes: runnerEntries.map((entry) => entry.customType),
      errors: runnerErrors,
      auditRowsBefore: auditRowsBeforeContextChain,
      auditRowsAfter: providerAudit.length,
    },
  },
}));
""",
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
        if probe.returncode != 0:
            self.fail(f"extension probe failed: {probe.stderr}")
        return json.loads(probe.stdout)

    def assert_provider_audit_chain(self, rows: list[dict[str, object]]) -> None:
        previous = "0" * 64
        domain = b"PMW_PI_PROVIDER_TRANSPORT_AUDIT_1\0"
        for sequence, row in enumerate(rows):
            self.assertEqual(row["sequence"], sequence)
            self.assertEqual(row["previous_record_sha256"], previous)
            self.assertEqual(
                row["measurement_point"],
                "AWAITED_PRE_HTTP_DISPATCH_AFTER_CONTEXT_GATE_BEFORE_CLIENT_REQUEST",
            )
            core = dict(row)
            observed = str(core.pop("record_sha256"))
            canonical = json.dumps(
                core,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            expected = hashlib.sha256(domain + canonical).hexdigest()
            self.assertEqual(observed, expected)
            previous = observed

    def test_exact_surface_and_zero_model_load_contract(self) -> None:
        context_source = CONTEXT_EXTENSION.read_text(encoding="utf-8")
        self.assertIn(
            'const SAFETY_SCHEMA = "PMW_CONTEXT_SAFETY_MANIFEST_2";',
            context_source,
        )
        self.assertIn(
            'const AUTHORITY_SCHEMA = "PMW_CONTEXT_AUTHORITY_1";',
            context_source,
        )
        self.assertNotIn("PMW_PI_CONTEXT_CAPABILITY_PROBE", context_source)
        result = self.run_probe()
        self.assertEqual(
            result["extensionOrder"],
            [str(CONTEXT_EXTENSION), str(EXTENSION), str(LEAN_EXTENSION)],
        )
        self.assertEqual(result["tools"], sorted(EXPECTED_TOOLS))
        descriptions = result["toolDescriptions"]
        self.assertIn("S0 route memo informed", descriptions["seal_selection"])
        self.assertIn("predecessor-wave evidence", descriptions["seal_selection"])
        self.assertIn("During S0 informed selection", descriptions["pmw_list"])
        self.assertIn("earn no global-orientation credit", descriptions["pmw_list"])
        self.assertIn("During S0 this is restricted", descriptions["pmw_get"])
        self.assertIn("During S0 this is restricted", descriptions["pmw_search"])
        for name in ("seal_selection", "pmw_list", "pmw_get", "pmw_search"):
            self.assertIn("same-wave", descriptions[name])
        self.assertEqual(
            set(result["commands"]),
            {"frontier-extension-probe", "context-status-probe", "lean-tools-probe"},
        )
        self.assertEqual(
            result["providerAudit"]["hookNames"],
            [
                "after_provider_response",
                "agent_end",
                "agent_start",
                "before_provider_request",
                "message_end",
                "tool_result",
            ],
        )
        self.assertEqual(
            [row["event"] for row in result["providerAudit"]["rows"]],
            ["AUDIT_OPEN", "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "RESPONSE"],
        )
        self.assertEqual(result["providerAudit"]["rows"][1]["phase"], "S0")
        self.assertEqual(result["providerAudit"]["rows"][2]["http_status"], 200)
        self.assert_provider_audit_chain(result["providerAudit"]["rows"])
        self.assertEqual(result["providerAudit"]["providerAbortCount"], 2)
        self.assertEqual(
            result["providerAudit"]["contextBlockedResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertEqual(
            result["providerAudit"]["reasoningBlockedResult"],
            {
                "model": "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
                "input": [],
                "stream": True,
                "store": False,
            },
        )
        chain = result["providerAudit"]["contextFrontierChain"]
        self.assertEqual(
            chain["extensionOrder"],
            [str(CONTEXT_EXTENSION), str(EXTENSION), str(LEAN_EXTENSION)],
        )
        self.assertEqual(
            chain["blockedResult"],
            {
                "model": "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
                "input": [],
                "stream": True,
                "store": False,
            },
        )
        self.assertEqual(chain["abortCount"], 2)
        self.assertEqual(chain["entryTypes"], ["pmw-context-input-hard-gate"])
        self.assertEqual(chain["errors"], [])
        self.assertEqual(chain["auditRowsBefore"], chain["auditRowsAfter"])
        self.assertTrue(result["tokenFdClosed"])
        self.assertTrue(all(result["publishChecks"].values()))
        self.assertTrue(all(result["submissionKindChecks"].values()))
        self.assertTrue(all(result["artifactReferenceChecks"].values()))
        self.assertEqual(result["brokerError"], "BROKER_UNAVAILABLE")
        self.assertEqual(result["bashResult"]["state"], "COMPLETED", result)
        self.assertEqual(result["bashResult"]["exit_code"], 0, result)
        self.assertIn("3.6.1 1.14.0 false", result["bashResult"]["stdout"].lower())
        self.assertLessEqual(result["bashToolResultBytes"], 32_768)
        self.assertEqual(result["outputReadResult"]["state"], "SLICE")
        self.assertEqual(
            result["outputReadResult"]["sha256"],
            result["bashResult"]["stdout_sha256"],
        )
        self.assertIn(
            "3.6.1 1.14.0 false", result["outputReadResult"]["data"].lower()
        )
        self.assertEqual(
            result["executionModes"],
            {name: "sequential" for name in EXPECTED_TOOLS},
        )
        self.assertEqual(result["sequentialScheduler"]["providerCalls"], 2)
        self.assertEqual(result["sequentialScheduler"]["maxActive"], 1)
        expected_order = [
            "start:sequential_a",
            "end:sequential_a",
            "start:sequential_b",
            "end:sequential_b",
        ]
        self.assertEqual(result["sequentialScheduler"]["executionOrder"], expected_order)
        self.assertEqual(result["sequentialScheduler"]["eventOrder"], expected_order)

    def test_provider_attempt_cap_blocks_before_second_dispatch(self) -> None:
        result = self.run_probe(provider_cap=1, force_over_cap=True)
        rows = result["providerAudit"]["rows"]
        self.assertEqual(
            [row["event"] for row in rows],
            [
                "AUDIT_OPEN",
                "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT",
                "RESPONSE",
                "BUDGET_BLOCKED",
            ],
        )
        self.assertEqual(rows[-1]["request_ordinal"], 2)
        self.assertEqual(rows[-1]["request_cap"], 1)
        self.assertEqual(result["providerAudit"]["providerAbortCount"], 3)
        self.assertEqual(
            result["providerAudit"]["capBlockedResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assert_provider_audit_chain(rows)


if __name__ == "__main__":
    unittest.main()
