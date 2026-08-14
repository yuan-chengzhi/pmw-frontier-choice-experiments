from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from host.compute_kit import load_compute_kit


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
EXPECTED_TOOLS = REMOTE_TOOLS | {"bash", "context_status"} | LEAN_TOOLS


class FrontierExtensionContractTests(unittest.TestCase):
    def run_probe(
        self, *, provider_cap: int = 516, force_over_cap: bool = False
    ) -> dict[str, object]:
        self.assertTrue((PI_PACKAGE / "dist/core/extensions/loader.js").is_file())
        compute_kit = load_compute_kit(ROOT, run_smoke=True)
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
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
                },
                input=r"""
import { fstatSync, openSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [extensionPath, contextExtensionPath, leanExtensionPath, piPackage, workspace, tokenPath, allowlist] = process.argv.slice(2);
const tokenFd = openSync(tokenPath, "r");
Object.assign(process.env, {
  PMW_TOOL_TOKEN_FD: String(tokenFd),
  PMW_TOOL_SOCKET: join(workspace, "absent.sock"),
  PMW_TOOL_CHANNEL_REF: "channel/pmw-frontier/contract-test",
  PMW_TOOL_ALLOWLIST: allowlist,
  PMW_WORKSPACE_ROOT: workspace,
  PMW_SANDBOX_PROFILE: join(workspace, "sandbox.sb"),
  PMW_BASH_HOME: workspace,
  PMW_BASH_TMPDIR: workspace,
  PMW_LEAN_PROJECT: workspace,
  PMW_COMPUTE_KIT_BIN: process.env.PMW_TEST_COMPUTE_KIT_BIN,
  PMW_COMPUTE_KIT_SITE_PACKAGES: process.env.PMW_TEST_COMPUTE_KIT_SITE_PACKAGES,
  PMW_BASH_TIMEOUT_DEFAULT_MS: "120000",
  PMW_BASH_TIMEOUT_MAX_MS: "900000",
  PMW_BASH_OUTPUT_CAP: "1048576",
  PMW_CONTEXT_CHECKPOINT_TOKENS: "700000",
  PMW_CONTEXT_FINALIZE_TOKENS: "800000",
  PMW_CONTEXT_HARD_STOP_TOKENS: "900000",
  PMW_LIFE_ID: "contract-life",
  PMW_CAMPAIGN_ID: "contract-campaign",
  PMW_PROVIDER_TRANSPORT_AUDIT_PATH: join(workspace, "provider-transport.jsonl"),
  PMW_PROVIDER_REQUEST_ATTEMPT_CAP: process.env.PMW_TEST_PROVIDER_CAP,
  PI_LEAN_TOOLS_ROUTE_NEUTRAL: "1",
  PI_LEAN_TOOLS_STRIP_HOST_CONTROL_ENV: "1",
  PI_LEAN_TOOLS_PROJECT_ROOT: workspace,
  PI_LEAN_TOOLS_ALLOWED_PROJECT_ROOT: workspace,
});

const loader = await import(pathToFileURL(join(
  piPackage, "dist", "core", "extensions", "loader.js",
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
await invokeHook("before_provider_request", {
  type: "before_provider_request",
  payload: {model: "gpt-5.6-sol", input: [], stream: true, store: false},
});
await invokeHook("after_provider_response", {type: "after_provider_response", status: 200, headers: {}});
let capBlockedResult = null;
if (process.env.PMW_TEST_FORCE_OVER_CAP === "1") {
  capBlockedResult = await invokeHook("before_provider_request", {
    type: "before_provider_request",
    payload: {model: "gpt-5.6-sol", input: [], stream: true, store: false},
  });
}
await invokeHook("agent_end", {type: "agent_end", messages: []});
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
    ].includes(name)).sort(),
    rows: providerAudit,
    providerAbortCount,
    contextBlockedResult,
    capBlockedResult,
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
        result = self.run_probe()
        self.assertEqual(
            result["extensionOrder"],
            [str(CONTEXT_EXTENSION), str(EXTENSION), str(LEAN_EXTENSION)],
        )
        self.assertEqual(result["tools"], sorted(EXPECTED_TOOLS))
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
            ],
        )
        self.assertEqual(
            [row["event"] for row in result["providerAudit"]["rows"]],
            ["AUDIT_OPEN", "PRE_HTTP_PROVIDER_REQUEST_ATTEMPT", "RESPONSE"],
        )
        self.assertEqual(result["providerAudit"]["rows"][1]["phase"], "S0")
        self.assertEqual(result["providerAudit"]["rows"][2]["http_status"], 200)
        self.assert_provider_audit_chain(result["providerAudit"]["rows"])
        self.assertEqual(result["providerAudit"]["providerAbortCount"], 1)
        self.assertEqual(
            result["providerAudit"]["contextBlockedResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assertTrue(result["tokenFdClosed"])
        self.assertTrue(all(result["publishChecks"].values()))
        self.assertTrue(all(result["submissionKindChecks"].values()))
        self.assertTrue(all(result["artifactReferenceChecks"].values()))
        self.assertEqual(result["brokerError"], "BROKER_UNAVAILABLE")
        self.assertEqual(result["bashResult"]["state"], "COMPLETED", result)
        self.assertEqual(result["bashResult"]["exit_code"], 0, result)
        self.assertIn("3.6.1 1.14.0 false", result["bashResult"]["stdout"].lower())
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
        self.assertEqual(result["providerAudit"]["providerAbortCount"], 2)
        self.assertEqual(
            result["providerAudit"]["capBlockedResult"]["model"],
            "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
        )
        self.assert_provider_audit_chain(rows)


if __name__ == "__main__":
    unittest.main()
