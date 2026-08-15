from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from host.runtime_setup import _tool_output_retention_summary


ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension" / "frontier-tools.ts"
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


@unittest.skipUnless(
    Path("/usr/bin/sandbox-exec").is_file(), "macOS sandbox-exec unavailable"
)
class BashOutputProjectionTests(unittest.TestCase):
    def run_probe(self) -> dict[str, object]:
        with tempfile.TemporaryDirectory(prefix="pmw-output-projection-") as raw:
            root = Path(raw).resolve()
            workspace = root / "workspace"
            workspace.mkdir(mode=0o700)
            runtime_cache = root / "runtime-cache"
            runtime_cache.mkdir(mode=0o700)
            for name in (
                "home", "tmp", "xdg", "clang-module-cache",
                "swift-module-cache", "swiftpm-module-cache", "pi-lean-tools",
            ):
                (runtime_cache / name).mkdir(mode=0o700)
            output_dir = workspace / ".pmw-tool-output"
            output_dir.mkdir(mode=0o700)
            profile = workspace / "sandbox.sb"
            profile.write_text(
                "(version 1)\n(allow default)\n(deny network*)\n",
                encoding="utf-8",
            )
            token = workspace / "token"
            token.write_text(
                "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws",
                encoding="ascii",
            )
            deadlines = json.dumps(
                {name: 30_000 for name in REMOTE_TOOLS},
                separators=(",", ":"),
                sort_keys=True,
            )
            completed = subprocess.run(
                [
                    "/usr/local/bin/node",
                    "--input-type=module",
                    "-",
                    str(EXTENSION),
                    str(PI_PACKAGE),
                    str(workspace),
                    str(runtime_cache),
                    str(profile),
                    str(token),
                    ",".join(sorted(REMOTE_TOOLS | {"bash", "output_read"})),
                    deadlines,
                ],
                cwd=ROOT,
                env={**os.environ, "NODE_NO_WARNINGS": "1"},
                input=r"""
import {createHash} from "node:crypto";
import {openSync, readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

const [extensionPath, piPackage, workspace, runtimeCache, profile, tokenPath, allowlist, deadlines] = process.argv.slice(2);
Object.assign(process.env, {
  PMW_TOOL_TOKEN_FD: String(openSync(tokenPath, "r")),
  PMW_TOOL_SOCKET: join(workspace, "absent.sock"),
  PMW_TOOL_CHANNEL_REF: "channel/pmw-frontier/output-projection-test",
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
  PMW_BASH_TIMEOUT_DEFAULT_MS: "30000",
  PMW_BASH_TIMEOUT_MAX_MS: "30000",
  PMW_BASH_OUTPUT_CAP: "1048576",
  PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE: "67108864",
  PMW_BASH_PROJECTION_BYTES_PER_STREAM: "4096",
  PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES: "16384",
  PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES: "32768",
  PMW_TOOL_RESULT_CONTEXT_RESERVE_TOKENS: "8192",
  PMW_TOOL_RESULT_HARD_STOP_TOKENS: "922000",
  PMW_WORKSPACE_MAXIMUM_FILE_BYTES: "67108864",
  PMW_TOOL_OUTPUT_DIR: join(workspace, ".pmw-tool-output"),
  PMW_TOOL_OUTPUT_AUDIT_PATH: join(workspace, "..", "tool-output-capture.jsonl"),
  PMW_LIFE_ID: "output-life",
  PMW_CAMPAIGN_ID: "output-projection-test",
  PMW_PROVIDER_TRANSPORT_AUDIT_PATH: join(workspace, "provider.jsonl"),
  PMW_PROVIDER_REQUEST_ATTEMPT_CAP: "10",
  PMW_EXPECTED_PROVIDER_REASONING_EFFORT: "max",
});

const loader = await import(pathToFileURL(join(
  piPackage, "dist", "core", "extensions", "loader.js",
)).href);
const AgentCore = await import(pathToFileURL(join(
  piPackage, "node_modules", "@earendil-works", "pi-agent-core", "dist", "index.js",
)).href);
const Faux = await import(pathToFileURL(join(
  piPackage, "node_modules", "@earendil-works", "pi-ai", "dist", "providers", "faux.js",
)).href);
const loaded = await loader.loadExtensions([extensionPath], workspace);
if (loaded.errors.length !== 0 || loaded.extensions.length !== 1) {
  throw new Error(JSON.stringify(loaded.errors));
}
const extension = loaded.extensions[0];
const tools = new Map(extension.tools);
const bash = tools.get("bash").definition;
const outputRead = tools.get("output_read").definition;
const executeBash = async (id, command) => {
  const envelope = await bash.execute(id, {command, timeout_ms: 30000}, undefined);
  return {
    envelopeBytes: Buffer.byteLength(envelope.content[0].text, "utf8"),
    result: JSON.parse(envelope.content[0].text),
  };
};
const reconstruct = async (outputRef) => {
  const chunks = [];
  let offset = 0;
  let maximumEnvelopeBytes = 0;
  while (true) {
    const envelope = await outputRead.execute(
      `read-${offset}`,
      {output_ref: outputRef, offset_bytes: offset, maximum_bytes: 16384, encoding: "base64"},
      undefined,
    );
    maximumEnvelopeBytes = Math.max(
      maximumEnvelopeBytes, Buffer.byteLength(envelope.content[0].text, "utf8"),
    );
    const row = JSON.parse(envelope.content[0].text);
    chunks.push(Buffer.from(row.data, "base64"));
    if (row.eof) break;
    if (row.next_offset_bytes <= offset) throw new Error("non-advancing output cursor");
    offset = row.next_offset_bytes;
  }
  const value = Buffer.concat(chunks);
  return {
    bytes: value.length,
    sha256: createHash("sha256").update(value).digest("hex"),
    maximumEnvelopeBytes,
  };
};

const small = await executeBash("small", "printf 'small-output'");
const large = await executeBash(
  "large",
  "python3 -c 'import sys; sys.stdout.buffer.write(b\"A\"*200000)'",
);
const largeReconstructed = await reconstruct(large.result.stdout_ref);
const mixed = await executeBash(
  "mixed",
  "python3 -c 'import sys; sys.stdout.buffer.write((b\"\\x00\\xffA\\n\")*30000); sys.stderr.buffer.write(b\"E\"*70000)'",
);
const mixedStdout = await reconstruct(mixed.result.stdout_ref);
const mixedStderr = await reconstruct(mixed.result.stderr_ref);
const overflow = await executeBash(
  "overflow",
  "python3 -c 'import sys; sys.stdout.buffer.write(b\"Z\"*1200000)'",
);
const overflowReconstructed = await reconstruct(overflow.result.stdout_ref);

let invalidRefError = null;
try {
  await outputRead.execute("invalid", {
    output_ref: `tool-output/${"f".repeat(32)}/stdout/sha256/${"0".repeat(64)}`,
    offset_bytes: 0,
    maximum_bytes: 10,
    encoding: "utf8",
  }, undefined);
} catch (error) { invalidRefError = error?.message ?? String(error); }

writeFileSync(join(workspace, large.result.stdout_path), "tampered", {encoding: "utf8"});
let tamperError = null;
try {
  await outputRead.execute("tampered", {
    output_ref: large.result.stdout_ref,
    offset_bytes: 0,
    maximum_bytes: 10,
    encoding: "utf8",
  }, undefined);
} catch (error) { tamperError = error?.message ?? String(error); }
writeFileSync(join(workspace, large.result.stdout_path), Buffer.alloc(200000, 0x41));

const toolResultHandlers = extension.handlers.get("tool_result") ?? [];
if (toolResultHandlers.length !== 1) throw new Error("tool_result hook missing");
const messageEndHandlers = extension.handlers.get("message_end") ?? [];
if (messageEndHandlers.length !== 1) throw new Error("message_end hook missing");
let abortCount = 0;
const hookContext = {
  getContextUsage: () => ({tokens: 100000, contextWindow: 1050000, percent: 9.52}),
  abort: () => { abortCount += 1; },
};
const persistedMessage = (event, hookResult) => {
  const message = {
    role: "toolResult",
    toolCallId: event.toolCallId,
    toolName: event.toolName,
    content: hookResult?.content ?? event.content,
    // These nullish fallbacks deliberately match pinned pi-agent-core.  They
    // make this a regression test for details escaping the projection hook.
    details: hookResult?.details ?? event.details,
    usage: hookResult?.usage ?? event.usage,
    isError: hookResult?.isError ?? event.isError,
    timestamp: 9999999999999,
  };
  return {
    message,
    bytes: Buffer.byteLength(JSON.stringify(message), "utf8"),
  };
};
const runHook = async (event, context = hookContext) => {
  const result = await toolResultHandlers[0](event, context);
  return {result, persisted: persistedMessage(event, result)};
};
const runMessageEnd = async (message, context = hookContext) => {
  const result = await messageEndHandlers[0]({type: "message_end", message}, context);
  const persisted = result?.message ?? message;
  return {
    result,
    persisted,
    persistedBytes: Buffer.byteLength(JSON.stringify(persisted), "utf8"),
  };
};
const externalizedMessageEnd = async (message, context = hookContext) => {
  const probe = await runMessageEnd(message, context);
  if (!probe.result?.message) throw new Error("tool result was not externalized");
  const row = JSON.parse(probe.persisted.content[0].text);
  const raw = readFileSync(join(workspace, row.path));
  return {
    row,
    persisted: probe.persisted,
    persistedBytes: probe.persistedBytes,
    reconstructed: await reconstruct(row.output_ref),
    source: JSON.parse(raw.toString("utf8")),
    sourceBytes: raw.length,
    sourceSha256: createHash("sha256").update(raw).digest("hex"),
  };
};
const hugeText = "R".repeat(200000);
const hugeContentEvent = {
  type: "tool_result",
  toolName: "web_fetch",
  toolCallId: "huge-result",
  input: {},
  content: [{type: "text", text: hugeText}],
  details: {},
  isError: false,
  usage: undefined,
};
const externalizedProbe = await runHook(hugeContentEvent);
const externalized = externalizedProbe.result;
const externalizedRow = JSON.parse(externalized.content[0].text);
const externalizedReconstructed = await reconstruct(externalizedRow.output_ref);
const externalizedSource = JSON.parse(readFileSync(
  join(workspace, externalizedRow.path), "utf8",
));
const hugeDetailsEvent = {
  type: "tool_result",
  toolName: "lean_scout_goal",
  toolCallId: "huge-details-result",
  input: {},
  content: [{type: "text", text: "bounded Lean summary"}],
  details: {payload: "D".repeat(3000000), marker: "exact-details"},
  isError: false,
  usage: undefined,
};
const hugeDetailsProbe = await runHook(hugeDetailsEvent);
const hugeDetailsRow = JSON.parse(hugeDetailsProbe.result.content[0].text);
const hugeDetailsReconstructed = await reconstruct(hugeDetailsRow.output_ref);
const hugeDetailsSource = JSON.parse(readFileSync(
  join(workspace, hugeDetailsRow.path), "utf8",
));
const smallEvent = {
  type: "tool_result",
  toolName: "pmw_get",
  toolCallId: "small-result",
  input: {},
  content: [{type: "text", text: "bounded"}],
  details: {marker: "small-details"},
  isError: false,
  usage: undefined,
};
const smallProbe = await runHook(smallEvent);
const reserveEvent = {
  type: "tool_result",
  toolName: "pmw_get",
  toolCallId: "reserve-exhausted",
  input: {},
  content: [{type: "text", text: "near-gate-result"}],
  details: {},
  isError: false,
  usage: undefined,
};
const reserveProbe = await runHook(reserveEvent, {
  getContextUsage: () => ({tokens: 914000, contextWindow: 1050000, percent: 87.05}),
  abort: () => { abortCount += 1; },
});
const reserveExhausted = reserveProbe.result;
const reserveExhaustedRow = JSON.parse(reserveExhausted.content[0].text);
const reserveExhaustedReconstructed = await reconstruct(reserveExhaustedRow.output_ref);

// Pinned pi-agent-core skips afterToolCall/tool_result for these immediate
// paths.  Feed their finalized messages directly to the last replaceable
// message_end boundary, exactly as AgentSession does before persistence.
const invalidArgumentsMessage = {
  role: "toolResult",
  toolCallId: "invalid-arguments-call",
  toolName: "bash",
  content: [{
    type: "text",
    text: `Validation failed. Received arguments:\n${"I".repeat(220000)}`,
  }],
  details: {},
  isError: true,
  timestamp: 9999999999999,
};
const invalidArguments = await externalizedMessageEnd(invalidArgumentsMessage);

const oversizedUnknownName = `unknown-${"U".repeat(70000)}`;
const unknownToolMessage = {
  role: "toolResult",
  toolCallId: "unknown-tool-call",
  toolName: oversizedUnknownName,
  content: [{type: "text", text: `Tool ${oversizedUnknownName} not found`}],
  details: {},
  isError: true,
  timestamp: 9999999999999,
};
const unknownTool = await externalizedMessageEnd(unknownToolMessage);

const truncatedMessage = {
  role: "toolResult",
  toolCallId: "truncated-call",
  toolName: "bash",
  content: [{
    type: "text",
    text: "Tool call was not executed because its arguments may be truncated.",
  }],
  details: {},
  isError: true,
  timestamp: 9999999999999,
};
const truncatedAtReserve = await externalizedMessageEnd(truncatedMessage, {
  getContextUsage: () => ({tokens: 914000, contextWindow: 1050000, percent: 87.05}),
  abort: () => { abortCount += 1; },
});

const futureMessage = {
  role: "toolResult",
  toolCallId: "future-fields-call",
  toolName: "future_tool",
  content: [{type: "text", text: "small visible result"}],
  details: {payload: "D".repeat(180000), marker: "future-details"},
  addedToolNames: ["A".repeat(180000)],
  futureEnvelope: {payload: "F".repeat(180000), marker: "unknown-field"},
  isError: false,
  timestamp: 9999999999999,
};
const futureFields = await externalizedMessageEnd(futureMessage);

const imageMessage = {
  role: "toolResult",
  toolCallId: "image-call",
  toolName: "future_image_tool",
  content: [{type: "image", data: "A".repeat(4096), mimeType: "image/png"}],
  details: {marker: "image-source"},
  isError: false,
  timestamp: 9999999999999,
};
const imageResult = await externalizedMessageEnd(imageMessage);

const missingContentMessage = {
  role: "toolResult",
  toolCallId: "missing-content-call",
  toolName: "untyped_tool",
  details: {marker: "missing-content-source"},
  isError: false,
  timestamp: 9999999999999,
};
const missingContent = await externalizedMessageEnd(missingContentMessage);

const circularMessage = {
  role: "toolResult",
  toolCallId: "circular-call",
  toolName: "untyped_tool",
  content: [{type: "text", text: "cannot serialize source"}],
  details: {},
  isError: false,
  timestamp: 9999999999999,
};
circularMessage.details.self = circularMessage.details;
const serializationFailure = await runMessageEnd(circularMessage);

// Exercise the real pinned agent-loop lifecycle. Argument validation creates an
// immediate result and intentionally skips afterToolCall/tool_result; the
// message_end subscriber is therefore the only projection boundary.
const lifecycleFaux = Faux.createFauxCore({tokensPerSecond: 1_000_000});
lifecycleFaux.setResponses([
  Faux.fauxAssistantMessage([
    Faux.fauxToolCall("bash", {command: "L".repeat(100000)}, {id: "lifecycle-invalid"}),
  ], {stopReason: "toolUse"}),
  Faux.fauxAssistantMessage("done"),
]);
let lifecycleAfterToolCallCount = 0;
const lifecycleAgent = new AgentCore.Agent({
  initialState: {
    systemPrompt: "offline immediate-result lifecycle fixture",
    model: lifecycleFaux.getModel(),
    thinkingLevel: "off",
    tools: [bash],
    messages: [],
  },
  convertToLlm: (messages) => messages,
  streamFn: lifecycleFaux.streamSimple,
  afterToolCall: async ({toolCall, args, result, isError}) => {
    lifecycleAfterToolCallCount += 1;
    return await toolResultHandlers[0]({
      type: "tool_result",
      toolCallId: toolCall.id,
      toolName: toolCall.name,
      input: args,
      content: result.content,
      details: result.details,
      usage: result.usage,
      isError,
    }, hookContext);
  },
});
lifecycleAgent.subscribe(async (event) => {
  if (event.type !== "message_end" || event.message.role !== "toolResult") return;
  const replacement = await messageEndHandlers[0](
    {type: "message_end", message: event.message}, hookContext,
  );
  if (!replacement?.message) return;
  for (const key of Object.keys(event.message)) delete event.message[key];
  Object.assign(event.message, replacement.message);
});
await lifecycleAgent.prompt("make the invalid Bash call");
const lifecycleToolResult = lifecycleAgent.state.messages.find(
  (message) => message.role === "toolResult",
);
if (!lifecycleToolResult) throw new Error("lifecycle tool result missing");
const lifecycleRow = JSON.parse(lifecycleToolResult.content[0].text);
const lifecycleSource = JSON.parse(readFileSync(
  join(workspace, lifecycleRow.path), "utf8",
));

process.stdout.write(JSON.stringify({
  toolNames: [...tools.keys()].sort(),
  small,
  large,
  largeReconstructed,
  mixed,
  mixedStdout,
  mixedStderr,
  overflow,
  overflowReconstructed,
  invalidRefError,
  tamperError,
  externalized: {
    envelopeBytes: Buffer.byteLength(externalized.content[0].text, "utf8"),
    row: externalizedRow,
    reconstructed: externalizedReconstructed,
    persistedBytes: externalizedProbe.persisted.bytes,
    sourceTextBytes: Buffer.byteLength(externalizedSource.content[0].text, "utf8"),
  },
  hugeDetails: {
    row: hugeDetailsRow,
    reconstructed: hugeDetailsReconstructed,
    persistedBytes: hugeDetailsProbe.persisted.bytes,
    persistedDetails: hugeDetailsProbe.persisted.message.details,
    sourceDetailsBytes: Buffer.byteLength(hugeDetailsSource.details.payload, "utf8"),
    sourceMarker: hugeDetailsSource.details.marker,
  },
  smallHookWasUndefined: smallProbe.result === undefined,
  smallPersistedBytes: smallProbe.persisted.bytes,
  smallPersistedDetails: smallProbe.persisted.message.details,
  reserveExhausted: {
    isError: reserveExhausted.isError,
    row: reserveExhaustedRow,
    reconstructed: reserveExhaustedReconstructed,
    persistedBytes: reserveProbe.persisted.bytes,
  },
  messageEndCatchAll: {
    invalidArguments,
    unknownTool: {
      ...unknownTool,
      originalToolNameBytes: Buffer.byteLength(oversizedUnknownName, "utf8"),
    },
    truncatedAtReserve,
    futureFields,
    imageResult,
    missingContent,
    serializationFailure: {
      persisted: serializationFailure.persisted,
      persistedBytes: serializationFailure.persistedBytes,
    },
    pinnedImmediateLifecycle: {
      afterToolCallCount: lifecycleAfterToolCallCount,
      providerCalls: lifecycleFaux.state.callCount,
      persisted: lifecycleToolResult,
      persistedBytes: Buffer.byteLength(JSON.stringify(lifecycleToolResult), "utf8"),
      row: lifecycleRow,
      source: lifecycleSource,
      reconstructed: await reconstruct(lifecycleRow.output_ref),
    },
  },
  abortCount,
}));
""",
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=90,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            result["retentionSummary"] = _tool_output_retention_summary(
                workspaces={"output-life": workspace},
                audit_paths={
                    "output-life": root / "tool-output-capture.jsonl"
                },
                campaign_id="output-projection-test",
                maximum_retained_bytes_per_life=67_108_864,
            )
            return result

    def test_large_output_is_externalized_and_bounded(self) -> None:
        result = self.run_probe()
        self.assertEqual(set(result["toolNames"]), REMOTE_TOOLS | {"bash", "output_read"})

        small = result["small"]
        self.assertEqual(small["result"]["state"], "COMPLETED")
        self.assertEqual(small["result"]["stdout"], "small-output")
        self.assertFalse(small["result"]["stdout_projection_truncated"])
        self.assertLessEqual(small["envelopeBytes"], 32_768)

        large = result["large"]
        self.assertEqual(large["result"]["state"], "COMPLETED")
        self.assertFalse(large["result"]["output_truncated"])
        self.assertTrue(large["result"]["capture_complete"])
        self.assertTrue(large["result"]["stdout_projection_truncated"])
        self.assertEqual(large["result"]["stdout_bytes"], 200_000)
        self.assertEqual(large["result"]["stdout_captured_bytes"], 200_000)
        self.assertLessEqual(large["envelopeBytes"], 32_768)
        self.assertEqual(result["largeReconstructed"]["bytes"], 200_000)
        self.assertEqual(
            result["largeReconstructed"]["sha256"], large["result"]["stdout_sha256"]
        )
        self.assertLessEqual(
            result["largeReconstructed"]["maximumEnvelopeBytes"], 32_768
        )

        mixed = result["mixed"]
        self.assertEqual(mixed["result"]["state"], "COMPLETED")
        self.assertLessEqual(mixed["envelopeBytes"], 32_768)
        self.assertEqual(
            result["mixedStdout"]["sha256"], mixed["result"]["stdout_sha256"]
        )
        self.assertEqual(
            result["mixedStderr"]["sha256"], mixed["result"]["stderr_sha256"]
        )

        overflow = result["overflow"]
        self.assertEqual(overflow["result"]["state"], "OUTPUT_LIMIT_EXCEEDED")
        self.assertTrue(overflow["result"]["output_truncated"])
        self.assertFalse(overflow["result"]["capture_complete"])
        self.assertEqual(
            overflow["result"]["stdout_captured_bytes"]
            + overflow["result"]["stderr_captured_bytes"],
            1_048_576,
        )
        self.assertLessEqual(overflow["envelopeBytes"], 32_768)
        self.assertEqual(result["overflowReconstructed"]["bytes"], 1_048_576)
        self.assertEqual(
            result["overflowReconstructed"]["sha256"],
            overflow["result"]["stdout_sha256"],
        )

        self.assertEqual(result["invalidRefError"], "TOOL_OUTPUT_READ_FAILED")
        self.assertEqual(result["tamperError"], "TOOL_OUTPUT_HASH_MISMATCH")
        self.assertFalse(result["smallHookWasUndefined"])
        self.assertLessEqual(result["smallPersistedBytes"], 32_768)
        self.assertEqual(
            result["smallPersistedDetails"], {"marker": "small-details"}
        )
        self.assertEqual(result["abortCount"], 5)

        reserve = result["reserveExhausted"]
        self.assertTrue(reserve["isError"])
        self.assertEqual(reserve["row"]["state"], "CONTEXT_RESERVE_EXHAUSTED")
        self.assertLessEqual(reserve["persistedBytes"], 32_768)
        self.assertGreater(reserve["reconstructed"]["bytes"], len(b"near-gate-result"))

        externalized = result["externalized"]
        self.assertEqual(externalized["row"]["state"], "TOOL_RESULT_EXTERNALIZED")
        self.assertGreater(externalized["row"]["stored_bytes"], 200_000)
        self.assertGreater(externalized["reconstructed"]["bytes"], 200_000)
        self.assertEqual(externalized["sourceTextBytes"], 200_000)
        self.assertEqual(
            externalized["reconstructed"]["sha256"], externalized["row"]["sha256"]
        )
        self.assertLessEqual(externalized["envelopeBytes"], 32_768)
        self.assertLessEqual(externalized["persistedBytes"], 32_768)

        huge_details = result["hugeDetails"]
        self.assertEqual(huge_details["row"]["state"], "TOOL_RESULT_EXTERNALIZED")
        self.assertEqual(huge_details["sourceDetailsBytes"], 3_000_000)
        self.assertEqual(huge_details["sourceMarker"], "exact-details")
        self.assertLessEqual(huge_details["persistedBytes"], 32_768)
        self.assertEqual(
            huge_details["persistedDetails"]["state"], "TOOL_RESULT_EXTERNALIZED"
        )
        self.assertNotIn("payload", huge_details["persistedDetails"])
        self.assertGreater(huge_details["reconstructed"]["bytes"], 3_000_000)

        catch_all = result["messageEndCatchAll"]
        for name in (
            "invalidArguments",
            "unknownTool",
            "truncatedAtReserve",
            "futureFields",
            "imageResult",
            "missingContent",
        ):
            with self.subTest(message_end_case=name):
                row = catch_all[name]
                self.assertLessEqual(row["persistedBytes"], 32_768)
                self.assertEqual(row["sourceBytes"], row["row"]["stored_bytes"])
                self.assertEqual(row["sourceBytes"], row["row"]["source_message_bytes"])
                self.assertEqual(row["sourceSha256"], row["row"]["sha256"])
                self.assertEqual(
                    row["reconstructed"]["sha256"], row["row"]["sha256"]
                )
                self.assertEqual(row["reconstructed"]["bytes"], row["sourceBytes"])

        invalid = catch_all["invalidArguments"]
        self.assertEqual(invalid["row"]["state"], "TOOL_RESULT_EXTERNALIZED")
        self.assertEqual(invalid["source"]["toolCallId"], "invalid-arguments-call")
        self.assertGreater(len(invalid["source"]["content"][0]["text"]), 220_000)

        unknown = catch_all["unknownTool"]
        self.assertGreater(unknown["originalToolNameBytes"], 65_536)
        self.assertEqual(unknown["source"]["toolName"].count("U"), 70_000)
        self.assertRegex(
            unknown["persisted"]["toolName"], r"^pmw-tool/sha256/[0-9a-f]{64}$"
        )

        truncated = catch_all["truncatedAtReserve"]
        self.assertEqual(
            truncated["row"]["state"], "CONTEXT_RESERVE_EXHAUSTED"
        )
        self.assertTrue(truncated["persisted"]["isError"])

        future = catch_all["futureFields"]
        self.assertEqual(future["source"]["details"]["marker"], "future-details")
        self.assertEqual(len(future["source"]["details"]["payload"]), 180_000)
        self.assertEqual(len(future["source"]["addedToolNames"][0]), 180_000)
        self.assertEqual(
            future["source"]["futureEnvelope"]["marker"], "unknown-field"
        )
        self.assertEqual(
            len(future["source"]["futureEnvelope"]["payload"]), 180_000
        )
        self.assertNotIn("addedToolNames", future["persisted"])
        self.assertNotIn("futureEnvelope", future["persisted"])

        image = catch_all["imageResult"]
        self.assertEqual(image["source"]["content"][0]["type"], "image")
        self.assertEqual(image["source"]["details"]["marker"], "image-source")

        missing = catch_all["missingContent"]
        self.assertNotIn("content", missing["source"])
        self.assertIsInstance(missing["persisted"]["content"], list)
        self.assertEqual(
            missing["source"]["details"]["marker"], "missing-content-source"
        )

        serialization_failure = catch_all["serializationFailure"]
        self.assertLessEqual(serialization_failure["persistedBytes"], 32_768)
        self.assertTrue(serialization_failure["persisted"]["isError"])
        self.assertEqual(
            serialization_failure["persisted"]["details"]["state"],
            "TOOL_RESULT_MESSAGE_END_PROJECTION_FAILED",
        )

        lifecycle = catch_all["pinnedImmediateLifecycle"]
        self.assertEqual(lifecycle["afterToolCallCount"], 0)
        self.assertEqual(lifecycle["providerCalls"], 2)
        self.assertLessEqual(lifecycle["persistedBytes"], 32_768)
        self.assertEqual(lifecycle["row"]["state"], "TOOL_RESULT_EXTERNALIZED")
        self.assertEqual(lifecycle["source"]["toolCallId"], "lifecycle-invalid")
        self.assertEqual(lifecycle["source"]["toolName"], "bash")
        self.assertIn("Validation failed", lifecycle["source"]["content"][0]["text"])
        self.assertGreater(len(lifecycle["source"]["content"][0]["text"]), 100_000)
        self.assertEqual(
            lifecycle["reconstructed"]["sha256"], lifecycle["row"]["sha256"]
        )

        retention = result["retentionSummary"]
        self.assertEqual(retention["status"], "PASS")
        life = retention["life_results"]["output-life"]
        self.assertTrue(life["capture_audit_present"])
        self.assertTrue(life["census_matches_capture_audit"])
        self.assertEqual(life["capture_receipt_count"], life["output_file_count"])
        self.assertEqual(life["capture_receipt_bytes"], life["retained_output_bytes"])
        self.assertGreater(life["output_file_count"], 0)


if __name__ == "__main__":
    unittest.main()
