import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const SAFETY_SCHEMA = "PMW_CONTEXT_SAFETY_MANIFEST_1";
const CAMPAIGN_SCHEMA = "PMW_FRONTIER_CHOICE_CAMPAIGN_4";
const RECEIPT_SCHEMA = "PMW_PI_CONTEXT_CAPABILITY_PROBE_6";
const STATUS_SCHEMA = "PMW_CONTEXT_STATUS_1";
const HARD_GATE_SCHEMA = "PMW_CONTEXT_INPUT_HARD_GATE_1";
const HARD_GATE_ENTRY_TYPE = "pmw-context-input-hard-gate";
const INPUT_ESTIMATE_SCHEMA = "PMW_CONTEXT_INPUT_ESTIMATE_PROOF_1";
const INPUT_ESTIMATE_ENTRY_TYPE = "pmw-context-input-proof";
const PROVIDER_USAGE_SCHEMA = "PMW_CONTEXT_PROVIDER_USAGE_PROOF_1";
const PROVIDER_USAGE_ENTRY_TYPE = "pmw-context-provider-usage-proof";

const OAUTH_CAPABILITY = "OAUTH_CODEX_345K_INPUT_ACCEPTED_WITH_LITERAL_MAX_EFFORT";
const CANARY_PROBE_THINKING_LEVEL = "max";
const CANARY_PROVIDER_REASONING_EFFORT = "max";
const CANARY_THINKING_LEVEL_MAPPING = "PI_MAX_TO_PROVIDER_MAX_IDENTITY";
const PINNED_PROVIDER = "openai-codex";
const PINNED_API = "openai-codex-responses";
const PINNED_BASE_URL = "https://chatgpt.com/backend-api";
const PINNED_MODEL = "gpt-5.6-sol";
const PINNED_CONTEXT_WINDOW_TOKENS = 372_000;
const PINNED_THRESHOLDS = Object.freeze({
  checkpoint_tokens: 280_000,
  finalize_tokens: 300_000,
  hard_stop_tokens: 325_000,
});
const MINIMUM_CANARY_INPUT_TOKENS = 345_000;
const MAXIMUM_CANARY_INPUT_TOKENS = 355_000;
const CANARY_GENERATION_TRANSPORT = "PI_RPC_OPENAI_CODEX_OAUTH_SSE";
const PROVIDER_USAGE_AUTHORITY = "OPENAI_CODEX_PROVIDER_REPORTED_USAGE";
const MAX_CONTROL_FILE_BYTES = 1_048_576;
const DIGEST_RE = /^[0-9a-f]{64}$/;
const REASON_RE = /^[A-Z][A-Z0-9_]{0,95}$/;

const BLOCKED_PROVIDER_PAYLOAD = Object.freeze({
  model: "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
  input: Object.freeze([]),
  stream: true,
  store: false,
});

type ContextStatus =
  | "UNTRUSTED"
  | "NORMAL"
  | "CHECKPOINT_NOW"
  | "FINALIZE_NOW"
  | "HARD_STOP";

type Thresholds = {
  checkpoint_tokens: number;
  finalize_tokens: number;
  hard_stop_tokens: number;
};

type ReceiptPin = {
  path: string;
  sha256: string;
  expected_capability: string;
};

type SafetyConfig = {
  source: "MANIFEST" | "ENV";
  thresholds: Thresholds;
  receipt: ReceiptPin | null;
  receiptConfigurationReason: string | null;
};

type RuntimeModelBinding = {
  provider: string;
  model: string;
  api: string;
  base_url: string;
};

type ContextStatusObservation = {
  schema: typeof STATUS_SCHEMA;
  status: ContextStatus;
  used_tokens: number | null;
  context_window_tokens: number | null;
  capability_receipt_trusted: boolean;
  thresholds: Thresholds | null;
  configuration_source: "MANIFEST" | "ENV" | null;
  reason_code: string;
};

type HardGateStatus = "HARD_STOP" | "UNTRUSTED";
type HardGateStage =
  | "CONTEXT_ENVELOPE"
  | "PROVIDER_PAYLOAD"
  | "CONSERVATIVE_CONTEXT_ESTIMATE"
  | "PROVIDER_USAGE";

type HardGateRecord = {
  schema: typeof HARD_GATE_SCHEMA;
  status: HardGateStatus;
  stage: HardGateStage;
  reason_code: string;
  maximum_input_tokens: number;
  observed_utf8_bytes: number | null;
  structural_margin_bytes: null;
  conservative_token_upper_bound: number | null;
};

type PendingProviderRequest = {
  requestOrdinal: number;
  conservativeInputUpperBoundTokens: number;
  providerStaticSurfaceSha256: string;
  providerStaticSurfaceUpperBoundAppliedTokens: number;
  contextMessagesSha256: string;
  generationPayloadSha256: string;
  capabilityReceiptSha256: string;
};

type ProviderStaticSurface = {
  sha256: string;
  utf8Bytes: number;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeBaseUrl(value: string): string {
  return value.replace(/\/+$/u, "");
}

function jsonUtf8(value: unknown): Buffer {
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new Error("CONTEXT_INPUT_JSON_SERIALIZATION_FAILED");
  }
  if (serialized === undefined) {
    throw new Error("CONTEXT_INPUT_JSON_SERIALIZATION_FAILED");
  }
  return Buffer.from(serialized, "utf8");
}

function jsonSha256(value: unknown): string {
  return createHash("sha256").update(jsonUtf8(value)).digest("hex");
}

function readPinnedRegularFile(
  path: string,
  expectedSha256: string,
  label: string,
  ownerOnly: boolean,
): Buffer {
  let before;
  try {
    before = lstatSync(path);
  } catch {
    throw new Error(`${label}_MISSING`);
  }
  if (
    before.isSymbolicLink()
    || !before.isFile()
    || before.nlink !== 1
    || before.size <= 0
    || before.size > MAX_CONTROL_FILE_BYTES
    || (ownerOnly && (before.mode & 0o777) !== 0o600)
    || (ownerOnly && process.getuid !== undefined && before.uid !== process.getuid())
  ) {
    throw new Error(`${label}_FILE_UNSAFE`);
  }
  let raw: Buffer;
  try {
    raw = readFileSync(path);
  } catch {
    throw new Error(`${label}_READ_FAILED`);
  }
  let after;
  try {
    after = lstatSync(path);
  } catch {
    throw new Error(`${label}_CHANGED_DURING_READ`);
  }
  if (
    raw.length !== before.size
    || after.dev !== before.dev
    || after.ino !== before.ino
    || after.size !== before.size
    || after.mtimeMs !== before.mtimeMs
    || after.ctimeMs !== before.ctimeMs
  ) {
    throw new Error(`${label}_CHANGED_DURING_READ`);
  }
  if (createHash("sha256").update(raw).digest("hex") !== expectedSha256) {
    throw new Error(`${label}_SHA256_MISMATCH`);
  }
  return raw;
}

function verifyPinnedOauthCredential(): void {
  const path = process.env.PMW_PI_AUTH_FILE_PATH;
  const expectedSha256 = process.env.PMW_PI_AUTH_FILE_SHA256;
  const piDirectory = process.env.PI_CODING_AGENT_DIR;
  if (
    path === undefined
    || expectedSha256 === undefined
    || piDirectory === undefined
    || !isAbsolute(path)
    || !isAbsolute(piDirectory)
    || path !== resolve(piDirectory, "auth.json")
    || !DIGEST_RE.test(expectedSha256)
  ) throw new Error("OAUTH_CREDENTIAL_BINDING_INVALID");
  readPinnedRegularFile(path, expectedSha256, "OAUTH_CREDENTIAL", true);
}

function parsePositiveInteger(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`INVALID_${field.toUpperCase()}`);
  }
  return value;
}

function positiveIntegerEnvironment(name: string): number {
  const raw = process.env[name];
  if (raw === undefined || !/^[1-9][0-9]*$/u.test(raw)) {
    throw new Error(`${name}_INVALID`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) throw new Error(`${name}_INVALID`);
  return value;
}

function parseThresholds(value: unknown): Thresholds {
  if (!isRecord(value)) throw new Error("CONTEXT_THRESHOLDS_INVALID");
  const thresholds = {
    checkpoint_tokens: parsePositiveInteger(
      value.checkpoint_tokens, "checkpoint_tokens",
    ),
    finalize_tokens: parsePositiveInteger(value.finalize_tokens, "finalize_tokens"),
    hard_stop_tokens: parsePositiveInteger(value.hard_stop_tokens, "hard_stop_tokens"),
  };
  if (!(thresholds.checkpoint_tokens < thresholds.finalize_tokens
    && thresholds.finalize_tokens < thresholds.hard_stop_tokens)) {
    throw new Error("CONTEXT_THRESHOLDS_INVALID");
  }
  return thresholds;
}

function parseReceiptPin(value: unknown, baseDirectory: string): ReceiptPin | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value)) throw new Error("CAPABILITY_RECEIPT_BINDING_INVALID");
  if (
    typeof value.path !== "string"
    || value.path.length === 0
    || typeof value.sha256 !== "string"
    || !DIGEST_RE.test(value.sha256)
    || typeof value.expected_capability !== "string"
    || value.expected_capability.length === 0
  ) {
    throw new Error("CAPABILITY_RECEIPT_BINDING_INVALID");
  }
  return {
    path: isAbsolute(value.path) ? value.path : resolve(baseDirectory, value.path),
    sha256: value.sha256,
    expected_capability: value.expected_capability,
  };
}

function parseJsonObject(raw: Buffer, label: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(raw.toString("utf8"));
  } catch {
    throw new Error(`${label}_INVALID_JSON`);
  }
  if (!isRecord(value)) throw new Error(`${label}_INVALID`);
  return value;
}

function loadManifestConfig(path: string): SafetyConfig {
  const expectedSha256 = process.env.PMW_CONTEXT_SAFETY_MANIFEST_SHA256;
  if (expectedSha256 === undefined || !DIGEST_RE.test(expectedSha256)) {
    throw new Error("CONTEXT_SAFETY_MANIFEST_SHA256_REQUIRED");
  }
  const raw = readPinnedRegularFile(
    path, expectedSha256, "CONTEXT_SAFETY_MANIFEST", true,
  );
  const parsed = parseJsonObject(raw, "CONTEXT_SAFETY_MANIFEST");
  let section: unknown;
  if (parsed.schema === SAFETY_SCHEMA) {
    section = parsed;
  } else if (parsed.schema === CAMPAIGN_SCHEMA && isRecord(parsed.runtime)) {
    section = parsed.runtime.context_safety;
  } else {
    throw new Error("CONTEXT_SAFETY_MANIFEST_SCHEMA_INVALID");
  }
  if (!isRecord(section)) throw new Error("CONTEXT_SAFETY_CONFIG_MISSING");
  const receipt = parseReceiptPin(section.capability_receipt, dirname(path));
  return {
    source: "MANIFEST",
    thresholds: parseThresholds(section.thresholds),
    receipt,
    receiptConfigurationReason: receipt === null
      ? "CAPABILITY_RECEIPT_NOT_CONFIGURED"
      : null,
  };
}

function loadEnvironmentConfig(cwd: string): SafetyConfig {
  const thresholds = parseThresholds({
    checkpoint_tokens: positiveIntegerEnvironment("PMW_CONTEXT_CHECKPOINT_TOKENS"),
    finalize_tokens: positiveIntegerEnvironment("PMW_CONTEXT_FINALIZE_TOKENS"),
    hard_stop_tokens: positiveIntegerEnvironment("PMW_CONTEXT_HARD_STOP_TOKENS"),
  });
  const path = process.env.PMW_CONTEXT_CAPABILITY_RECEIPT_PATH;
  const sha256 = process.env.PMW_CONTEXT_CAPABILITY_RECEIPT_SHA256;
  const expectedCapability = process.env.PMW_CONTEXT_EXPECTED_CAPABILITY;
  const allAbsent = path === undefined && sha256 === undefined
    && expectedCapability === undefined;
  const allPresent = path !== undefined && sha256 !== undefined
    && expectedCapability !== undefined;
  const receipt = allPresent
    ? parseReceiptPin(
        { path, sha256, expected_capability: expectedCapability }, cwd,
      )
    : null;
  return {
    source: "ENV",
    thresholds,
    receipt,
    receiptConfigurationReason: allAbsent
      ? "CAPABILITY_RECEIPT_NOT_CONFIGURED"
      : allPresent
        ? null
        : "CAPABILITY_RECEIPT_CONFIGURATION_INCOMPLETE",
  };
}

function loadConfig(cwd: string): SafetyConfig {
  const manifestPath = process.env.PMW_CONTEXT_SAFETY_MANIFEST;
  return manifestPath === undefined
    ? loadEnvironmentConfig(cwd)
    : loadManifestConfig(manifestPath);
}

function runtimeModelBinding(ctx: {
  model: { provider: string; id: string; api: string; baseUrl: string } | undefined;
}): RuntimeModelBinding | null {
  if (ctx.model === undefined) return null;
  return {
    provider: ctx.model.provider,
    model: ctx.model.id,
    api: ctx.model.api,
    base_url: normalizeBaseUrl(ctx.model.baseUrl),
  };
}

function verifyReceipt(
  config: SafetyConfig,
  contextWindowTokens: number | null,
  runtimeModel: RuntimeModelBinding | null,
): { trusted: boolean; reason: string; sha256: string | null } {
  if (config.receipt === null) {
    return {
      trusted: false,
      reason: config.receiptConfigurationReason ?? "CAPABILITY_RECEIPT_NOT_CONFIGURED",
      sha256: null,
    };
  }
  if (config.receipt.expected_capability !== OAUTH_CAPABILITY) {
    return { trusted: false, reason: "EXPECTED_CAPABILITY_UNSUPPORTED", sha256: null };
  }
  if (contextWindowTokens !== PINNED_CONTEXT_WINDOW_TOKENS) {
    return { trusted: false, reason: "CONTEXT_WINDOW_MISMATCH", sha256: null };
  }
  if (runtimeModel === null) {
    return { trusted: false, reason: "RUNTIME_MODEL_UNAVAILABLE", sha256: null };
  }
  if (
    runtimeModel.provider !== PINNED_PROVIDER
    || runtimeModel.model !== PINNED_MODEL
    || runtimeModel.api !== PINNED_API
    || runtimeModel.base_url !== PINNED_BASE_URL
  ) {
    return { trusted: false, reason: "RUNTIME_MODEL_MISMATCH", sha256: null };
  }

  let receipt: Record<string, unknown>;
  try {
    receipt = parseJsonObject(
      readPinnedRegularFile(
        config.receipt.path,
        config.receipt.sha256,
        "CAPABILITY_RECEIPT",
        true,
      ),
      "CAPABILITY_RECEIPT",
    );
  } catch (error) {
    return {
      trusted: false,
      reason: error instanceof Error ? error.message : "CAPABILITY_RECEIPT_READ_FAILED",
      sha256: null,
    };
  }

  const observedInput = receipt.observed_input_tokens;
  const observedOutput = receipt.provider_reported_output_tokens;
  if (
    receipt.schema !== RECEIPT_SCHEMA
    || receipt.status !== "PASS"
    || receipt.provider !== PINNED_PROVIDER
    || receipt.model !== PINNED_MODEL
    || receipt.api !== PINNED_API
    || normalizeBaseUrl(String(receipt.base_url ?? "")) !== PINNED_BASE_URL
    || receipt.auth_type !== "oauth"
    || receipt.configured_context_window_tokens !== PINNED_CONTEXT_WINDOW_TOKENS
    || receipt.operational_input_cap_tokens !== PINNED_THRESHOLDS.hard_stop_tokens
    || receipt.probe_thinking_level !== CANARY_PROBE_THINKING_LEVEL
    || receipt.thinking_level_mapping !== CANARY_THINKING_LEVEL_MAPPING
    || receipt.generation_transport !== CANARY_GENERATION_TRANSPORT
    || receipt.measurement_authority !== PROVIDER_USAGE_AUTHORITY
    || receipt.capability !== OAUTH_CAPABILITY
    || receipt.claim_scope !== "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY"
    || receipt.one_million_context_claimed !== false
    || typeof observedInput !== "number"
    || !Number.isSafeInteger(observedInput)
    || observedInput < MINIMUM_CANARY_INPUT_TOKENS
    || observedInput > MAXIMUM_CANARY_INPUT_TOKENS
    || typeof observedOutput !== "number"
    || !Number.isSafeInteger(observedOutput)
    || observedOutput < 1
    || observedOutput > 512
    || receipt.provider_reported_total_tokens !== observedInput + observedOutput
    || receipt.posthoc_output_token_limit !== 512
    || receipt.posthoc_output_token_limit_passed !== true
    || receipt.all_sentinels_exact !== true
    || receipt.sentinel_count !== 3
    || receipt.input_token_count_request_count !== 0
    || receipt.model_call_count !== 1
    || receipt.provider_response_count !== 1
    || receipt.retry_count !== 0
    || receipt.tool_call_count !== 0
    || receipt.oauth_refresh_during_canary !== false
    || receipt.automatic_compaction !== false
    || receipt.session_reuse !== false
    || receipt.isolated_owner_only_cwd !== true
    || receipt.campaign_project_pi_absent !== true
    || receipt.transport_audit_schema !== "PMW_CANARY_TRANSPORT_AUDIT_EVENT_4"
    || !DIGEST_RE.test(String(receipt.node_file_sha256 ?? ""))
    || !DIGEST_RE.test(String(receipt.pi_installation_tree_sha256 ?? ""))
    || !DIGEST_RE.test(String(receipt.pi_models_sha256 ?? ""))
    || !DIGEST_RE.test(String(receipt.pi_models_store_sha256 ?? ""))
    || !DIGEST_RE.test(String(receipt.transport_audit_extension_sha256 ?? ""))
    || !DIGEST_RE.test(String(receipt.transport_audit_sha256 ?? ""))
    || receipt.before_provider_request_count !== 1
    || receipt.provider_reasoning_effort !== CANARY_PROVIDER_REASONING_EFFORT
    || receipt.provider_reasoning_effort_validated !== true
    || receipt.after_provider_response_count !== 1
    || typeof receipt.raw_http_event_count !== "number"
    || !Number.isSafeInteger(receipt.raw_http_event_count)
    || receipt.raw_http_event_count < 5
    || receipt.raw_http_event_count > 28
    || typeof receipt.proxy_connect_request_count !== "number"
    || !Number.isSafeInteger(receipt.proxy_connect_request_count)
    || receipt.proxy_connect_request_count < 1
    || receipt.proxy_connect_request_count > 8
    || receipt.raw_http_request_count !== 1 + receipt.proxy_connect_request_count
    || receipt.provider_application_request_count !== 1
    || receipt.provider_application_send_headers_count !== 1
    || receipt.provider_application_response_headers_count !== 1
    || typeof receipt.provider_application_response_status !== "number"
    || !Number.isSafeInteger(receipt.provider_application_response_status)
    || receipt.provider_application_response_status < 200
    || receipt.provider_application_response_status >= 300
    || (receipt.provider_application_post_response_error_count !== 0
      && receipt.provider_application_post_response_error_count !== 1)
    || receipt.provider_application_method !== "POST"
    || receipt.provider_application_origin !== "https://chatgpt.com"
    || receipt.provider_application_path !== "/backend-api/codex/responses"
    || receipt.proxy_connect_send_headers_count !== receipt.proxy_connect_request_count
    || receipt.proxy_connect_response_headers_count !== 0
    || typeof receipt.proxy_connect_request_error_count !== "number"
    || !Number.isSafeInteger(receipt.proxy_connect_request_error_count)
    || receipt.proxy_connect_request_error_count < 0
    || receipt.proxy_connect_request_error_count > receipt.proxy_connect_request_count
    || receipt.raw_http_event_count !== receipt.raw_http_request_count
      + receipt.provider_application_send_headers_count
      + receipt.provider_application_response_headers_count
      + receipt.provider_application_post_response_error_count
      + receipt.proxy_connect_send_headers_count
      + receipt.proxy_connect_response_headers_count
      + receipt.proxy_connect_request_error_count
    || receipt.proxy_connect_request_maximum !== 8
    || receipt.proxy_connect_method !== "CONNECT"
    || receipt.proxy_connect_origin !== "http://127.0.0.1:7890"
    || receipt.proxy_connect_path !== "chatgpt.com:443"
    || receipt.disallowed_raw_http_request_count !== 0
    || receipt.campaign_state_unchanged !== true
  ) {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_SEMANTICS_INVALID", sha256: null };
  }
  return {
    trusted: true,
    reason: "CAPABILITY_RECEIPT_VERIFIED",
    sha256: config.receipt.sha256,
  };
}

function thresholdsArePinned(value: Thresholds): boolean {
  return value.checkpoint_tokens === PINNED_THRESHOLDS.checkpoint_tokens
    && value.finalize_tokens === PINNED_THRESHOLDS.finalize_tokens
    && value.hard_stop_tokens === PINNED_THRESHOLDS.hard_stop_tokens;
}

function classify(
  usedTokens: number | null,
  contextWindowTokens: number | null,
  receiptTrusted: boolean,
  thresholds: Thresholds,
): { status: ContextStatus; reason: string } {
  if (!receiptTrusted) {
    return { status: "UNTRUSTED", reason: "CAPABILITY_RECEIPT_UNTRUSTED" };
  }
  if (
    usedTokens === null
    || contextWindowTokens === null
    || !Number.isSafeInteger(usedTokens)
    || usedTokens < 0
    || contextWindowTokens !== PINNED_CONTEXT_WINDOW_TOKENS
    || !thresholdsArePinned(thresholds)
  ) {
    return { status: "UNTRUSTED", reason: "CONTEXT_USAGE_INVALID" };
  }
  if (usedTokens >= thresholds.hard_stop_tokens) {
    return { status: "HARD_STOP", reason: "HARD_STOP_THRESHOLD_REACHED" };
  }
  if (usedTokens >= thresholds.finalize_tokens) {
    return { status: "FINALIZE_NOW", reason: "FINALIZE_THRESHOLD_REACHED" };
  }
  if (usedTokens >= thresholds.checkpoint_tokens) {
    return { status: "CHECKPOINT_NOW", reason: "CHECKPOINT_THRESHOLD_REACHED" };
  }
  return { status: "NORMAL", reason: "BELOW_CHECKPOINT_THRESHOLD" };
}

function containsUnsupportedModality(value: unknown): boolean {
  const seen = new WeakSet<object>();
  const visit = (current: unknown, depth: number): boolean => {
    if (depth > 128) throw new Error("CONTEXT_INPUT_NESTING_EXCEEDED");
    if (current === null || typeof current !== "object") return false;
    if (seen.has(current)) throw new Error("CONTEXT_INPUT_CYCLE_DETECTED");
    seen.add(current);
    if (Array.isArray(current)) return current.some((item) => visit(item, depth + 1));
    const record = current as Record<string, unknown>;
    if (record.type === "image" || record.type === "image_url") return true;
    return Object.values(record).some((item) => visit(item, depth + 1));
  };
  return visit(value, 0);
}

function blockedContextMessages() {
  return [{
    role: "user" as const,
    content: [{ type: "text" as const, text: "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED" }],
    timestamp: 0,
  }];
}

function strictUsage(message: Record<string, unknown>): {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  providerInput: number;
  total: number;
} {
  if (
    message.provider !== PINNED_PROVIDER
    || message.model !== PINNED_MODEL
    || message.api !== PINNED_API
    || !isRecord(message.usage)
  ) {
    throw new Error("PROVIDER_USAGE_BINDING_INVALID");
  }
  const usage = message.usage;
  const fields = ["input", "output", "cacheRead", "cacheWrite", "totalTokens"] as const;
  for (const field of fields) {
    if (
      typeof usage[field] !== "number"
      || !Number.isSafeInteger(usage[field])
      || usage[field] < 0
    ) throw new Error("PROVIDER_USAGE_FIELDS_INVALID");
  }
  const input = usage.input as number;
  const output = usage.output as number;
  const cacheRead = usage.cacheRead as number;
  const cacheWrite = usage.cacheWrite as number;
  const total = input + output + cacheRead + cacheWrite;
  if (!Number.isSafeInteger(total) || usage.totalTokens !== total) {
    throw new Error("PROVIDER_USAGE_TOTAL_INVALID");
  }
  return {
    input,
    output,
    cacheRead,
    cacheWrite,
    providerInput: input + cacheRead + cacheWrite,
    total,
  };
}

function untrustedObservation(
  reason: string,
  usedTokens: number | null,
  contextWindowTokens: number | null,
): ContextStatusObservation {
  return {
    schema: STATUS_SCHEMA,
    status: "UNTRUSTED",
    used_tokens: usedTokens,
    context_window_tokens: contextWindowTokens,
    capability_receipt_trusted: false,
    thresholds: null,
    configuration_source: null,
    reason_code: REASON_RE.test(reason) ? reason : "CONTEXT_SAFETY_CONFIG_ERROR",
  };
}

export default function registerContextStatus(pi: ExtensionAPI) {
  let hardGateLatched = false;
  let requestOrdinal = 0;
  let authoritativeProviderPrefixObserved = false;
  let pendingContextMessagesSha256: string | null = null;
  let pendingProviderRequest: PendingProviderRequest | null = null;
  let contextStaticSha256: string | null = null;
  let providerStaticSurfaceSha256: string | null = null;

  const appendCriticalEntry = (
    ctx: { abort(): void },
    customType: string,
    data: unknown,
    failureCode: string,
  ): void => {
    try {
      pi.appendEntry(customType, data);
    } catch {
      hardGateLatched = true;
      try { ctx.abort(); } catch { /* synchronous fatal remains authoritative */ }
      // Pi intentionally catches extension-handler exceptions. An immediate
      // process exit is the final barrier against a missing proof later being
      // mistaken for a clean session. The code is apparatus-reserved.
      try {
        process.stderr.write(`PMW_CONTEXT_PERSISTENCE_FATAL:${failureCode}\n`);
      } catch { /* the exit code remains authoritative */ }
      process.exit(86);
    }
  };

  const runtimeSafety = (ctx: {
    cwd: string;
    model: { provider: string; id: string; api: string; baseUrl: string } | undefined;
    getContextUsage(): {
      tokens: number | null;
      contextWindow: number;
      percent: number | null;
    } | undefined;
  }): {
    config: SafetyConfig;
    usedTokens: number;
    receiptSha256: string;
  } => {
    const usage = ctx.getContextUsage();
    if (
      usage === undefined
      || usage.contextWindow !== PINNED_CONTEXT_WINDOW_TOKENS
      || typeof usage.tokens !== "number"
      || !Number.isSafeInteger(usage.tokens)
      || usage.tokens < 0
    ) throw new Error("PI_CONTEXT_USAGE_UNAVAILABLE");
    const config = loadConfig(ctx.cwd);
    if (!thresholdsArePinned(config.thresholds)) {
      throw new Error("CONTEXT_THRESHOLDS_DRIFT");
    }
    const receipt = verifyReceipt(
      config,
      usage.contextWindow,
      runtimeModelBinding(ctx),
    );
    if (!receipt.trusted || receipt.sha256 === null) throw new Error(receipt.reason);
    return {
      config,
      usedTokens: usage.tokens,
      receiptSha256: receipt.sha256,
    };
  };

  const staticContextSha256 = (ctx: { getSystemPrompt(): string }): string => {
    const activeNames = [...pi.getActiveTools()].sort();
    if (activeNames.length === 0 || new Set(activeNames).size !== activeNames.length) {
      throw new Error("CONTEXT_INPUT_ACTIVE_TOOLS_INVALID");
    }
    const toolsByName = new Map(pi.getAllTools().map((tool) => [tool.name, tool]));
    const activeTools = activeNames.map((name) => {
      const tool = toolsByName.get(name);
      if (tool === undefined) throw new Error("CONTEXT_INPUT_ACTIVE_TOOL_MISSING");
      return tool;
    });
    return jsonSha256({ system_prompt: ctx.getSystemPrompt(), active_tools: activeTools });
  };

  const providerStaticSurface = (
    payload: unknown,
    ctx: { getSystemPrompt(): string },
  ): ProviderStaticSurface => {
    if (!isRecord(payload) || payload.instructions !== ctx.getSystemPrompt()) {
      throw new Error("CONTEXT_INPUT_PROVIDER_PREFIX_DRIFT");
    }
    if (!Array.isArray(payload.tools) || payload.tools.length === 0) {
      throw new Error("CONTEXT_INPUT_PROVIDER_TOOLS_UNAVAILABLE");
    }
    const raw = jsonUtf8({
      instructions: payload.instructions,
      tools: payload.tools,
    });
    if (raw.length <= 0 || !Number.isSafeInteger(raw.length)) {
      throw new Error("CONTEXT_INPUT_STATIC_SURFACE_INVALID");
    }
    return {
      sha256: createHash("sha256").update(raw).digest("hex"),
      utf8Bytes: raw.length,
    };
  };

  const latch = (
    ctx: { abort(): void },
    status: HardGateStatus,
    stage: HardGateStage,
    reasonCode: string,
    upperBound: number | null = null,
  ): void => {
    try { ctx.abort(); } catch { /* poison values remain a second barrier */ }
    if (hardGateLatched) return;
    hardGateLatched = true;
    const reason = REASON_RE.test(reasonCode) ? reasonCode : "CONTEXT_INPUT_PROOF_FAILED";
    const record: HardGateRecord = {
      schema: HARD_GATE_SCHEMA,
      status,
      stage,
      reason_code: reason,
      maximum_input_tokens: PINNED_THRESHOLDS.hard_stop_tokens,
      observed_utf8_bytes: null,
      structural_margin_bytes: null,
      conservative_token_upper_bound: upperBound,
    };
    appendCriticalEntry(
      ctx,
      HARD_GATE_ENTRY_TYPE,
      record,
      "CONTEXT_HARD_GATE_PERSIST_FAILED",
    );
  };

  pi.on("context", (event, ctx) => {
    if (hardGateLatched) {
      try { ctx.abort(); } catch { /* blocked context remains authoritative */ }
      return { messages: blockedContextMessages() };
    }
    try {
      verifyPinnedOauthCredential();
      runtimeSafety(ctx);
      if (pendingProviderRequest !== null) {
        throw new Error("PROVIDER_USAGE_CHAIN_INCOMPLETE");
      }
      if (containsUnsupportedModality(event.messages)) {
        throw new Error("CONTEXT_INPUT_NON_TEXT_MODALITY");
      }
      const currentStaticSha256 = staticContextSha256(ctx);
      if (contextStaticSha256 === null) contextStaticSha256 = currentStaticSha256;
      else if (contextStaticSha256 !== currentStaticSha256) {
        throw new Error("CONTEXT_INPUT_STATIC_SURFACE_DRIFT");
      }
      pendingContextMessagesSha256 = jsonSha256(event.messages);
      return undefined;
    } catch (error) {
      latch(
        ctx,
        "UNTRUSTED",
        "CONTEXT_ENVELOPE",
        error instanceof Error ? error.message : "CONTEXT_INPUT_PROOF_FAILED",
      );
      return { messages: blockedContextMessages() };
    }
  });

  pi.on("before_provider_request", (event, ctx) => {
    if (hardGateLatched) {
      try { ctx.abort(); } catch { /* blocked payload remains authoritative */ }
      return BLOCKED_PROVIDER_PAYLOAD;
    }
    try {
      verifyPinnedOauthCredential();
      const safety = runtimeSafety(ctx);
      if (pendingContextMessagesSha256 === null || pendingProviderRequest !== null) {
        throw new Error("CONTEXT_INPUT_PREPROVIDER_CHAIN_MISSING");
      }
      const generationPayloadSha256 = jsonSha256(event.payload);
      const staticSurface = providerStaticSurface(event.payload, ctx);
      if (providerStaticSurfaceSha256 === null) {
        providerStaticSurfaceSha256 = staticSurface.sha256;
      } else if (providerStaticSurfaceSha256 !== staticSurface.sha256) {
        throw new Error("CONTEXT_INPUT_PROVIDER_STATIC_SURFACE_DRIFT");
      }
      if (contextStaticSha256 === null) {
        throw new Error("CONTEXT_INPUT_STATIC_SURFACE_MISSING");
      }
      const staticUpperBoundApplied = authoritativeProviderPrefixObserved
        ? 0
        : staticSurface.utf8Bytes;
      const conservativeInputUpperBound = safety.usedTokens + staticUpperBoundApplied;
      if (!Number.isSafeInteger(conservativeInputUpperBound)) {
        throw new Error("CONTEXT_INPUT_CONSERVATIVE_ESTIMATE_INVALID");
      }
      if (conservativeInputUpperBound >= PINNED_THRESHOLDS.hard_stop_tokens) {
        latch(
          ctx,
          "HARD_STOP",
          "CONSERVATIVE_CONTEXT_ESTIMATE",
          "CONSERVATIVE_CONTEXT_ESTIMATE_LIMIT_REACHED",
          conservativeInputUpperBound,
        );
        pendingContextMessagesSha256 = null;
        return BLOCKED_PROVIDER_PAYLOAD;
      }
      const ordinal = requestOrdinal + 1;
      const proof = {
        schema: INPUT_ESTIMATE_SCHEMA,
        status: "PASS",
        capability: OAUTH_CAPABILITY,
        capability_receipt_sha256: safety.receiptSha256,
        request_ordinal: ordinal,
        method: "PI_ESTIMATE_PLUS_INITIAL_PROVIDER_STATIC_UTF8_UPPER_BOUND",
        configured_context_window_tokens: PINNED_CONTEXT_WINDOW_TOKENS,
        maximum_input_tokens: PINNED_THRESHOLDS.hard_stop_tokens,
        pi_context_usage_tokens: safety.usedTokens,
        pi_static_surface_sha256: contextStaticSha256,
        provider_static_surface_sha256: staticSurface.sha256,
        provider_static_surface_utf8_bytes: staticSurface.utf8Bytes,
        provider_static_surface_token_upper_bound: staticSurface.utf8Bytes,
        provider_static_surface_upper_bound_applied_tokens: staticUpperBoundApplied,
        authoritative_provider_prefix_observed_before_request:
          authoritativeProviderPrefixObserved,
        conservative_input_upper_bound_tokens: conservativeInputUpperBound,
        context_messages_sha256: pendingContextMessagesSha256,
        generation_payload_sha256: generationPayloadSha256,
      } as const;
      appendCriticalEntry(
        ctx,
        INPUT_ESTIMATE_ENTRY_TYPE,
        proof,
        "CONTEXT_INPUT_PROOF_PERSIST_FAILED",
      );
      pendingProviderRequest = {
        requestOrdinal: ordinal,
        conservativeInputUpperBoundTokens: conservativeInputUpperBound,
        providerStaticSurfaceSha256: staticSurface.sha256,
        providerStaticSurfaceUpperBoundAppliedTokens: staticUpperBoundApplied,
        contextMessagesSha256: pendingContextMessagesSha256,
        generationPayloadSha256,
        capabilityReceiptSha256: safety.receiptSha256,
      };
      requestOrdinal = ordinal;
      pendingContextMessagesSha256 = null;
      return undefined;
    } catch (error) {
      latch(
        ctx,
        "UNTRUSTED",
        "PROVIDER_PAYLOAD",
        error instanceof Error ? error.message : "CONTEXT_INPUT_PROVIDER_PROOF_FAILED",
      );
      pendingContextMessagesSha256 = null;
      return BLOCKED_PROVIDER_PAYLOAD;
    }
  });

  pi.on("message_end", (event, ctx) => {
    if (hardGateLatched) return;
    try {
      verifyPinnedOauthCredential();
    } catch (error) {
      latch(
        ctx,
        "UNTRUSTED",
        "PROVIDER_USAGE",
        error instanceof Error ? error.message : "OAUTH_CREDENTIAL_UNTRUSTED",
      );
      return;
    }
    if (event.message.role !== "assistant") return;
    if (pendingProviderRequest === null) {
      latch(ctx, "UNTRUSTED", "PROVIDER_USAGE", "PROVIDER_USAGE_WITHOUT_REQUEST");
      return;
    }
    const pending = pendingProviderRequest;
    try {
      const message = event.message as unknown as Record<string, unknown>;
      const usage = strictUsage(message);
      const stopReason = message.stopReason;
      if (
        typeof stopReason !== "string"
        || !new Set(["stop", "length", "toolUse", "error", "aborted", "deferred"])
          .has(stopReason)
      ) throw new Error("PROVIDER_STOP_REASON_INVALID");
      const proof = {
        schema: PROVIDER_USAGE_SCHEMA,
        status: "PASS",
        request_ordinal: pending.requestOrdinal,
        measurement_authority: PROVIDER_USAGE_AUTHORITY,
        provider: PINNED_PROVIDER,
        api: PINNED_API,
        model: PINNED_MODEL,
        stop_reason: stopReason,
        provider_uncached_input_tokens: usage.input,
        provider_cache_read_tokens: usage.cacheRead,
        provider_cache_write_tokens: usage.cacheWrite,
        provider_input_tokens: usage.providerInput,
        provider_output_tokens: usage.output,
        provider_total_tokens: usage.total,
        pre_dispatch_conservative_input_upper_bound_tokens:
          pending.conservativeInputUpperBoundTokens,
        provider_static_surface_sha256: pending.providerStaticSurfaceSha256,
        provider_static_surface_upper_bound_applied_tokens:
          pending.providerStaticSurfaceUpperBoundAppliedTokens,
        provider_input_minus_pre_dispatch_upper_bound_tokens:
          usage.providerInput - pending.conservativeInputUpperBoundTokens,
        context_messages_sha256: pending.contextMessagesSha256,
        generation_payload_sha256: pending.generationPayloadSha256,
        assistant_message_sha256: jsonSha256(message),
        capability_receipt_sha256: pending.capabilityReceiptSha256,
      } as const;
      appendCriticalEntry(
        ctx,
        PROVIDER_USAGE_ENTRY_TYPE,
        proof,
        "PROVIDER_USAGE_PROOF_PERSIST_FAILED",
      );
      pendingProviderRequest = null;
      authoritativeProviderPrefixObserved = true;
      if (usage.providerInput >= PINNED_THRESHOLDS.hard_stop_tokens) {
        latch(
          ctx,
          "HARD_STOP",
          "PROVIDER_USAGE",
          "PROVIDER_REPORTED_INPUT_LIMIT_REACHED",
          usage.providerInput,
        );
      }
    } catch (error) {
      pendingProviderRequest = null;
      latch(
        ctx,
        "UNTRUSTED",
        "PROVIDER_USAGE",
        error instanceof Error ? error.message : "PROVIDER_USAGE_INVALID",
      );
    }
  });

  pi.registerCommand("context-status-probe", {
    description: "Zero-model marker proving that the pinned context-status extension loaded",
    handler: async () => undefined,
  });

  pi.registerTool({
    name: "context_status",
    executionMode: "sequential",
    label: "Context Status",
    description:
      "Report Pi's current estimated context occupancy, the pinned OAuth capability "
      + "receipt trust result, and the frozen soft-landing thresholds. The tool does "
      + "not compact, steer, finalize, or stop the session.",
    parameters: Type.Object({}, { additionalProperties: false }),
    async execute(_toolCallId, _params, _signal, _onUpdate, ctx) {
      let usedTokens: number | null = null;
      let contextWindowTokens: number | null = null;
      let observation: ContextStatusObservation;
      try {
        const usage = ctx.getContextUsage();
        usedTokens = usage?.tokens ?? null;
        contextWindowTokens = usage?.contextWindow ?? null;
        const config = loadConfig(ctx.cwd);
        const receipt = verifyReceipt(
          config,
          contextWindowTokens,
          runtimeModelBinding(ctx),
        );
        const classification = classify(
          usedTokens,
          contextWindowTokens,
          receipt.trusted,
          config.thresholds,
        );
        observation = {
          schema: STATUS_SCHEMA,
          status: classification.status,
          used_tokens: usedTokens,
          context_window_tokens: contextWindowTokens,
          capability_receipt_trusted: receipt.trusted,
          thresholds: thresholdsArePinned(config.thresholds) ? config.thresholds : null,
          configuration_source: config.source,
          reason_code: receipt.trusted ? classification.reason : receipt.reason,
        };
      } catch (error) {
        observation = untrustedObservation(
          error instanceof Error ? error.message : "CONTEXT_SAFETY_CONFIG_ERROR",
          usedTokens,
          contextWindowTokens,
        );
      }
      return {
        content: [{ type: "text" as const, text: JSON.stringify(observation) }],
        details: observation,
      };
    },
  });
}
