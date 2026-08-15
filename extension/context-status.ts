import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const SAFETY_SCHEMA = "PMW_CONTEXT_SAFETY_MANIFEST_2";
const AUTHORITY_SCHEMA = "PMW_CONTEXT_AUTHORITY_1";
const CATALOG_SCHEMA = "PMW_OPENAI_OFFICIAL_MODEL_SPEC_SNAPSHOT_1";
const STATUS_SCHEMA = "PMW_CONTEXT_STATUS_2";
const HARD_GATE_SCHEMA = "PMW_CONTEXT_INPUT_HARD_GATE_1";
const HARD_GATE_ENTRY_TYPE = "pmw-context-input-hard-gate";
const INPUT_ESTIMATE_SCHEMA = "PMW_CONTEXT_INPUT_ESTIMATE_PROOF_2";
const INPUT_ESTIMATE_ENTRY_TYPE = "pmw-context-input-proof";
const PROVIDER_USAGE_SCHEMA = "PMW_CONTEXT_PROVIDER_USAGE_PROOF_2";
const PROVIDER_USAGE_ENTRY_TYPE = "pmw-context-provider-usage-proof";

const AUTHORITY_KIND = "OPENAI_PUBLIC_MODEL_CATALOG_SPEC";
const AUTHORITY_CLAIM_SCOPE =
  "PUBLIC_OPENAI_MODEL_CATALOG_DECLARATION_NOT_CHATGPT_ACCOUNT_OAUTH_ROUTE_ACCEPTANCE";
const CATALOG_SNAPSHOT_PATH =
  "evidence/openai-model-spec/gpt-5.6-sol-2026-08-15.json";
const CONTEXT_AUTHORITY_PATH = "policy/context-authority.json";
const CONTEXT_SAFETY_PATH = "policy/context-safety.json";
const CATALOG_SOURCE_URL = "https://developers.openai.com/api/docs/models/gpt-5.6-sol";
const CATALOG_RETRIEVED_ON = "2026-08-15";
const PINNED_PUBLISHER = "OpenAI";
const REQUIRED_REASONING_EFFORT = "max";
const SUPPORTED_REASONING_EFFORTS = Object.freeze([
  "none", "low", "medium", "high", "xhigh", "max",
]);
const RUNTIME_ROUTE = "CHATGPT_ACCOUNT_OAUTH_OPENAI_CODEX_RESPONSES";
const ROUTE_RISK_DISPOSITION = "EXPLICIT_LAUNCH_CONSENT_REQUIRED";
const THRESHOLD_DERIVATION =
  "CHECKPOINT_OPERATIONAL_INPUT_MINUS_RESERVE_FINALIZE_MINUS_HALF_RESERVE_HARD_OPERATIONAL_INPUT_FROM_MEASURED_ROUTE_EVIDENCE";
const PINNED_PROVIDER = "openai-codex";
const PINNED_API = "openai-codex-responses";
const PINNED_BASE_URL = "https://chatgpt.com/backend-api";
const PINNED_MODEL = "gpt-5.6-sol";
// Catalog identity of the model spec snapshot; these no longer size the
// operational gate, which derives from measured route evidence below.
const PINNED_CONTEXT_WINDOW_TOKENS = 1_050_000;
const PINNED_MAXIMUM_INPUT_TOKENS = 922_000;
const PINNED_MAXIMUM_OUTPUT_TOKENS = 128_000;
const PINNED_OPERATIONAL_INPUT_TOKENS = 360_000;
const PINNED_ROUTE_EVIDENCE = Object.freeze({
  v6_canary_accepted_input_tokens: 345_000,
  m02_last_accepted_provider_input_tokens: 367_188,
  m02_next_request_rejected:
    "PROVIDER_REPORTED_INPUT_EXCEEDS_MODEL_CONTEXT_WINDOW",
  evidence_scope: "POINT_OBSERVATIONS_NOT_A_GUARANTEED_STABLE_CEILING",
});
const PINNED_THRESHOLDS = Object.freeze({
  checkpoint_tokens: 300_000,
  finalize_tokens: 330_000,
  hard_stop_tokens: 360_000,
});
const PROVIDER_USAGE_AUTHORITY = "OPENAI_CODEX_PROVIDER_REPORTED_USAGE";
// Provider tokenization and message framing are not a public local contract on
// the ChatGPT account route.  The first request is therefore operationally
// bounded by every UTF-8 byte in the final provider payload plus a fixed/per-
// item allowance.
// Once a response supplies authoritative full-input usage, later requests use
// that exact baseline plus the UTF-8 bytes of the monotonically appended input
// suffix and a deliberately large per-item framing allowance.  This avoids
// Pi's non-conservative chars/4 heuristic; it is a pinned-adapter safety bound,
// not a claim to reproduce an unpublished provider tokenizer or item format.
const PROVIDER_INITIAL_FIXED_MARGIN_TOKENS = 8_192;
const PROVIDER_APPENDED_FIXED_MARGIN_TOKENS = 4_096;
const PROVIDER_INPUT_ITEM_MARGIN_TOKENS = 1_024;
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

type AuthorityPin = {
  path: string;
  sha256: string;
};

type SafetyConfig = {
  source: "TRACKED_CONTEXT_AUTHORITY";
  thresholds: Thresholds;
  authority: AuthorityPin;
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
  context_authority_trusted: boolean;
  context_authority_claim_scope: string | null;
  route_capacity_acceptance_claimed: boolean | null;
  thresholds: Thresholds | null;
  configuration_source: "TRACKED_CONTEXT_AUTHORITY" | null;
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
  inputBoundMethod: string;
  baselineProviderInputTokens: number | null;
  appendedInputItems: number;
  appendedInputUtf8Bytes: number;
  structuralMarginTokens: number;
  replayedProviderOutputReserveTokens: number;
  contextMessagesSha256: string;
  generationPayloadSha256: string;
  authoritySha256: string;
  payloadProfile: ProviderPayloadProfile;
};

type ProviderStaticSurface = {
  sha256: string;
  utf8Bytes: number;
};

type ProviderPayloadProfile = {
  nonInputSha256: string;
  inputItemSha256: string[];
  inputItemUtf8Bytes: number[];
  fullPayloadUtf8Bytes: number;
};

type VerifiedProviderBaseline = {
  providerInputTokens: number;
  providerOutputTokens: number;
  payloadProfile: ProviderPayloadProfile;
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

function requireExactKeys(
  value: unknown,
  keys: readonly string[],
  reason: string,
): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(reason);
  const observed = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (
    observed.length !== expected.length
    || observed.some((key, index) => key !== expected[index])
  ) throw new Error(reason);
  return value;
}

function parseLimits(value: unknown, reason: string): {
  context_window_tokens: number;
  maximum_input_tokens: number;
  maximum_output_tokens: number;
} {
  const limits = requireExactKeys(
    value,
    ["context_window_tokens", "maximum_input_tokens", "maximum_output_tokens"],
    reason,
  );
  if (
    limits.context_window_tokens !== PINNED_CONTEXT_WINDOW_TOKENS
    || limits.maximum_input_tokens !== PINNED_MAXIMUM_INPUT_TOKENS
    || limits.maximum_output_tokens !== PINNED_MAXIMUM_OUTPUT_TOKENS
    || (limits.maximum_input_tokens as number) + (limits.maximum_output_tokens as number)
      !== limits.context_window_tokens
  ) throw new Error(reason);
  return limits as {
    context_window_tokens: number;
    maximum_input_tokens: number;
    maximum_output_tokens: number;
  };
}

function trackedRoot(authorityPath: string, safetyPath: string): string {
  if (!isAbsolute(authorityPath) || !isAbsolute(safetyPath)) {
    throw new Error("CONTEXT_AUTHORITY_PATH_INVALID");
  }
  const root = dirname(dirname(authorityPath));
  if (
    resolve(root, CONTEXT_AUTHORITY_PATH) !== authorityPath
    || resolve(root, CONTEXT_SAFETY_PATH) !== safetyPath
  ) throw new Error("CONTEXT_AUTHORITY_PATH_INVALID");
  return root;
}

function loadConfig(_cwd: string): SafetyConfig {
  const authorityPath = process.env.PMW_CONTEXT_AUTHORITY_PATH;
  const authoritySha256 = process.env.PMW_CONTEXT_AUTHORITY_SHA256;
  const safetyPath = process.env.PMW_CONTEXT_SAFETY_MANIFEST;
  const safetySha256 = process.env.PMW_CONTEXT_SAFETY_MANIFEST_SHA256;
  if (
    authorityPath === undefined
    || authoritySha256 === undefined
    || safetyPath === undefined
    || safetySha256 === undefined
    || !DIGEST_RE.test(authoritySha256)
    || !DIGEST_RE.test(safetySha256)
  ) throw new Error("CONTEXT_AUTHORITY_CONFIGURATION_INCOMPLETE");
  const root = trackedRoot(authorityPath, safetyPath);
  const safety = parseJsonObject(
    readPinnedRegularFile(
      safetyPath, safetySha256, "CONTEXT_SAFETY_MANIFEST", false,
    ),
    "CONTEXT_SAFETY_MANIFEST",
  );
  requireExactKeys(
    safety,
    ["schema", "context_authority", "threshold_derivation", "thresholds"],
    "CONTEXT_SAFETY_MANIFEST_FIELDS_INVALID",
  );
  const binding = requireExactKeys(
    safety.context_authority,
    ["path", "sha256"],
    "CONTEXT_AUTHORITY_BINDING_INVALID",
  );
  if (
    safety.schema !== SAFETY_SCHEMA
    || safety.threshold_derivation !== THRESHOLD_DERIVATION
    || binding.path !== CONTEXT_AUTHORITY_PATH
    || binding.sha256 !== authoritySha256
    || resolve(root, String(binding.path)) !== authorityPath
  ) throw new Error("CONTEXT_SAFETY_MANIFEST_SEMANTICS_INVALID");
  const thresholds = parseThresholds(requireExactKeys(
    safety.thresholds,
    ["checkpoint_tokens", "finalize_tokens", "hard_stop_tokens"],
    "CONTEXT_THRESHOLDS_INVALID",
  ));
  if (!thresholdsArePinned(thresholds)) {
    throw new Error("CONTEXT_THRESHOLDS_DRIFT");
  }
  return {
    source: "TRACKED_CONTEXT_AUTHORITY",
    thresholds,
    authority: { path: authorityPath, sha256: authoritySha256 },
  };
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

function verifyAuthority(
  config: SafetyConfig,
  contextWindowTokens: number | null,
  runtimeModel: RuntimeModelBinding | null,
): { trusted: boolean; reason: string; sha256: string | null } {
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

  let authority: Record<string, unknown>;
  try {
    authority = parseJsonObject(
      readPinnedRegularFile(
        config.authority.path,
        config.authority.sha256,
        "CONTEXT_AUTHORITY",
        false,
      ),
      "CONTEXT_AUTHORITY",
    );
  } catch (error) {
    return {
      trusted: false,
      reason: error instanceof Error ? error.message : "CONTEXT_AUTHORITY_READ_FAILED",
      sha256: null,
    };
  }
  try {
    requireExactKeys(
      authority,
      ["schema", "authority_kind", "catalog_snapshot", "claim_scope", "model", "route_capacity"],
      "CONTEXT_AUTHORITY_FIELDS_INVALID",
    );
    const catalogBinding = requireExactKeys(
      authority.catalog_snapshot,
      ["path", "sha256"],
      "CONTEXT_CATALOG_BINDING_INVALID",
    );
    const model = requireExactKeys(
      authority.model,
      ["publisher", "model_id", "limits", "required_reasoning_effort"],
      "CONTEXT_AUTHORITY_MODEL_INVALID",
    );
    const route = requireExactKeys(
      authority.route_capacity,
      ["route", "capacity_canary_required", "capacity_canary_observed", "acceptance_claimed", "risk_disposition", "observed_route_evidence", "operational_input_ceiling_tokens"],
      "CONTEXT_AUTHORITY_ROUTE_INVALID",
    );
    const routeEvidence = requireExactKeys(
      route.observed_route_evidence,
      ["v6_canary_accepted_input_tokens", "m02_last_accepted_provider_input_tokens", "m02_next_request_rejected", "evidence_scope"],
      "CONTEXT_AUTHORITY_ROUTE_INVALID",
    );
    const authorityLimits = parseLimits(model.limits, "CONTEXT_AUTHORITY_LIMITS_INVALID");
    const root = dirname(dirname(config.authority.path));
    if (
      authority.schema !== AUTHORITY_SCHEMA
      || authority.authority_kind !== AUTHORITY_KIND
      || authority.claim_scope !== AUTHORITY_CLAIM_SCOPE
      || catalogBinding.path !== CATALOG_SNAPSHOT_PATH
      || typeof catalogBinding.sha256 !== "string"
      || !DIGEST_RE.test(catalogBinding.sha256)
      || model.publisher !== PINNED_PUBLISHER
      || model.model_id !== PINNED_MODEL
      || model.required_reasoning_effort !== REQUIRED_REASONING_EFFORT
      || route.route !== RUNTIME_ROUTE
      || route.capacity_canary_required !== false
      || route.capacity_canary_observed !== false
      || route.acceptance_claimed !== false
      || route.risk_disposition !== ROUTE_RISK_DISPOSITION
      || route.operational_input_ceiling_tokens
        !== PINNED_OPERATIONAL_INPUT_TOKENS
      || routeEvidence.v6_canary_accepted_input_tokens
        !== PINNED_ROUTE_EVIDENCE.v6_canary_accepted_input_tokens
      || routeEvidence.m02_last_accepted_provider_input_tokens
        !== PINNED_ROUTE_EVIDENCE.m02_last_accepted_provider_input_tokens
      || routeEvidence.m02_next_request_rejected
        !== PINNED_ROUTE_EVIDENCE.m02_next_request_rejected
      || routeEvidence.evidence_scope
        !== PINNED_ROUTE_EVIDENCE.evidence_scope
      || authorityLimits.maximum_input_tokens + authorityLimits.maximum_output_tokens
        !== authorityLimits.context_window_tokens
    ) throw new Error("CONTEXT_AUTHORITY_SEMANTICS_INVALID");
    const snapshot = parseJsonObject(
      readPinnedRegularFile(
        resolve(root, CATALOG_SNAPSHOT_PATH),
        catalogBinding.sha256,
        "CONTEXT_CATALOG_SNAPSHOT",
        false,
      ),
      "CONTEXT_CATALOG_SNAPSHOT",
    );
    requireExactKeys(
      snapshot,
      ["schema", "publisher", "source_url", "retrieved_on", "model_id", "limits", "supported_reasoning_efforts", "claim_scope"],
      "CONTEXT_CATALOG_FIELDS_INVALID",
    );
    const snapshotLimits = parseLimits(snapshot.limits, "CONTEXT_CATALOG_LIMITS_INVALID");
    if (
      snapshot.schema !== CATALOG_SCHEMA
      || snapshot.publisher !== PINNED_PUBLISHER
      || snapshot.source_url !== CATALOG_SOURCE_URL
      || snapshot.retrieved_on !== CATALOG_RETRIEVED_ON
      || snapshot.model_id !== PINNED_MODEL
      || snapshot.claim_scope !== AUTHORITY_CLAIM_SCOPE
      || !Array.isArray(snapshot.supported_reasoning_efforts)
      || snapshot.supported_reasoning_efforts.length !== SUPPORTED_REASONING_EFFORTS.length
      || snapshot.supported_reasoning_efforts.some(
        (effort, index) => effort !== SUPPORTED_REASONING_EFFORTS[index],
      )
      || JSON.stringify(snapshotLimits) !== JSON.stringify(authorityLimits)
    ) throw new Error("CONTEXT_CATALOG_SEMANTICS_INVALID");
  } catch (error) {
    return {
      trusted: false,
      reason: error instanceof Error ? error.message : "CONTEXT_AUTHORITY_INVALID",
      sha256: null,
    };
  }
  return {
    trusted: true,
    reason: "CONTEXT_AUTHORITY_VERIFIED",
    sha256: config.authority.sha256,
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
  authorityTrusted: boolean,
  thresholds: Thresholds,
): { status: ContextStatus; reason: string } {
  if (!authorityTrusted) {
    return { status: "UNTRUSTED", reason: "CONTEXT_AUTHORITY_UNTRUSTED" };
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
    context_authority_trusted: false,
    context_authority_claim_scope: null,
    route_capacity_acceptance_claimed: null,
    thresholds: null,
    configuration_source: null,
    reason_code: REASON_RE.test(reason) ? reason : "CONTEXT_SAFETY_CONFIG_ERROR",
  };
}

export default function registerContextStatus(pi: ExtensionAPI) {
  let hardGateLatched = false;
  let requestOrdinal = 0;
  let verifiedProviderBaseline: VerifiedProviderBaseline | null = null;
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
    authoritySha256: string;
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
    const authority = verifyAuthority(
      config,
      usage.contextWindow,
      runtimeModelBinding(ctx),
    );
    if (!authority.trusted || authority.sha256 === null) {
      throw new Error(authority.reason);
    }
    return {
      config,
      usedTokens: usage.tokens,
      authoritySha256: authority.sha256,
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

  const providerPayloadProfile = (payload: unknown): ProviderPayloadProfile => {
    if (!isRecord(payload) || !Array.isArray(payload.input)) {
      throw new Error("CONTEXT_INPUT_PROVIDER_PAYLOAD_INVALID");
    }
    const nonInput: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(payload)) {
      if (key !== "input") nonInput[key] = value;
    }
    const inputItemBytes = payload.input.map((item) => jsonUtf8(item));
    const fullPayload = jsonUtf8(payload);
    if (
      fullPayload.length <= 0
      || !Number.isSafeInteger(fullPayload.length)
      || inputItemBytes.some((item) => !Number.isSafeInteger(item.length))
    ) throw new Error("CONTEXT_INPUT_PROVIDER_PAYLOAD_INVALID");
    return {
      nonInputSha256: jsonSha256(nonInput),
      inputItemSha256: inputItemBytes.map((item) =>
        createHash("sha256").update(item).digest("hex")
      ),
      inputItemUtf8Bytes: inputItemBytes.map((item) => item.length),
      fullPayloadUtf8Bytes: fullPayload.length,
    };
  };

  const conservativeProviderInputBound = (
    current: ProviderPayloadProfile,
    baseline: VerifiedProviderBaseline | null,
  ): {
    method: string;
    upperBoundTokens: number;
    appendedInputItems: number;
    appendedInputUtf8Bytes: number;
    structuralMarginTokens: number;
    baselineProviderInputTokens: number | null;
    replayedProviderOutputReserveTokens: number;
  } => {
    if (baseline === null) {
      const structuralMarginTokens = PROVIDER_INITIAL_FIXED_MARGIN_TOKENS
        + current.inputItemSha256.length * PROVIDER_INPUT_ITEM_MARGIN_TOKENS;
      const upperBoundTokens = current.fullPayloadUtf8Bytes + structuralMarginTokens;
      if (!Number.isSafeInteger(upperBoundTokens)) {
        throw new Error("CONTEXT_INPUT_CONSERVATIVE_ESTIMATE_INVALID");
      }
      return {
        method: "FULL_PROVIDER_PAYLOAD_UTF8_PLUS_STRUCTURAL_MARGIN",
        upperBoundTokens,
        appendedInputItems: current.inputItemSha256.length,
        appendedInputUtf8Bytes: current.inputItemUtf8Bytes.reduce(
          (total, value) => total + value, 0,
        ),
        structuralMarginTokens,
        baselineProviderInputTokens: null,
        replayedProviderOutputReserveTokens: 0,
      };
    }
    const previous = baseline.payloadProfile;
    if (current.nonInputSha256 !== previous.nonInputSha256) {
      throw new Error("CONTEXT_INPUT_PROVIDER_NON_INPUT_SURFACE_DRIFT");
    }
    if (current.inputItemSha256.length < previous.inputItemSha256.length) {
      throw new Error("CONTEXT_INPUT_PROVIDER_HISTORY_NOT_MONOTONE");
    }
    for (let index = 0; index < previous.inputItemSha256.length; index += 1) {
      if (current.inputItemSha256[index] !== previous.inputItemSha256[index]) {
        throw new Error("CONTEXT_INPUT_PROVIDER_HISTORY_NOT_MONOTONE");
      }
    }
    const appendedInputItems = current.inputItemSha256.length
      - previous.inputItemSha256.length;
    if (appendedInputItems <= 0) {
      throw new Error("CONTEXT_INPUT_PROVIDER_HISTORY_DID_NOT_ADVANCE");
    }
    const appendedInputUtf8Bytes = current.fullPayloadUtf8Bytes
      - previous.fullPayloadUtf8Bytes;
    if (!Number.isSafeInteger(appendedInputUtf8Bytes) || appendedInputUtf8Bytes <= 0) {
      throw new Error("CONTEXT_INPUT_PROVIDER_PAYLOAD_DELTA_INVALID");
    }
    const structuralMarginTokens = PROVIDER_APPENDED_FIXED_MARGIN_TOKENS
      + appendedInputItems * PROVIDER_INPUT_ITEM_MARGIN_TOKENS;
    const upperBoundTokens = baseline.providerInputTokens
      + baseline.providerOutputTokens
      + appendedInputUtf8Bytes + structuralMarginTokens;
    if (!Number.isSafeInteger(upperBoundTokens)) {
      throw new Error("CONTEXT_INPUT_CONSERVATIVE_ESTIMATE_INVALID");
    }
    return {
      method: "PROVIDER_INPUT_BASELINE_PLUS_MONOTONE_SUFFIX_UTF8_AND_MARGIN",
      upperBoundTokens,
      appendedInputItems,
      appendedInputUtf8Bytes,
      structuralMarginTokens,
      baselineProviderInputTokens: baseline.providerInputTokens,
      replayedProviderOutputReserveTokens: baseline.providerOutputTokens,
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
      const payloadProfile = providerPayloadProfile(event.payload);
      const bound = conservativeProviderInputBound(
        payloadProfile, verifiedProviderBaseline,
      );
      const conservativeInputUpperBound = bound.upperBoundTokens;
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
        authority_sha256: safety.authoritySha256,
        context_authority_claim_scope: AUTHORITY_CLAIM_SCOPE,
        route_capacity_acceptance_claimed: false,
        request_ordinal: ordinal,
        method: bound.method,
        configured_context_window_tokens: PINNED_CONTEXT_WINDOW_TOKENS,
        maximum_input_tokens: PINNED_THRESHOLDS.hard_stop_tokens,
        maximum_output_tokens: PINNED_MAXIMUM_OUTPUT_TOKENS,
        pi_context_usage_tokens: safety.usedTokens,
        pi_static_surface_sha256: contextStaticSha256,
        provider_static_surface_sha256: staticSurface.sha256,
        provider_static_surface_utf8_bytes: staticSurface.utf8Bytes,
        full_provider_payload_utf8_bytes: payloadProfile.fullPayloadUtf8Bytes,
        baseline_provider_input_tokens: bound.baselineProviderInputTokens,
        baseline_input_items: verifiedProviderBaseline?.payloadProfile
          .inputItemSha256.length ?? 0,
        current_input_items: payloadProfile.inputItemSha256.length,
        appended_input_items: bound.appendedInputItems,
        appended_input_utf8_bytes: bound.appendedInputUtf8Bytes,
        structural_margin_tokens: bound.structuralMarginTokens,
        replayed_provider_output_reserve_tokens:
          bound.replayedProviderOutputReserveTokens,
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
        inputBoundMethod: bound.method,
        baselineProviderInputTokens: bound.baselineProviderInputTokens,
        appendedInputItems: bound.appendedInputItems,
        appendedInputUtf8Bytes: bound.appendedInputUtf8Bytes,
        structuralMarginTokens: bound.structuralMarginTokens,
        replayedProviderOutputReserveTokens:
          bound.replayedProviderOutputReserveTokens,
        contextMessagesSha256: pendingContextMessagesSha256,
        generationPayloadSha256,
        authoritySha256: safety.authoritySha256,
        payloadProfile,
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
        || !new Set(["stop", "length", "toolUse"])
          .has(stopReason)
      ) throw new Error("PROVIDER_STOP_REASON_INVALID");
      if (usage.providerInput <= 0) {
        throw new Error("PROVIDER_USAGE_NOT_AUTHORITATIVE");
      }
      if (usage.providerInput > pending.conservativeInputUpperBoundTokens) {
        pendingProviderRequest = null;
        latch(
          ctx,
          "UNTRUSTED",
          "PROVIDER_USAGE",
          "PROVIDER_INPUT_EXCEEDED_CONSERVATIVE_BOUND",
        );
        return;
      }
      if (
        verifiedProviderBaseline !== null
        && usage.providerInput < verifiedProviderBaseline.providerInputTokens
      ) {
        pendingProviderRequest = null;
        latch(
          ctx,
          "UNTRUSTED",
          "PROVIDER_USAGE",
          "PROVIDER_INPUT_BASELINE_REGRESSED",
        );
        return;
      }
      if (usage.providerInput >= PINNED_THRESHOLDS.hard_stop_tokens) {
        // This is unreachable for a sound pre-dispatch bound because every
        // dispatched bound is strictly below the cap. Keep a fail-closed guard
        // in case the invariants above are changed in a future apparatus.
        pendingProviderRequest = null;
        latch(
          ctx,
          "UNTRUSTED",
          "PROVIDER_USAGE",
          "PROVIDER_INPUT_EXCEEDED_OPERATIONAL_CAP",
        );
        return;
      }
      const proof = {
        schema: PROVIDER_USAGE_SCHEMA,
        status: "WITHIN_CAP_AND_PRE_DISPATCH_BOUND",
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
        pre_dispatch_input_bound_method: pending.inputBoundMethod,
        baseline_provider_input_tokens: pending.baselineProviderInputTokens,
        appended_input_items: pending.appendedInputItems,
        appended_input_utf8_bytes: pending.appendedInputUtf8Bytes,
        structural_margin_tokens: pending.structuralMarginTokens,
        replayed_provider_output_reserve_tokens:
          pending.replayedProviderOutputReserveTokens,
        provider_static_surface_sha256: pending.providerStaticSurfaceSha256,
        provider_input_minus_pre_dispatch_upper_bound_tokens:
          usage.providerInput - pending.conservativeInputUpperBoundTokens,
        context_messages_sha256: pending.contextMessagesSha256,
        generation_payload_sha256: pending.generationPayloadSha256,
        assistant_message_sha256: jsonSha256(message),
        authority_sha256: pending.authoritySha256,
        context_authority_claim_scope: AUTHORITY_CLAIM_SCOPE,
        route_capacity_acceptance_claimed: false,
      } as const;
      appendCriticalEntry(
        ctx,
        PROVIDER_USAGE_ENTRY_TYPE,
        proof,
        "PROVIDER_USAGE_PROOF_PERSIST_FAILED",
      );
      pendingProviderRequest = null;
      verifiedProviderBaseline = {
        providerInputTokens: usage.providerInput,
        providerOutputTokens: usage.output,
        payloadProfile: pending.payloadProfile,
      };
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
      "Report Pi's current estimated context occupancy, the tracked public-catalog "
      + "authority trust result, and the frozen soft-landing thresholds. Catalog "
      + "authority does not claim ChatGPT account-route capacity. The tool does "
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
        const authority = verifyAuthority(
          config,
          contextWindowTokens,
          runtimeModelBinding(ctx),
        );
        const classification = classify(
          usedTokens,
          contextWindowTokens,
          authority.trusted,
          config.thresholds,
        );
        observation = {
          schema: STATUS_SCHEMA,
          status: classification.status,
          used_tokens: usedTokens,
          context_window_tokens: contextWindowTokens,
          context_authority_trusted: authority.trusted,
          context_authority_claim_scope: authority.trusted
            ? AUTHORITY_CLAIM_SCOPE
            : null,
          route_capacity_acceptance_claimed: authority.trusted ? false : null,
          thresholds: thresholdsArePinned(config.thresholds) ? config.thresholds : null,
          configuration_source: config.source,
          reason_code: authority.trusted ? classification.reason : authority.reason,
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
