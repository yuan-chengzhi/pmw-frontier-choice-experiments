import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { TextDecoder } from "node:util";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const SAFETY_SCHEMA = "PMW_CONTEXT_SAFETY_MANIFEST_1";
const CAMPAIGN_SCHEMA = "PMW_FRONTIER_CHOICE_CAMPAIGN_1";
const RECEIPT_SCHEMA = "PMW_PI_CONTEXT_CAPABILITY_PROBE_1";
const STATUS_SCHEMA = "PMW_CONTEXT_STATUS_1";
const DIRECT_1M_CAPABILITY = "DIRECT_OPENAI_1M_SERVER_ATTESTED";
const MAX_CONTROL_FILE_BYTES = 1_048_576;
const HARD_GATE_SCHEMA = "PMW_CONTEXT_INPUT_HARD_GATE_1";
const HARD_GATE_ENTRY_TYPE = "pmw-context-input-hard-gate";
const INPUT_PROOF_SCHEMA = "PMW_CONTEXT_INPUT_PROOF_1";
const INPUT_PROOF_ENTRY_TYPE = "pmw-context-input-proof";
const PINNED_MAXIMUM_INPUT_TOKENS = 922_000;
const INPUT_COUNT_AUDIT_SCHEMA = "PMW_PI_INPUT_TOKEN_COUNT_AUDIT_1";
const INPUT_COUNT_AUDIT_DOMAIN = Buffer.from(
  "PMW_PI_INPUT_TOKEN_COUNT_AUDIT_1\0", "ascii",
);
const INPUT_COUNT_MEASUREMENT_POINT =
  "AWAITED_PROVIDER_INPUT_TOKEN_COUNT_BEFORE_GENERATION_PRE_HTTP_HOOK";
const INPUT_COUNT_ENDPOINT = "https://api.openai.com/v1/responses/input_tokens";
const PINNED_PROVIDER_BASE_URL = "https://api.openai.com/v1";
const PINNED_PROVIDER = "openai";
const PINNED_API = "openai-responses";
const PINNED_MODEL = "gpt-5.6-sol";
const PINNED_MAXIMUM_OUTPUT_TOKENS = 128_000;
const PINNED_HTTP_PROXY = "http://127.0.0.1:7890";
const PINNED_NO_PROXY = "127.0.0.1,localhost";
const INPUT_COUNT_TIMEOUT_MS = 30_000;
const INPUT_COUNT_MAX_RESPONSE_BYTES = 16_384;
const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true });
const BLOCKED_PROVIDER_PAYLOAD = Object.freeze({
  model: "PMW_CONTEXT_INPUT_HARD_GATE_BLOCKED",
  input: [],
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
type HardGateStage = "CONTEXT_ENVELOPE" | "PROVIDER_PAYLOAD" | "INPUT_TOKEN_COUNT";

type HardGateRecord = {
  schema: typeof HARD_GATE_SCHEMA;
  status: HardGateStatus;
  stage: HardGateStage;
  reason_code: string;
  maximum_input_tokens: number;
  observed_utf8_bytes: number | null;
  structural_margin_bytes: number | null;
  conservative_token_upper_bound: number | null;
};

type ProviderUsageProof = {
  request_ordinal: number;
  exact_input_tokens: number;
  exact_output_tokens: number;
  exact_total_tokens: number;
  assistant_message_sha256: string;
};

type InputProofRecord = {
  schema: typeof INPUT_PROOF_SCHEMA;
  status: "PASS";
  request_ordinal: number;
  method: "PROVIDER_INPUT_TOKEN_COUNT_ENDPOINT";
  maximum_input_tokens: number;
  exact_input_tokens: number;
  context_messages_sha256: string;
  generation_payload_sha256: string;
  count_payload_sha256: string;
  count_endpoint: typeof INPUT_COUNT_ENDPOINT;
};

type ProviderAuditPhase = "S0" | "S1";
type InputCountAuditEvent =
  | "AUDIT_OPEN"
  | "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT"
  | "RESPONSE"
  | "REQUEST_ERROR"
  | "BUDGET_BLOCKED"
  | "GENERATION_USAGE_MISMATCH";

type CountTransportConfig = {
  audit_path: string;
  request_cap: number;
  credential_path: string;
  credential_sha256: string;
  ca_bundle_path: string;
  ca_bundle_sha256: string;
  pi_installation_root: string;
  http_proxy: string;
  https_proxy: string;
  no_proxy: string;
};

type CanonicalProviderPayload = {
  generation: Record<string, unknown>;
  generation_json: string;
  generation_sha256: string;
  count: Record<string, unknown>;
  count_json: string;
  count_sha256: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function serializeJson(value: unknown): {
  text: string;
  bytes: number;
  sha256: string;
} {
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new Error("CONTEXT_INPUT_JSON_SERIALIZATION_FAILED");
  }
  if (serialized === undefined) {
    throw new Error("CONTEXT_INPUT_JSON_SERIALIZATION_FAILED");
  }
  const bytes = Buffer.byteLength(serialized, "utf8");
  if (!Number.isSafeInteger(bytes) || bytes < 0) {
    throw new Error("CONTEXT_INPUT_BYTE_MEASUREMENT_INVALID");
  }
  return {
    text: serialized,
    bytes,
    sha256: createHash("sha256").update(serialized, "utf8").digest("hex"),
  };
}

function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("PROVIDER_PAYLOAD_NUMBER_INVALID");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (isRecord(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new Error("PROVIDER_PAYLOAD_VALUE_INVALID");
}

function canonicalSha256(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

function clonePlainJsonData(value: unknown): unknown {
  const seen = new WeakSet<object>();
  let visited = 0;
  const clone = (current: unknown, depth: number): unknown => {
    visited += 1;
    if (visited > 1_000_000 || depth > 512) {
      throw new Error("PROVIDER_PAYLOAD_STRUCTURE_LIMIT");
    }
    if (
      current === null
      || typeof current === "string"
      || typeof current === "boolean"
    ) return current;
    if (typeof current === "number") {
      if (!Number.isFinite(current)) throw new Error("PROVIDER_PAYLOAD_NUMBER_INVALID");
      return current;
    }
    if (typeof current !== "object") {
      throw new Error("PROVIDER_PAYLOAD_VALUE_INVALID");
    }
    if (seen.has(current)) throw new Error("PROVIDER_PAYLOAD_CYCLE");
    seen.add(current);
    try {
      const prototype = Object.getPrototypeOf(current);
      const descriptors = Object.getOwnPropertyDescriptors(current);
      const ownKeys = Reflect.ownKeys(descriptors);
      if (ownKeys.some((key) => typeof key !== "string")) {
        throw new Error("PROVIDER_PAYLOAD_SYMBOL_KEY");
      }
      if (Array.isArray(current)) {
        if (prototype !== Array.prototype) {
          throw new Error("PROVIDER_PAYLOAD_PROTOTYPE_INVALID");
        }
        const allowed = new Set(["length"]);
        for (let index = 0; index < current.length; index += 1) allowed.add(String(index));
        if (ownKeys.length !== allowed.size || ownKeys.some((key) => !allowed.has(String(key)))) {
          throw new Error("PROVIDER_PAYLOAD_ARRAY_SHAPE_INVALID");
        }
        const result: unknown[] = [];
        for (let index = 0; index < current.length; index += 1) {
          const descriptor = descriptors[String(index)];
          if (descriptor === undefined || !("value" in descriptor) || !descriptor.enumerable) {
            throw new Error("PROVIDER_PAYLOAD_ACCESSOR_OR_HOLE");
          }
          const item = clone(descriptor.value, depth + 1);
          if (item === undefined) throw new Error("PROVIDER_PAYLOAD_UNDEFINED_ARRAY_ITEM");
          result.push(item);
        }
        return Object.freeze(result);
      }
      if (prototype !== Object.prototype && prototype !== null) {
        throw new Error("PROVIDER_PAYLOAD_PROTOTYPE_INVALID");
      }
      const result: Record<string, unknown> = Object.create(null);
      for (const rawKey of ownKeys) {
        const key = String(rawKey);
        if (["__proto__", "constructor", "prototype"].includes(key)) {
          throw new Error("PROVIDER_PAYLOAD_UNSAFE_KEY");
        }
        const descriptor = descriptors[key];
        if (descriptor === undefined || !("value" in descriptor) || !descriptor.enumerable) {
          throw new Error("PROVIDER_PAYLOAD_ACCESSOR_INVALID");
        }
        if (descriptor.value === undefined) continue;
        result[key] = clone(descriptor.value, depth + 1);
      }
      return Object.freeze(result);
    } finally {
      seen.delete(current);
    }
  };
  return clone(value, 0);
}

const COUNT_AFFECTING_FIELDS = new Set([
  "conversation",
  "input",
  "instructions",
  "model",
  "parallel_tool_calls",
  "personality",
  "previous_response_id",
  "reasoning",
  "text",
  "tool_choice",
  "tools",
  "truncation",
]);
const KNOWN_GENERATION_ONLY_FIELDS = new Set([
  "background",
  "include",
  "max_output_tokens",
  "max_tool_calls",
  "metadata",
  "prompt_cache_key",
  "prompt_cache_options",
  "prompt_cache_retention",
  "safety_identifier",
  "service_tier",
  "store",
  "stream",
  "temperature",
  "top_p",
  "user",
]);

function prepareProviderPayload(payload: unknown): CanonicalProviderPayload {
  const cloned = clonePlainJsonData(payload);
  if (!isRecord(cloned)) throw new Error("PROVIDER_PAYLOAD_SHAPE_INVALID");
  for (const key of Object.keys(cloned)) {
    if (!COUNT_AFFECTING_FIELDS.has(key) && !KNOWN_GENERATION_ONLY_FIELDS.has(key)) {
      throw new Error("PROVIDER_PAYLOAD_UNKNOWN_FIELD");
    }
  }
  if (
    cloned.model !== PINNED_MODEL
    || !Array.isArray(cloned.input)
    || cloned.stream !== true
    || cloned.store !== false
    || cloned.max_output_tokens !== PINNED_MAXIMUM_OUTPUT_TOKENS
  ) {
    throw new Error("PROVIDER_PAYLOAD_FROZEN_FIELDS_INVALID");
  }
  if (cloned.truncation !== undefined && cloned.truncation !== "disabled") {
    throw new Error("PROVIDER_PAYLOAD_TRUNCATION_INVALID");
  }
  if (containsUnsupportedModality(cloned)) {
    throw new Error("PROVIDER_PAYLOAD_NON_TEXT_MODALITY");
  }
  // Make the count projection and the subsequently dispatched generation
  // explicit about the same no-truncation semantics, even when Pi omitted the
  // field because that is the provider default.
  const generation: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(cloned)) generation[key] = cloned[key];
  generation.truncation = "disabled";
  Object.freeze(generation);
  const count: Record<string, unknown> = Object.create(null);
  for (const key of [...COUNT_AFFECTING_FIELDS].sort()) {
    if (key in generation && generation[key] !== undefined) {
      count[key] = generation[key];
    }
  }
  const generationJson = canonicalJson(generation);
  const countJson = canonicalJson(count);
  return {
    generation,
    generation_json: generationJson,
    generation_sha256: createHash("sha256").update(generationJson, "utf8").digest("hex"),
    count: Object.freeze(count),
    count_json: countJson,
    count_sha256: createHash("sha256").update(countJson, "utf8").digest("hex"),
  };
}

function jsonUtf8Bytes(value: unknown): number {
  return serializeJson(value).bytes;
}

function checkedAdd(left: number, right: number): number {
  const total = left + right;
  if (!Number.isSafeInteger(total) || total < left || total < right) {
    throw new Error("CONTEXT_INPUT_BYTE_BOUND_OVERFLOW");
  }
  return total;
}

function nonnegativeInteger(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`INVALID_${field.toUpperCase()}`);
  }
  return value;
}

function containsUnsupportedModality(value: unknown): boolean {
  const pending: unknown[] = [value];
  let visited = 0;
  while (pending.length > 0) {
    const current = pending.pop();
    visited += 1;
    if (visited > 1_000_000) {
      throw new Error("CONTEXT_INPUT_STRUCTURE_LIMIT");
    }
    if (Array.isArray(current)) {
      pending.push(...current);
      continue;
    }
    if (!isRecord(current)) continue;
    if (
      typeof current.type === "string"
      && new Set(["image", "input_image", "audio", "input_audio", "file", "input_file"])
        .has(current.type)
    ) {
      return true;
    }
    pending.push(...Object.values(current));
  }
  return false;
}

function parseProviderUsage(message: unknown, requestOrdinal: number): ProviderUsageProof {
  if (!isRecord(message) || message.role !== "assistant" || !isRecord(message.usage)) {
    throw new Error("PROVIDER_USAGE_CHAIN_MISSING");
  }
  if (message.stopReason === "error" || message.stopReason === "aborted") {
    throw new Error("PROVIDER_USAGE_CHAIN_INVALID_RESPONSE");
  }
  const usage = message.usage;
  const uncached = nonnegativeInteger(usage.input, "provider_usage_input");
  const cacheRead = nonnegativeInteger(usage.cacheRead, "provider_usage_cache_read");
  const cacheWrite = nonnegativeInteger(usage.cacheWrite, "provider_usage_cache_write");
  const output = nonnegativeInteger(usage.output, "provider_usage_output");
  const total = nonnegativeInteger(usage.totalTokens, "provider_usage_total");
  const input = checkedAdd(checkedAdd(uncached, cacheRead), cacheWrite);
  if (checkedAdd(input, output) !== total || total <= 0) {
    throw new Error("PROVIDER_USAGE_CHAIN_INCONSISTENT");
  }
  return {
    request_ordinal: requestOrdinal,
    exact_input_tokens: input,
    exact_output_tokens: output,
    exact_total_tokens: total,
    assistant_message_sha256: serializeJson(message).sha256,
  };
}

function splitProviderPayload(payload: unknown): {
  payloadBytes: number;
  payloadSha256: string;
  staticSha256: string;
  inputItems: unknown[];
  inputItemsJson: string[];
} {
  if (!isRecord(payload) || !Array.isArray(payload.input)) {
    throw new Error("PROVIDER_PAYLOAD_SHAPE_INVALID");
  }
  if (containsUnsupportedModality(payload)) {
    throw new Error("PROVIDER_PAYLOAD_NON_TEXT_MODALITY");
  }
  const serialized = serializeJson(payload);
  const staticPayload = Object.fromEntries(
    Object.entries(payload).filter(([key]) => key !== "input"),
  );
  const inputItems = payload.input;
  return {
    payloadBytes: serialized.bytes,
    payloadSha256: serialized.sha256,
    staticSha256: serializeJson(staticPayload).sha256,
    inputItems,
    inputItemsJson: inputItems.map((item) => serializeJson(item).text),
  };
}

function blockedContextMessages(): never[] {
  // ExtensionRunner accepts this returned array without adding it to Agent
  // state.  Pi's pinned convertToLlm then reads `content` for the custom role
  // and throws before streamFn / ModelRuntime.applyAuth / header hooks.  The
  // abort signal is the official stop; this conversion poison is a fail-closed
  // second barrier against an implementation that continues after abort.
  const blocked = {
    role: "custom" as const,
    customType: "pmw-context-input-hard-gate",
    display: false,
    timestamp: 0,
    get content(): never {
      throw new Error("PMW_CONTEXT_HARD_GATE_BLOCKED_BEFORE_PROVIDER");
    },
  };
  return [blocked as never];
}

function positiveInteger(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`INVALID_${field.toUpperCase()}`);
  }
  return value;
}

function positiveIntegerEnv(value: string | undefined, field: string): number {
  if (value === undefined || !/^[1-9][0-9]*$/.test(value)) {
    throw new Error(`INVALID_${field.toUpperCase()}`);
  }
  return positiveInteger(Number(value), field);
}

function parseThresholds(value: unknown): Thresholds {
  if (!isRecord(value)) throw new Error("INVALID_THRESHOLDS");
  const thresholds = {
    checkpoint_tokens: positiveInteger(value.checkpoint_tokens, "checkpoint_tokens"),
    finalize_tokens: positiveInteger(value.finalize_tokens, "finalize_tokens"),
    hard_stop_tokens: positiveInteger(value.hard_stop_tokens, "hard_stop_tokens"),
  };
  if (
    thresholds.checkpoint_tokens >= thresholds.finalize_tokens
    || thresholds.finalize_tokens >= thresholds.hard_stop_tokens
  ) {
    throw new Error("INVALID_THRESHOLD_ORDER");
  }
  return thresholds;
}

function parseReceiptPin(value: unknown, baseDirectory: string): ReceiptPin | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value)) throw new Error("INVALID_RECEIPT_PIN");
  if (typeof value.path !== "string" || value.path.length === 0) {
    throw new Error("INVALID_RECEIPT_PATH");
  }
  if (typeof value.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(value.sha256)) {
    throw new Error("INVALID_RECEIPT_SHA256");
  }
  if (typeof value.expected_capability !== "string" || value.expected_capability.length === 0) {
    throw new Error("INVALID_EXPECTED_CAPABILITY");
  }
  return {
    path: isAbsolute(value.path) ? value.path : resolve(baseDirectory, value.path),
    sha256: value.sha256,
    expected_capability: value.expected_capability,
  };
}

function readBoundedRegularFile(path: string, label: string): Buffer {
  let metadata;
  try {
    metadata = lstatSync(path);
  } catch {
    throw new Error(`${label}_MISSING`);
  }
  if (metadata.isSymbolicLink() || !metadata.isFile()) {
    throw new Error(`${label}_NOT_REGULAR`);
  }
  if (metadata.size <= 0 || metadata.size > MAX_CONTROL_FILE_BYTES) {
    throw new Error(`${label}_SIZE_INVALID`);
  }
  let raw: Buffer;
  try {
    raw = readFileSync(path);
  } catch {
    throw new Error(`${label}_READ_FAILED`);
  }
  if (raw.length !== metadata.size || raw.length > MAX_CONTROL_FILE_BYTES) {
    throw new Error(`${label}_CHANGED_DURING_READ`);
  }
  return raw;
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
    || (
      ownerOnly
      && process.getuid !== undefined
      && before.uid !== process.getuid()
    )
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

function loadCountTransportConfig(): CountTransportConfig | null {
  const names = [
    "PMW_INPUT_TOKEN_COUNT_AUDIT_PATH",
    "PMW_INPUT_TOKEN_COUNT_REQUEST_CAP",
    "PMW_PI_AUTH_FILE_SHA256",
    "PMW_INPUT_COUNT_TLS_CA_BUNDLE",
    "PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256",
    "PMW_PI_INSTALLATION_ROOT",
  ] as const;
  const present = names.filter((name) => process.env[name] !== undefined);
  if (present.length === 0) return null;
  if (present.length !== names.length) {
    throw new Error("INPUT_TOKEN_COUNT_CONFIGURATION_INCOMPLETE");
  }
  const auditPath = process.env.PMW_INPUT_TOKEN_COUNT_AUDIT_PATH!;
  const caPath = process.env.PMW_INPUT_COUNT_TLS_CA_BUNDLE!;
  const credentialSha256 = process.env.PMW_PI_AUTH_FILE_SHA256!;
  const caSha256 = process.env.PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256!;
  const piInstallationRoot = process.env.PMW_PI_INSTALLATION_ROOT!;
  const piDirectory = process.env.PI_CODING_AGENT_DIR;
  const httpProxy = process.env.HTTP_PROXY;
  const httpsProxy = process.env.HTTPS_PROXY;
  const noProxy = process.env.NO_PROXY;
  if (
    !isAbsolute(auditPath)
    || !isAbsolute(caPath)
    || !isAbsolute(piInstallationRoot)
    || piDirectory === undefined
    || !isAbsolute(piDirectory)
    || !/^[0-9a-f]{64}$/.test(credentialSha256)
    || !/^[0-9a-f]{64}$/.test(caSha256)
    || httpProxy !== PINNED_HTTP_PROXY
    || httpsProxy !== PINNED_HTTP_PROXY
    || noProxy !== PINNED_NO_PROXY
  ) {
    throw new Error("INPUT_TOKEN_COUNT_CONFIGURATION_INVALID");
  }
  return {
    audit_path: auditPath,
    request_cap: positiveIntegerEnv(
      process.env.PMW_INPUT_TOKEN_COUNT_REQUEST_CAP,
      "input_token_count_request_cap",
    ),
    credential_path: join(piDirectory, "auth.json"),
    credential_sha256: credentialSha256,
    ca_bundle_path: caPath,
    ca_bundle_sha256: caSha256,
    pi_installation_root: piInstallationRoot,
    http_proxy: httpProxy,
    https_proxy: httpsProxy,
    no_proxy: noProxy,
  };
}

class InputTokenCountAudit {
  private readonly descriptor: number;
  private readonly config: CountTransportConfig;
  private readonly campaignId: string;
  private readonly lifeId: string;
  private sequence = 0;
  private requests = 0;
  private responses = 0;
  private errors = 0;
  private mismatches = 0;
  private previousRecordSha256 = "0".repeat(64);
  private closed = false;

  constructor(config: CountTransportConfig) {
    this.config = config;
    this.campaignId = process.env.PMW_CAMPAIGN_ID ?? "";
    this.lifeId = process.env.PMW_LIFE_ID ?? "";
    if (
      !/^[A-Za-z0-9._-]{1,128}$/.test(this.lifeId)
      || this.campaignId.length === 0
      || this.campaignId.includes("\0")
      || fsConstants.O_NOFOLLOW === undefined
    ) {
      throw new Error("INPUT_TOKEN_COUNT_AUDIT_CONFIGURATION_INVALID");
    }
    this.descriptor = openSync(
      config.audit_path,
      fsConstants.O_WRONLY
        | fsConstants.O_CREAT
        | fsConstants.O_EXCL
        | fsConstants.O_APPEND
        | fsConstants.O_NOFOLLOW,
      0o600,
    );
    fchmodSync(this.descriptor, 0o600);
    const metadata = fstatSync(this.descriptor);
    if (
      !metadata.isFile()
      || metadata.nlink !== 1
      || (process.getuid !== undefined && metadata.uid !== process.getuid())
    ) {
      closeSync(this.descriptor);
      throw new Error("INPUT_TOKEN_COUNT_AUDIT_FILE_UNSAFE");
    }
    this.append("AUDIT_OPEN", null, null, null, null, null, null, null);
  }

  private append(
    event: InputCountAuditEvent,
    phase: ProviderAuditPhase | null,
    httpStatus: number | null,
    reportedInputTokens: number | null,
    providerReportedGenerationInputTokens: number | null,
    countPayloadSha256: string | null,
    generationPayloadSha256: string | null,
    errorCode: string | null,
  ): void {
    if (this.closed) throw new Error("INPUT_TOKEN_COUNT_AUDIT_CLOSED");
    const blockedOrdinal = event === "BUDGET_BLOCKED" ? this.requests + 1 : this.requests;
    const core = {
      campaign_id: this.campaignId,
      count_payload_sha256: countPayloadSha256,
      credential_file_sha256: this.config.credential_sha256,
      endpoint: INPUT_COUNT_ENDPOINT,
      error_code: errorCode,
      error_ordinal: this.errors,
      event,
      generation_payload_sha256: generationPayloadSha256,
      http_proxy: this.config.http_proxy,
      http_status: httpStatus,
      https_proxy: this.config.https_proxy,
      life_id: this.lifeId,
      measurement_point: INPUT_COUNT_MEASUREMENT_POINT,
      mismatch_ordinal: this.mismatches,
      no_proxy: this.config.no_proxy,
      phase,
      previous_record_sha256: this.previousRecordSha256,
      provider_reported_generation_input_tokens: providerReportedGenerationInputTokens,
      recorded_at_unix_ms: Date.now(),
      reported_input_tokens: reportedInputTokens,
      request_cap: this.config.request_cap,
      request_ordinal: blockedOrdinal,
      response_ordinal: this.responses,
      schema: INPUT_COUNT_AUDIT_SCHEMA,
      sequence: this.sequence,
      tls_ca_bundle_sha256: this.config.ca_bundle_sha256,
    };
    const recordSha256 = createHash("sha256")
      .update(INPUT_COUNT_AUDIT_DOMAIN)
      .update(canonicalJson(core), "utf8")
      .digest("hex");
    const encoded = Buffer.from(
      `${canonicalJson({ ...core, record_sha256: recordSha256 })}\n`, "utf8",
    );
    if (writeSync(this.descriptor, encoded) !== encoded.length) {
      throw new Error("INPUT_TOKEN_COUNT_AUDIT_PARTIAL_WRITE");
    }
    fsyncSync(this.descriptor);
    this.previousRecordSha256 = recordSha256;
    this.sequence += 1;
  }

  request(
    phase: ProviderAuditPhase,
    countPayloadSha256: string,
    generationPayloadSha256: string,
  ): number | null {
    if (this.requests >= this.config.request_cap) {
      this.append(
        "BUDGET_BLOCKED", phase, null, null, null,
        countPayloadSha256, generationPayloadSha256, "COUNT_REQUEST_CAP_REACHED",
      );
      return null;
    }
    this.requests += 1;
    this.append(
      "PRE_HTTP_INPUT_TOKEN_COUNT_ATTEMPT", phase, null, null, null,
      countPayloadSha256, generationPayloadSha256, null,
    );
    return this.requests;
  }

  response(
    phase: ProviderAuditPhase,
    status: number,
    reportedInputTokens: number | null,
    countPayloadSha256: string,
    generationPayloadSha256: string,
  ): void {
    if (
      !Number.isSafeInteger(status)
      || status < 100
      || status > 599
      || this.responses >= this.requests
    ) throw new Error("INPUT_TOKEN_COUNT_AUDIT_RESPONSE_SEQUENCE_INVALID");
    this.responses += 1;
    this.append(
      "RESPONSE", phase, status, reportedInputTokens, null,
      countPayloadSha256, generationPayloadSha256, null,
    );
  }

  error(
    phase: ProviderAuditPhase,
    code: string,
    countPayloadSha256: string,
    generationPayloadSha256: string,
  ): void {
    if (!/^[A-Z][A-Z0-9_]{0,95}$/.test(code)) {
      throw new Error("INPUT_TOKEN_COUNT_AUDIT_ERROR_CODE_INVALID");
    }
    this.errors += 1;
    this.append(
      "REQUEST_ERROR", phase, null, null, null,
      countPayloadSha256, generationPayloadSha256, code,
    );
  }

  mismatch(
    phase: ProviderAuditPhase,
    countedInputTokens: number,
    providerReportedInputTokens: number,
    countPayloadSha256: string,
    generationPayloadSha256: string,
  ): void {
    this.mismatches += 1;
    this.append(
      "GENERATION_USAGE_MISMATCH", phase, null, countedInputTokens,
      providerReportedInputTokens, countPayloadSha256, generationPayloadSha256,
      "COUNT_GENERATION_USAGE_MISMATCH",
    );
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    closeSync(this.descriptor);
  }
}

function validateCountTransportPins(config: CountTransportConfig): Buffer {
  if (
    process.env.HTTP_PROXY !== config.http_proxy
    || process.env.HTTPS_PROXY !== config.https_proxy
    || process.env.NO_PROXY !== config.no_proxy
  ) throw new Error("INPUT_TOKEN_COUNT_PROXY_DRIFT");
  readPinnedRegularFile(
    config.credential_path,
    config.credential_sha256,
    "INPUT_TOKEN_COUNT_CREDENTIAL",
    true,
  );
  return readPinnedRegularFile(
    config.ca_bundle_path,
    config.ca_bundle_sha256,
    "INPUT_TOKEN_COUNT_CA_BUNDLE",
    false,
  );
}

function pinnedDirectOpenAiApiKey(config: CountTransportConfig): string {
  const raw = readPinnedRegularFile(
    config.credential_path,
    config.credential_sha256,
    "INPUT_TOKEN_COUNT_CREDENTIAL",
    true,
  );
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch {
    throw new Error("INPUT_TOKEN_COUNT_CREDENTIAL_SHAPE_INVALID");
  }
  if (
    !isRecord(parsed)
    || Object.keys(parsed).join(",") !== "openai"
    || !isRecord(parsed.openai)
    || Object.keys(parsed.openai).sort().join(",") !== "key,type"
    || parsed.openai.type !== "api_key"
    || typeof parsed.openai.key !== "string"
    || parsed.openai.key.length === 0
    || parsed.openai.key.length > 16_384
    || parsed.openai.key.startsWith("!")
    || parsed.openai.key.includes("$")
    || /\s/u.test(parsed.openai.key)
  ) throw new Error("INPUT_TOKEN_COUNT_CREDENTIAL_SHAPE_INVALID");
  return parsed.openai.key;
}

function createCountDispatcher(config: CountTransportConfig, caBundle: Buffer): {
  close(): Promise<unknown>;
} {
  const requireFromPi = createRequire(join(config.pi_installation_root, "package.json"));
  const resolved = requireFromPi.resolve("undici");
  const expectedPrefix = join(config.pi_installation_root, "node_modules", "undici") + "/";
  if (!resolved.startsWith(expectedPrefix)) {
    throw new Error("INPUT_TOKEN_COUNT_UNDICI_RESOLUTION_INVALID");
  }
  const loaded = requireFromPi("undici") as {
    EnvHttpProxyAgent?: new (options: Record<string, unknown>) => {
      close(): Promise<unknown>;
    };
  };
  if (typeof loaded.EnvHttpProxyAgent !== "function") {
    throw new Error("INPUT_TOKEN_COUNT_UNDICI_UNAVAILABLE");
  }
  return new loaded.EnvHttpProxyAgent({
    httpProxy: config.http_proxy,
    httpsProxy: config.https_proxy,
    noProxy: config.no_proxy,
    connect: { ca: caBundle, rejectUnauthorized: true },
    requestTls: { ca: caBundle, rejectUnauthorized: true },
    proxyTls: { ca: caBundle, rejectUnauthorized: true },
  });
}

async function boundedResponseText(response: Response): Promise<string> {
  const contentLength = response.headers.get("content-length");
  if (
    contentLength !== null
    && (!/^(0|[1-9][0-9]*)$/.test(contentLength)
      || Number(contentLength) > INPUT_COUNT_MAX_RESPONSE_BYTES)
  ) throw new Error("INPUT_TOKEN_COUNT_RESPONSE_TOO_LARGE");
  if (response.body === null) throw new Error("INPUT_TOKEN_COUNT_RESPONSE_BODY_MISSING");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > INPUT_COUNT_MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new Error("INPUT_TOKEN_COUNT_RESPONSE_TOO_LARGE");
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return STRICT_UTF8.decode(joined);
  } catch {
    throw new Error("INPUT_TOKEN_COUNT_RESPONSE_UTF8_INVALID");
  }
}

function parseCountResponse(text: string): number {
  // The endpoint has a two-field response contract. Parsing with JSON.parse
  // alone would silently accept duplicate keys, so accept only the two exact
  // key orders and JSON whitespace around a canonical nonnegative integer.
  const objectFirst = /^[\x20\t\r\n]*\{[\x20\t\r\n]*"object"[\x20\t\r\n]*:[\x20\t\r\n]*"response\.input_tokens"[\x20\t\r\n]*,[\x20\t\r\n]*"input_tokens"[\x20\t\r\n]*:[\x20\t\r\n]*(0|[1-9][0-9]*)[\x20\t\r\n]*\}[\x20\t\r\n]*$/;
  const countFirst = /^[\x20\t\r\n]*\{[\x20\t\r\n]*"input_tokens"[\x20\t\r\n]*:[\x20\t\r\n]*(0|[1-9][0-9]*)[\x20\t\r\n]*,[\x20\t\r\n]*"object"[\x20\t\r\n]*:[\x20\t\r\n]*"response\.input_tokens"[\x20\t\r\n]*\}[\x20\t\r\n]*$/;
  const match = objectFirst.exec(text) ?? countFirst.exec(text);
  if (match === null) throw new Error("INPUT_TOKEN_COUNT_RESPONSE_SHAPE_INVALID");
  const value = Number(match[1]);
  if (!Number.isSafeInteger(value)) {
    throw new Error("INPUT_TOKEN_COUNT_RESPONSE_SHAPE_INVALID");
  }
  return value;
}

function loadManifestConfig(manifestPathValue: string, cwd: string): SafetyConfig {
  const manifestPath = isAbsolute(manifestPathValue)
    ? manifestPathValue
    : resolve(cwd, manifestPathValue);
  const expectedManifestSha256 = process.env.PMW_CONTEXT_SAFETY_MANIFEST_SHA256;
  if (
    expectedManifestSha256 === undefined
    || !/^[0-9a-f]{64}$/.test(expectedManifestSha256)
  ) {
    throw new Error("CONTEXT_SAFETY_MANIFEST_SHA256_NOT_CONFIGURED");
  }
  const manifestBytes = readBoundedRegularFile(manifestPath, "CONTEXT_SAFETY_MANIFEST");
  if (createHash("sha256").update(manifestBytes).digest("hex") !== expectedManifestSha256) {
    throw new Error("CONTEXT_SAFETY_MANIFEST_SHA256_MISMATCH");
  }
  const parsed: unknown = JSON.parse(manifestBytes.toString("utf8"));
  if (!isRecord(parsed)) throw new Error("INVALID_CONTEXT_SAFETY_MANIFEST");

  let section: unknown;
  if (parsed.schema === SAFETY_SCHEMA) {
    section = parsed;
  } else if (parsed.schema === CAMPAIGN_SCHEMA) {
    const runtime = parsed.runtime;
    if (!isRecord(runtime)) throw new Error("MISSING_RUNTIME_CONFIG");
    section = runtime.context_safety;
  } else {
    throw new Error("UNSUPPORTED_CONTEXT_SAFETY_MANIFEST");
  }
  if (!isRecord(section)) throw new Error("MISSING_CONTEXT_SAFETY_CONFIG");

  return {
    source: "MANIFEST",
    thresholds: parseThresholds(section.thresholds),
    receipt: parseReceiptPin(section.capability_receipt, dirname(manifestPath)),
    receiptConfigurationReason:
      section.capability_receipt === null || section.capability_receipt === undefined
        ? "CAPABILITY_RECEIPT_NOT_CONFIGURED"
        : null,
  };
}

function loadEnvironmentConfig(cwd: string): SafetyConfig {
  const thresholds = parseThresholds({
    checkpoint_tokens: positiveIntegerEnv(
      process.env.PMW_CONTEXT_CHECKPOINT_TOKENS,
      "checkpoint_tokens",
    ),
    finalize_tokens: positiveIntegerEnv(
      process.env.PMW_CONTEXT_FINALIZE_TOKENS,
      "finalize_tokens",
    ),
    hard_stop_tokens: positiveIntegerEnv(
      process.env.PMW_CONTEXT_HARD_STOP_TOKENS,
      "hard_stop_tokens",
    ),
  });

  const path = process.env.PMW_CONTEXT_CAPABILITY_RECEIPT_PATH;
  const sha256 = process.env.PMW_CONTEXT_CAPABILITY_RECEIPT_SHA256;
  const expectedCapability = process.env.PMW_CONTEXT_EXPECTED_CAPABILITY;
  const allAbsent = path === undefined && sha256 === undefined && expectedCapability === undefined;
  const allPresent = path !== undefined && sha256 !== undefined && expectedCapability !== undefined;

  return {
    source: "ENV",
    thresholds,
    receipt: allPresent
      ? parseReceiptPin(
          { path, sha256, expected_capability: expectedCapability },
          cwd,
        )
      : null,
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
    : loadManifestConfig(manifestPath, cwd);
}

function verifyReceipt(
  config: SafetyConfig,
  contextWindowTokens: number | null,
  runtimeModel: RuntimeModelBinding | null,
): { trusted: boolean; reason: string } {
  if (config.receipt === null) {
    return {
      trusted: false,
      reason: config.receiptConfigurationReason ?? "CAPABILITY_RECEIPT_NOT_CONFIGURED",
    };
  }
  if (contextWindowTokens === null) {
    return { trusted: false, reason: "CONTEXT_WINDOW_UNAVAILABLE" };
  }
  if (runtimeModel === null) {
    return { trusted: false, reason: "RUNTIME_MODEL_UNAVAILABLE" };
  }
  if (config.receipt.expected_capability !== DIRECT_1M_CAPABILITY) {
    return { trusted: false, reason: "EXPECTED_CAPABILITY_UNSUPPORTED" };
  }

  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(config.receipt.path, "CAPABILITY_RECEIPT");
  } catch (error) {
    return {
      trusted: false,
      reason: error instanceof Error ? error.message : "CAPABILITY_RECEIPT_READ_FAILED",
    };
  }
  const actualSha256 = createHash("sha256").update(raw).digest("hex");
  if (actualSha256 !== config.receipt.sha256) {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_HASH_MISMATCH" };
  }

  let receipt: unknown;
  try {
    receipt = JSON.parse(raw.toString("utf8"));
  } catch {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_INVALID_JSON" };
  }
  if (!isRecord(receipt)) {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_INVALID" };
  }
  if (receipt.schema !== RECEIPT_SCHEMA || receipt.status !== "PASS") {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_NOT_PASSING" };
  }
  if (
    receipt.provider !== runtimeModel.provider
    || receipt.model !== runtimeModel.model
    || receipt.api !== runtimeModel.api
    || receipt.base_url !== runtimeModel.base_url
  ) {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_MODEL_MISMATCH" };
  }
  if (
    typeof receipt.context_window_tokens !== "number"
    || !Number.isSafeInteger(receipt.context_window_tokens)
    || receipt.context_window_tokens !== contextWindowTokens
  ) {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_WINDOW_MISMATCH" };
  }
  if (
    receipt.generation_transport !== "DIRECT_OPENAI_RESPONSES_HOST_V1"
    || receipt.measurement_authority !== "OPENAI_RESPONSES_PROVIDER_REPORTED_USAGE"
    || receipt.input_token_count_matches_generation !== true
    || receipt.all_sentinels_exact !== true
    || receipt.sentinel_count !== 3
    || receipt.model_call_count !== 1
    || receipt.retry_count !== 0
    || receipt.tool_call_count !== 0
    || receipt.automatic_compaction !== false
    || receipt.session_reuse !== false
    || receipt.campaign_state_unchanged !== true
  ) {
    return { trusted: false, reason: "CAPABILITY_RECEIPT_SEMANTICS_INVALID" };
  }
  return { trusted: true, reason: "CAPABILITY_RECEIPT_VERIFIED" };
}

function classify(
  usedTokens: number | null,
  contextWindowTokens: number | null,
  receiptTrusted: boolean,
  thresholds: Thresholds,
): { status: ContextStatus; reason: string } {
  if (!receiptTrusted) return { status: "UNTRUSTED", reason: "CAPABILITY_RECEIPT_UNTRUSTED" };
  if (usedTokens === null || contextWindowTokens === null) {
    return { status: "UNTRUSTED", reason: "CONTEXT_USAGE_UNAVAILABLE" };
  }
  if (
    !Number.isSafeInteger(usedTokens)
    || usedTokens < 0
    || !Number.isSafeInteger(contextWindowTokens)
    || contextWindowTokens <= 0
  ) {
    return { status: "UNTRUSTED", reason: "CONTEXT_USAGE_INVALID" };
  }
  if (thresholds.hard_stop_tokens > contextWindowTokens) {
    return { status: "UNTRUSTED", reason: "THRESHOLDS_EXCEED_CONTEXT_WINDOW" };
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
    reason_code: reason,
  };
}

export default function registerContextStatus(pi: ExtensionAPI) {
  const countConfig = loadCountTransportConfig();
  const countAudit = countConfig === null ? null : new InputTokenCountAudit(countConfig);
  const countCaBundle = countConfig === null ? null : validateCountTransportPins(countConfig);
  const countDispatcher = countConfig === null || countCaBundle === null
    ? null
    : createCountDispatcher(countConfig, countCaBundle);
  let hardGateLatched = false;
  let requestOrdinal = 0;
  let awaitingUsageRequestOrdinal: number | null = null;
  let activeProviderPhase: ProviderAuditPhase | null = null;
  let phaseOrdinal = 0;
  let pendingContextMessagesSha256: string | null = null;
  let lastCountedInputTokens: number | null = null;
  let lastCountPayloadSha256: string | null = null;
  let lastGenerationPayloadSha256: string | null = null;
  let contextStaticSha256: string | null = null;

  const runtimeSafety = (ctx: {
    cwd: string;
    model: { provider: string; id: string; api: string; baseUrl: string } | undefined;
    getContextUsage(): { tokens: number | null; contextWindow: number; percent: number | null } | undefined;
  }): { config: SafetyConfig; contextWindowTokens: number } => {
    const usage = ctx.getContextUsage();
    const contextWindowTokens = usage?.contextWindow;
    if (
      typeof contextWindowTokens !== "number"
      || !Number.isSafeInteger(contextWindowTokens)
      || contextWindowTokens <= PINNED_MAXIMUM_INPUT_TOKENS
    ) {
      throw new Error("CONTEXT_INPUT_WINDOW_UNTRUSTED");
    }
    const model = ctx.model;
    const runtimeModel: RuntimeModelBinding | null = model === undefined
      ? null
      : {
          provider: model.provider,
          model: model.id,
          api: model.api,
          base_url: model.baseUrl,
        };
    const config = loadConfig(ctx.cwd);
    if (config.thresholds.hard_stop_tokens !== PINNED_MAXIMUM_INPUT_TOKENS) {
      throw new Error("CONTEXT_INPUT_HARD_LIMIT_DRIFT");
    }
    const receipt = verifyReceipt(config, contextWindowTokens, runtimeModel);
    if (!receipt.trusted) throw new Error(receipt.reason);
    if (
      runtimeModel === null
      || runtimeModel.provider !== PINNED_PROVIDER
      || runtimeModel.model !== PINNED_MODEL
      || runtimeModel.api !== PINNED_API
      || runtimeModel.base_url !== PINNED_PROVIDER_BASE_URL
    ) throw new Error("CONTEXT_INPUT_RUNTIME_MODEL_DRIFT");
    return { config, contextWindowTokens };
  };

  const staticContext = (ctx: { getSystemPrompt(): string }): {
    envelope: Record<string, unknown>;
    sha256: string;
  } => {
    const activeNames = [...pi.getActiveTools()].sort();
    if (activeNames.length === 0 || new Set(activeNames).size !== activeNames.length) {
      throw new Error("CONTEXT_INPUT_ACTIVE_TOOLS_INVALID");
    }
    const byName = new Map(pi.getAllTools().map((tool) => [tool.name, tool]));
    const activeTools = activeNames.map((name) => {
      const tool = byName.get(name);
      if (tool === undefined) throw new Error("CONTEXT_INPUT_ACTIVE_TOOL_MISSING");
      return tool;
    });
    const envelope = {
      system_prompt: ctx.getSystemPrompt(),
      active_tools: activeTools,
    };
    return { envelope, sha256: serializeJson(envelope).sha256 };
  };

  const latch = (
    ctx: { abort(): void },
    status: HardGateStatus,
    stage: HardGateStage,
    reasonCode: string,
    observedBytes: number | null,
    upperBound: number | null,
  ): void => {
    // Abort first.  Persistence is evidence, not a prerequisite for safety.
    try {
      ctx.abort();
    } catch {
      // The exact poison payload returned by the caller remains the second
      // pre-provider barrier even if Pi's abort surface itself faults.
    }
    if (hardGateLatched) return;
    hardGateLatched = true;
    const record: HardGateRecord = {
      schema: HARD_GATE_SCHEMA,
      status,
      stage,
      reason_code: reasonCode,
      maximum_input_tokens: PINNED_MAXIMUM_INPUT_TOKENS,
      observed_utf8_bytes: observedBytes,
      structural_margin_bytes: null,
      conservative_token_upper_bound: upperBound,
    };
    try {
      pi.appendEntry(HARD_GATE_ENTRY_TYPE, record);
    } catch {
      // The already-aborted signal and the poison payload below remain the
      // fail-closed authority if session evidence persistence itself fails.
    }
  };

  const auditErrorCode = (error: unknown): string => {
    const message = error instanceof Error ? error.message : "INPUT_TOKEN_COUNT_REQUEST_FAILED";
    return /^[A-Z][A-Z0-9_]{0,95}$/.test(message)
      ? message
      : "INPUT_TOKEN_COUNT_REQUEST_FAILED";
  };

  const countProviderInput = async (
    prepared: CanonicalProviderPayload,
    ctx: {
      model: unknown;
      modelRegistry?: {
        getApiKeyAndHeaders(model: unknown): Promise<{
          ok: boolean;
          apiKey?: string;
          headers?: Record<string, string | null>;
          baseUrl?: string;
        }>;
      };
    },
  ): Promise<number> => {
    if (
      countConfig === null
      || countAudit === null
      || countDispatcher === null
      || activeProviderPhase === null
      || ctx.modelRegistry === undefined
    ) throw new Error("INPUT_TOKEN_COUNT_AUTHORITY_UNAVAILABLE");
    const pinnedApiKey = pinnedDirectOpenAiApiKey(countConfig);
    const auth = await ctx.modelRegistry.getApiKeyAndHeaders(ctx.model);
    // Close the async lookup race by rechecking both credential and CA pins
    // after the model registry returns and before any count-request attempt.
    validateCountTransportPins(countConfig);
    if (
      auth.ok !== true
      || typeof auth.apiKey !== "string"
      || auth.apiKey.length === 0
      || auth.apiKey.length > 16_384
      || auth.apiKey.includes("\0")
      || auth.apiKey.includes("\r")
      || auth.apiKey.includes("\n")
      || auth.apiKey !== pinnedApiKey
      || (auth.baseUrl !== undefined && auth.baseUrl !== PINNED_PROVIDER_BASE_URL)
    ) throw new Error("INPUT_TOKEN_COUNT_CREDENTIAL_UNTRUSTED");
    const headers = new Headers({
      accept: "application/json",
      authorization: `Bearer ${auth.apiKey}`,
      "content-type": "application/json",
    });
    if (auth.headers !== undefined) {
      if (!isRecord(auth.headers)) throw new Error("INPUT_TOKEN_COUNT_HEADERS_INVALID");
      for (const [name, value] of Object.entries(auth.headers)) {
        const normalized = name.toLowerCase();
        if (!new Set(["openai-organization", "openai-project"]).has(normalized)) {
          throw new Error("INPUT_TOKEN_COUNT_HEADERS_UNSUPPORTED");
        }
        if (value !== null) {
          if (
            typeof value !== "string"
            || value.length === 0
            || value.length > 4_096
            || value.includes("\0")
            || value.includes("\r")
            || value.includes("\n")
          ) throw new Error("INPUT_TOKEN_COUNT_HEADERS_INVALID");
          headers.set(name, value);
        }
      }
    }

    const phase = activeProviderPhase;
    const ordinal = countAudit.request(
      phase, prepared.count_sha256, prepared.generation_sha256,
    );
    if (ordinal === null) throw new Error("INPUT_TOKEN_COUNT_REQUEST_CAP_REACHED");
    let response: Response;
    try {
      response = await globalThis.fetch(INPUT_COUNT_ENDPOINT, {
        method: "POST",
        headers,
        body: prepared.count_json,
        redirect: "manual",
        signal: AbortSignal.timeout(INPUT_COUNT_TIMEOUT_MS),
        dispatcher: countDispatcher,
      } as RequestInit & { dispatcher: unknown });
    } catch (error) {
      countAudit.error(
        phase, "INPUT_TOKEN_COUNT_FETCH_FAILED",
        prepared.count_sha256, prepared.generation_sha256,
      );
      throw error;
    }

    let responseRecorded = false;
    try {
      const text = await boundedResponseText(response);
      const exactInputTokens = response.status === 200 ? parseCountResponse(text) : null;
      countAudit.response(
        phase, response.status, exactInputTokens,
        prepared.count_sha256, prepared.generation_sha256,
      );
      responseRecorded = true;
      if (response.status !== 200 || exactInputTokens === null) {
        throw new Error("INPUT_TOKEN_COUNT_HTTP_STATUS_INVALID");
      }
      return exactInputTokens;
    } catch (error) {
      if (!responseRecorded) {
        countAudit.response(
          phase, response.status, null,
          prepared.count_sha256, prepared.generation_sha256,
        );
      }
      countAudit.error(
        phase, auditErrorCode(error),
        prepared.count_sha256, prepared.generation_sha256,
      );
      throw error;
    }
  };

  pi.on("agent_start", async () => {
    phaseOrdinal += 1;
    if (phaseOrdinal === 1) activeProviderPhase = "S0";
    else if (phaseOrdinal === 2) activeProviderPhase = "S1";
    else hardGateLatched = true;
  });
  pi.on("agent_end", async () => {
    activeProviderPhase = null;
  });
  pi.on("session_shutdown", async () => {
    countAudit?.close();
    await countDispatcher?.close();
  });

  pi.on("message_end", (event, ctx) => {
    if (event.message.role !== "assistant" || hardGateLatched) return;
    if (awaitingUsageRequestOrdinal === null) {
      latch(
        ctx,
        "UNTRUSTED",
        "CONTEXT_ENVELOPE",
        "PROVIDER_USAGE_WITHOUT_REQUEST",
        null,
        null,
      );
      return;
    }
    try {
      const usage = parseProviderUsage(event.message, awaitingUsageRequestOrdinal);
      if (
        lastCountedInputTokens === null
        || lastCountPayloadSha256 === null
        || lastGenerationPayloadSha256 === null
        || usage.exact_input_tokens !== lastCountedInputTokens
      ) {
        if (
          activeProviderPhase !== null
          && lastCountedInputTokens !== null
          && lastCountPayloadSha256 !== null
          && lastGenerationPayloadSha256 !== null
        ) {
          countAudit?.mismatch(
            activeProviderPhase,
            lastCountedInputTokens,
            usage.exact_input_tokens,
            lastCountPayloadSha256,
            lastGenerationPayloadSha256,
          );
        }
        throw new Error("COUNT_GENERATION_USAGE_MISMATCH");
      }
      awaitingUsageRequestOrdinal = null;
    } catch (error) {
      latch(
        ctx,
        "UNTRUSTED",
        "CONTEXT_ENVELOPE",
        error instanceof Error ? error.message : "PROVIDER_USAGE_CHAIN_INVALID",
        null,
        null,
      );
    }
  });

  pi.on("context", (event, ctx) => {
    if (hardGateLatched) {
      try { ctx.abort(); } catch { /* conversion poison remains authoritative */ }
      return { messages: blockedContextMessages() };
    }
    try {
      runtimeSafety(ctx);
      if (containsUnsupportedModality(event.messages)) {
        throw new Error("CONTEXT_INPUT_NON_TEXT_MODALITY");
      }
      const currentStatic = staticContext(ctx);
      if (contextStaticSha256 === null) {
        contextStaticSha256 = currentStatic.sha256;
      } else if (currentStatic.sha256 !== contextStaticSha256) {
        throw new Error("CONTEXT_INPUT_STATIC_SURFACE_DRIFT");
      }

      if (awaitingUsageRequestOrdinal !== null) {
        throw new Error("CONTEXT_INPUT_USAGE_CHAIN_INCOMPLETE");
      }
      pendingContextMessagesSha256 = serializeJson(event.messages).sha256;
      return undefined;
    } catch (error) {
      latch(
        ctx,
        "UNTRUSTED",
        "CONTEXT_ENVELOPE",
        error instanceof Error ? error.message : "CONTEXT_INPUT_PROOF_FAILED",
        null,
        null,
      );
      return { messages: blockedContextMessages() };
    }
  });

  pi.on("before_provider_request", async (event, ctx) => {
    if (hardGateLatched) {
      try { ctx.abort(); } catch { /* provider poison remains authoritative */ }
      return BLOCKED_PROVIDER_PAYLOAD;
    }
    let stage: HardGateStage = "PROVIDER_PAYLOAD";
    try {
      runtimeSafety(ctx);
      if (
        pendingContextMessagesSha256 === null
        || awaitingUsageRequestOrdinal !== null
        || activeProviderPhase === null
      ) {
        throw new Error("CONTEXT_INPUT_PREPROVIDER_CHAIN_MISSING");
      }
      const prepared = prepareProviderPayload(event.payload);
      stage = "INPUT_TOKEN_COUNT";
      const exactInputTokens = await countProviderInput(prepared, ctx as never);
      if (exactInputTokens >= PINNED_MAXIMUM_INPUT_TOKENS) {
        latch(
          ctx,
          "HARD_STOP",
          "INPUT_TOKEN_COUNT",
          "PROVIDER_EXACT_INPUT_LIMIT_REACHED",
          null,
          exactInputTokens,
        );
        pendingContextMessagesSha256 = null;
        return BLOCKED_PROVIDER_PAYLOAD;
      }

      const ordinal = requestOrdinal + 1;
      const record: InputProofRecord = {
        schema: INPUT_PROOF_SCHEMA,
        status: "PASS",
        request_ordinal: ordinal,
        method: "PROVIDER_INPUT_TOKEN_COUNT_ENDPOINT",
        maximum_input_tokens: PINNED_MAXIMUM_INPUT_TOKENS,
        exact_input_tokens: exactInputTokens,
        context_messages_sha256: pendingContextMessagesSha256,
        generation_payload_sha256: prepared.generation_sha256,
        count_payload_sha256: prepared.count_sha256,
        count_endpoint: INPUT_COUNT_ENDPOINT,
      };
      // A generation request is not authorized until the provider's exact
      // count and the payload binding are durable in the Pi session.
      pi.appendEntry(INPUT_PROOF_ENTRY_TYPE, record);
      requestOrdinal = ordinal;
      awaitingUsageRequestOrdinal = ordinal;
      lastCountedInputTokens = exactInputTokens;
      lastCountPayloadSha256 = prepared.count_sha256;
      lastGenerationPayloadSha256 = prepared.generation_sha256;
      pendingContextMessagesSha256 = null;
      // Return the data-only immutable clone that was hashed. Subsequent
      // handlers and the provider therefore see the exact counted generation
      // payload, not an accessor-bearing or asynchronously mutated original.
      return prepared.generation;
    } catch (error) {
      const reason = error instanceof Error
        ? error.message
        : "CONTEXT_INPUT_PROVIDER_PROOF_FAILED";
      latch(
        ctx,
        reason === "INPUT_TOKEN_COUNT_REQUEST_CAP_REACHED" ? "HARD_STOP" : "UNTRUSTED",
        stage,
        reason,
        null,
        null,
      );
      pendingContextMessagesSha256 = null;
      return BLOCKED_PROVIDER_PAYLOAD;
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
      "Report the current Pi context occupancy as absolute used/window token counts, "
      + "the pinned capability-receipt trust result, configured absolute thresholds, "
      + "and a neutral safety status. This tool does not compact, steer, finalize, or stop the session.",
    parameters: Type.Object({}, { additionalProperties: false }),
    async execute(_toolCallId, _params, _signal, _onUpdate, ctx) {
      // ExtensionContext is intentionally obtained from Pi's fifth execute argument.
      let usedTokens: number | null = null;
      let contextWindowTokens: number | null = null;

      let observation: ContextStatusObservation;
      try {
        const usage = ctx.getContextUsage();
        usedTokens = usage?.tokens ?? null;
        contextWindowTokens = usage?.contextWindow ?? null;
        const model = ctx.model;
        const runtimeModel: RuntimeModelBinding | null = model === undefined
          ? null
          : {
              provider: model.provider,
              model: model.id,
              api: model.api,
              base_url: model.baseUrl,
            };
        const config = loadConfig(ctx.cwd);
        const receipt = verifyReceipt(config, contextWindowTokens, runtimeModel);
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
          thresholds: config.thresholds,
          configuration_source: config.source,
          reason_code: receipt.trusted ? classification.reason : receipt.reason,
        };
      } catch (error) {
        const reason = error instanceof Error ? error.message : "CONTEXT_SAFETY_CONFIG_ERROR";
        observation = untrustedObservation(reason, usedTokens, contextWindowTokens);
      }

      return {
        content: [{ type: "text" as const, text: JSON.stringify(observation) }],
        details: observation,
      };
    },
  });
}
