import { subscribe } from "node:diagnostics_channel";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  openSync,
  writeSync,
} from "node:fs";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

// V3 additionally binds the exact provider-facing reasoning effort observed at
// Pi's last pre-dispatch hook.  The audit persists only the scalar literal (or
// null on mismatch), never the provider payload.  Classification into the one
// application POST versus local-proxy CONNECT plumbing remains owned by the
// Python receipt validator.
const AUDIT_SCHEMA = "PMW_CANARY_TRANSPORT_AUDIT_EVENT_3";
const EXPECTED_PROVIDER_REASONING_EFFORT = "ultra";
const BLOCKED_PROVIDER_PAYLOAD = Object.freeze({
  model: "PMW_CONTEXT_CANARY_PROVIDER_EFFORT_BLOCKED",
  input: Object.freeze([]),
  stream: true,
  store: false,
});
const path = process.env.PMW_CANARY_TRANSPORT_AUDIT_PATH;
const nonceSha256 = process.env.PMW_CANARY_TRANSPORT_AUDIT_NONCE_SHA256;
const configuredProviderReasoningEffort =
  process.env.PMW_CANARY_EXPECTED_PROVIDER_REASONING_EFFORT;

if (
  !path
  || !path.startsWith("/")
  || !/^[0-9a-f]{64}$/.test(nonceSha256 ?? "")
  || configuredProviderReasoningEffort !== EXPECTED_PROVIDER_REASONING_EFFORT
) {
  throw new Error("context canary transport audit environment is invalid");
}

const descriptor = openSync(
  path,
  constants.O_WRONLY |
    constants.O_APPEND |
    (constants.O_NOFOLLOW ?? 0) |
    (constants.O_CLOEXEC ?? 0),
);
const metadata = fstatSync(descriptor);
if (
  !metadata.isFile() ||
  metadata.nlink !== 1 ||
  (typeof process.getuid === "function" && metadata.uid !== process.getuid()) ||
  (metadata.mode & 0o077) !== 0
) {
  closeSync(descriptor);
  throw new Error("context canary transport audit file identity is invalid");
}

let sequence = 0;
let closed = false;
let requestSequence = 0;
let providerRequestValidated = false;
const requestIds = new WeakMap<object, number>();

function append(kind: string, fields: Record<string, unknown> = {}): void {
  if (closed) throw new Error("context canary transport audit is closed");
  sequence += 1;
  const row = {
    schema: AUDIT_SCHEMA,
    nonce_sha256: nonceSha256,
    sequence,
    kind,
    ...fields,
  };
  writeSync(descriptor, `${JSON.stringify(row)}\n`, undefined, "utf8");
  fsyncSync(descriptor);
}

append("extension_loaded");

function providerReasoningEffort(value: unknown): "ultra" | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const payloadDescriptor = Object.getOwnPropertyDescriptor(value, "payload");
  if (payloadDescriptor === undefined || !("value" in payloadDescriptor)) {
    return null;
  }
  const payload = payloadDescriptor.value;
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return null;
  }
  const reasoningDescriptor = Object.getOwnPropertyDescriptor(payload, "reasoning");
  if (reasoningDescriptor === undefined || !("value" in reasoningDescriptor)) {
    return null;
  }
  const reasoning = reasoningDescriptor.value;
  if (typeof reasoning !== "object" || reasoning === null || Array.isArray(reasoning)) {
    return null;
  }
  const effortDescriptor = Object.getOwnPropertyDescriptor(reasoning, "effort");
  return effortDescriptor !== undefined
    && "value" in effortDescriptor
    && effortDescriptor.value === EXPECTED_PROVIDER_REASONING_EFFORT
    ? EXPECTED_PROVIDER_REASONING_EFFORT
    : null;
}

function abortProviderRequest(ctx: { abort?: () => void } | null | undefined): void {
  try {
    ctx?.abort?.();
  } catch {
    // The fixed blocked payload still prevents the original request from being
    // returned by this hook even when a test/runtime abort implementation fails.
  }
}

subscribe("undici:request:create", (message: unknown) => {
  const request = (message as { request?: unknown } | null)?.request;
  const candidate = request as {
    method?: unknown;
    origin?: unknown;
    path?: unknown;
  } | null;
  const requestId = ++requestSequence;
  if (request !== null && typeof request === "object") {
    requestIds.set(request, requestId);
  }
  const rawPath = typeof candidate?.path === "string" ? candidate.path : null;
  const queryIndex = rawPath?.indexOf("?") ?? -1;
  append("raw_http_request", {
    request_id: requestId,
    method: typeof candidate?.method === "string" ? candidate.method : null,
    origin: typeof candidate?.origin === "string" ? candidate.origin : null,
    path: rawPath === null || queryIndex < 0 ? rawPath : rawPath.slice(0, queryIndex),
    query_present: queryIndex >= 0,
  });
});

function requestId(message: unknown): number | null {
  const request = (message as { request?: unknown } | null)?.request;
  return request !== null && typeof request === "object"
    ? requestIds.get(request) ?? null
    : null;
}

subscribe("undici:client:sendHeaders", (message: unknown) => {
  append("raw_http_send_headers", { request_id: requestId(message) });
});

subscribe("undici:request:headers", (message: unknown) => {
  const response = (message as { response?: unknown } | null)?.response as {
    statusCode?: unknown;
  } | null;
  append("raw_http_response_headers", {
    request_id: requestId(message),
    status: typeof response?.statusCode === "number" ? response.statusCode : null,
  });
});

subscribe("undici:request:error", (message: unknown) => {
  // Error objects may contain URLs, headers, or credential material.  The raw
  // audit therefore records only that the already identified request errored.
  append("raw_http_request_error", { request_id: requestId(message) });
});

export default function registerContextCanaryAudit(pi: ExtensionAPI): void {
  pi.on("before_provider_request", (event, ctx) => {
    const effort = providerReasoningEffort(event);
    const validated = effort === EXPECTED_PROVIDER_REASONING_EFFORT
      && !providerRequestValidated;
    try {
      append("before_provider_request", {
        provider_reasoning_effort: effort,
        provider_reasoning_effort_validated: validated,
      });
    } catch {
      abortProviderRequest(ctx);
      return BLOCKED_PROVIDER_PAYLOAD;
    }
    if (!validated) {
      abortProviderRequest(ctx);
      return BLOCKED_PROVIDER_PAYLOAD;
    }
    providerRequestValidated = true;
    return undefined;
  });

  pi.on("after_provider_response", (event) => {
    append("after_provider_response", {
      status: typeof event.status === "number" ? event.status : null,
    });
  });

  pi.on("session_shutdown", () => {
    if (!closed) {
      append("session_shutdown");
      closeSync(descriptor);
      closed = true;
    }
  });
}
