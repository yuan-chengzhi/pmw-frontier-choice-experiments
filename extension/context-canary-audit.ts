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

const AUDIT_SCHEMA = "PMW_CANARY_TRANSPORT_AUDIT_EVENT_1";
const path = process.env.PMW_CANARY_TRANSPORT_AUDIT_PATH;
const nonceSha256 = process.env.PMW_CANARY_TRANSPORT_AUDIT_NONCE_SHA256;

if (!path || !path.startsWith("/") || !/^[0-9a-f]{64}$/.test(nonceSha256 ?? "")) {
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

subscribe("undici:request:create", (message: unknown) => {
  const request = (message as { request?: unknown } | null)?.request;
  const candidate = request as {
    method?: unknown;
    origin?: unknown;
    path?: unknown;
  } | null;
  append("raw_http_request", {
    method: typeof candidate?.method === "string" ? candidate.method : null,
    origin: typeof candidate?.origin === "string" ? candidate.origin : null,
    path: typeof candidate?.path === "string" ? candidate.path : null,
  });
});

export default function registerContextCanaryAudit(pi: ExtensionAPI): void {
  pi.on("before_provider_request", () => {
    append("before_provider_request");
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
