// Both endpoints and the project are part of the attested image. The VM
// service account has no Public CA role; only digest-pinned WIF principals do.
import { getWifAccessToken } from "./gcp-auth.js";
import { readBoundedJson } from "./http-helpers.js";

export const GTS_DIRECTORY_URL = "https://dv.acme-v02.api.pki.goog/directory";
const PUBLIC_CA_KEYS = "https://publicca.googleapis.com/v1/projects/prod-femled-couple-router/locations/global/externalAccountKeys";
const MAC_KEY_TEXT = /^[A-Za-z0-9_-]{32,}$/;

export function retryDeadline(retryAfter, now = Date.now()) {
  const deadline = /^\d+$/.test(retryAfter)
    ? now + Number(retryAfter) * 1000
    : Date.parse(retryAfter);
  return Number.isSafeInteger(deadline) && deadline > now ? deadline : 0;
}

// Keep the deadline, never the HTTP response, request headers or body. A
// deadline longer than a bootstrap cycle must also govern the next cycle.
export class GtsRequestError extends Error {
  constructor(operation, status, retryAfter) {
    super(`${operation} failed (${status})`);
    this.retryAt = retryDeadline(retryAfter) || (status === 429 ? Date.now() + 60_000 : 0);
  }
}

// The protobuf bytes field wraps base64url HMAC text in standard base64.
// acme-client decodes the inner text itself. Accept an already unwrapped
// value too, but never interpret a lossy/partial Buffer decode as a key.
export function macKeyForAcme(raw) {
  if (typeof raw !== "string") throw new Error("Invalid Public CA MAC key");
  const bytes = Buffer.from(raw, "base64");
  const decoded = bytes.toString("utf8");
  if (bytes.toString("base64") === raw && isMacKeyText(decoded)) return decoded;
  if (isMacKeyText(raw)) return raw;
  throw new Error("Invalid Public CA MAC key");
}

function isMacKeyText(value) {
  return MAC_KEY_TEXT.test(value) && Buffer.from(value, "base64url").toString("base64url") === value;
}

export async function mintExternalAccountBinding({ fetchImpl = fetch, tokenProvider = getWifAccessToken } = {}) {
  let response;
  try {
    const token = await tokenProvider();
    if (!token) throw new Error("WIF token unavailable");
    response = await fetchImpl(PUBLIC_CA_KEYS, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: "{}",
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
    });
  } catch {
    throw new Error("Public CA externalAccountKeys.create request failed");
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new GtsRequestError("Public CA externalAccountKeys.create", response.status, response.headers?.get("retry-after"));
  }
  // JSON parse errors can include a fragment of the binding secret.
  const body = await readBoundedJson(response, 16 * 1024);
  const kid = body?.keyId;
  if (typeof kid !== "string" || !kid.trim()) throw new Error("Invalid Public CA keyId");
  return { kid: kid.trim(), hmacKey: macKeyForAcme(body.b64MacKey) };
}
