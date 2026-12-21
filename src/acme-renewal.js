// The serving replica needs public HTTPS even as an inactive successor.
// Every boot and renewal uses a new GTS account, binding and leaf key, all
// confined to enclave memory. A custodian starts TLS only on promotion.

import acme from "acme-client";
import { GTS_DIRECTORY_URL, GtsRequestError, mintExternalAccountBinding, retryDeadline } from "./gts-eab.js";
import { assertIssuedCertificate } from "./gts-certificate.js";
import { getReplicaRole, isGovernanceRetired } from "./governance-state.js";
import { readBoundedJson } from "./http-helpers.js";
import { buildRenewerEnvelope, RENEWER_HOST } from "./renewer-governance-signer.js";
import { adoptTlsMaterial, closePublicTls, getCurrentCertExpiry, getTlsMaterialStatus } from "./tls-material.js";

const RENEWER_ROUTE = "/governance/routine-zone-change-renewer";
const RENEWER_TXT_TTL = 60;
const RENEWAL_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const RENEWAL_THRESHOLD_DAYS = 30;
const ACME_CONTACT_EMAIL = "engineering@femled.ai";
// The DNS-TEE governance/renewer API is served on HTTP port 8080 (its firewall
// only exposes 8080 for the governance route; there is no 443 listener), so the
// fan-out targets must be the :8080 governance endpoints.
const DNS_TEE_RENEWER_URLS = [1, 2, 3, 4].map((slot) => `http://ns${slot}.femled.ai:8080`);

// Wait for all four slots to report applying this envelope and reloading
// NSD. These HTTP replies coordinate timing; GTS independently checks the
// challenge in the authoritative zone before issuing a certificate.
const RENEWER_POST_APPROVE_SETTLE_MS = 15_000;
const RENEWER_HOST_LABEL = RENEWER_HOST.replace(/\.$/, "");

// Bound whole-order retries. server.js keeps custody alive between cycles.
const BOOTSTRAP_MAX_ATTEMPTS = 6;
const BOOTSTRAP_RETRY_DELAY_MS = 20_000;
const BOOTSTRAP_MAX_DELAY_MS = 120_000;
// Each order that reaches DNS normally consumes two of the signer's 24
// mutations/day on each slot. Allow one prompt retry, then slow a failing
// process down across bootstrap cycles. No count or deadline survives a boot.
const DNS_FAILURE_DELAYS_MS = [0, 15 * 60_000, 60 * 60_000, 4 * 60 * 60_000];

// acme-client uses a dedicated Axios instance. Pin all subsequent resource
// URLs too, including the account registration that carries the signed EAB.
const GTS_ORIGIN = new URL(GTS_DIRECTORY_URL).origin;
// Do not replay a signed POST (or sleep on a stale nonce) in Axios. A fresh
// order is retried by the supervisor. acme-client still handles badNonce.
acme.axios.defaults.acmeSettings.retryMaxAttempts = 0;
acme.axios.interceptors.request.use((config) => {
  const target = new URL(config.url);
  if (target.origin !== GTS_ORIGIN || target.username || target.password) throw new Error("Unexpected ACME origin");
  config.proxy = false;
  config.maxRedirects = 0;
  config.timeout = 60_000;
  config.signal = AbortSignal.timeout(60_000);
  config.maxContentLength = 1024 * 1024;
  return config;
});
// acme-client returns only the resource body to callers. Keep Retry-After
// from processing orders separately from the body, never the HTTP response.
const pollDeadlines = new WeakMap();
acme.axios.interceptors.response.use((response) => {
  const retryAfter = response.headers["retry-after"];
  if (response.status >= 300 && response.status < 400) throw new Error("ACME redirect refused");
  if (response.status === 429 || response.status >= 500 || (response.status >= 400 && retryAfter)) {
    throw new GtsRequestError("GTS ACME", response.status, retryAfter);
  }
  if (retryAfter && ["pending", "processing"].includes(response.data?.status)) {
    pollDeadlines.set(response.data, retryDeadline(retryAfter));
  }
  return response;
});

let inFlight = false;
let timer = null;
let retryAt = 0;
let dnsFailures = 0;
let dnsRetryAt = 0;

let renewerDrivers = { sleep };
export function setRenewerDriversForTests(drivers) {
  if (process.env.NODE_ENV === "production") throw new Error("Cannot replace production TLS dependencies");
  renewerDrivers = { sleep, ...drivers };
}

export function resetTlsSupervisorForTests() {
  stopRenewalLoop();
  inFlight = false;
  retryAt = 0;
  dnsFailures = 0;
  dnsRetryAt = 0;
}

export function getTlsRuntimeStatus() {
  const material = getTlsMaterialStatus();
  return {
    schema: "femled.auth_broker_tee.tls_runtime.v2",
    issuer: material.adopted ? "google_trust_services" : null,
    material,
  };
}

// A retired predecessor keeps its current HTTPS listener for read-only
// retirement evidence. It must never compete with the successor for DNS-01.
export function mayIssuePublicTls() {
  return getReplicaRole() === "primary" && !isGovernanceRetired();
}

function requireIssuingReplica() {
  if (!mayIssuePublicTls()) throw new Error("Lost TLS issuance role");
}

// The production launch policy does not allow any ACME environment overrides.
function renewerSkipReason() {
  if (!mayIssuePublicTls()) return "custodian, unassigned or retired replica";
  if (retryAt > Date.now()) return "GTS Retry-After is still in effect";
  if (dnsRetryAt > Date.now()) return "DNS-01 retry is deferred";
  if (process.env.ACME_RENEWER_ENABLED !== "true") {
    return "ACME_RENEWER_ENABLED is false";
  }
  if (!process.env.RENEWER_KMS_SIGNER_KEY_VERSION) {
    return "RENEWER_KMS_SIGNER_KEY_VERSION is not configured";
  }
  return null;
}

function isDryRun() {
  return process.env.ACME_RENEWER_DRY_RUN === "true";
}

export function startRenewalLoop() {
  if (timer) return;
  if (renewerSkipReason()) {
    console.log(`[ACME] renewer supervisor not started: ${renewerSkipReason()}`);
    return;
  }
  runOnce().catch(() => {
    console.error("[ACME] startup cycle failed");
  });
  timer = setInterval(() => {
    runOnce().catch(() => {
      console.error("[ACME] periodic cycle failed; keeping the current certificate");
    });
  }, RENEWAL_CHECK_INTERVAL_MS);
}

export function stopRenewalLoop() {
  if (timer) clearInterval(timer);
  timer = null;
}

export function relinquishPublicTls() {
  stopRenewalLoop();
  closePublicTls();
}

// A dry run cannot supply a certificate for the initial HTTPS bind. Refuse
// before minting a binding or spending a production order.
export async function bootstrapTls() {
  const skipReason = renewerSkipReason();
  if (skipReason) {
    throw new Error(`in-enclave TLS minting is unavailable: ${skipReason}`);
  }
  if (isDryRun()) {
    throw new Error("ACME_RENEWER_DRY_RUN is set; the boot path cannot mint an adoptable cert");
  }
  for (let attempt = 1; attempt <= BOOTSTRAP_MAX_ATTEMPTS; attempt += 1) {
    try {
      const result = await runForcedRenewal();
      if (result.status !== "renewed" || !mayIssuePublicTls()) throw new Error("GTS order unavailable at boot");
      adoptTlsMaterial(result.material);
      console.log("[TLS bootstrap] adopted a fresh in-enclave GTS certificate");
      return { status: "minted", expiresAt: result.expiresAt };
    } catch (error) {
      console.error(`[TLS bootstrap] GTS attempt ${attempt}/${BOOTSTRAP_MAX_ATTEMPTS} failed`);
      const backoff = Math.min(BOOTSTRAP_RETRY_DELAY_MS * 2 ** (attempt - 1), BOOTSTRAP_MAX_DELAY_MS);
      const delay = Math.max(backoff, Math.max(retryAt, dnsRetryAt) - Date.now());
      if (attempt === BOOTSTRAP_MAX_ATTEMPTS || delay > BOOTSTRAP_MAX_DELAY_MS || !mayIssuePublicTls()) throw error;
      await renewerDrivers.sleep(delay);
    }
  }
}

export async function runOnce({ now = new Date() } = {}) {
  if (inFlight) {
    console.log("[ACME] previous cycle still running; skipping this tick");
    return { status: "skipped_inflight" };
  }
  inFlight = true;
  try {
    const result = await renewIfDue({ now });
    if (result.status === "renewed") {
      if (!mayIssuePublicTls()) return { status: "skipped", reason: "lost TLS issuance role" };
      adoptTlsMaterial(result.material);
      console.log("[ACME] renewal complete; secure context rotated in place (no VM reset, nothing persisted)");
      return { status: "renewed", expiresAt: result.expiresAt };
    } else if (result.status === "dry_run_complete") {
      console.log("[ACME] dry-run round-trip succeeded; nothing adopted");
    } else if (result.status === "not_due") {
      console.log("[ACME] certificate is still valid, no renewal needed");
    } else if (result.status === "skipped") {
      console.log(`[ACME] skipped: ${result.reason}`);
    }
    return result;
  } finally {
    inFlight = false;
  }
}

// Returns not_due if the IN-MEMORY cert is still well within its renewal
// window (the live secure context is the only source of truth; there is no
// persisted copy to consult).
export async function renewIfDue({ now = new Date() } = {}) {
  const skipReason = renewerSkipReason();
  if (skipReason) return { status: "skipped", reason: skipReason };

  const expiry = getCurrentCertExpiry();
  const remainingMs = expiry ? expiry.getTime() - now.getTime() : -Infinity;
  const renewalWindowMs = RENEWAL_THRESHOLD_DAYS * 24 * 60 * 60 * 1000;
  if (Number.isFinite(remainingMs) && remainingMs > renewalWindowMs) {
    return { status: "not_due", remainingMs, expiresAt: expiry?.toISOString() ?? null };
  }
  console.log("[ACME] certificate due for renewal; starting cycle");
  return runForcedRenewal();
}

// Unconditional order (no renewal-window check). Used by the boot bootstrap.
// Same gates as renewIfDue.
export async function runForcedRenewal() {
  const skipReason = renewerSkipReason();
  if (skipReason) return { status: "skipped", reason: skipReason };
  try {
    const result = await runRenewal();
    // The boot role may have changed while DNS validation was pending.
    if (!mayIssuePublicTls()) return { status: "skipped", reason: "lost TLS issuance role" };
    return result;
  } catch (error) {
    if (error instanceof GtsRequestError) {
      retryAt = Math.max(retryAt, error.retryAt);
      throw error;
    }
    // SDK/transport errors can embed credentials or a response body.
    throw new Error("GTS certificate issuance or validation failed");
  }
}

async function runRenewal() {
  const accountKey = await acme.crypto.createPrivateKey();
  requireIssuingReplica();
  const client = new acme.Client({
    directoryUrl: GTS_DIRECTORY_URL,
    accountKey,
    externalAccountBinding: await mintExternalAccountBinding(),
  });
  const [leafKeyBuffer, csrBuffer] = await acme.crypto.createCsr({ commonName: RENEWER_HOST_LABEL });

  requireIssuingReplica();
  await client.createAccount({
    contact: [`mailto:${ACME_CONTACT_EMAIL}`],
    termsOfServiceAgreed: true,
  });
  // auto() treats challengePriority as a preference and can finalize an
  // already-authorized order without calling the DNS hooks. Require a new,
  // single-name DNS-01 authorization before we ever submit the CSR.
  requireIssuingReplica();
  const order = await client.createOrder({ identifiers: [{ type: "dns", value: RENEWER_HOST_LABEL }] });
  if (order.status !== "pending" || order.authorizations?.length !== 1) throw new Error("Expected one pending authorization");
  const [authz] = await client.getAuthorizations(order);
  const challenge = authz.challenges?.find((item) => item.type === "dns-01");
  if (!challenge || challenge.status !== "pending" || !/^[A-Za-z0-9_-]+$/.test(challenge.token || "")
    || authz.status !== "pending" || authz.wildcard || authz.identifier?.type !== "dns"
    || authz.identifier.value !== RENEWER_HOST_LABEL) throw new Error("Expected broker DNS-01");
  // This is already base64url(sha256(token.thumbprint)). Do not hash it again.
  const value = await client.getChallengeKeyAuthorization(challenge);
  if (!/^[A-Za-z0-9_-]{43}$/.test(value)) throw new Error("Invalid DNS-01 value");
  requireIssuingReplica();
  try {
    const result = await issueWithDns({ client, order, challenge, value, csrBuffer, leafKeyBuffer });
    dnsFailures = 0;
    dnsRetryAt = 0;
    return result;
  } catch (error) {
    if (mayIssuePublicTls()) {
      dnsFailures = Math.min(dnsFailures + 1, DNS_FAILURE_DELAYS_MS.length);
      dnsRetryAt = Date.now() + DNS_FAILURE_DELAYS_MS[dnsFailures - 1];
    }
    throw error;
  }
}

async function issueWithDns({ client, order, challenge, value, csrBuffer, leafKeyBuffer }) {
  try {
    await submitRenewerChange({ op: "add", value });
    await renewerDrivers.sleep(RENEWER_POST_APPROVE_SETTLE_MS);
    requireIssuingReplica();
    const submitted = await client.completeChallenge(challenge);
    if (!["pending", "processing", "valid"].includes(submitted.status)) throw new Error("DNS-01 challenge rejected");
    await waitForOrder(client, order, "ready", pollDeadlines.get(submitted));
  } finally {
    try {
      await submitRenewerChange({ op: "remove", value });
    } catch {
      console.error("[ACME] failed to remove _acme-challenge TXT");
    }
  }
  requireIssuingReplica();
  const finalized = await client.finalizeOrder(order, csrBuffer);
  const valid = await waitForOrder(client, finalized, "valid");
  const certPemBuffer = await client.getCertificate(valid);
  const now = new Date();
  const keyPem = leafKeyBuffer.toString();
  const { expiresAt, certPem } = assertIssuedCertificate({
    certPem: certPemBuffer.toString(), leafKeyPem: keyPem, now, trustedRoots: renewerDrivers.trustedRoots,
  });

  if (isDryRun()) return { status: "dry_run_complete", expiresAt };

  // The fresh key+cert are returned IN MEMORY only. The caller adopts them into
  // the live secure context; plaintext never leaves this process and is never
  // sealed anywhere.
  return {
    status: "renewed",
    material: {
      keyPem,
      certPem,
      mintedAt: now.toISOString(),
    },
    expiresAt,
  };
}

// RFC 8555 §7.4: poll the order through pending -> ready -> processing ->
// valid. Polling never places another order or consumes another EAB.
async function waitForOrder(client, order, target, earliestPoll = 0) {
  for (let attempt = 0; order.status !== target; attempt++) {
    if (order.status !== (target === "ready" ? "pending" : "processing")) throw new Error("Unexpected ACME order state");
    requireIssuingReplica();
    const deadline = Math.max(pollDeadlines.get(order) || 0, attempt === 0 ? earliestPoll : 0);
    const backoff = attempt === 0 ? 0 : Math.min(5_000 * 2 ** (attempt - 1), 30_000);
    const delay = Math.max(backoff, deadline - Date.now());
    if (attempt >= 10 || delay > BOOTSTRAP_MAX_DELAY_MS) {
      retryAt = Math.max(retryAt, deadline);
      throw new Error("GTS order polling budget exhausted");
    }
    if (delay) await renewerDrivers.sleep(delay);
    order = await client.getOrder(order);
  }
  return order;
}

async function submitRenewerChange({ op, value }) {
  const change = {
    op,
    name: `_acme-challenge.${RENEWER_HOST_LABEL}.`,
    type: "TXT",
    ttl: RENEWER_TXT_TTL,
    values: [value],
  };
  const envelope = await buildRenewerEnvelope({ change, route: RENEWER_ROUTE });
  if (op === "add") requireIssuingReplica();

  // Finish the entire fan-out before starting cleanup, including
  // after partial approval. Never include a peer response body in logs.
  const results = await Promise.allSettled(DNS_TEE_RENEWER_URLS.map(async (baseUrl) => {
    const response = await fetch(`${baseUrl}${RENEWER_ROUTE}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ envelope }),
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
    });
    const result = await readBoundedJson(response, 2 * 1024 * 1024);
    return response.ok && result?.decision === "APPROVE" && result.dnsReloaded === true
      && result.applied?.rendererAuthorization?.envelopePayloadDigest === envelope.payloadDigest;
  }));
  if (!results.every((result) => result.status === "fulfilled" && result.value)) {
    throw new Error("DNS-01 requires approval from all four DNS-TEE peers");
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
