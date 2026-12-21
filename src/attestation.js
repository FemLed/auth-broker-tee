import fs from "node:fs";
import http from "node:http";
import { jsonResponse, readBoundedText } from "./http-helpers.js";
import { recordAttestationRefresh } from "./governance-monitor.js";

const ATTESTATION_AUDIENCE = "https://oauth-tee.femled.ai";
export const LAUNCHER_SOCKET = "/run/container_launcher/teeserver.sock";
export const GCA_DEFAULT_TOKEN_PATH = "/run/container_launcher/attestation_verifier_claims_token";
const MAX_REFRESH_INTERVAL_MS = 10 * 60 * 1000;
const MIN_REFRESH_INTERVAL_MS = 30 * 1000;
const ERROR_RETRY_INTERVAL_MS = 30 * 1000;
const CACHE_EXPIRY_SAFETY_MARGIN_MS = 30 * 1000;

let cachedToken = null;
let cachedTokenExpiresAt = 0;

/**
 * Confidential Space writes `attestation_verifier_claims_token` on boot when
 * running under Google Cloud Attestation (GCA), and omits that file when
 * configured for Intel Trust Authority (ITA via `ita-region` / `ita-api-key`).
 * Detecting mode from the launcher filesystem requires zero operator env vars.
 */
export function isItaAttestationMode({ existsSync = fs.existsSync } = {}) {
  return !existsSync(GCA_DEFAULT_TOKEN_PATH) && existsSync(LAUNCHER_SOCKET);
}

export function getLauncherTokenEndpoint({ existsSync = fs.existsSync } = {}) {
  return isItaAttestationMode({ existsSync }) ? "/v1/intel/token" : "/v1/token";
}

export function parseJwtExpiryMs(jwt) {
  try {
    const parts = String(jwt || "").split(".");
    if (parts.length !== 3) return null;
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return typeof claims.exp === "number" && Number.isFinite(claims.exp) ? claims.exp * 1000 : null;
  } catch {
    return null;
  }
}

export function computeRefreshDelayMs(jwt, nowMs = Date.now()) {
  const expMs = parseJwtExpiryMs(jwt);
  if (!expMs) return MAX_REFRESH_INTERVAL_MS;
  const remainingMs = expMs - nowMs;
  if (remainingMs <= MIN_REFRESH_INTERVAL_MS) return MIN_REFRESH_INTERVAL_MS;
  return Math.min(MAX_REFRESH_INTERVAL_MS, Math.max(MIN_REFRESH_INTERVAL_MS, Math.floor(remainingMs * 0.5)));
}

function updateCachedToken(token) {
  cachedToken = token;
  cachedTokenExpiresAt = parseJwtExpiryMs(token) || (Date.now() + MAX_REFRESH_INTERVAL_MS);
}

/**
 * GET /attestation
 *
 * Two modes:
 *
 *   1. No nonce (programmatic): returns a pre-cached attestation token
 *      instantly. The token is refreshed in the background at half its TTL
 *      (up to 10 min for GCA's 1-hour token; ~2.5 min for ITA's 5-min token).
 *      Callers verify freshness via the `exp` claim.
 *
 *   2. With nonce (manual verification per VERIFICATION.md): makes a live
 *      call to the Confidential Space launcher to produce a token bound to
 *      the caller's nonce. Proves freshness via `eat_nonce`.
 *
 * The custom audience ("https://oauth-tee.femled.ai") ensures neither token
 * variant can be used for STS exchange (which requires
 * "https://sts.googleapis.com").
 */
export async function handleAttestation(url, req, res) {
  const nonces = url.searchParams.getAll("nonce");

  if (nonces.length === 0) {
    const now = Date.now();
    if (!cachedToken || now >= cachedTokenExpiresAt - CACHE_EXPIRY_SAFETY_MARGIN_MS) {
      try {
        const fresh = await requestAttestationToken([]);
        updateCachedToken(fresh);
        recordAttestationRefresh({ status: "success" });
      } catch (err) {
        recordAttestationRefresh({ status: "failed", reason: err.message });
        console.error("Attestation cache miss, launcher call failed:", err.message);
        return jsonResponse(res, 503, {
          error: "Attestation token not yet available. Try again shortly.",
        });
      }
    }

    const maxAgeSec = Math.max(
      0,
      Math.min(300, Math.floor((cachedTokenExpiresAt - Date.now() - CACHE_EXPIRY_SAFETY_MARGIN_MS) / 1000)),
    );
    res.writeHead(200, {
      "Content-Type": "application/jwt",
      "Cache-Control": `public, max-age=${maxAgeSec}`,
    });
    return res.end(cachedToken);
  }

  for (const n of nonces) {
    if (n.length < 8 || n.length > 88) {
      return jsonResponse(res, 400, {
        error: "Each nonce must be between 8 and 88 bytes.",
      });
    }
  }

  try {
    const token = await requestAttestationToken(nonces);

    res.writeHead(200, {
      "Content-Type": "application/jwt",
      "Cache-Control": "no-store",
    });
    res.end(token);
  } catch (err) {
    console.error("Attestation endpoint error:", err.message);
    return jsonResponse(res, 500, {
      error: "Attestation service unavailable.",
    });
  }
}

/**
 * Starts a background loop that refreshes the cached attestation token
 * dynamically based on its TTL (~10 min on GCA, ~2.5 min on ITA).
 * Called once from server.js after startup.
 */
export function startAttestationRefreshLoop({ onTick } = {}) {
  async function refresh() {
    let nextDelayMs = ERROR_RETRY_INTERVAL_MS;
    try {
      const fresh = await requestAttestationToken([]);
      updateCachedToken(fresh);
      nextDelayMs = computeRefreshDelayMs(fresh);
      recordAttestationRefresh({ status: "success" });
      console.log("[Attestation] Cached token refreshed");
    } catch (err) {
      recordAttestationRefresh({ status: "failed", reason: err.message });
      console.error("[Attestation] Background refresh failed:", err.message);
    }
    // Optional hook on the same cadence; a failure here never affects the
    // cached attestation token.
    if (onTick) {
      try {
        await onTick();
      } catch (err) {
        console.error("[Attestation] refresh-loop onTick hook failed:", err.message);
      }
    }
    setTimeout(refresh, nextDelayMs);
  }

  refresh();
}

const LAUNCHER_RETRY_MAX_ATTEMPTS = 4;
const LAUNCHER_RETRY_BASE_DELAY_MS = 1000;

let defaultCustomTokenInFlight = null;

function isTransientLauncherError(err) {
  const msg = String(err?.message || "");
  return /Launcher returned (429|5\d\d)\b|status code 429|Too many requests/i.test(msg);
}

export async function retryLauncherCall(fn, {
  maxAttempts = LAUNCHER_RETRY_MAX_ATTEMPTS,
  baseDelayMs = LAUNCHER_RETRY_BASE_DELAY_MS,
  sleepMs = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
} = {}) {
  let lastError = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (attempt >= maxAttempts || !isTransientLauncherError(err)) {
        throw err;
      }
      await sleepMs(baseDelayMs * (2 ** (attempt - 1)));
    }
  }
  throw lastError;
}

// An interrupted response must settle the request so a failed launcher call
// cannot leave WIF, DNS-01 or a readiness check waiting indefinitely.
async function readLauncherResponse(response) {
  const token = await readBoundedText(response, 128 * 1024);
  if (response.statusCode !== 200) throw new Error(`Launcher returned ${response.statusCode}`);
  if (!token?.trim()) throw new Error("Invalid launcher response");
  return token.trim();
}

function requestDefaultAttestationTokenOnce({ socketPath, endpointPath }) {
  return new Promise((resolve, reject) => {
    const request = http.request(
      {
        socketPath,
        path: endpointPath,
        method: "GET",
        signal: AbortSignal.timeout(30_000),
      },
      (response) => readLauncherResponse(response).then(resolve, reject),
    );

    request.on("error", (err) => reject(err));
    request.end();
  });
}

export function requestDefaultAttestationToken({
  socketPath = LAUNCHER_SOCKET,
  endpointPath = getLauncherTokenEndpoint(),
  retryOptions,
} = {}) {
  return retryLauncherCall(
    () => requestDefaultAttestationTokenOnce({ socketPath, endpointPath }),
    retryOptions,
  );
}

function requestAttestationTokenOnce(nonces, { audience, socketPath, endpointPath }) {
  return new Promise((resolve, reject) => {
    const bodyObj = {
      audience,
      token_type: "OIDC",
      ...(Array.isArray(nonces) && nonces.length > 0 ? { nonces } : {}),
    };
    const body = JSON.stringify(bodyObj);

    const options = {
      socketPath,
      path: endpointPath,
      method: "POST",
      signal: AbortSignal.timeout(30_000),
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
      },
    };

    const request = http.request(options, (response) => readLauncherResponse(response).then(resolve, reject));

    request.on("error", (err) => reject(err));
    request.write(body);
    request.end();
  });
}

export function requestAttestationToken(nonces, {
  audience = ATTESTATION_AUDIENCE,
  socketPath = LAUNCHER_SOCKET,
  endpointPath = getLauncherTokenEndpoint(),
  retryOptions,
} = {}) {
  const isDefaultNoNonce = (!Array.isArray(nonces) || nonces.length === 0)
    && audience === ATTESTATION_AUDIENCE
    && !retryOptions;

  if (!isDefaultNoNonce) {
    return retryLauncherCall(
      () => requestAttestationTokenOnce(nonces, { audience, socketPath, endpointPath }),
      retryOptions,
    );
  }

  if (defaultCustomTokenInFlight) {
    return defaultCustomTokenInFlight;
  }

  const inFlight = (async () => {
    try {
      return await retryLauncherCall(
        () => requestAttestationTokenOnce(nonces, { audience, socketPath, endpointPath }),
        retryOptions,
      );
    } finally {
      if (defaultCustomTokenInFlight === inFlight) {
        defaultCustomTokenInFlight = null;
      }
    }
  })();

  defaultCustomTokenInFlight = inFlight;
  return inFlight;
}
