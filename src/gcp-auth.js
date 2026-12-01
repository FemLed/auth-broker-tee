import crypto from "node:crypto";
import fs from "node:fs";
import {
  GCA_DEFAULT_TOKEN_PATH,
  requestDefaultAttestationToken,
} from "./attestation.js";
import { ITA_ISSUER } from "./confidential-space-attestation.js";
import { recordWifTokenExchange } from "./governance-monitor.js";

const GCP_PROJECT_ID = process.env.GCP_PROJECT_ID;
const GCP_PROJECT_NUMBER = process.env.GCP_PROJECT_NUMBER;
const WIF_POOL_ID = "auth-broker-tee-pool";
const WIF_PROVIDER_ID_GCA = "attestation-verifier";
const WIF_PROVIDER_ID_ITA = "attestation-verifier-ita";
const ATTESTATION_TOKEN_PATH = GCA_DEFAULT_TOKEN_PATH;

let wifTokenCache = null;
let wifTokenInFlight = null;
let cachedLauncherClaims = null;

// Test-only hooks so unit tests that exercise downstream KMS/Secret-Manager/GCS
// code paths do not need a live Confidential Space launcher. Production code
// never calls these; the launcher token is the only token source on a real VM.
export function primeWifTokenForTests(token, ttlMs = 60 * 60 * 1000) {
  wifTokenInFlight = null;
  if (!token) {
    wifTokenCache = null;
    return;
  }
  wifTokenCache = { token, expiresAt: Date.now() + ttlMs };
}

export function primeLauncherClaimsForTests(claims) {
  cachedLauncherClaims = claims || null;
}

function parseJwtPayload(subjectToken) {
  const parts = String(subjectToken || "").trim().split(".");
  if (parts.length !== 3) {
    throw new Error("Launcher attestation token is not a JWT");
  }
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
}

export function resolveWifProviderIdForClaims(claims) {
  return claims?.iss === ITA_ISSUER ? WIF_PROVIDER_ID_ITA : WIF_PROVIDER_ID_GCA;
}

async function readLauncherSubjectToken({
  existsSync = fs.existsSync,
  readFileSync = fs.readFileSync,
  requestDefaultToken = requestDefaultAttestationToken,
} = {}) {
  if (existsSync(ATTESTATION_TOKEN_PATH)) {
    return readFileSync(ATTESTATION_TOKEN_PATH, "utf8").trim();
  }
  return requestDefaultToken({ endpointPath: "/v1/intel/token" });
}

/**
 * Obtains a federated access token by exchanging the Confidential Space
 * attestation token via Workload Identity Federation (WIF).
 *
 * Supports both attestation issuers configured on auth-broker-tee-pool:
 *   - Google Cloud Attestation (GCA): token read from
 *     /run/container_launcher/attestation_verifier_claims_token ->
 *     providers/attestation-verifier
 *   - Intel Trust Authority (ITA): default token fetched from
 *     GET /v1/intel/token over /run/container_launcher/teeserver.sock ->
 *     providers/attestation-verifier-ita
 *
 * Both providers map the exact same `attribute.image_digest` principalSet, so
 * per-secret IAM bindings remain tied strictly to the attested container digest.
 */
export async function getWifAccessToken({
  existsSync = fs.existsSync,
  readFileSync = fs.readFileSync,
  requestDefaultToken = requestDefaultAttestationToken,
  fetchImpl = fetch,
} = {}) {
  const now = Date.now();
  if (wifTokenCache && wifTokenCache.expiresAt > now) {
    return wifTokenCache.token;
  }

  // Coalesce concurrent cold-cache callers (e.g. parallel Secret Manager loads
  // at startup) onto a single launcher attestation + STS token exchange. Under
  // Intel Trust Authority (ITA), each uncached /v1/intel/token call performs a
  // live remote TDX quote verification; firing 10+ in parallel trips ITA's
  // per-second HTTP 429 rate limit.
  if (wifTokenInFlight) {
    return wifTokenInFlight;
  }

  const exchangePromise = (async () => {
    try {
      const subjectToken = await readLauncherSubjectToken({ existsSync, readFileSync, requestDefaultToken });
      const claims = parseJwtPayload(subjectToken);
      cachedLauncherClaims = claims;
      const providerId = resolveWifProviderIdForClaims(claims);

      const audience = `//iam.googleapis.com/projects/${GCP_PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL_ID}/providers/${providerId}`;

      const response = await fetchImpl("https://sts.googleapis.com/v1/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
          subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
          requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
          subject_token: subjectToken,
          audience,
          scope: "https://www.googleapis.com/auth/cloud-platform",
        }),
      });

      if (!response.ok) {
        const errText = await response.text();
        throw new Error(`WIF STS token exchange failed (${response.status}): ${errText}`);
      }

      const data = await response.json();
      recordWifTokenExchange({ status: "success" });
      wifTokenCache = {
        token: data.access_token,
        expiresAt: Date.now() + (data.expires_in - 120) * 1000,
      };
      return data.access_token;
    } catch (error) {
      recordWifTokenExchange({ status: "failed", reason: error.message });
      throw error;
    } finally {
      if (wifTokenInFlight === exchangePromise) {
        wifTokenInFlight = null;
      }
    }
  })();

  wifTokenInFlight = exchangePromise;
  return exchangePromise;
}

export function getLauncherAttestationClaims() {
  if (fs.existsSync(ATTESTATION_TOKEN_PATH)) {
    const subjectToken = fs.readFileSync(ATTESTATION_TOKEN_PATH, "utf8").trim();
    const claims = parseJwtPayload(subjectToken);
    cachedLauncherClaims = claims;
    return claims;
  }
  if (cachedLauncherClaims) {
    return cachedLauncherClaims;
  }
  throw new Error("Launcher attestation claims unavailable");
}

export function getAttestedImageDigest() {
  return getLauncherAttestationClaims().submods?.container?.image_digest || null;
}

export function getAttestedImageReference() {
  return getLauncherAttestationClaims().submods?.container?.image_reference || null;
}

/**
 * Obtains a standard GCP access token from the metadata server.
 * Used for Firestore access (which uses the VM service account, not WIF).
 */
const METADATA_TOKEN_URL =
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
let metadataTokenCache = null;

export async function getMetadataAccessToken() {
  const now = Date.now();
  if (metadataTokenCache && metadataTokenCache.expiresAt > now) {
    return metadataTokenCache.token;
  }

  const response = await fetch(METADATA_TOKEN_URL, {
    headers: { "Metadata-Flavor": "Google" },
  });

  if (!response.ok) {
    console.error("Metadata token fetch failed:", response.status);
    return null;
  }

  const data = await response.json();
  metadataTokenCache = {
    token: data.access_token,
    expiresAt: now + (data.expires_in - 60) * 1000,
  };
  return data.access_token;
}

export async function fetchSecretValue(secretResourceName) {
  const accessToken = await getWifAccessToken();

  const url = `https://secretmanager.googleapis.com/v1/${secretResourceName}:access`;
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(
      `Secret Manager access failed (${response.status}): ${errText}`
    );
  }

  const data = await response.json();
  return Buffer.from(data.payload.data, "base64").toString("utf8");
}

export async function fetchSecretByName(secretName) {
  return fetchSecretValue(
    `projects/${GCP_PROJECT_ID}/secrets/${secretName}/versions/latest`
  );
}

export async function writeSecretValue(secretResourceName, value) {
  const accessToken = await getWifAccessToken();

  const url = `https://secretmanager.googleapis.com/v1/${secretResourceName}:addVersion`;
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      payload: { data: Buffer.from(value).toString("base64") },
    }),
  });

  if (!response.ok) {
    const errText = await response.text();
    throw new Error(
      `Secret Manager write failed (${response.status}): ${errText}`
    );
  }

  return response.json();
}

export function getProjectId() {
  return process.env.GCP_PROJECT_ID || GCP_PROJECT_ID;
}

// Cloud KMS asymmetric sign for the renewer governance signer key. Returns
// the raw signature bytes (DER-encoded ECDSA for EC_SIGN_P256_SHA256), which
// is what authoritative-dns-tee's verifier expects via Node `crypto.verify`.
export async function kmsAsymmetricSign(keyVersionResource, dataToSign) {
  const accessToken = await getWifAccessToken();
  const digest = crypto.createHash("sha256").update(dataToSign).digest("base64");
  const url = `https://cloudkms.googleapis.com/v1/${keyVersionResource}:asymmetricSign`;
  const response = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ digest: { sha256: digest } }),
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) {
    throw new Error(`Cloud KMS asymmetricSign failed (${response.status}): ${await response.text()}`);
  }
  const data = await response.json();
  if (typeof data.signature !== "string") throw new Error("Cloud KMS asymmetricSign returned no signature");
  return Buffer.from(data.signature, "base64");
}

export async function kmsGetPublicKey(keyVersionResource) {
  const accessToken = await getWifAccessToken();
  const url = `https://cloudkms.googleapis.com/v1/${keyVersionResource}/publicKey`;
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) {
    throw new Error(`Cloud KMS getPublicKey failed (${response.status}): ${await response.text()}`);
  }
  const data = await response.json();
  if (typeof data.pem !== "string") throw new Error("Cloud KMS getPublicKey returned no pem");
  return data.pem;
}

// Minimal GCS JSON object read/write via the WIF principal. The capsule bucket
// is untrusted transport: it only ever holds AES-256-GCM ciphertext sealed
// in-enclave (governance state capsule) plus the non-secret TLS mint ledger
// (timestamps only), never plaintext key material.
export async function readGcsObjectJson(bucket, objectName) {
  const accessToken = await getWifAccessToken();
  const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bucket)}/o/${encodeURIComponent(objectName)}?alt=media`;
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(15000),
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(`GCS read failed for gs://${bucket}/${objectName} (${response.status}): ${await response.text()}`);
  }
  return response.json();
}

export async function writeGcsObjectJson(bucket, objectName, value) {
  const accessToken = await getWifAccessToken();
  const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(bucket)}/o?uploadType=media&name=${encodeURIComponent(objectName)}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify(value),
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) {
    throw new Error(`GCS write failed for gs://${bucket}/${objectName} (${response.status}): ${await response.text()}`);
  }
  return response.json();
}
