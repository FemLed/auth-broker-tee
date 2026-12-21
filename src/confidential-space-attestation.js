import crypto from "node:crypto";

export const GCA_ISSUER = "https://confidentialcomputing.googleapis.com";
export const ITA_ISSUER = "https://portal.trustauthority.intel.com";
export const TRUSTED_ATTESTATION_ISSUERS = Object.freeze({
  [GCA_ISSUER]: `${GCA_ISSUER}/.well-known/openid-configuration`,
  [ITA_ISSUER]: `${ITA_ISSUER}/.well-known/openid-configuration`,
});

const CONFIDENTIAL_SPACE_AUDIENCE = "https://oauth-tee.femled.ai";
// /attestation accepts arbitrary caller nonces with the default audience.
// An adjudication needs a separate attestation purpose.
export const ADJUDICATION_AUDIENCE = "https://oauth-tee.femled.ai/first-principles-adjudication";
const JWKS_CACHE_TTL_MS = 60 * 60 * 1000;

const jwksCacheByIssuer = new Map();

export function resetJwksCacheForTests() {
  jwksCacheByIssuer.clear();
}

export async function verifyConfidentialSpaceAttestation(jwt, {
  expectedNonce = null,
  expectedImageDigest = null,
  expectedAudience = CONFIDENTIAL_SPACE_AUDIENCE,
  fetchImpl = fetch,
} = {}) {
  const payload = await verifyJwtSignature(jwt, { fetchImpl });
  validateConfidentialSpaceClaims(payload, { expectedAudience });
  if (expectedNonce && !nonceMatches(payload.eat_nonce, expectedNonce)) {
    throw new Error("Confidential Space attestation nonce mismatch");
  }
  if (expectedImageDigest && payload.submods?.container?.image_digest !== expectedImageDigest) {
    throw new Error("Confidential Space attestation image digest mismatch");
  }
  return payload;
}

export function validateConfidentialSpaceClaims(payload, { expectedAudience = CONFIDENTIAL_SPACE_AUDIENCE } = {}) {
  const failures = [];
  if (!Object.prototype.hasOwnProperty.call(TRUSTED_ATTESTATION_ISSUERS, payload.iss)) {
    failures.push(`iss must be one of ${Object.keys(TRUSTED_ATTESTATION_ISSUERS).join(", ")}`);
  }
  if (payload.aud !== expectedAudience) failures.push(`aud must be ${expectedAudience}`);
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) failures.push("attestation is expired");
  if (payload.dbgstat !== "disabled-since-boot") failures.push("TEE debug status is not disabled-since-boot");
  if (payload.swname !== "CONFIDENTIAL_SPACE") failures.push("attestation is not for Confidential Space");
  if (payload.iss === ITA_ISSUER) {
    if (payload.hwmodel !== "INTEL_TDX") failures.push("ITA attestation hwmodel must be INTEL_TDX");
    if (payload.tdx?.cvm_compliance_status !== "gcp_compliant_cvm") {
      failures.push("ITA attestation tdx.cvm_compliance_status must be gcp_compliant_cvm");
    }
    if (payload.tdx?.attester_tcb_status !== "UpToDate") {
      failures.push("ITA attestation tdx.attester_tcb_status must be UpToDate");
    }
  }
  if (failures.length > 0) {
    throw new Error(`Confidential Space claim validation failed: ${failures.join("; ")}`);
  }
  return payload;
}

const BROKER_PROJECT_ID = "prod-femled-couple-router";
const BROKER_PROJECT_NUMBER = "125139120897";
const BROKER_SERVICE_ACCOUNT = "auth-broker-tee@prod-femled-couple-router.iam.gserviceaccount.com";
const BROKER_INSTANCE_PREFIX = "auth-broker-tee-";

// The workload claims every broker enclave this one trusts with governance
// material must carry: this project, the broker service account, a STABLE
// Confidential Space image, and a broker instance. Returns the instance name.
export function assertBrokerWorkloadClaims(claims) {
  const gce = claims?.submods?.gce || {};
  if (gce.project_id !== BROKER_PROJECT_ID || String(gce.project_number ?? "") !== BROKER_PROJECT_NUMBER) {
    throw new Error("attestation is from another project");
  }
  if (!(claims.google_service_accounts || []).includes(BROKER_SERVICE_ACCOUNT)) {
    throw new Error("attestation does not run as the broker service account");
  }
  if (!(claims.submods?.confidential_space?.support_attributes || []).includes("STABLE")) {
    throw new Error("attestation lacks STABLE Confidential Space support");
  }
  const instanceName = String(gce.instance_name || "");
  if (!instanceName.startsWith(BROKER_INSTANCE_PREFIX)) {
    throw new Error("attestation is not from a broker instance");
  }
  return instanceName;
}

export function nonceMatches(eatNonce, expected) {
  if (Array.isArray(eatNonce)) return eatNonce.includes(expected);
  return eatNonce === expected;
}

async function verifyJwtSignature(jwt, { fetchImpl = fetch } = {}) {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Error("attestation token is not a JWT");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  const signedData = Buffer.from(`${parts[0]}.${parts[1]}`);
  const signature = Buffer.from(parts[2], "base64url");
  if (header.alg !== "RS256" && header.alg !== "PS384") {
    throw new Error(`unexpected attestation JWT algorithm: ${header.alg}`);
  }
  if (!Object.prototype.hasOwnProperty.call(TRUSTED_ATTESTATION_ISSUERS, payload.iss)) {
    throw new Error(`untrusted attestation JWT issuer: ${payload.iss}`);
  }

  // Always resolve JWKS from the hardcoded discovery URL for the allowlisted
  // issuer; never follow an untrusted header.jku URL.
  const jwks = await fetchJWKS(payload.iss, { fetchImpl });
  const jwk = jwks.keys?.find((key) => key.kid === header.kid);
  if (!jwk) throw new Error(`No Confidential Space JWKS key for kid ${header.kid}`);
  const publicKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const valid = header.alg === "PS384"
    ? crypto.verify(
      "sha384",
      signedData,
      { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST },
      signature,
    )
    : crypto.verify("RSA-SHA256", signedData, publicKey, signature);
  if (!valid) throw new Error("Confidential Space attestation signature verification failed");
  return payload;
}

async function fetchJWKS(issuer, { fetchImpl = fetch } = {}) {
  const discoveryUrl = TRUSTED_ATTESTATION_ISSUERS[issuer];
  if (!discoveryUrl) throw new Error(`untrusted attestation JWT issuer: ${issuer}`);
  const now = Date.now();
  const cached = jwksCacheByIssuer.get(issuer);
  if (cached && now < cached.expiry) return cached.jwks;
  const discoveryResp = await fetchImpl(discoveryUrl, { signal: AbortSignal.timeout(5000) });
  if (!discoveryResp.ok) throw new Error(`Confidential Space OIDC discovery failed: ${discoveryResp.status}`);
  const discovery = await discoveryResp.json();
  const jwksResp = await fetchImpl(discovery.jwks_uri, { signal: AbortSignal.timeout(5000) });
  if (!jwksResp.ok) throw new Error(`Confidential Space JWKS fetch failed: ${jwksResp.status}`);
  const jwks = await jwksResp.json();
  jwksCacheByIssuer.set(issuer, { jwks, expiry: now + JWKS_CACHE_TTL_MS });
  return jwks;
}
