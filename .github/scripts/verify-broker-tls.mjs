#!/usr/bin/env node
import https from "node:https";
import { randomBytes } from "node:crypto";
import { isIPv4 } from "node:net";
import { rootCertificates } from "node:tls";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";
import { canonicalStringify, publicKeyFingerprint, sha256Digest } from "../../src/canonical-json.js";
import { REPLICA_OVERRIDES } from "../../src/broker-image.js";
import { assertBrokerWorkloadClaims, verifyConfidentialSpaceAttestation } from "../../src/confidential-space-attestation.js";
import { googleTrustRoots } from "../../src/gts-certificate.js";
import { readBoundedJson } from "../../src/http-helpers.js";
import { routeContinuityDigest, validateGovernanceLineage } from "../../scripts/verify-handoff.mjs";
import { IMAGE_SIGNER_FINGERPRINT } from "./verify-successor-build.mjs";

const HOST = "oauth-tee.femled.ai";
const DIGEST = /^sha256:[a-f0-9]{64}$/;
export const GTS_CA = Object.freeze(googleTrustRoots().map((root) => root.toString()));

// The serving epoch-1 pair predates the TLS proof and GTS. Its availability
// checks during migration must never relax verification for a new image.
export const MIGRATION_LINEAGE = "sha256:7422178261a7ea624679714236951e58accaf7b927ccbc661e4464170eb0f3b5";
export function isMigrationPredecessor(image, lineage) {
  return image === "sha256:66e1bd77a7b2d74a5a05fdd433568fb2e91600962c3fe91a718e7d9481bbf477"
    && lineage === MIGRATION_LINEAGE;
}

// Epoch 1 has no challenge binding its manifest to this TLS connection. Pin
// the independently verified leaf before any request carrying a credential.
// Only an approved epoch-1 rotation or failover needs a replacement pin.
export function isPinnedMigrationLeaf(fingerprint) {
  const expected = process.env.SUCCESSOR_LEGACY_TLS_FINGERPRINT
    || "DE:DE:9D:53:80:27:9E:F6:58:37:9E:C6:1D:9C:69:2D:8A:81:83:19:F8:35:29:5B:56:01:65:E8:75:35:8B:44";
  return /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(expected) && fingerprint === expected;
}

export function verifySignedBrokerWorkload(claims) {
  const vm = assertBrokerWorkloadClaims(claims);
  const container = claims.submods.container;
  const signatures = container.image_signatures;
  if (!Array.isArray(signatures) || !signatures.some((s) =>
    s.signature_algorithm === "ECDSA_P256_SHA256" && s.key_id === IMAGE_SIGNER_FINGERPRINT)
    || (container.cmd_override != null && (!Array.isArray(container.cmd_override) || container.cmd_override.length))
    || Object.keys(container.env_override || {}).some((key) => !REPLICA_OVERRIDES.includes(key))
    || !(claims.exp * 1000 > Date.now())) {
    throw new Error("Unexpected broker signing key or launch policy");
  }
  return vm;
}

// Keep SNI, Host and the hostname check on the public name while connecting
// directly to a candidate's temporary IP. No redirects or pooled sockets.
function readBroker(address, path, predecessor) {
  return new Promise((resolve, reject) => {
    https.get({
      hostname: HOST, servername: HOST, path, agent: false, family: 4, rejectUnauthorized: true,
      signal: AbortSignal.timeout(20_000),
      ...(address === "public" ? {} : { lookup: (_, options, cb) => options.all
        ? cb(null, [{ address, family: 4 }]) : cb(null, address, 4) }),
      // Only the serving predecessor can still be on the previous issuer.
      ca: predecessor ? rootCertificates : GTS_CA,
    }, async (res) => {
      const cert = res.socket.getPeerX509Certificate();
      const body = await readBoundedJson(res, 4 * 1024 * 1024);
      if (res.statusCode === 503) return reject(Object.assign(new Error("Broker unavailable"), { code: "HTTP_503" }));
      if (res.statusCode !== 200 || !body || !cert) return reject(new Error("Invalid broker response"));
      resolve({ body, cert });
    }).on("error", reject);
  });
}

export function checkTlsHealth({ body, cert }, status) {
  const material = body.tls?.material;
  if (cert?.subjectAltName !== `DNS:${HOST}` || !cert.fingerprint256 || cert.ca || !(Date.parse(cert.validTo) > Date.now())
      || !(Date.parse(cert.validFrom) <= Date.now()) || body.status !== "ok" || body.governance?.status !== status
      || body.tls?.schema !== "femled.auth_broker_tee.tls_runtime.v2"
      || body.tls.issuer !== "google_trust_services" || material?.adopted !== true
      || !Number.isFinite(Date.parse(material.mintedAt)) || Date.parse(material.expiresAt) !== Date.parse(cert.validTo)) {
    throw new Error("Unexpected broker certificate or TLS runtime status");
  }
  return { issuer: body.tls.issuer, fingerprint: cert.fingerprint256, expiresAt: material.expiresAt };
}

export async function verifyBrokerTls({ address, imageDigest, state, instance, custodian, lineage, extends: previous, routes }) {
  const predecessor = state === "predecessor";
  const failover = state === "failover";
  const review = state === "review";
  const legacy = (predecessor || failover || review) && isMigrationPredecessor(imageDigest, lineage);
  if (!["inactive", "active", "predecessor", "failover", "review"].includes(state) || !DIGEST.test(imageDigest)
      || (address !== "public" && !isIPv4(address))
      || (previous !== undefined && (!DIGEST.test(previous) || state !== "active"))
      || (routes !== undefined && (!DIGEST.test(routes) || !previous))
      || (lineage !== undefined && !DIGEST.test(lineage))
      || (state === "active" && !lineage && !previous)
      || (review && (address !== "public" || !lineage))
      || (predecessor && address !== "public") || ((predecessor || failover) && (!lineage || !instance))
      || (!legacy && !GTS_CA.length)) throw new Error("Invalid TLS verification parameters");

  const status = state === "inactive" ? "inactive" : "active";
  const health = legacy ? null : await readBroker(address, "/health", false);
  const tls = health && checkTlsHealth(health, status);
  const challenge = randomBytes(32).toString("base64url");
  const path = "/.well-known/femled-tee-governance.json" + (legacy ? "" : `?tlsChallenge=${challenge}`);
  const { body: manifest, cert } = await readBroker(address, path, legacy);
  if (legacy && !failover && !isPinnedMigrationLeaf(cert.fingerprint256)) {
    throw new Error("Epoch-1 TLS leaf changed; verify the serving primary independently");
  }
  return verifyBrokerManifest({ manifest, cert, health, tls, challenge, legacy, status,
    imageDigest, instance, custodian, lineage, previous, predecessor, routes, failover });
}

// Changing the access config can reset the launcher's outbound connection.
// Retry only a read on the new address, never a mutation or invalid evidence.
async function readHandoffManifest(address, legacy) {
  const transient = new Set(["HTTP_503", "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ABORT_ERR"]);
  for (let attempt = 0; ; attempt++) {
    const challenge = randomBytes(32).toString("base64url");
    const path = "/.well-known/femled-tee-governance.json" + (legacy ? "" : `?tlsChallenge=${challenge}`);
    try {
      return { ...await readBroker(address, path, legacy), challenge };
    } catch (error) {
      if (address === "public" || attempt >= 4 || !transient.has(error.code)) throw error;
      await new Promise((resolve) => setTimeout(resolve, 5000 * 2 ** attempt));
    }
  }
}

// Verify the old primary before sending a governance credential to its new
// ephemeral address. Its lineage stays unchanged even after retirement.
export async function verifyHandoffEndpoint({ address, imageDigest, lineage, instance }) {
  if ((address !== "public" && !isIPv4(address)) || !DIGEST.test(imageDigest) || !DIGEST.test(lineage) || !instance) {
    throw new Error("Missing handoff predecessor pins");
  }
  const legacy = isMigrationPredecessor(imageDigest, lineage);
  const { body: manifest, cert, challenge } = await readHandoffManifest(address, legacy);
  if (legacy && !isPinnedMigrationLeaf(cert.fingerprint256)) throw new Error("Epoch-1 TLS leaf changed");
  const status = manifest.payload?.status;
  if (!["active", "activating_successor", "retired"].includes(status)) throw new Error("Unexpected predecessor status");
  const health = legacy ? null : await readBroker(address, "/health", false);
  const tls = health && checkTlsHealth(health, status);
  const checked = await verifyBrokerManifest({ manifest, cert, health, tls, challenge, legacy, status, imageDigest, instance, lineage });
  return {
    ...checked,
    retirementCertificate: manifest.payload.latestRetirementCertificate,
    pending: manifest.payload.pendingSuccessorActivation,
    aborted: manifest.payload.latestAbortedActivation,
  };
}

export async function verifyBrokerManifest({ manifest, cert, health, tls, challenge, legacy, status,
  imageDigest, instance, custodian, lineage, previous, predecessor, routes, failover, fetchImpl = fetch }) {
  const { payload, payloadDigest, attestationToken } = manifest;
  if ((!legacy && (!tls || !challenge)) || (legacy && !isMigrationPredecessor(imageDigest, lineage))
      || payload?.schema !== "femled.tee.governance.manifest.v1"
      || payloadDigest !== sha256Digest(canonicalStringify(payload))
      || payload.imageDigest !== imageDigest || payload.replica?.role !== "primary"
      || payload.status !== status
      || payload.governanceKeyId !== `sha256:${publicKeyFingerprint(payload.governancePublicKeyPem)}`
      || payload.activationKeyId !== `sha256:${publicKeyFingerprint(payload.activationPublicKeyPem)}`
      || !(Math.abs(Date.now() - Date.parse(payload.issuedAt)) < 120_000)
      || (tls && (payload.tlsProof?.challenge !== challenge || payload.tlsProof.fingerprint !== cert.fingerprint256
        || tls.fingerprint !== cert.fingerprint256 || health.body.governance.epoch !== payload.epoch))) {
    throw new Error("Broker manifest or TLS identity mismatch");
  }
  const claims = await verifyConfidentialSpaceAttestation(attestationToken, {
    expectedImageDigest: imageDigest, expectedNonce: payloadDigest,
    expectedAudience: legacy ? `https://${HOST}` : `https://${HOST}/tls-readiness`,
    fetchImpl: (url, init) => fetchImpl(url, { ...init, redirect: "error" }),
  });
  const vm = verifySignedBrokerWorkload(claims);
  const slots = ["a", "b"].map((slot) => `auth-broker-tee-${slot}-${imageDigest.slice(7, 19)}`);
  if (!slots.includes(vm) || (instance && vm !== instance)) {
    throw new Error("Unexpected broker VM");
  }
  if (status === "inactive") {
    if (payload.epoch !== 0 || !Array.isArray(payload.lineage) || payload.lineage.length !== 0) {
      throw new Error("Candidate already has a lineage");
    }
  } else {
    validateGovernanceLineage(manifest, {
      expectedImageDigest: imageDigest, pinnedGovernanceLineageDigest: lineage, pinnedPredecessorLineageDigest: previous,
    });
  }
  const routeDigest = status === "inactive" ? null : routeContinuityDigest(payload);
  const checkRoutes = previous || (!legacy && (predecessor || custodian || failover));
  if ((checkRoutes && payload.tenantRoutesReady !== true) || (routes !== undefined && routes !== routeDigest)) {
    throw new Error("Successor tenant routes are missing or differ from the serving broker");
  }
  const { peer, health: replicaHealth } = payload.replica;
  if (predecessor || custodian || previous) {
    if (peer?.role !== "custodian" || peer.instanceName !== slots.find((name) => name !== vm)
        || (custodian && peer.instanceName !== custodian)
        || !Number.isSafeInteger(payload.replica.serial) || replicaHealth?.peerSerial !== payload.replica.serial
        || replicaHealth.lastError
        || !(Math.abs(Date.now() - Date.parse(replicaHealth?.lastAcknowledgedAt)) < 180_000)) {
      throw new Error("Broker custodian has not acknowledged the primary");
    }
  }
  return {
    imageDigest, instance: vm, status: payload.status, epoch: payload.epoch, lineageDigest: payload.lineageDigest,
    governanceKeyId: payload.governanceKeyId, activationKeyId: payload.activationKeyId,
    successorPayloadDigest: payload.lineage.at(-1)?.payloadDigest || null,
    custodian: peer?.instanceName || null, lastAcknowledgedAt: replicaHealth?.lastAcknowledgedAt || null,
    certificateFingerprint: cert.fingerprint256, tls, routeDigest, verifiedAt: new Date().toISOString(),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { positionals: [address, imageDigest, state], values } = parseArgs({
    allowPositionals: true,
    options: {
      instance: { type: "string" }, custodian: { type: "string" }, lineage: { type: "string" },
      extends: { type: "string" }, routes: { type: "string" },
    },
  });
  verifyBrokerTls({ address, imageDigest, state, ...values })
    .then((result) => console.log(JSON.stringify(result, null, 2)))
    .catch(() => {
      console.error("Broker TLS, attestation, lineage or replica checks failed");
      process.exitCode = 1;
    });
}
