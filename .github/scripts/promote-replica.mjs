#!/usr/bin/env node
// A custodian has no HTTPS key. Authenticate its in-memory activation key
// before fencing the primary, and again immediately before sending GitHub OIDC.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { isIPv4 } from "node:net";
import { pathToFileURL } from "node:url";
import { canonicalStringify, publicKeyFingerprint, sha256Digest } from "../../src/canonical-json.js";
import { verifyConfidentialSpaceAttestation } from "../../src/confidential-space-attestation.js";
import { createInMemoryGovernanceKeyMaterial, PROMOTION_AUDIENCE, promotionAad } from "../../src/governance-crypto.js";
import { requestGitHubActionsOidcToken } from "./broker-request.mjs";
import { readBoundedJson } from "../../src/http-helpers.js";
import { isMigrationPredecessor, verifySignedBrokerWorkload } from "./verify-broker-tls.mjs";

export async function verifyPromotionTarget(evidence, { challenge, imageDigest, lineageDigest, instance, zone, fetchImpl = fetch }) {
  const { payload, payloadDigest, attestationToken } = evidence;
  if (payload?.challenge !== challenge || !/^[A-Za-z0-9_-]{43}$/.test(challenge)
      || payload.purpose !== PROMOTION_AUDIENCE || payload.status !== "active" || payload.role !== "custodian"
      || payload.imageDigest !== imageDigest || payload.lineageDigest !== lineageDigest
      || payload.activationKeyId !== `sha256:${publicKeyFingerprint(payload.activationPublicKeyPem)}`
      || payloadDigest !== sha256Digest(canonicalStringify(payload))) throw new Error("Wrong promotion target");
  const claims = await verifyConfidentialSpaceAttestation(attestationToken, {
    expectedNonce: payloadDigest, expectedAudience: PROMOTION_AUDIENCE, expectedImageDigest: imageDigest,
    fetchImpl: (url, init) => fetchImpl(url, { ...init, redirect: "error" }),
  });
  if (verifySignedBrokerWorkload(claims) !== instance || claims.submods.gce.zone !== zone) {
    throw new Error("Unexpected custodian VM");
  }
  return payload;
}

// Only the original epoch-1 VM pair lacks the dedicated audience. In that
// window use a per-instance, port-restricted IAP tunnel on runner loopback.
// Never downgrade a failed attestation to the old protocol.
async function withLegacyTunnel(instance, zone, run) {
  if (zone !== "us-west1-b" || !/^auth-broker-tee-[ab]-66e1bd77a7b2$/.test(instance)) {
    throw new Error("Unexpected migration VM");
  }
  const tunnel = spawn("gcloud", [
    "compute", "start-iap-tunnel", instance, "8080", "--project=prod-femled-couple-router", `--zone=${zone}`,
    "--local-host-port=127.0.0.1:0", "--quiet",
  ], { stdio: ["ignore", "pipe", "ignore"] });
  const timeout = setTimeout(() => tunnel.kill(), 120_000);
  try {
    const port = await new Promise((resolve, reject) => {
      let output = "";
      tunnel.once("error", reject);
      tunnel.once("exit", () => reject(new Error("IAP connection failed")));
      tunnel.stdout.on("data", (chunk) => {
        output += chunk;
        const match = /Listening on port \[(\d+)\]/.exec(output);
        if (match) resolve(match[1]);
      });
    });
    return await run(`http://127.0.0.1:${port}`);
  } finally {
    clearTimeout(timeout);
    tunnel.kill();
  }
}

async function main([operation, imageDigest, lineageDigest, address, instance, zone]) {
  if (!["check", "promote"].includes(operation) || !isIPv4(address)
      || ![imageDigest, lineageDigest].every((d) => /^sha256:[a-f0-9]{64}$/.test(d))
      || !/^us-west1-[a-c]$/.test(zone)
      || !["a", "b"].some((slot) => instance === `auth-broker-tee-${slot}-${imageDigest.slice(7, 19)}`)) {
    throw new Error("Invalid replica parameters");
  }
  if (isMigrationPredecessor(imageDigest, lineageDigest)) {
    return withLegacyTunnel(instance, zone, async (base) => {
      const res = await fetch(`${base}/replica/manifest`, { redirect: "error", signal: AbortSignal.timeout(15_000) });
      const peer = await readBoundedJson(res, 1024 * 1024);
      if (!res.ok || peer?.status !== "active" || peer.role !== "custodian"
          || peer.imageDigest !== imageDigest || peer.lineageDigest !== lineageDigest) throw new Error("Legacy custodian mismatch");
      if (operation === "promote") {
        await sendPromotion(base, { headers: { Authorization: `Bearer ${await requestGitHubActionsOidcToken()}` } });
      }
    });
  }
  const base = `http://${address}:8080`;
  const challenge = randomBytes(32).toString("base64url");
  const res = await fetch(`${base}/replica/manifest?promotionChallenge=${challenge}`, {
    redirect: "error", signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error("Custodian unavailable");
  const target = await verifyPromotionTarget(await readBoundedJson(res, 128 * 1024), { challenge, imageDigest, lineageDigest, instance, zone });
  if (operation === "check") return;
  const envelope = createInMemoryGovernanceKeyMaterial().encryptStateFor(
    target.activationPublicKeyPem, { token: await requestGitHubActionsOidcToken() }, promotionAad(target),
  );
  await sendPromotion(base, { headers: { "Content-Type": "application/json" }, body: JSON.stringify({ envelope }) });
}

async function sendPromotion(base, options) {
  const response = await fetch(`${base}/governance/replica-promote`, {
    ...options, method: "POST", redirect: "error", signal: AbortSignal.timeout(90_000),
  });
  // 202 only starts issuance. The workflow separately verifies the new
  // primary's public TLS and attested lineage before any address move.
  if (response.status === 202) return;
  if (response.status === 409 && (await readBoundedJson(response, 16 * 1024))?.error?.includes("promotion is allowed after")) {
    process.exitCode = 75;
    return;
  }
  throw new Error("Promotion denied");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch(() => {
    console.error("Custodian verification or promotion failed; check the replica state before retrying");
    process.exitCode = 1;
  });
}
