#!/usr/bin/env node
// Read-only gate before candidate IAM. The DNS governance endpoint uses
// HTTP. A separate audience, unavailable via /attestation, binds this fresh
// challenge to the static renewal and sibling pins computed by each enclave.
import { randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";
import { canonicalStringify, sha256Digest } from "../../src/canonical-json.js";
import { GCA_ISSUER, verifyConfidentialSpaceAttestation } from "../../src/confidential-space-attestation.js";
import { readBoundedJson } from "../../src/http-helpers.js";

const SLOTS = ["ns1", "ns2", "ns3", "ns4"];
const AUDIENCE = "https://ns1.femled.ai/renewer-admission";
const PROJECT = "prod-femled-couple-router";
const SERVICE_ACCOUNT = `authoritative-dns-tee@${PROJECT}.iam.gserviceaccount.com`;
const isDigest = (value) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
const digest = (value) => sha256Digest(canonicalStringify(value));

export async function verifyDnsAdmission({
  candidate, predecessor, dnsImage, dnsLineage, genesis = false, fetchImpl = fetch,
}) {
  const required = genesis ? [candidate] : [candidate, predecessor];
  if (![...required, dnsImage, dnsLineage].every(isDigest) || candidate === predecessor) {
    throw new Error("Require distinct exact broker digests and pinned DNS image and lineage");
  }
  const peers = await Promise.all(SLOTS.map(async (slot) => {
    const challenge = randomBytes(32).toString("base64url");
    const url = `http://${slot}.femled.ai:8080/.well-known/femled-tee-governance.json?renewerChallenge=${challenge}`;
    let payload, claims;
    try {
      const response = await fetchImpl(url, { redirect: "error", signal: AbortSignal.timeout(20_000) });
      if (!response.ok) throw new Error();
      const envelope = await readBoundedJson(response, 4 * 1024 * 1024);
      payload = envelope.payload;
      if (payload.renewerAdmission?.challenge !== challenge || envelope.payloadDigest !== digest(payload)) throw new Error();
      claims = await verifyConfidentialSpaceAttestation(envelope.attestationToken, {
        expectedNonce: envelope.payloadDigest, expectedAudience: AUDIENCE, expectedImageDigest: dnsImage,
        fetchImpl: (url, init) => fetchImpl(url, { ...init, redirect: "error" }),
      });
    } catch {
      throw new Error(`${slot}: fresh DNS admission attestation unavailable or invalid`);
    }
    const gce = claims.submods?.gce;
    if (claims.iss !== GCA_ISSUER || !(claims.exp * 1000 > Date.now())
        || gce?.project_id !== PROJECT || String(gce.project_number) !== "125139120897"
        || gce.instance_name !== `authoritative-dns-tee-${slot}`
        || !claims.google_service_accounts?.includes(SERVICE_ACCOUNT)
        || !claims.submods.confidential_space?.support_attributes?.includes("STABLE")) {
      throw new Error(`${slot}: unexpected DNS workload identity`);
    }
    if (payload.schema !== "femled.authoritative_dns_tee.governance.manifest.v1"
        || payload.slotId !== slot || payload.status !== "active" || payload.productionZoneReady !== true
        || payload.imageDigest !== dnsImage || payload.lineageDigest !== dnsLineage
        || !Array.isArray(payload.lineage) || !payload.lineage.length || digest(payload.lineage) !== dnsLineage
        || !Number.isSafeInteger(payload.epoch) || payload.epoch < 1
        || !Array.isArray(payload.activeKeyBearingSlots) || payload.activeKeyBearingSlots.length !== SLOTS.length
        || !Array.isArray(payload.governanceMembers) || payload.governanceMembers.length !== SLOTS.length
        || !SLOTS.every((s) => payload.activeKeyBearingSlots.includes(s)
          && payload.governanceMembers.some((member) => member.slotId === s && member.status === "active"))
        || !Number.isSafeInteger(payload.zoneSerial) || !isDigest(payload.zoneDigest)
        || !isDigest(payload.dnssecPublicKeyDigest) || !isDigest(payload.membershipDigest)
        || digest(payload.governanceMembers) !== payload.membershipDigest) {
      throw new Error(`${slot}: wrong DNS fleet, lineage or serving state`);
    }
    const pins = payload.renewerAdmission.staticImageDigests?.["auth-broker-tee"];
    if (!Array.isArray(pins) || !pins.every(isDigest) || !required.every((pin) => pins.includes(pin))) {
      throw new Error(`${slot}: exact broker digest missing from DNS renewal or sibling evidence registry`);
    }
    const { epoch, membershipDigest, zoneSerial, zoneDigest, dnssecPublicKeyDigest } = payload;
    return { slot, payloadDigest: digest(payload), epoch, membershipDigest, zoneSerial, zoneDigest, dnssecPublicKeyDigest };
  }));
  for (const field of ["epoch", "membershipDigest", "zoneSerial", "zoneDigest", "dnssecPublicKeyDigest"]) {
    if (!peers.every((peer) => peer[field] === peers[0][field])) throw new Error(`DNS slots disagree on ${field}`);
  }
  return { dnsImage, dnsLineage, brokerDigests: required, peers, verifiedAt: new Date().toISOString() };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [candidate, predecessor] = process.argv.slice(2);
  verifyDnsAdmission({
    candidate, predecessor, genesis: predecessor === "--genesis",
    dnsImage: process.env.DNS_TEE_EXPECTED_IMAGE_DIGEST,
    dnsLineage: process.env.DNS_TEE_EXPECTED_LINEAGE_DIGEST,
  }).then((evidence) => console.log(JSON.stringify(evidence, null, 2))).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
