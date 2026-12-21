import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { EventEmitter } from "node:events";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import { canonicalStringify, sha256Digest } from "../src/canonical-json.js";
import { ADJUDICATION_AUDIENCE, GCA_ISSUER } from "../src/confidential-space-attestation.js";
import { adjudicate } from "../src/first-principles-adjudication.js";
import { FIRST_PRINCIPLES_PROMPT_DIGEST } from "../src/first-principles-review.js";
import {
  createInMemoryGovernanceKeyMaterial, PROMOTION_AUDIENCE, promotionAad, signGovernancePayload,
} from "../src/governance-crypto.js";
import {
  signActivationProofCertificate, signGenesisCertificate, signRetirementCertificate, signSuccessorCertificate,
} from "../src/governance-certificates.js";
import { inspectCandidateImageEvidence } from "../src/governance-image-inspection.js";
import { verifyDnsAdmission } from "../.github/scripts/verify-dns-admission.mjs";
import { IMAGE_SIGNER_FINGERPRINT } from "../.github/scripts/verify-successor-build.mjs";
import { verifyPromotionTarget } from "../.github/scripts/promote-replica.mjs";
import {
  checkTlsHealth, GTS_CA, isMigrationPredecessor, MIGRATION_LINEAGE, verifyBrokerManifest,
  verifyBrokerTls, verifyHandoffEndpoint, verifySignedBrokerWorkload,
} from "../.github/scripts/verify-broker-tls.mjs";
import { BROKER_URL, connectBroker, encodeBrokerBody, requestGitHubActionsOidcToken } from "../.github/scripts/broker-request.mjs";
import { servingReviewer } from "../.github/scripts/request-first-principles.mjs";
import { verifyAdjudication } from "../.github/scripts/verify-first-principles-adjudication.mjs";
import { applyOrRecoverProof, GOVERNANCE_CRITICAL_SOURCE_FILES, main as activate, parseArgs } from "../scripts/activate-successor.mjs";
import { checkActivationProof, checkRetirement, routeContinuityDigest } from "../scripts/verify-handoff.mjs";

const project = "prod-femled-couple-router";
const digest = (data) => sha256Digest(canonicalStringify(data));
const predecessor = digest("predecessor");
const candidate = digest("signed candidate");
const routeState = {
  routeTrustAnchorsDigest: digest("anchors"), routeBundleDigest: digest("bundle"), routePolicyStateDigest: digest("policy"),
};
const primary = `auth-broker-tee-a-${candidate.slice(7, 19)}`;
const custodian = `auth-broker-tee-b-${candidate.slice(7, 19)}`;
const dnsImage = digest("dns-image");
const dnsLineage = [{ epoch: 16 }, { epoch: 17 }];
const slots = ["ns1", "ns2", "ns3", "ns4"];
const input = { candidate, predecessor, dnsImage, dnsLineage: digest(dnsLineage) };
const challenge = () => randomBytes(32).toString("base64url");
const zone = "us-west1-b";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const kid = "offline-attestation";
const jwk = { ...publicKey.export({ format: "jwk" }), kid };
const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

function attest(payload, { audience, vm, image, service = "auth-broker-tee", overrides }) {
  const payloadDigest = digest(payload);
  const claims = {
    iss: GCA_ISSUER, aud: audience, exp: Math.floor(Date.now() / 1000) + 300, eat_nonce: [payloadDigest],
    dbgstat: "disabled-since-boot", swname: "CONFIDENTIAL_SPACE",
    google_service_accounts: [`${service}@${project}.iam.gserviceaccount.com`],
    submods: {
      gce: { project_id: project, project_number: "125139120897", instance_name: vm, zone },
      confidential_space: { support_attributes: ["STABLE"] },
      container: { image_digest: image, image_signatures: [
        { signature_algorithm: "ECDSA_P256_SHA256", key_id: IMAGE_SIGNER_FINGERPRINT },
      ] },
    },
    ...overrides,
  };
  const message = `${encode({ alg: "RS256", kid })}.${encode(claims)}`;
  const signature = sign("RSA-SHA256", Buffer.from(message), privateKey);
  return { payload, payloadDigest, attestationToken: `${message}.${signature.toString("base64url")}` };
}

async function discovery(url, options) {
  assert.equal(options.redirect, "error");
  if (url === `${GCA_ISSUER}/.well-known/openid-configuration`) return Response.json({ jwks_uri: `${GCA_ISSUER}/jwks` });
  assert.equal(url, `${GCA_ISSUER}/jwks`);
  return Response.json({ keys: [jwk] });
}

function dnsPeers({ edit = () => {}, editEnvelope = () => {}, requests = [] } = {}) {
  return async (url, options) => {
    const target = new URL(url);
    if (target.protocol === "https:") return discovery(url, options);
    const slot = target.hostname.split(".")[0];
    const nonce = target.searchParams.get("renewerChallenge");
    assert.ok(slots.includes(slot));
    assert.equal(target.host, `${slot}.femled.ai:8080`);
    assert.equal(target.pathname, "/.well-known/femled-tee-governance.json");
    assert.equal(options.redirect, "error");
    assert.match(nonce, /^[a-zA-Z0-9_-]{43}$/);
    requests.push({ slot, nonce });
    const members = slots.map((slotId) => ({ slotId, status: "active" }));
    const payload = {
      schema: "femled.authoritative_dns_tee.governance.manifest.v1", slotId: slot, status: "active",
      epoch: 17, productionZoneReady: true, imageDigest: dnsImage, lineage: dnsLineage, lineageDigest: digest(dnsLineage),
      governanceMembers: members, membershipDigest: digest(members), activeKeyBearingSlots: [...slots],
      zoneDigest: digest("zone"), zoneSerial: 12345, dnssecPublicKeyDigest: digest("key"),
      renewerAdmission: { challenge: nonce, staticImageDigests: { "auth-broker-tee": [candidate, predecessor] } },
    };
    const claims = {
      audience: "https://ns1.femled.ai/renewer-admission", vm: `authoritative-dns-tee-${slot}`,
      image: dnsImage, service: "authoritative-dns-tee",
    };
    if (slot === "ns3") edit(payload, claims);
    const result = attest(payload, claims);
    if (slot === "ns3") editEnvelope(result);
    return Response.json(result);
  };
}

test("all four authoritative VMs must attest both static pins under separate, fresh challenges", async () => {
  const requests = [];
  const report = await verifyDnsAdmission({ ...input, fetchImpl: dnsPeers({ requests }) });
  assert.deepEqual(requests.map((q) => q.slot), slots);
  assert.equal(new Set(requests.map((q) => q.nonce)).size, 4);
  assert.deepEqual(report.brokerDigests, [candidate, predecessor]);
  assert.deepEqual(report.peers.map((peer) => peer.slot), slots);
  assert.doesNotMatch(JSON.stringify(report), /attestationToken|challenge|eyJ/);
  await assert.rejects(verifyDnsAdmission({ ...input, candidate: predecessor }), /distinct/);
  await assert.rejects(verifyDnsAdmission({ ...input, predecessor: undefined }), /distinct/);
  await verifyDnsAdmission({ ...input, predecessor: undefined, genesis: true, fetchImpl: dnsPeers() });
  for (const edit of [
    (p) => p.renewerAdmission.staticImageDigests["auth-broker-tee"].pop(),
    (p) => p.renewerAdmission.staticImageDigests["auth-broker-tee"].shift(),
    (p) => { p.renewerAdmission.challenge = challenge(); },
    (p) => { p.lineageDigest = digest("other lineage"); },
    (p) => { p.zoneSerial++; },
    (p) => { p.dnssecPublicKeyDigest = digest("other key"); },
    (p) => { p.activeKeyBearingSlots.pop(); },
    (p) => { p.governanceMembers[1].status = "retired"; p.membershipDigest = digest(p.governanceMembers); },
    (p) => { p.productionZoneReady = false; },
    (_, c) => { c.audience = "https://ns1.femled.ai"; },
    (_, c) => { c.vm = "authoritative-dns-tee-ns2"; },
    (_, c) => { c.image = digest("unapproved"); },
    (_, c) => { c.service = "untrusted"; },
    (_, c) => { c.overrides = { exp: 1 }; },
  ]) {
    await assert.rejects(verifyDnsAdmission({ ...input, fetchImpl: dnsPeers({ edit }) }), /ns3|disagree/);
  }
  const editEnvelope = (e) => { e.attestationToken = e.attestationToken.slice(0, -8) + "tampered"; };
  await assert.rejects(verifyDnsAdmission({ ...input, fetchImpl: dnsPeers({ editEnvelope }) }), /ns3/);
});

function handoff() {
  const old = createInMemoryGovernanceKeyMaterial();
  const next = createInMemoryGovernanceKeyMaterial();
  const genesis = signGenesisCertificate({ keyMaterial: old, imageDigest: predecessor });
  const activationNonce = digest(challenge());
  const certificate = signSuccessorCertificate({
    keyMaterial: old, predecessorEpoch: 1, successorEpoch: 2, candidateImageDigest: candidate,
    candidateAttestationDigest: digest("attestation"), candidateAttestationNonce: activationNonce,
    preapprovalPayloadDigest: digest("approval"), successorDecisionPacketDigest: digest("decision"),
    successorArbitrationDigest: digest("arbitration"),
    successorGovernancePublicKeyPem: next.governancePublicKeyPem, successorGovernanceKeyId: next.governanceKeyId,
    successorActivationPublicKeyPem: next.activationPublicKeyPem,
  });
  const lineage = [genesis, certificate];
  const payload = {
    status: "active", imageDigest: predecessor, lineage: [genesis], lineageDigest: digest([genesis]),
    governanceKeyId: old.governanceKeyId, activationPublicKeyPem: old.activationPublicKeyPem, epoch: 1,
    ...routeState,
  };
  return { old, next, lineage, certificate, previous: { payload, payloadDigest: digest(payload) } };
}

function readiness({ next, lineage, previous }, { inactive = false, edit = () => {} } = {}) {
  const nonce = challenge();
  const now = new Date().toISOString();
  const status = inactive ? "inactive" : "active";
  const cert = {
    subjectAltName: "DNS:oauth-tee.femled.ai", ca: false, fingerprint256: "AA:BB",
    validFrom: new Date(Date.now() - 3600_000).toUTCString(), validTo: new Date(Date.now() + 86400_000).toUTCString(),
  };
  const health = { cert, body: {
    status: "ok", governance: { status, epoch: inactive ? 0 : 2 },
    tls: {
      schema: "femled.auth_broker_tee.tls_runtime.v2", issuer: "google_trust_services",
      material: { adopted: true, mintedAt: now, expiresAt: cert.validTo },
    },
  } };
  const payload = {
    schema: "femled.tee.governance.manifest.v1", imageDigest: candidate, status, issuedAt: now,
    governanceKeyId: next.governanceKeyId, governancePublicKeyPem: next.governancePublicKeyPem,
    activationKeyId: next.activationKeyId, activationPublicKeyPem: next.activationPublicKeyPem,
    epoch: inactive ? 0 : 2, lineage: inactive ? [] : lineage, lineageDigest: digest(inactive ? [] : lineage),
    tlsProof: { challenge: nonce, fingerprint: cert.fingerprint256 },
    ...routeState, tenantRoutesReady: !inactive,
    replica: {
      role: "primary", serial: 7, peer: inactive ? null : { role: "custodian", instanceName: custodian },
      health: { lastAcknowledgedAt: now, peerSerial: 7 },
    },
  };
  const claims = { audience: "https://oauth-tee.femled.ai/tls-readiness", vm: primary, image: candidate };
  edit(payload, claims);
  return {
    manifest: attest(payload, claims), cert, health, tls: checkTlsHealth(health, status), status, challenge: nonce,
    imageDigest: candidate, instance: primary, custodian: inactive ? undefined : custodian,
    previous: inactive ? undefined : previous.payload.lineageDigest, fetchImpl: discovery,
  };
}

test("GTS readiness binds the nonce, leaf, workload, exact signed lineage and current custody", async () => {
  const state = handoff();
  const active = await verifyBrokerManifest(readiness(state));
  assert.equal(active.lineageDigest, digest(state.lineage));
  assert.equal(active.successorPayloadDigest, state.certificate.payloadDigest);
  assert.equal(active.custodian, custodian);
  assert.equal((await verifyBrokerManifest(readiness(state, { inactive: true }))).epoch, 0);
  for (const edit of [
    (p) => { p.tlsProof.fingerprint = "BB:CC"; },
    (p) => { p.tlsProof.challenge = challenge(); },
    (p) => { p.issuedAt = "2000-01-01"; },
    (p) => { p.replica.health.lastAcknowledgedAt = null; },
    (p) => { p.replica.health.lastAcknowledgedAt = new Date(Date.now() - 181_000).toISOString(); },
    (p) => { p.replica.health.peerSerial--; },
    (p) => { p.replica.peer.instanceName = primary; },
    (p) => { p.replica.role = "custodian"; },
    (p) => { p.lineageDigest = digest("other"); },
    (_, c) => { c.audience = "https://oauth-tee.femled.ai"; },
    (_, c) => { c.vm = custodian; },
    (_, c) => { c.overrides = { eat_nonce: "unbound" }; },
  ]) {
    await assert.rejects(verifyBrokerManifest(readiness(state, { edit })));
  }
  await assert.rejects(verifyBrokerManifest({ ...readiness(state), previous: digest("different genesis") }));
  await assert.rejects(verifyBrokerManifest({ ...readiness(state), lineage: digest("another successor") }));
  await assert.rejects(verifyBrokerManifest(readiness(state, { inactive: true, edit(p) { p.lineage = state.lineage; } })));
  await assert.rejects(verifyBrokerTls({ address: "public", state: "active", imageDigest: candidate }), /parameters/);
  assert.equal(isMigrationPredecessor(candidate, state.previous.payload.lineageDigest), false);
  for (const edit of [
    (h) => { h.cert.ca = true; },
    (h) => { h.cert.subjectAltName = "DNS:*.femled.ai"; },
    (h) => { h.cert.validTo = "2000-01-01"; },
    (h) => { h.body.tls.issuer = "different"; },
    (h) => { h.body.tls.material.adopted = false; },
    (h) => { h.body.tls.material.expiresAt = "2000-01-01"; },
  ]) {
    const { health } = readiness(state);
    edit(health);
    assert.throws(() => checkTlsHealth(health, "active"), /certificate/);
  }
});

test("the traffic switch checks the attested route digests and actual tenant route readiness", async () => {
  const state = handoff();
  const routes = routeContinuityDigest(state.previous.payload);
  const check = (edit) => verifyBrokerManifest({ ...readiness(state, { edit }), routes });
  assert.equal((await check()).routeDigest, routes);
  for (const key of Object.keys(routeState)) {
    await assert.rejects(check((p) => { p[key] = digest("changed"); }), /tenant routes/);
    await assert.rejects(check((p) => { delete p[key]; }), /route digests/);
    assert.throws(() => routeContinuityDigest({ ...routeState, [key]: [routeState[key]] }), /route digests/);
  }
  for (const value of [false, null, undefined, "true"]) {
    await assert.rejects(check((p) => { p.tenantRoutesReady = value; }), /tenant routes/);
  }
  const unready = readiness(state, { edit(p) { p.tenantRoutesReady = false; } });
  await assert.rejects(verifyBrokerManifest({
    ...unready, previous: undefined, custodian: undefined, failover: true, lineage: digest(state.lineage),
  }), /tenant routes/);
  await assert.rejects(verifyBrokerTls({ address: "public", state: "active", imageDigest: candidate,
    lineage: digest(state.lineage), routes }), /parameters/);
});

test("promotion accepts only a fresh activation key attested for the custodian slot and zone", async () => {
  const keys = createInMemoryGovernanceKeyMaterial();
  const options = {
    imageDigest: candidate, lineageDigest: digest("live"), challenge: challenge(),
    instance: custodian, zone, fetchImpl: discovery,
  };
  const payload = {
    ...promotionAad({ ...options, activationKeyId: keys.activationKeyId }), challenge: options.challenge,
    activationPublicKeyPem: keys.activationPublicKeyPem, role: "custodian", status: "active",
  };
  const claims = { audience: PROMOTION_AUDIENCE, vm: custodian, image: candidate };
  const evidence = attest(payload, claims);
  const workload = JSON.parse(Buffer.from(evidence.attestationToken.split(".")[1], "base64url"));
  assert.equal(verifySignedBrokerWorkload(workload), custodian);
  for (const change of [
    (c) => { delete c.image_signatures; },
    (c) => { c.image_signatures[0].key_id = "1".repeat(64); },
    (c) => { c.image_signatures[0].signature_algorithm = "different"; },
    (c) => { c.env_override = { ACME_RENEWER_DRY_RUN: "true" }; },
  ]) {
    const altered = structuredClone(workload);
    change(altered.submods.container);
    assert.throws(() => verifySignedBrokerWorkload(altered), /signing key or launch policy/);
  }
  assert.equal(await verifyPromotionTarget(evidence, options), payload);
  for (const changed of [{ instance: primary }, { zone: "us-west1-c" }, { challenge: challenge() }, { lineageDigest: digest("wrong") }]) {
    await assert.rejects(verifyPromotionTarget(evidence, { ...options, ...changed }));
  }
  await assert.rejects(verifyPromotionTarget(attest(payload, { ...claims, audience: "https://oauth-tee.femled.ai" }), options));
  const wrongKey = createInMemoryGovernanceKeyMaterial().activationPublicKeyPem;
  await assert.rejects(verifyPromotionTarget(attest({ ...payload, activationPublicKeyPem: wrongKey }, claims), options));
});

test("activation proof and retirement must cover the very same certified successor", async () => {
  const state = handoff();
  const { old, next, lineage, certificate, previous } = state;
  const serving = await verifyBrokerManifest(readiness(state));
  const proof = signActivationProofCertificate({
    keyMaterial: next, epoch: 2, successorPayloadDigest: certificate.payloadDigest, candidateImageDigest: candidate,
    activationNonce: certificate.payload.candidateAttestationNonce, lineageDigest: digest(lineage),
  });
  assert.equal(checkActivationProof(previous, certificate, proof).lineageDigest, serving.lineageDigest);
  const finalized = {
    status: "retired", successorCertificate: certificate, activationProof: proof,
    retirementCertificate: signRetirementCertificate({
      keyMaterial: old, retiredEpoch: 1, successorEpoch: 2, successorGovernanceKeyId: next.governanceKeyId,
      successorPayloadDigest: certificate.payloadDigest,
    }),
  };
  checkRetirement(previous, serving, finalized);
  assert.throws(() => checkRetirement(previous, { ...serving, successorPayloadDigest: digest("other") }, finalized));
  assert.throws(() => checkRetirement(previous, serving, { ...finalized, retirementCertificate: proof }));
  assert.throws(() => checkActivationProof(previous, certificate, finalized.retirementCertificate));
  assert.throws(() => checkActivationProof(previous, certificate, { ...proof, payloadDigest: digest("wrong") }));
  const late = signActivationProofCertificate({
    keyMaterial: next, epoch: 2, successorPayloadDigest: certificate.payloadDigest, candidateImageDigest: candidate,
    activationNonce: certificate.payload.candidateAttestationNonce, lineageDigest: digest(lineage),
    now: new Date(Date.parse(certificate.payload.expiresAt) + 61_000),
  });
  assert.throws(() => checkRetirement(previous, serving, { ...finalized, activationProof: late }), /proof/);
  assert.throws(() => parseArgs(["--stage", "finalize", "--work-dir", "saved"]), /predecessor-ip/);
  assert.throws(() => parseArgs(["--stage", "handoff", "--candidate-ip", "300.0.0.1"]), /IPv4/);
  assert.throws(() => parseArgs(["--tee-url", "https://example.org"]), /pinned/);
});

// Exercise the real CLI stages with two distinct TLS peers, signed offline
// attestation, and a GitHub token issuer that records only the audience.
function mockHandoff(t) {
  const state = handoff();
  const { old, next, previous, certificate, lineage } = state;
  const activationNonce = certificate.payload.candidateAttestationNonce;
  const oldVm = `auth-broker-tee-a-${predecessor.slice(7, 19)}`;
  const oldAddress = "192.0.2.10";
  const newAddress = "192.0.2.11";
  const pending = {
    activationNonce, candidateImageDigest: candidate, candidateGovernanceKeyId: next.governanceKeyId,
    candidateGovernancePublicKeyPem: next.governancePublicKeyPem, candidateActivationPublicKeyPem: next.activationPublicKeyPem,
    successorCertificate: certificate, successorPayloadDigest: certificate.payloadDigest,
  };
  const proof = signActivationProofCertificate({
    keyMaterial: next, epoch: 2, successorPayloadDigest: certificate.payloadDigest, candidateImageDigest: candidate,
    activationNonce, lineageDigest: digest(lineage),
  });
  const retirement = signRetirementCertificate({
    keyMaterial: old, retiredEpoch: 1, successorEpoch: 2, successorGovernanceKeyId: next.governanceKeyId,
    successorPayloadDigest: certificate.payloadDigest,
  });
  const decline = signGovernancePayload({
    schema: "femled.tee.governance.activation_decline.v1", activationNonce,
    governanceKeyId: next.governanceKeyId, candidateImageDigest: candidate, declinedAt: new Date().toISOString(),
  }, next);
  const dir = mkdtempSync(join(tmpdir(), "broker-handoff-"));
  const save = (name, value) => writeFileSync(join(dir, `${name}.json`), JSON.stringify(value));
  const read = (name) => JSON.parse(readFileSync(join(dir, `${name}.json`), "utf8"));
  const expected = { imageDigest: predecessor, lineageDigest: previous.payload.lineageDigest, instance: oldVm,
    governanceKeyId: old.governanceKeyId, certificateFingerprint: "11:22" };
  save("serving-predecessor", expected);
  save("predecessor-governance", previous);
  save("activation-offer-response", { activationNonce });
  save("activation-complete-response", { successorCertificate: certificate });
  const args = ["--work-dir", dir, "--pinned-predecessor-lineage-digest", expected.lineageDigest];
  const env = {
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "fake-runner-secret",
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://pipelines.actions.githubusercontent.com/oidc?api-version=2",
  };
  const original = new Map(Object.keys(env).map((name) => [name, process.env[name]]));
  Object.assign(process.env, env);
  const logs = [];
  t.mock.method(console, "log", (...items) => logs.push(items));
  t.after(() => {
    for (const [name, value] of original) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    const files = readdirSync(dir).map((name) => readFileSync(join(dir, name), "utf8"));
    rmSync(dir, { recursive: true, force: true });
    assert.doesNotMatch([...files, JSON.stringify(logs)].join("\n"),
      /fake-runner-secret|private\.oidc\.token|secret-transfer|attestationToken/);
  });
  const sim = {
    ...state, proof, pending, decline, retirement, read, expected, oldAddress, newAddress,
    oldStatus: "activating_successor", newStatus: "active", publicAddress: newAddress,
    routes: [], audiences: [],
    removeComplete: () => rmSync(join(dir, "activation-complete-response.json")),
    finalize: () => activate([...args, "--stage", "finalize", "--predecessor-ip", oldAddress]),
    abort: (...extra) => activate([...args, "--stage", "abort", "--candidate-ip", newAddress, ...extra]),
  };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (typeof url === "string") return discovery(url, init);
    assert.equal(url.origin, "https://pipelines.actions.githubusercontent.com");
    assert.equal(init.redirect, "error");
    assert.equal(init.headers.Authorization, `bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}`);
    sim.audiences.push(url.searchParams.get("audience"));
    return Response.json({ value: "private.oidc.token" });
  });
  const target = (options) => {
    assert.equal(options.agent, false);
    assert.equal(options.rejectUnauthorized, true);
    assert.deepEqual(options.ca, GTS_CA);
    let address = sim.publicAddress;
    options.lookup?.("oauth-tee.femled.ai", {}, (err, ip) => { assert.ifError(err); address = ip; });
    assert.ok([oldAddress, newAddress].includes(address));
    return address === oldAddress;
  };
  function response(value, statusCode = 200) {
    return Object.assign(Readable.from([Buffer.from(JSON.stringify(value))]), { statusCode });
  }
  t.mock.method(https, "get", (options, callback) => {
    const prior = target(options);
    assert.equal(options.hostname, "oauth-tee.femled.ai");
    assert.equal(options.servername, options.hostname);
    const status = prior ? sim.oldStatus : sim.newStatus;
    const { health, cert, manifest } = readiness(state, { inactive: status === "inactive" });
    const payload = manifest.payload;
    const vm = prior ? oldVm : primary;
    if (prior) {
      cert.fingerprint256 = "11:22";
      Object.assign(payload, previous.payload, {
        status, governancePublicKeyPem: old.governancePublicKeyPem, activationKeyId: old.activationKeyId,
        pendingSuccessorActivation: status === "activating_successor" ? sim.pending : null,
        latestRetirementCertificate: status === "retired" ? sim.retirement : null,
        latestAbortedActivation: sim.aborted,
      });
      health.body.governance = { status, epoch: 1 };
    }
    if (!prior && sim.staleCustody) payload.replica.health.lastAcknowledgedAt = null;
    if (!prior && sim.differentRoutes) payload.routeBundleDigest = digest("changed");
    const challenge = new URL(options.path, BROKER_URL).searchParams.get("tlsChallenge");
    payload.tlsProof = { challenge, fingerprint: cert.fingerprint256 };
    const result = options.path === "/health" ? health.body
      : attest(payload, { vm, image: payload.imageDigest, audience: `${BROKER_URL}/tls-readiness` });
    if (prior && challenge) sim.predecessorChallenges?.push(challenge);
    const res = response(result, prior && challenge ? sim.manifestStatuses?.shift() : 200);
    res.socket = { getPeerX509Certificate: () => cert };
    callback(res);
    return new EventEmitter();
  });
  t.mock.method(https, "request", (url, options, callback) => {
    const prior = target(options);
    assert.equal(new URL(url).origin, BROKER_URL);
    const route = new URL(url).pathname;
    const request = new EventEmitter();
    request.end = (body) => {
      const cert = { subjectaltname: "DNS:oauth-tee.femled.ai", fingerprint256: prior ? "11:22" : "AA:BB" };
      const identity = (leaf) => options.checkServerIdentity("oauth-tee.femled.ai", leaf);
      assert.ok(identity({ ...cert, fingerprint256: "wrong" }));
      assert.ok(identity({ ...cert, subjectaltname: "DNS:someone-else.example" }));
      const failure = identity(sim.rotate ? { ...cert, fingerprint256: "changed" } : cert);
      if (failure) return request.emit("error", failure);
      assert.equal(options.headers.Authorization, "Bearer private.oidc.token");
      sim.routes.push(route);
      const data = body && JSON.parse(body);
      if (sim.redirect) return callback(response({ token: "private.oidc.token" }, 302));
      if (route === "/first-principles/adjudicate") return callback(response({ ok: true }));
      if (route === "/governance/activation-apply") {
        assert.equal(prior, false);
        assert.equal(data.encryptedState, "secret-transfer");
        sim.newStatus = "active";
        return request.emit("error", new Error("lost reply containing private.oidc.token"));
      }
      if (route === "/governance/activation-proof") {
        assert.equal(prior, false);
        assert.equal(options.method, "GET");
        return callback(response({ activationProof: proof }));
      }
      if (route === "/governance/activation-finalize") {
        assert.equal(prior, true);
        assert.equal(sim.oldStatus, "activating_successor");
        assert.deepEqual(data.activationProof, proof);
        sim.oldStatus = "retired";
        if (sim.loseFinalize) return request.emit("error", new Error("private.oidc.token"));
        return callback(response({ status: "retired", successorCertificate: certificate,
          activationProof: proof, retirementCertificate: retirement }));
      }
      if (route === "/governance/activation-decline") {
        assert.equal(prior, false);
        assert.equal(data.activationNonce, activationNonce);
        return callback(response({ decline: sim.decline }));
      }
      assert.equal(route, "/governance/activation-abort");
      assert.equal(prior, true);
      assert.deepEqual(data.decline, decline);
      sim.oldStatus = "active";
      sim.aborted = { activationNonce, reason: "declined", successorPayloadDigest: certificate.payloadDigest };
      callback(response({ status: "active", abortedActivation: sim.aborted }));
    };
    return request;
  });
  return sim;
}

test("a lost apply reply recovers the attested proof without replaying the encrypted transfer", async (t) => {
  const sim = mockHandoff(t);
  sim.newStatus = "inactive";
  const ready = await verifyBrokerTls({ state: "inactive", address: sim.newAddress, imageDigest: candidate, instance: primary });
  const result = await applyOrRecoverProof({
    candidate: ready, address: sim.newAddress, predecessor: sim.previous,
    activationComplete: { successorCertificate: sim.certificate, encryptedState: "secret-transfer" },
  });
  assert.deepEqual(result, sim.proof);
  assert.deepEqual(sim.routes, ["/governance/activation-apply", "/governance/activation-proof"]);
});

test("address changes retry only transient predecessor reads, with fresh challenges and no credentials", async (t) => {
  const sim = mockHandoff(t);
  const delays = [];
  t.mock.method(globalThis, "setTimeout", (fn, ms) => { delays.push(ms); queueMicrotask(fn); });
  sim.predecessorChallenges = [];
  sim.manifestStatuses = [503, 503, 200];
  const read = () => verifyHandoffEndpoint({ ...sim.expected, lineage: sim.expected.lineageDigest, address: sim.oldAddress });
  assert.equal((await read()).status, "activating_successor");
  assert.equal(new Set(sim.predecessorChallenges).size, 3);
  assert.deepEqual(delays, [5000, 10000]);
  sim.manifestStatuses = [401, 200];
  await assert.rejects(read(), /Invalid broker response/);
  assert.deepEqual(sim.manifestStatuses, [200]);
  sim.manifestStatuses = [503, 503, 503, 503, 503, 200];
  await assert.rejects(read(), /Broker unavailable/);
  assert.deepEqual(sim.manifestStatuses, [200]);
  assert.deepEqual(sim.audiences, []);
});

test("finalization preserves the predecessor when live route digests differ", async (t) => {
  const sim = mockHandoff(t);
  sim.differentRoutes = true;
  await assert.rejects(sim.finalize(), /tenant routes differ/);
  assert.equal(sim.oldStatus, "activating_successor");
  assert.deepEqual(sim.routes, ["/governance/activation-proof"]);
});

test("finalization requires public custody, recovers lost replies and authenticates already retired evidence", async (t) => {
  const sim = mockHandoff(t);
  sim.staleCustody = true;
  await assert.rejects(sim.finalize(), /custodian/);
  assert.deepEqual(sim.audiences, []);
  sim.staleCustody = false;
  sim.loseFinalize = true;
  await assert.rejects(sim.finalize(), /recheck TLS/);
  assert.equal(sim.oldStatus, "retired");
  const retired = await verifyHandoffEndpoint({ ...sim.expected, lineage: sim.expected.lineageDigest, address: sim.oldAddress });
  assert.equal(retired.retirementCertificate.payloadDigest, sim.retirement.payloadDigest);
  await sim.finalize();
  assert.deepEqual(sim.read("activation-finalize-response").activationProof, sim.proof);
  assert.equal(sim.read("retired-predecessor").status, "retired");
  assert.equal(sim.routes.filter((r) => r.endsWith("finalize")).length, 1);
  sim.retirement = sim.proof;
  await assert.rejects(sim.finalize(), /signing key mismatch/);
  assert.ok(sim.audiences.every((v) => v === `${BROKER_URL}/governance`));
});

test("recovery can decline only the unproven pending candidate, including after a lost complete reply", async (t) => {
  const sim = mockHandoff(t);
  sim.publicAddress = sim.oldAddress;
  sim.newStatus = "inactive";
  await assert.rejects(sim.abort("--expired"), /expired plus grace/);
  sim.pending.activationProof = sim.proof;
  await assert.rejects(sim.abort(), /unproven/);
  delete sim.pending.activationProof;
  assert.deepEqual(sim.routes, []);
  const signed = sim.decline;
  sim.decline = sim.proof;
  await assert.rejects(sim.abort(), /decline/);
  assert.deepEqual(sim.routes, ["/governance/activation-decline"]);
  sim.decline = signed;
  sim.pending.candidateImageDigest = predecessor;
  await assert.rejects(sim.abort(), /signed successor/);
  sim.pending.candidateImageDigest = candidate;
  sim.removeComplete();
  await sim.abort();
  assert.deepEqual(sim.routes.slice(-2), ["/governance/activation-decline", "/governance/activation-abort"]);
  assert.equal(sim.read("activation-abort-response").abortedActivation.reason, "declined");
});

test("review credentials require the attested leaf, pinned hostname, approved audience and no redirects", async (t) => {
  const sim = mockHandoff(t);
  await assert.rejects(servingReviewer(candidate), /parameters/);
  const identity = await servingReviewer(candidate, digest(sim.lineage));
  const call = connectBroker(identity);
  await assert.rejects(call("https://other.example/governance/challenge", {}), /Unexpected/);
  await assert.rejects(call("/governance/preapprove", { text: "x".repeat(2 * 1024 * 1024) }), /2 MiB/);
  await assert.rejects(call("/first-principles/adjudicate", { text: "x".repeat(1024 * 1024) }), /1 MiB/);
  assert.deepEqual(sim.audiences, []);
  sim.rotate = true;
  await assert.rejects(call("/first-principles/adjudicate", {}), /recheck TLS/);
  assert.deepEqual(sim.routes, []);
  sim.rotate = false;
  sim.redirect = true;
  await assert.rejects(call("/first-principles/adjudicate", {}), /returned 302$/);
  sim.redirect = false;
  assert.deepEqual(await call("/first-principles/adjudicate", {}), { ok: true });
  assert.deepEqual(sim.audiences, Array(3).fill(`${BROKER_URL}/first-principles`));
  process.env.ACTIONS_ID_TOKEN_REQUEST_URL = "https://elsewhere.example/oidc";
  await assert.rejects(requestGitHubActionsOidcToken(), /OIDC token request failed/);
  assert.equal(sim.audiences.length, 3);
});

async function reviewFixture(eventName) {
  const reviewer = await verifyBrokerManifest(readiness(handoff(), { inactive: eventName === "workflow_dispatch" }));
  const workflowRunId = "123";
  const pull = eventName === "pull_request_target";
  const headSha = "a".repeat(40);
  const baseSha = "b".repeat(40);
  const sha = pull ? baseSha : headSha;
  const workflow = pull ? "tee-first-principles-review" : eventName === "push" ? "build-and-attest" : "operator-genesis";
  const workflowRef = `FemLed/auth-broker-tee/.github/workflows/${workflow}.yml@refs/heads/master`;
  const checks = ["semgrep", "check_routes", "check_secrets", "check_imports", "check_route_integrity",
    "checker_self_tests", "branch_protection", "sbom", "vuln_scan"];
  const complianceRulesDigest = eventName === "push" ? digest("rules") : null;
  const complianceSummary = eventName === "push" ? JSON.stringify({
    commit_sha: headSha, ref: "refs/heads/master", workflow_ref: workflowRef, compliance_rules_digest: complianceRulesDigest,
    overall_status: "passed", generated_at: new Date().toISOString(), skips: [], failures: [],
    results: Object.fromEntries(checks.map((key) => [key, { status: "passed" }])),
  }) : "{}";
  const request = {
    eventName, workflowRunId, repository: "FemLed/auth-broker-tee", headSha, baseSha, pullNumber: pull ? 57 : null,
    nonce: challenge(), complianceSummary, complianceSummaryDigest: sha256Digest(complianceSummary), complianceRulesDigest,
    workflowRunUrl: "https://github.com/FemLed/auth-broker-tee/actions/runs/123",
  };
  const oidc = {
    repository: request.repository, run_id: workflowRunId, sha, event_name: eventName, ref: "refs/heads/master",
    job_workflow_ref: workflowRef,
  };
  const response = await adjudicate(request, oidc, {
    collectEvidence: async () => ({
      present: true, commitSha: request.headSha, changedFilePaths: ["src/server.js"], diff: "+example",
      evidenceDigest: digest("source"), sourceFiles: { "src/server.js": "example" },
    }),
    generate: async () => JSON.stringify({ decision: "APPROVE", reasoning: "fixture" }),
    attest: async (payload, { audience }) => {
      assert.equal(audience, ADJUDICATION_AUDIENCE);
      return attest(payload, { image: candidate, vm: primary, audience });
    },
  });
  return {
    request, response, reviewer, eventName, workflowRunId, sha, imageDigest: candidate,
    promptDigest: FIRST_PRINCIPLES_PROMPT_DIGEST,
    lineage: eventName === "workflow_dispatch" ? undefined : reviewer.lineageDigest, fetchImpl: discovery,
  };
}

test("First Principles approval binds the serving reviewer, OIDC event, source, prompt, summary and lifetime", async () => {
  const input = await reviewFixture("pull_request_target");
  const { request, reviewer, response } = input;
  const verified = await verifyAdjudication(input);
  assert.equal(verified.decision, "APPROVE");
  assert.equal(verified.payload_digest, response.payloadDigest);
  assert.equal(verified.lineage_digest, reviewer.lineageDigest);
  for (const edit of [
    (p) => { p.nonce = challenge(); }, (p) => { p.baseSha = "f".repeat(40); }, (p) => { p.promptDigest = digest("wrong"); },
    (p) => { p.githubOidc.sha = request.headSha; }, (p) => { p.githubOidc.workflowRef = "other"; },
    (p) => { p.complianceSummaryDigest = digest("other"); }, (p) => { p.changedFiles = []; },
    (p) => { delete p.sourceEvidenceDigest; }, (p) => { p.expiresAt = "invalid"; },
    (p) => { p.issuedAt = "invalid"; }, (p) => { p.expiresAt = new Date(Date.now() - 1000).toISOString(); },
    (p) => { p.decision = "REQUEST_CHANGES"; }, (p) => { p.violatedPrinciples = ["violation"]; },
    (_, c) => { c.audience = BROKER_URL; }, (_, c) => { c.vm = custodian; },
    (_, c) => { c.image = predecessor; }, (_, c) => { c.overrides = { exp: 0 }; },
    (_, c) => { c.overrides = { eat_nonce: [digest("unrelated")] }; },
  ]) {
    const p = structuredClone(response.payload);
    const claims = { image: candidate, vm: primary, audience: ADJUDICATION_AUDIENCE };
    edit(p, claims);
    await assert.rejects(verifyAdjudication({ ...input, response: attest(p, claims) }));
  }
  for (const change of [{ lineage: undefined }, { promptDigest: "" }, { eventName: "push" },
    { request: { ...request, diff: "not from the enclave" } }, { request: { ...request, complianceSummary: "changed" } }]) {
    await assert.rejects(verifyAdjudication({ ...input, ...change }));
  }
});

test("push signing and inactive genesis require separate signed reviews for the exact checked-out commit", async () => {
  const push = await reviewFixture("push");
  const genesis = await reviewFixture("workflow_dispatch");
  assert.equal((await verifyAdjudication(push)).mode, "active-tee");
  const initial = await verifyAdjudication(genesis);
  assert.equal(initial.mode, "genesis");
  assert.equal(initial.lineage_digest, "");
  for (const [input, other] of [[push, genesis], [genesis, push]]) {
    for (const change of [{ reviewer: other.reviewer }, { response: other.response }, { sha: input.request.baseSha }]) {
      await assert.rejects(verifyAdjudication({ ...input, ...change }));
    }
  }
  const summary = JSON.parse(push.request.complianceSummary);
  delete summary.results.vuln_scan;
  const complianceSummary = JSON.stringify(summary);
  const request = { ...push.request, complianceSummary, complianceSummaryDigest: sha256Digest(complianceSummary) };
  const response = attest({ ...push.response.payload, complianceSummaryDigest: request.complianceSummaryDigest },
    { image: candidate, vm: primary, audience: ADJUDICATION_AUDIENCE });
  await assert.rejects(verifyAdjudication({ ...push, request, response }), /complete passing compliance/);
});

test("the original review audience requires the exact epoch-1 lineage, image and verified leaf", async () => {
  const input = await reviewFixture("push");
  const imageDigest = "sha256:66e1bd77a7b2d74a5a05fdd433568fb2e91600962c3fe91a718e7d9481bbf477";
  const instance = "auth-broker-tee-a-66e1bd77a7b2";
  const certificateFingerprint = "DE:DE:9D:53:80:27:9E:F6:58:37:9E:C6:1D:9C:69:2D:8A:81:83:19:F8:35:29:5B:56:01:65:E8:75:35:8B:44";
  const reviewer = { imageDigest, instance, status: "active", epoch: 1, lineageDigest: MIGRATION_LINEAGE, certificateFingerprint };
  const response = attest(input.response.payload, { vm: instance, image: imageDigest, audience: BROKER_URL });
  const original = { ...input, imageDigest, reviewer, response, lineage: undefined };
  assert.equal((await verifyAdjudication(original)).lineage_digest, MIGRATION_LINEAGE);
  assert.equal(typeof connectBroker(reviewer), "function");
  for (const change of [{ lineageDigest: digest("other") }, { imageDigest: candidate }, { certificateFingerprint: "00:11" }]) {
    const changed = { ...reviewer, ...change };
    assert.throws(() => connectBroker(changed));
    await assert.rejects(verifyAdjudication({ ...original, reviewer: changed }));
  }
});

test("the actual activation bundle fits the predecessor's limit and includes parseable TLS and replica policy", async () => {
  const files = Object.fromEntries(GOVERNANCE_CRITICAL_SOURCE_FILES.map((file) => [file, readFileSync(file, "utf8")]));
  const sourceBundle = { requireCompleteGovernanceCriticalSource: true, files };
  const body = { sourceBundle, governanceChallenge: { nonce: challenge() }, unicode: "aπ𠮷" };
  const encoded = encodeBrokerBody("/governance/preapprove", body);
  assert.ok(encoded.length < 1.8 * 1024 * 1024);
  assert.doesNotMatch(encoded, /[^\x00-\x7f]/);
  assert.equal(digest(JSON.parse(encoded)), digest(body));
  const evidence = await inspectCandidateImageEvidence({ candidateImageDigest: candidate, sourceBundle });
  const complete = encodeBrokerBody("/governance/activation-complete", { candidate: evidence });
  assert.ok(complete.length < 1.8 * 1024 * 1024);
  assert.equal(evidence.criticalSourceCompleteness.status, "complete");
  assert.deepEqual(evidence.hardCheckResults.failures, []);
  for (const file of ["src/gts-certificate.js", "src/gts-eab.js", "src/acme-renewal.js", "src/tls-material.js",
    ".github/scripts/verify-broker-tls.mjs", ".github/scripts/verify-dns-admission.mjs", ".github/scripts/promote-replica.mjs"]) {
    assert.ok(evidence.criticalSourceCompleteness.presentFiles.includes(file));
    assert.ok(evidence.candidateSourceStructure.files.find((f) => f.path === file)?.governanceCritical);
  }
  for (const name of ["ACME_RENEWER_DRY_RUN", "ACME_DIRECTORY_URL", "GTS_CA", "NODE_EXTRA_CA_CERTS", "RENEWER_KMS_SIGNER_KEY_VERSION"]) {
    const { hardCheckResults } = await inspectCandidateImageEvidence({
      candidateImageDigest: candidate, sourceBundle: { files: { "src/server.js": "export {};" } },
      config: { Labels: { "tee.launch_policy.allow_env_override": `REPLICA_ROLE,${name}` } },
    });
    assert.match(hardCheckResults.failures.join(" "), /TLS or identity override/);
  }
});
