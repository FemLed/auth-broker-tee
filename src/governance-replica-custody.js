// Two-replica custody of the in-enclave governance key.
//
// A primary and a custodian replica of the same image hold one lineage key.
// The primary serves; the custodian keeps a current copy so that a restarted
// replica can be re-keyed instead of the lineage being lost. Losing both means
// operator re-genesis.
//
// Custody is pulled by the replica that needs it. It presents a key-bound
// attestation: a Confidential Space token whose nonce this enclave computed over
// its own key ids, answering a challenge the live replica issued. The live
// replica seals the lineage key and state to that attested activation key, signs
// the bundle with the lineage key, and attests the bundle digest the same way,
// so the recipient can check where it came from. Nobody outside the two
// enclaves ever holds a usable copy of the key.
//
// Every governance change the primary releases has first been acknowledged by
// the custodian (the replicator below runs inside each commit), so whichever
// replica survives holds everything that was released.

import crypto from "node:crypto";
import { canonicalStringify, publicKeyFingerprint, sha256Digest } from "./canonical-json.js";
import { requestAttestationToken } from "./attestation.js";
import { assertBrokerWorkloadClaims, verifyConfidentialSpaceAttestation } from "./confidential-space-attestation.js";
import { PROMOTION_AUDIENCE, promotionAad, signGovernancePayload, verifyGovernanceEnvelope } from "./governance-crypto.js";
import {
  applyReplicaCustodyTransfer,
  applyReplicaSync,
  buildReplicaCustodyTransfer,
  buildReplicaSync,
  confirmCustodianStateUpTo,
  fenceReplicaActivationKeyId,
  getConfirmedReplicaSerial,
  getGovernanceState,
  getReplicaHealth,
  getReplicaPeer,
  getReplicaRole,
  isGovernanceKeyHolder,
  isReplicaActivationKeyIdFenced,
  onGovernanceStateChange,
  promoteReplicaToPrimary,
  recordConfirmedReplicaSerial,
  recordReplicaHealth,
  recordReplicaPeer,
  replicateGovernanceState,
} from "./governance-state.js";

export const REPLICA_CUSTODY_AUDIENCE = "https://oauth-tee.femled.ai/replica-custody";
const KEY_ATTESTATION_SCHEMA = "femled.auth_broker.replica_key_attestation.v1";
const CUSTODY_BUNDLE_SCHEMA = "femled.auth_broker.replica_custody_bundle.v1";
const SYNC_BUNDLE_SCHEMA = "femled.auth_broker.replica_sync_bundle.v1";
const SYNC_ACK_SCHEMA = "femled.auth_broker.replica_sync_ack.v1";
const HEARTBEAT_SCHEMA = "femled.auth_broker.replica_heartbeat.v1";
const HEARTBEAT_ACK_SCHEMA = "femled.auth_broker.replica_heartbeat_ack.v1";
const REPLICA_MANIFEST_SCHEMA = "femled.auth_broker.replica_manifest.v1";
const GCE_ZONE_PATTERN = /^[a-z]+-[a-z]+\d+-[a-z]$/;
const GCE_INTERNAL_HOST_PATTERN = /^([^.]+)\.([a-z]+-[a-z]+\d+-[a-z])\.c\.prod-femled-couple-router\.internal$/;
const CUSTODY_PORT = 8080;
const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const MAX_OPEN_CHALLENGES = 32;
const BUNDLE_TTL_MS = 2 * 60 * 1000;
const SUPERVISOR_INTERVAL_MS = 20 * 1000;
const PEER_TIMEOUT_MS = 15 * 1000;
const CUSTODY_REQUEST_TIMEOUT_MS = 30 * 1000;
// A primary heartbeats every supervisor tick; a custodian that has heard
// nothing from it for this long may be promoted.
export const PROMOTION_QUIET_MS = 3 * 60 * 1000;
const PROMOTION_PROBES = 3;
const PROMOTION_PROBE_INTERVAL_MS = 5 * 1000;
const PROMOTION_PROBE_TIMEOUT_MS = 3 * 1000;

let verifyAttestation = verifyConfidentialSpaceAttestation;
let requestToken = requestAttestationToken;
let fetchPeer = (url, options) => fetch(url, options);
let sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let custodyNow = () => new Date();
const openChallenges = new Map();
let backgroundSyncDue = false;
let supervisorTimer = null;
let unsubscribeStateChanges = null;

export function parsePeerZoneFromUrl(peerUrl) {
  if (!peerUrl) return null;
  try {
    const { hostname } = new URL(peerUrl);
    const match = GCE_INTERNAL_HOST_PATTERN.exec(hostname);
    return match ? match[2] : null;
  } catch {
    return null;
  }
}

// Launch metadata only locates the peer; it grants nothing, since every
// transfer is checked against the peer's attestation (including instance name
// and GCE zone).
export function replicaConfig(env = process.env) {
  const peerUrl = env.REPLICA_PEER_URL ? String(env.REPLICA_PEER_URL).replace(/\/+$/, "") : null;
  const explicitZone = env.REPLICA_PEER_ZONE ? String(env.REPLICA_PEER_ZONE).trim() : null;
  const parsedZone = parsePeerZoneFromUrl(peerUrl);
  if (explicitZone && !GCE_ZONE_PATTERN.test(explicitZone)) {
    throw new Error(`invalid REPLICA_PEER_ZONE: ${explicitZone}`);
  }
  if (explicitZone && parsedZone && explicitZone !== parsedZone) {
    throw new Error(`REPLICA_PEER_ZONE (${explicitZone}) disagrees with REPLICA_PEER_URL zone (${parsedZone})`);
  }
  return {
    bootRole: env.REPLICA_ROLE === "custodian" ? "custodian" : "primary",
    peerUrl,
    peerInstance: env.REPLICA_PEER_INSTANCE || null,
    peerZone: explicitZone || parsedZone || null,
  };
}

function keyAttestationNonce({ purpose, challenge, governanceKeyId, activationKeyId, imageDigest }) {
  return sha256Digest(canonicalStringify({
    schema: KEY_ATTESTATION_SCHEMA,
    purpose,
    challenge,
    governanceKeyId,
    activationKeyId,
    imageDigest,
  }));
}

// The nonce is computed here over this enclave's own key ids, and the token
// carries an audience /attestation never requests, so the token cannot be
// paired with keys the enclave does not hold.
export async function buildKeyAttestation({ purpose, challenge }) {
  const current = getGovernanceState();
  const { keyMaterial, imageDigest } = current;
  const nonce = keyAttestationNonce({
    purpose,
    challenge,
    governanceKeyId: keyMaterial.governanceKeyId,
    activationKeyId: keyMaterial.activationKeyId,
    imageDigest,
  });
  return {
    schema: KEY_ATTESTATION_SCHEMA,
    purpose,
    challenge,
    imageDigest,
    governancePublicKeyPem: keyMaterial.governancePublicKeyPem,
    activationPublicKeyPem: keyMaterial.activationPublicKeyPem,
    attestationToken: await requestToken([nonce], { audience: REPLICA_CUSTODY_AUDIENCE }),
  };
}

export async function verifyKeyAttestation(
  evidence,
  { purpose, challenge, expectedImageDigest, expectedInstance = null, expectedZone = null },
) {
  if (evidence?.schema !== KEY_ATTESTATION_SCHEMA || evidence.purpose !== purpose || !challenge || evidence.challenge !== challenge) {
    throw new Error(`replica key attestation does not answer this ${purpose} challenge`);
  }
  if (evidence.imageDigest !== expectedImageDigest) {
    throw new Error("replica key attestation is for a different image");
  }
  const governanceKeyId = `sha256:${publicKeyFingerprint(evidence.governancePublicKeyPem)}`;
  const activationKeyId = `sha256:${publicKeyFingerprint(evidence.activationPublicKeyPem)}`;
  const claims = await verifyAttestation(evidence.attestationToken, {
    expectedNonce: keyAttestationNonce({ purpose, challenge, governanceKeyId, activationKeyId, imageDigest: evidence.imageDigest }),
    expectedImageDigest,
    expectedAudience: REPLICA_CUSTODY_AUDIENCE,
  });
  const { instanceName, zone } = assertReplicaClaims(claims, { expectedInstance, expectedZone });
  return {
    governanceKeyId,
    activationKeyId,
    governancePublicKeyPem: evidence.governancePublicKeyPem,
    activationPublicKeyPem: evidence.activationPublicKeyPem,
    instanceName,
    zone,
  };
}

function assertReplicaClaims(claims, { expectedInstance, expectedZone }) {
  const instanceName = assertBrokerWorkloadClaims(claims);
  const zone = String(claims?.submods?.gce?.zone || "");
  if (!GCE_ZONE_PATTERN.test(zone)) {
    throw new Error("replica attestation is missing a valid GCE zone");
  }
  if (expectedInstance && instanceName !== expectedInstance) {
    throw new Error(`replica attestation is from ${instanceName}, not the configured peer ${expectedInstance}`);
  }
  if (expectedZone && zone !== expectedZone) {
    throw new Error(`replica attestation is from zone ${zone}, not the configured peer zone ${expectedZone}`);
  }
  return { instanceName, zone };
}

export function issueCustodyChallenge({ now = custodyNow().getTime() } = {}) {
  if (!isGovernanceKeyHolder()) throw new Error("this replica does not hold the lineage key");
  for (const [value, expiresAt] of openChallenges) {
    if (expiresAt <= now) openChallenges.delete(value);
  }
  if (openChallenges.size >= MAX_OPEN_CHALLENGES) throw new Error("too many open custody challenges");
  const challenge = crypto.randomBytes(32).toString("base64url");
  openChallenges.set(challenge, now + CHALLENGE_TTL_MS);
  return { challenge, expiresAt: new Date(now + CHALLENGE_TTL_MS).toISOString() };
}

function consumeCustodyChallenge(challenge, now) {
  const expiresAt = openChallenges.get(challenge);
  openChallenges.delete(challenge);
  if (!expiresAt || expiresAt <= now) throw new Error("unknown or expired custody challenge");
}

async function assertPrimarySilentAndUnreachable({ config, now, action }) {
  const peer = getReplicaPeer();
  const lastContact = Date.parse(getReplicaHealth().lastPrimaryContactAt || "") || 0;
  const silentForMs = now.getTime() - lastContact;
  if (silentForMs < PROMOTION_QUIET_MS) {
    throw new Error(`the primary was heard from ${Math.round(silentForMs / 1000)}s ago; ${action} is allowed after ${PROMOTION_QUIET_MS / 1000}s of silence`);
  }
  if (config.peerUrl) {
    for (let probe = 0; probe < PROMOTION_PROBES; probe += 1) {
      if (probe > 0) await sleep(PROMOTION_PROBE_INTERVAL_MS);
      let peer = null;
      try {
        peer = await peerJson(`${config.peerUrl}/replica/manifest`, { timeoutMs: PROMOTION_PROBE_TIMEOUT_MS });
      } catch {
        peer = null;
      }
      if (peer?.role === "primary" && (peer.status === "active" || peer.status === "activating_successor")) {
        throw new Error(`the primary is still serving; ${action} refused`);
      }
    }
  }
  if (peer !== getReplicaPeer() || lastContact !== (Date.parse(getReplicaHealth().lastPrimaryContactAt || "") || 0)) {
    throw new Error(`the primary changed or made contact during ${action} probes`);
  }
}

// Live side: re-keys the configured peer (pinned by both instance name and GCE
// zone). The new replica takes the role opposite this one's, so a restarted
// primary comes back as primary only after the prior primary satisfies the
// silence/unreachable check and its prior activation key is fenced.
export async function serveCustodyRequest({ challenge, evidence, requesterAddress = null }, { config = replicaConfig(), now = custodyNow() } = {}) {
  if (!isGovernanceKeyHolder()) throw new Error("this replica does not hold the lineage key");
  consumeCustodyChallenge(challenge, now.getTime());
  if (!config.peerInstance || !config.peerZone) throw new Error("this replica has no configured peer to re-key");
  const current = getGovernanceState();
  const recipient = await verifyKeyAttestation(evidence, {
    purpose: "custody-request",
    challenge,
    expectedImageDigest: current.imageDigest,
    expectedInstance: config.peerInstance,
    expectedZone: config.peerZone,
  });
  if (isReplicaActivationKeyIdFenced(recipient.activationKeyId)) {
    throw new Error("requester activation key has been fenced");
  }
  const role = (getReplicaRole() || config.bootRole) === "primary" ? "custodian" : "primary";
  const existingPeer = getReplicaPeer();
  if (role === "primary" && existingPeer) {
    await assertPrimarySilentAndUnreachable({ config, now, action: "re-keying a primary" });
  }
  const aad = {
    schema: CUSTODY_BUNDLE_SCHEMA,
    lineageDigest: sha256Digest(canonicalStringify(current.lineage)),
    epoch: current.epoch,
    imageDigest: current.imageDigest,
    challenge,
    role,
    recipientInstance: recipient.instanceName,
    recipientZone: recipient.zone,
    recipientActivationKeyId: recipient.activationKeyId,
    senderActivationKeyId: current.keyMaterial.activationKeyId,
    replicaSerial: current.replicaSerial || 0,
  };
  const encryptedState = await buildReplicaCustodyTransfer({ recipientActivationPublicKeyPem: recipient.activationPublicKeyPem, aad });
  const bundle = await signGovernancePayload({
    schema: CUSTODY_BUNDLE_SCHEMA,
    aad,
    encryptedState,
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + BUNDLE_TTL_MS).toISOString(),
  }, current.keyMaterial);
  const senderAttestation = await buildKeyAttestation({ purpose: "custody-send", challenge: bundle.payloadDigest });
  // A concurrent enrollment, commit or promotion can win while the launcher
  // attests the bundle. Never send an obsolete transfer or fence the new peer.
  if (!isGovernanceKeyHolder() || existingPeer !== getReplicaPeer()
    || (getReplicaRole() || config.bootRole) === role
    || (current.replicaSerial || 0) !== aad.replicaSerial
    || isReplicaActivationKeyIdFenced(recipient.activationKeyId)) {
    throw new Error("replica custody changed during transfer");
  }
  if (existingPeer?.activationKeyId && existingPeer.activationKeyId !== recipient.activationKeyId) {
    fenceReplicaActivationKeyId(existingPeer.activationKeyId);
  }
  recordReplicaPeer({
    instanceName: recipient.instanceName,
    zone: recipient.zone,
    activationPublicKeyPem: recipient.activationPublicKeyPem,
    activationKeyId: recipient.activationKeyId,
    role,
    syncUrl: syncUrlFor(requesterAddress) || config.peerUrl,
  });
  // Sending the transfer does not prove that the recipient applied it. Wait
  // for an authenticated heartbeat or sync reply from this activation key.
  recordReplicaHealth(role === "primary"
    ? { lastPrimaryContactAt: now.toISOString(), peerSerial: aad.replicaSerial, lastError: null }
    : { lastAcknowledgedAt: null, peerSerial: null, lastError: null });
  recordConfirmedReplicaSerial(aad.replicaSerial);
  return { bundle, senderAttestation };
}

// Recipient side: a fresh inactive replica asks its configured peer for custody.
export async function pullCustodyFromPeer({ config = replicaConfig(), now = custodyNow() } = {}) {
  const current = getGovernanceState();
  if (!config.peerUrl || current.status !== "inactive" || current.lineage.length > 0) return null;
  if (!config.peerInstance || !config.peerZone) throw new Error("this replica has no configured peer to pull custody from");
  const { challenge } = await peerJson(`${config.peerUrl}/replica/custody-challenge`);
  const evidence = await buildKeyAttestation({ purpose: "custody-request", challenge });
  const response = await peerJson(`${config.peerUrl}/replica/custody-request`, {
    method: "POST",
    body: { challenge, evidence },
    timeoutMs: CUSTODY_REQUEST_TIMEOUT_MS,
  });
  const bundle = response?.bundle;
  const sender = await verifyKeyAttestation(response?.senderAttestation, {
    purpose: "custody-send",
    challenge: bundle?.payloadDigest,
    expectedImageDigest: current.imageDigest,
    expectedInstance: config.peerInstance,
    expectedZone: config.peerZone,
  });
  const payload = verifyGovernanceEnvelope(bundle, sender.governancePublicKeyPem, { now });
  const aad = payload.aad || {};
  if (payload.schema !== CUSTODY_BUNDLE_SCHEMA || aad.schema !== CUSTODY_BUNDLE_SCHEMA) {
    throw new Error("replica custody bundle schema mismatch");
  }
  if (aad.challenge !== challenge
    || aad.imageDigest !== current.imageDigest
    || aad.recipientActivationKeyId !== current.keyMaterial.activationKeyId
    || aad.senderActivationKeyId !== sender.activationKeyId) {
    throw new Error("replica custody bundle is not bound to this request");
  }
  const manifest = await applyReplicaCustodyTransfer({
    encryptedState: payload.encryptedState,
    aad,
    role: aad.role,
    expectedGovernanceKeyId: sender.governanceKeyId,
    expectedSenderActivationPublicKeyPem: sender.activationPublicKeyPem,
    now,
  });
  recordReplicaPeer({
    instanceName: sender.instanceName,
    zone: sender.zone,
    activationPublicKeyPem: sender.activationPublicKeyPem,
    activationKeyId: sender.activationKeyId,
    role: aad.role === "primary" ? "custodian" : "primary",
    syncUrl: config.peerUrl,
  });
  recordReplicaHealth(aad.role === "custodian"
    ? { lastPrimaryContactAt: now.toISOString(), lastError: null }
    : { lastAcknowledgedAt: null, peerSerial: null, lastError: null });
  return manifest;
}

// The replicator: runs inside every commit on this replica and throws unless
// the custodian cryptographically acknowledged the new state. A replica that is
// not the primary, or a primary whose custodian has not enrolled yet, has nobody
// to replicate to.
export async function replicateToCustodian() {
  const peer = getReplicaPeer();
  if (getReplicaRole() !== "primary" || !peer?.syncUrl || !peer.activationPublicKeyPem) return;
  try {
    await pushSyncToPeer();
  } catch (error) {
    recordReplicaHealth({ lastError: error.message });
    throw new Error(`governance change was not acknowledged by the custodian: ${error.message}`);
  }
}

async function pushSyncToPeer({ now = custodyNow() } = {}) {
  const current = getGovernanceState();
  const peer = getReplicaPeer();
  const lineageDigest = sha256Digest(canonicalStringify(current.lineage));
  const aad = {
    schema: SYNC_BUNDLE_SCHEMA,
    lineageDigest,
    epoch: current.epoch,
    imageDigest: current.imageDigest,
    replicaSerial: current.replicaSerial || 0,
    lastConfirmedReplicaSerial: getConfirmedReplicaSerial(),
    senderActivationKeyId: current.keyMaterial.activationKeyId,
    recipientActivationKeyId: peer.activationKeyId,
    ackNonce: crypto.randomBytes(16).toString("base64url"),
  };
  const encryptedState = buildReplicaSync({ recipientActivationPublicKeyPem: peer.activationPublicKeyPem, aad });
  const bundle = await signGovernancePayload({
    schema: SYNC_BUNDLE_SCHEMA,
    aad,
    encryptedState,
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + BUNDLE_TTL_MS).toISOString(),
  }, current.keyMaterial);
  const acknowledged = await peerJson(`${peer.syncUrl}/replica/sync`, { method: "POST", body: { bundle } });
  const expectedAckAad = {
    schema: SYNC_ACK_SCHEMA,
    bundlePayloadDigest: bundle.payloadDigest,
    lineageDigest,
    replicaSerial: aad.replicaSerial,
    custodianActivationKeyId: peer.activationKeyId,
    primaryActivationKeyId: current.keyMaterial.activationKeyId,
  };
  if (!acknowledged?.ack || acknowledged.ack.senderActivationPublicKeyPem !== peer.activationPublicKeyPem) {
    throw new Error("custodian sync acknowledgement is missing or not from the enrolled custodian");
  }
  const decryptedAck = current.keyMaterial.decryptState({
    ...acknowledged.ack,
    senderActivationPublicKeyPem: peer.activationPublicKeyPem,
  }, expectedAckAad);
  if (getReplicaPeer()?.activationKeyId !== peer.activationKeyId
    || decryptedAck?.schema !== SYNC_ACK_SCHEMA
    || decryptedAck.bundlePayloadDigest !== bundle.payloadDigest
    || decryptedAck.lineageDigest !== lineageDigest
    || decryptedAck.status !== current.status || decryptedAck.epoch !== current.epoch
    || decryptedAck.replicaSerial !== aad.replicaSerial) {
    throw new Error(`custodian acknowledged serial ${decryptedAck?.replicaSerial}, not ${aad.replicaSerial}`);
  }
  recordConfirmedReplicaSerial(decryptedAck.replicaSerial);
  recordReplicaHealth({ lastAcknowledgedAt: now.toISOString(), peerSerial: decryptedAck.replicaSerial, lastError: null });
}

// Custodian side: the bundle must be signed by the lineage key this custodian
// holds, sent by the enrolled primary's attested activation key, and addressed
// to this custodian's activation key. The acknowledgement is sealed back with
// this custodian's activation private key so no VPC/GCP operator can spoof it.
export async function receiveSyncBundle({ bundle }, { now = custodyNow() } = {}) {
  const current = getGovernanceState();
  if (getReplicaRole() !== "custodian") throw new Error("only a custodian accepts replica state sync");
  const peer = getReplicaPeer();
  if (!peer || peer.role !== "primary" || !peer.activationPublicKeyPem || !peer.activationKeyId) {
    throw new Error("custodian has no enrolled primary peer");
  }
  const payload = verifyGovernanceEnvelope(bundle, current.keyMaterial.governancePublicKeyPem, { now });
  const aad = payload.aad || {};
  if (payload.schema !== SYNC_BUNDLE_SCHEMA || aad.schema !== SYNC_BUNDLE_SCHEMA) {
    throw new Error("replica sync bundle schema mismatch");
  }
  if (aad.imageDigest !== current.imageDigest || aad.recipientActivationKeyId !== current.keyMaterial.activationKeyId) {
    throw new Error("replica sync is not addressed to this custodian");
  }
  if (isReplicaActivationKeyIdFenced(aad.senderActivationKeyId)
    || aad.senderActivationKeyId !== peer.activationKeyId
    || payload.encryptedState?.senderActivationPublicKeyPem !== peer.activationPublicKeyPem) {
    throw new Error("replica sync is not from the enrolled primary peer");
  }
  const result = await applyReplicaSync({
    encryptedState: payload.encryptedState,
    aad,
    expectedSenderActivationPublicKeyPem: peer.activationPublicKeyPem,
    now,
  });
  recordReplicaHealth({ lastPrimaryContactAt: now.toISOString(), peerSerial: result.replicaSerial, lastError: null });
  const ackAad = {
    schema: SYNC_ACK_SCHEMA,
    bundlePayloadDigest: bundle.payloadDigest,
    lineageDigest: aad.lineageDigest,
    replicaSerial: result.replicaSerial,
    custodianActivationKeyId: current.keyMaterial.activationKeyId,
    primaryActivationKeyId: peer.activationKeyId,
  };
  const ack = current.keyMaterial.encryptStateFor(
    peer.activationPublicKeyPem,
    {
      schema: SYNC_ACK_SCHEMA,
      bundlePayloadDigest: bundle.payloadDigest,
      lineageDigest: aad.lineageDigest,
      status: result.status,
      epoch: result.epoch,
      replicaSerial: result.replicaSerial,
    },
    ackAad,
  );
  return { ...result, ack };
}

// Primary side of liveness: a signed heartbeat tells the custodian the primary
// is alive, and the custodian's X25519-authenticated reply proves its current
// serial without trusting plain HTTP.
export async function sendHeartbeatToPeer({ now = custodyNow() } = {}) {
  const current = getGovernanceState();
  const peer = getReplicaPeer();
  if (getReplicaRole() !== "primary" || !peer?.syncUrl || !peer.activationKeyId || !peer.activationPublicKeyPem) return null;
  const nonce = crypto.randomBytes(16).toString("base64url");
  const heartbeat = await signGovernancePayload({
    schema: HEARTBEAT_SCHEMA,
    imageDigest: current.imageDigest,
    lineageDigest: sha256Digest(canonicalStringify(current.lineage)),
    replicaSerial: current.replicaSerial || 0,
    lastConfirmedReplicaSerial: getConfirmedReplicaSerial(),
    senderActivationKeyId: current.keyMaterial.activationKeyId,
    recipientActivationKeyId: peer.activationKeyId,
    nonce,
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + BUNDLE_TTL_MS).toISOString(),
  }, current.keyMaterial);
  const reply = await peerJson(`${peer.syncUrl}/replica/heartbeat`, { method: "POST", body: { heartbeat } });
  const expectedAckAad = {
    schema: HEARTBEAT_ACK_SCHEMA,
    heartbeatPayloadDigest: heartbeat.payloadDigest,
    nonce,
    custodianActivationKeyId: peer.activationKeyId,
    primaryActivationKeyId: current.keyMaterial.activationKeyId,
  };
  if (!reply?.ack || reply.ack.senderActivationPublicKeyPem !== peer.activationPublicKeyPem) {
    throw new Error("custodian heartbeat acknowledgement is missing or not from the enrolled custodian");
  }
  const decryptedAck = current.keyMaterial.decryptState({
    ...reply.ack,
    senderActivationPublicKeyPem: peer.activationPublicKeyPem,
  }, expectedAckAad);
  if (getReplicaPeer()?.activationKeyId !== peer.activationKeyId
    || decryptedAck?.schema !== HEARTBEAT_ACK_SCHEMA
    || decryptedAck.heartbeatPayloadDigest !== heartbeat.payloadDigest
    || decryptedAck.nonce !== nonce
    || decryptedAck.lineageDigest !== heartbeat.payload.lineageDigest
    || !Number.isInteger(decryptedAck.replicaSerial)) {
    throw new Error("custodian heartbeat acknowledgement failed binding verification");
  }
  // A newer sync can finish first. Its acknowledgment must not be replaced
  // by an older heartbeat or a peer which has not applied the current state.
  if (heartbeat.payload.replicaSerial !== (current.replicaSerial || 0)) return null;
  if (decryptedAck.replicaSerial !== heartbeat.payload.replicaSerial || decryptedAck.status !== current.status) {
    backgroundSyncDue = true;
    recordReplicaHealth({ lastAcknowledgedAt: null, peerSerial: decryptedAck.replicaSerial });
    throw new Error("custodian heartbeat state is out of sync");
  }
  recordReplicaHealth({ lastAcknowledgedAt: now.toISOString(), peerSerial: decryptedAck.replicaSerial, lastError: null });
  return { status: decryptedAck.status, replicaSerial: decryptedAck.replicaSerial };
}

export async function receiveHeartbeat({ heartbeat }, { now = custodyNow() } = {}) {
  const current = getGovernanceState();
  if (getReplicaRole() !== "custodian") throw new Error("only a custodian accepts replica heartbeats");
  const peer = getReplicaPeer();
  if (!peer || peer.role !== "primary" || !peer.activationPublicKeyPem || !peer.activationKeyId) {
    throw new Error("custodian has no enrolled primary peer");
  }
  const payload = verifyGovernanceEnvelope(heartbeat, current.keyMaterial.governancePublicKeyPem, { now });
  if (payload.schema !== HEARTBEAT_SCHEMA
    || payload.imageDigest !== current.imageDigest
    || payload.lineageDigest !== sha256Digest(canonicalStringify(current.lineage))
    || payload.recipientActivationKeyId !== current.keyMaterial.activationKeyId) {
    throw new Error("replica heartbeat is not addressed to this custodian");
  }
  if (isReplicaActivationKeyIdFenced(payload.senderActivationKeyId)
    || payload.senderActivationKeyId !== peer.activationKeyId) {
    throw new Error("replica heartbeat is not from the enrolled primary peer");
  }
  if (typeof payload.nonce !== "string" || payload.nonce.length < 16) {
    throw new Error("replica heartbeat is missing a fresh nonce");
  }
  if (Number.isInteger(payload.lastConfirmedReplicaSerial)) {
    await confirmCustodianStateUpTo(payload.lastConfirmedReplicaSerial);
  }
  recordReplicaHealth({ lastPrimaryContactAt: now.toISOString() });
  const replicaSerial = current.replicaSerial || 0;
  const ackAad = {
    schema: HEARTBEAT_ACK_SCHEMA,
    heartbeatPayloadDigest: heartbeat.payloadDigest,
    nonce: payload.nonce,
    custodianActivationKeyId: current.keyMaterial.activationKeyId,
    primaryActivationKeyId: peer.activationKeyId,
  };
  const ack = current.keyMaterial.encryptStateFor(
    peer.activationPublicKeyPem,
    {
      schema: HEARTBEAT_ACK_SCHEMA,
      heartbeatPayloadDigest: heartbeat.payloadDigest,
      nonce: payload.nonce,
      status: current.status,
      replicaSerial,
      lineageDigest: sha256Digest(canonicalStringify(current.lineage)),
    },
    ackAad,
  );
  return { status: current.status, replicaSerial, ack };
}

// Explicit failover. Refused unless the primary has been silent for the quiet
// period and does not answer as an active primary on any probe, because two
// primaries would split governance.
export async function promoteToPrimary({ config = replicaConfig(), now = custodyNow() } = {}) {
  if (getReplicaRole() !== "custodian") throw new Error("only a custodian can be promoted");
  await assertPrimarySilentAndUnreachable({ config, now, action: "promotion" });
  return promoteReplicaToPrimary();
}

export function buildReplicaManifest() {
  const current = getGovernanceState();
  const peer = getReplicaPeer();
  return {
    schema: REPLICA_MANIFEST_SCHEMA,
    status: current.status,
    role: current.replicaRole || null,
    epoch: current.epoch,
    imageDigest: current.imageDigest,
    lineageDigest: sha256Digest(canonicalStringify(current.lineage)),
    governanceKeyId: current.keyMaterial.governanceKeyId,
    activationKeyId: current.keyMaterial.activationKeyId,
    replicaSerial: current.replicaSerial || 0,
    peer: peer ? { instanceName: peer.instanceName || null, role: peer.role || null, recordedAt: peer.recordedAt || null } : null,
    health: getReplicaHealth(),
  };
}

export async function attestPromotionTarget(challenge) {
  const manifest = buildReplicaManifest();
  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge) || manifest.status !== "active" || manifest.role !== "custodian") {
    throw new Error("Expected a fresh challenge to the active custodian");
  }
  const { activationPublicKeyPem } = getGovernanceState().keyMaterial;
  const payload = { ...promotionAad(manifest), challenge, activationPublicKeyPem, role: manifest.role, status: manifest.status };
  const payloadDigest = sha256Digest(canonicalStringify(payload));
  const attestationToken = await requestToken([payloadDigest], { audience: PROMOTION_AUDIENCE });
  return { payload, payloadDigest, attestationToken };
}

export function openPromotionCredential(envelope) {
  const manifest = buildReplicaManifest();
  if (manifest.status !== "active" || manifest.role !== "custodian") throw new Error("Invalid promotion target");
  const { token } = getGovernanceState().keyMaterial.decryptState(envelope, promotionAad(manifest));
  if (!token || typeof token !== "string") throw new Error("Missing promotion credential");
  return `Bearer ${token}`;
}

export function watchGovernanceChanges() {
  if (unsubscribeStateChanges) return;
  unsubscribeStateChanges = onGovernanceStateChange((_state, { replicated }) => {
    if (!replicated) backgroundSyncDue = true;
  });
}

export function startReplicaSupervisor({
  config = replicaConfig(),
  intervalMs = SUPERVISOR_INTERVAL_MS,
  onCustodyApplied = null,
  runImmediately = true,
} = {}) {
  if (supervisorTimer || !config.peerUrl) return;
  watchGovernanceChanges();
  let running = false;
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      await superviseOnce({ config, onCustodyApplied });
    } catch (error) {
      recordReplicaHealth({ lastError: error.message });
      console.error("[ReplicaCustody] supervisor tick failed:", error.message);
    } finally {
      running = false;
    }
  };
  supervisorTimer = setInterval(tick, intervalMs);
  if (runImmediately) tick();
}

export async function superviseOnce({ config = replicaConfig(), onCustodyApplied = null } = {}) {
  const current = getGovernanceState();
  if (current.status === "inactive" && current.lineage.length === 0) {
    const manifest = await pullCustodyFromPeer({ config });
    if (manifest && onCustodyApplied) await onCustodyApplied(manifest);
    return;
  }
  if (getReplicaRole() !== "primary") return;
  if (backgroundSyncDue && getReplicaPeer()) {
    backgroundSyncDue = false;
    try {
      await replicateGovernanceState();
    } catch (error) {
      backgroundSyncDue = true;
      throw error;
    }
  }
  await sendHeartbeatToPeer();
}

function syncUrlFor(address) {
  if (!address) return null;
  const host = String(address).replace(/^::ffff:/, "");
  return host.includes(":") ? `http://[${host}]:${CUSTODY_PORT}` : `http://${host}:${CUSTODY_PORT}`;
}

async function peerJson(url, { method = "GET", body = null, timeoutMs = PEER_TIMEOUT_MS } = {}) {
  const response = await fetchPeer(url, {
    method,
    redirect: "error",
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`${method} ${new URL(url).pathname} returned ${response.status}`);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Invalid replica response");
  }
}

export function setReplicaCustodyDependenciesForTests({ attestationVerifier, tokenRequester, peerFetcher, sleeper, now } = {}) {
  if (attestationVerifier) verifyAttestation = attestationVerifier;
  if (tokenRequester) requestToken = tokenRequester;
  if (peerFetcher) fetchPeer = peerFetcher;
  if (sleeper) sleep = sleeper;
  if (now) custodyNow = now;
}

export function resetReplicaCustodyForTests() {
  verifyAttestation = verifyConfidentialSpaceAttestation;
  requestToken = requestAttestationToken;
  fetchPeer = (url, options) => fetch(url, options);
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  custodyNow = () => new Date();
  openChallenges.clear();
  backgroundSyncDue = false;
  if (supervisorTimer) clearInterval(supervisorTimer);
  supervisorTimer = null;
  if (unsubscribeStateChanges) unsubscribeStateChanges();
  unsubscribeStateChanges = null;
}
