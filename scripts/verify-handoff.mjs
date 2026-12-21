// Shared by the HTTPS verifier, successor workflow and post-cutover IAM tool.
// A payload digest alone is only an integrity check. The live verifier also
// authenticates the issuing enclave and binds its TLS certificate to a nonce.
import { canonicalStringify, publicKeyFingerprint, sha256Digest } from "../src/canonical-json.js";
import {
  ACTIVATION_PROOF_SCHEMA, GENESIS_SCHEMA, RETIREMENT_SCHEMA, verifyLineage,
} from "../src/governance-certificates.js";
import { verifyGovernanceEnvelope } from "../src/governance-crypto.js";

const digest = (value) => sha256Digest(canonicalStringify(value));

// All three fields were already attested by the epoch-1 broker. A healthy
// TLS listener alone does not indicate that tenant routing survived transfer.
export function routeContinuityDigest({ routeTrustAnchorsDigest, routeBundleDigest, routePolicyStateDigest }) {
  const routes = { routeTrustAnchorsDigest, routeBundleDigest, routePolicyStateDigest };
  if (!Object.values(routes).every((value) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value))) {
    throw new Error("Missing attested broker route digests");
  }
  return digest(routes);
}

export function validateGovernanceManifestForReconciliation(manifest, pins) {
  if (manifest?.payload?.status !== "active") throw new Error("governance status must be active");
  return validateGovernanceLineage(manifest, pins);
}

// A predecessor can be serving during transfer, or already retired after a
// lost finalize response. Only the active-only wrapper above can approve IAM.
export function validateGovernanceLineage(manifest, {
  expectedImageDigest, pinnedGovernanceLineageDigest, pinnedPredecessorLineageDigest,
  minGovernanceEpoch = 0, requireSuccessorLineage = false,
} = {}) {
  const payload = manifest?.payload;
  if (!payload || manifest.payloadDigest !== digest(payload)) throw new Error("manifest payloadDigest mismatch");
  const { imageDigest: activeImageDigest, governanceKeyId, lineage, lineageDigest, epoch } = payload;
  if (!/^sha256:[a-f0-9]{64}$/.test(activeImageDigest)
      || (expectedImageDigest && activeImageDigest !== expectedImageDigest)) {
    throw new Error("active image digest does not match expected image");
  }
  if (!Array.isArray(lineage) || !lineage.length || digest(lineage) !== lineageDigest) {
    throw new Error("governance lineage missing or lineageDigest mismatch");
  }
  if (pinnedGovernanceLineageDigest && lineageDigest !== pinnedGovernanceLineageDigest) {
    throw new Error("lineageDigest does not match pinned lineage");
  }
  const verified = verifyLineage(lineage);
  if (epoch !== verified.currentEpoch || epoch < minGovernanceEpoch) throw new Error("incorrect governance epoch");
  if ((requireSuccessorLineage || pinnedPredecessorLineageDigest) && lineage.length < 2) {
    throw new Error("replacement reconciliation requires successor lineage");
  }
  const predecessorLineageDigest = lineage.length > 1 ? digest(lineage.slice(0, -1)) : null;
  if (pinnedPredecessorLineageDigest && predecessorLineageDigest !== pinnedPredecessorLineageDigest) {
    throw new Error("predecessor lineage digest does not match pinned predecessor");
  }
  const terminal = verified.certificates.at(-1);
  const genesis = terminal.schema === GENESIS_SCHEMA;
  if (activeImageDigest !== (genesis ? terminal.imageDigest : terminal.candidateImageDigest)) {
    throw new Error("terminal lineage image mismatch");
  }
  if (governanceKeyId !== (genesis ? terminal.governanceKeyId : terminal.successorGovernanceKeyId)
      || governanceKeyId !== `sha256:${publicKeyFingerprint(verified.currentGovernancePublicKeyPem)}`) {
    throw new Error("terminal lineage governanceKeyId mismatch");
  }
  return { status: "accepted", activeImageDigest, lineageDigest, predecessorLineageDigest, epoch, governanceKeyId };
}

export function checkActivationProof(predecessor, certificate, envelope) {
  const lineage = [...predecessor.payload.lineage, certificate];
  const { currentEpoch, currentGovernancePublicKeyPem } = verifyLineage(lineage);
  const proof = verifyGovernanceEnvelope(envelope, currentGovernancePublicKeyPem);
  const provedAt = Date.parse(proof.provedAt);
  // The same clock tolerance as finalizeActivation. Recovery can run much
  // later, but the proof must have been made inside the activation window.
  if (proof.schema !== ACTIVATION_PROOF_SCHEMA || proof.successorPayloadDigest !== certificate.payloadDigest
      || proof.governanceKeyId !== certificate.payload.successorGovernanceKeyId || proof.epoch !== currentEpoch
      || proof.activationNonce !== certificate.payload.candidateAttestationNonce
      || proof.candidateImageDigest !== certificate.payload.candidateImageDigest
      || !(provedAt >= Date.parse(certificate.payload.issuedAt) - 60_000
          && provedAt <= Date.parse(certificate.payload.expiresAt) + 60_000)
      || proof.lineageDigest !== digest(lineage)) {
    throw new Error("Missing or mismatched successor activation proof");
  }
  return proof;
}

export function checkRetirement(predecessor, serving, finalized) {
  const previous = validateGovernanceManifestForReconciliation(predecessor);
  const { currentGovernancePublicKeyPem } = verifyLineage(predecessor.payload.lineage);
  const retirement = verifyGovernanceEnvelope(finalized.retirementCertificate, currentGovernancePublicKeyPem);
  const proof = checkActivationProof(predecessor, finalized.successorCertificate, finalized.activationProof);
  if (finalized.status !== "retired" || proof.successorPayloadDigest !== serving.successorPayloadDigest
      || proof.lineageDigest !== serving.lineageDigest || proof.candidateImageDigest !== serving.imageDigest
      || retirement.schema !== RETIREMENT_SCHEMA || retirement.retiredEpoch !== previous.epoch
      || retirement.retiredGovernanceKeyId !== previous.governanceKeyId
      || retirement.successorEpoch !== serving.epoch || retirement.successorGovernanceKeyId !== serving.governanceKeyId
      || retirement.successorPayloadDigest !== serving.successorPayloadDigest) {
    throw new Error("Retirement does not match the approved successor");
  }
}

export function checkDecline(candidate, activationNonce, envelope) {
  const p = verifyGovernanceEnvelope(envelope, candidate.governancePublicKeyPem);
  if (p.schema !== "femled.tee.governance.activation_decline.v1"
      || p.governanceKeyId !== candidate.governanceKeyId || p.candidateImageDigest !== candidate.imageDigest
      || p.activationNonce !== activationNonce) throw new Error("Candidate decline does not match the offer");
}
