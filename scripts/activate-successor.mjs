#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { isIPv4 } from "node:net";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { BROKER_URL as DEFAULT_TEE_URL, connectBroker } from "../.github/scripts/broker-request.mjs";
import { isMigrationPredecessor, verifyBrokerTls, verifyHandoffEndpoint } from "../.github/scripts/verify-broker-tls.mjs";
import { fetchBrokerImage, validateComplianceSummary } from "../.github/scripts/verify-successor-build.mjs";
import { checkActivationProof, checkDecline, checkRetirement, routeContinuityDigest, validateGovernanceManifestForReconciliation } from "./verify-handoff.mjs";
import { canonicalStringify, sha256Digest } from "../src/canonical-json.js";
import { FIRST_PRINCIPLES_MODEL_POLICY_DIGEST, FIRST_PRINCIPLES_PROMPT_DIGEST } from "../src/first-principles-review.js";
import { assertPreapprovalMatchesCandidate, verifyLineage } from "../src/governance-certificates.js";
import { verifyGovernanceEnvelope } from "../src/governance-crypto.js";
import { GOVERNANCE_CRITICAL_SOURCE_FILES as REQUIRED_FILES } from "../src/governance-critical-files.js";
import { assertGtsLaunchPolicy, BROKER_IMAGE_REPOSITORY as DEFAULT_IMAGE_REPOSITORY } from "../src/broker-image.js";

const MANIFEST = "/.well-known/femled-tee-governance.json";
export const GOVERNANCE_CRITICAL_SOURCE_FILES = [
  ...REQUIRED_FILES,
  "src/governance-model-policy-supervisor.js",
  "src/governance-repair-contract.js",
  "src/governance-repair-jobs.js",
  "src/governance-repair-launcher.js",
  "src/governance-self-improvement.js",
  "test/first-principles.test.js",
  "test/acme-renewal.test.js",
  "test/broker-image-fixture.js",
  "test/gts-eab.test.js",
  "test/gts-rollout.test.js",
  "test/rollout-workflows.test.js",
  "test/successor-build.test.js",
  "test/governance.test.js",
  "test/replica-custody.test.js",
];

export async function main(argv = process.argv.slice(2)) {
  const options = parseArgs(argv);
  if (options.help) {
    console.log(usage());
    return;
  }
  const workDir = options.workDir;
  fs.mkdirSync(workDir, { recursive: true });
  const report = { schema: "femled.tee.activation_successor.report.v1", stage: options.stage, workDir };

  if (options.stage === "abort") {
    Object.assign(report, await abortStage(options, workDir));
  } else if (options.stage === "finalize") {
    Object.assign(report, await finalizeStage(options, workDir));
  } else {
    const handoff = await handoffStage(options, workDir);
    const predecessorEpoch = Number(handoff.predecessorGovernance.payload.epoch || 0);
    Object.assign(report, {
      imageDigest: options.imageDigest,
      candidateIp: options.candidateIp,
      successorPayloadDigest: handoff.successorPayloadDigest,
      activationProofDigest: handoff.activationProofDigest,
      successorLineageDigest: handoff.successorLineageDigest,
      predecessorLineageDigest: handoff.predecessorGovernance.payload.lineageDigest,
      predecessorRouteDigest: routeContinuityDigest(handoff.predecessorGovernance.payload),
      successorExpectedEpoch: predecessorEpoch + 1,
      postActivationIamReconciliation: {
        when: "after production traffic points at the active successor governance manifest",
        command: [
          "node scripts/reconcile-active-tee-iam.mjs",
          `--expected-image-digest ${options.imageDigest}`,
          `--pinned-predecessor-lineage-digest ${handoff.predecessorGovernance.payload.lineageDigest}`,
          `--pinned-governance-lineage-digest ${handoff.successorLineageDigest}`,
          `--pinned-rules-digest ${handoff.rulesDigest}`,
          '--handoff-evidence "$EVIDENCE_DIR"',
          `--min-governance-epoch ${predecessorEpoch + 1}`,
          "--require-successor-lineage",
          `--candidate-image-digest ${options.imageDigest}`,
          "--write-default-tfvars-json",
        ].join(" \\\n  "),
        nextStep: "After verified custody, GTS cutover and retirement, review the Terraform plan and obtain approval before applying it.",
      },
    });
  }
  console.log(JSON.stringify(report, null, 2));
}

async function handoffStage(options, workDir) {
  const candidateImageReference = `${options.imageRepository}@${options.imageDigest}`;
  const image = await fetchBrokerImage(options.imageDigest);
  const build = readEvidence(workDir, "verified-build.json");
  const sourceBundle = buildSourceBundle({
    complianceSummaryPath: options.complianceSummary,
    build,
    workflowRunId: options.workflowRunId,
    imageDigest: options.imageDigest,
  });
  if (image.manifest.config.digest !== build.configDigest) throw new Error("Candidate config changed");
  assertGtsLaunchPolicy(image, sourceBundle.headSha);

  const expected = readEvidence(workDir, "serving-predecessor.json");
  if (expected.imageDigest !== sourceBundle.reviewer.imageDigest
      || options.predecessorLineageDigest !== sourceBundle.reviewer.lineageDigest) {
    throw new Error("The serving predecessor did not review this build");
  }
  const live = await verifyBrokerTls({
    address: "public", state: "predecessor", imageDigest: expected.imageDigest,
    instance: expected.instance, lineage: options.predecessorLineageDigest,
  });
  checkPredecessorEndpoint(expected, live);
  const callPredecessor = connectBroker(live);
  const preapprovalRequest = {
    candidateImageDigest: options.imageDigest,
    candidateImageReference,
    // The original primary consumes parsed objects. GTS brokers also check
    // the exact manifest and config bytes against the candidate digest.
    ...image,
    sourceBundle,
  };
  writeJson(path.join(workDir, "preapprove-request.json"), preapprovalRequest);
  const preapprovalRequestDigest = sha256Digest(canonicalStringify(preapprovalRequest));
  const challenge = await callPredecessor("/governance/challenge", {
    purpose: "governance.preapprove",
    requestDigest: preapprovalRequestDigest,
  });
  writeJson(path.join(workDir, "preapprove-challenge-response.json"), challenge);
  preapprovalRequest.governanceChallenge = challenge.challenge;
  const preapproval = await callPredecessor("/governance/preapprove", preapprovalRequest);
  writeJson(path.join(workDir, "preapprove-response.json"), preapproval);
  if (preapproval.decision !== "APPROVE") {
    throw new Error("The serving predecessor did not approve the successor");
  }

  const predecessorGovernance = await callPredecessor(MANIFEST);
  validateGovernanceManifestForReconciliation(predecessorGovernance, {
    expectedImageDigest: live.imageDigest,
    pinnedGovernanceLineageDigest: options.predecessorLineageDigest,
  });
  if (routeContinuityDigest(predecessorGovernance.payload) !== live.routeDigest) {
    throw new Error("Serving routes changed during preapproval; recheck tenant state");
  }
  const { currentGovernancePublicKeyPem } = verifyLineage(predecessorGovernance.payload.lineage);
  const approval = verifyGovernanceEnvelope(preapproval.preapproval, currentGovernancePublicKeyPem);
  assertPreapprovalMatchesCandidate(approval, preapproval.candidate);
  if (approval.requestDigest !== preapprovalRequestDigest || approval.aiDecision !== "APPROVE"
      || approval.firstPrinciplesPromptDigest !== sourceBundle.reviewer.promptDigest
      || approval.candidateImageDigest !== options.imageDigest || approval.candidateImageReference !== candidateImageReference
      || approval.candidatePromptDigest !== sourceBundle.promptDigest
      || approval.candidateModelPolicyDigest !== sourceBundle.modelPolicyDigest
      || preapproval.candidate.sourceBundleEvidence?.buildPredicateDigest !== sourceBundle.buildPredicateDigest
      || preapproval.candidate.sourceBundleEvidence?.complianceSummaryDigest !== sourceBundle.complianceSummaryDigest
      || approval.challengeDigest !== challenge.challenge.challengeDigest
      || approval.nonce !== challenge.challenge.nonce || approval.authorizedCallerDigest !== challenge.challenge.authorizedCallerDigest
      || approval.authorizedWorkflowRef !== "FemLed/auth-broker-tee/.github/workflows/build-and-attest.yml@refs/heads/master"
      || approval.predecessorEpoch !== live.epoch || approval.predecessorGovernanceKeyId !== live.governanceKeyId
      || predecessorGovernance.payload.activationKeyId !== live.activationKeyId
      || approval.authorizedRunId !== options.workflowRunId) {
    throw new Error("Preapproval does not cover this run and source evidence");
  }
  saveManifest(workDir, "predecessor-governance.json", predecessorGovernance);

  const candidate = await verifyBrokerTls({
    address: options.candidateIp, state: "inactive", imageDigest: options.imageDigest,
    instance: `auth-broker-tee-a-${options.imageDigest.slice(7, 19)}`,
  });
  const callCandidate = connectBroker(candidate, options.candidateIp);
  const candidateGovernance = await callCandidate(MANIFEST);
  if (candidateGovernance.payload?.imageDigest !== options.imageDigest
      || candidateGovernance.payload.status !== "inactive"
      || candidateGovernance.payload.governanceKeyId !== candidate.governanceKeyId
      || candidateGovernance.payload.activationKeyId !== candidate.activationKeyId
      || preapproval.candidate?.candidateImageDigest !== options.imageDigest) {
    throw new Error("Preapproval or inactive candidate digest changed");
  }
  saveManifest(workDir, "candidate-governance.json", candidateGovernance);
  const activationOffer = await callPredecessor("/governance/activation-offer", {
    preapprovalEnvelope: preapproval.preapproval,
    candidateGovernancePublicKeyPem: candidateGovernance.payload.governancePublicKeyPem,
    candidateActivationPublicKeyPem: candidateGovernance.payload.activationPublicKeyPem,
    candidateImageDigest: preapproval.candidate.candidateImageDigest,
  });
  writeJson(path.join(workDir, "activation-offer-response.json"), activationOffer);

  // The candidate proves, under its own key and a key-bound attestation, that
  // it holds the keys this offer names.
  const candidateReadiness = await callCandidate("/governance/activation-readiness", {
    activationNonce: activationOffer.activationNonce,
  });
  writeJson(path.join(workDir, "activation-readiness-response.json"), {
    readiness: candidateReadiness.readiness,
    attestationDigest: sha256Digest(candidateReadiness.attestationToken),
  });

  const activationComplete = await callPredecessor("/governance/activation-complete", {
    preapprovalEnvelope: preapproval.preapproval,
    candidate: preapproval.candidate,
    candidateReadiness,
    candidateGovernancePublicKeyPem: candidateGovernance.payload.governancePublicKeyPem,
    candidateGovernanceKeyId: candidateGovernance.payload.governanceKeyId,
    candidateActivationPublicKeyPem: candidateGovernance.payload.activationPublicKeyPem,
    activationNonce: activationOffer.activationNonce,
  });
  // Recovery needs the signed certificate. The state transfer is single-use
  // and must never be uploaded as part of the workflow artifacts.
  writeJson(path.join(workDir, "activation-complete-response.json"), {
    successorCertificate: activationComplete.successorCertificate,
  });
  verifyLineage([...predecessorGovernance.payload.lineage, activationComplete.successorCertificate], {
    enforceTerminalExpiry: true,
  });
  const successor = activationComplete.successorCertificate.payload;
  if (successor.candidateImageDigest !== options.imageDigest
      || successor.candidateAttestationNonce !== activationOffer.activationNonce
      || successor.candidateAttestationDigest !== sha256Digest(candidateReadiness.attestationToken)
      || successor.preapprovalPayloadDigest !== preapproval.preapproval.payloadDigest
      || successor.successorActivationPublicKeyPem !== candidateGovernance.payload.activationPublicKeyPem
      || successor.successorGovernancePublicKeyPem !== candidateGovernance.payload.governancePublicKeyPem
      || successor.successorGovernanceKeyId !== candidateGovernance.payload.governanceKeyId) {
    throw new Error("Predecessor certified a different candidate");
  }

  const activationProof = await applyOrRecoverProof({
    candidate, address: options.candidateIp, predecessor: predecessorGovernance, activationComplete,
  });
  const proof = checkActivationProof(predecessorGovernance, activationComplete.successorCertificate, activationProof);
  writeJson(path.join(workDir, "activation-apply-response.json"), { activationProof });
  return {
    predecessorGovernance,
    rulesDigest: sourceBundle.complianceRulesDigest,
    successorLineageDigest: proof.lineageDigest,
    successorPayloadDigest: activationComplete.successorCertificate.payloadDigest,
    activationProofDigest: activationProof.payloadDigest,
  };
}

// A lost apply response is ambiguous. Never replay the state transfer. Recover
// only from the attested successor on the exact newly certified lineage.
export async function applyOrRecoverProof({ candidate, address, predecessor, activationComplete }) {
  const { successorCertificate, encryptedState } = activationComplete;
  try {
    const response = await connectBroker(candidate, address)("/governance/activation-apply", {
      successorCertificate, encryptedState,
      predecessorActivationPublicKeyPem: predecessor.payload.activationPublicKeyPem,
      activationNonce: successorCertificate.payload.candidateAttestationNonce,
    });
    if (response.activationProof) return response.activationProof;
  } catch {
    // Reading the proof is safe whether the original request succeeded or not.
  }
  const live = await verifyBrokerTls({
    address, state: "active", imageDigest: candidate.imageDigest, instance: candidate.instance,
    lineage: sha256Digest(canonicalStringify([...predecessor.payload.lineage, successorCertificate])),
  });
  if (candidate.governanceKeyId !== live.governanceKeyId || candidate.activationKeyId !== live.activationKeyId) {
    throw new Error("Candidate keys changed after activation");
  }
  return (await connectBroker(live, address)("/governance/activation-proof")).activationProof;
}

// Finalize from the saved handoff evidence. The successor's proof comes from
// the apply response or, if that was lost, from the successor itself; the
// predecessor accepts it after the successor certificate expired as long as
// the successor applied while it was valid.
async function finalizeStage(options, workDir) {
  const { successorCertificate } = readEvidence(workDir, "activation-complete-response.json");
  const predecessor = readEvidence(workDir, "predecessor-governance.json");
  const previous = validateGovernanceManifestForReconciliation(predecessor, {
    pinnedGovernanceLineageDigest: options.predecessorLineageDigest,
  });
  // The predecessor remains available until the public endpoint serves the
  // signed successor lineage with GTS and has an acknowledged custodian.
  const serving = await verifyBrokerTls({
    address: "public", state: "active", imageDigest: successorCertificate.payload.candidateImageDigest,
    lineage: sha256Digest(canonicalStringify([...predecessor.payload.lineage, successorCertificate])),
    extends: previous.lineageDigest,
  });
  if (serving.successorPayloadDigest !== successorCertificate.payloadDigest) {
    throw new Error("Serving successor certificate does not match this handoff");
  }
  writeJson(path.join(workDir, "public-cutover.json"), serving);
  let activationProof = readEvidence(workDir, "activation-apply-response.json", { optional: true })?.activationProof;
  if (!activationProof) {
    // The candidate's original ephemeral IP was released at cutover.
    const served = await connectBroker(serving)("/governance/activation-proof");
    activationProof = served.activationProof;
  }
  checkActivationProof(predecessor, successorCertificate, activationProof);
  writeJson(path.join(workDir, "activation-proof-response.json"), { activationProof });
  const endpoint = await verifiedPredecessor(previous, workDir, options.predecessorIp);
  // For late recovery compare both fresh manifests. A legitimate route
  // update may have reached both replicas since the original preapproval.
  if (endpoint.status !== "retired" && endpoint.routeDigest !== serving.routeDigest) {
    throw new Error("Serving tenant routes differ from the predecessor; preserve both pairs");
  }
  if (endpoint.status === "activating_successor" && endpoint.pending?.successorPayloadDigest !== successorCertificate.payloadDigest
      || endpoint.status === "active" && (endpoint.aborted?.reason !== "expired"
        || endpoint.aborted.successorPayloadDigest !== successorCertificate.payloadDigest)) {
    throw new Error("Predecessor does not recognize this successor");
  }
  // A lost response can leave an already retired predecessor. Its signed
  // retirement and the successor's proof suffice without a second mutation.
  const finalized = endpoint.status === "retired"
    ? { status: "retired", successorCertificate, activationProof, retirementCertificate: endpoint.retirementCertificate }
    : await connectBroker(endpoint, options.predecessorIp)("/governance/activation-finalize", { activationProof });
  checkRetirement(predecessor, serving, finalized);
  writeJson(path.join(workDir, "activation-finalize-response.json"), finalized);
  const retired = endpoint.status === "retired" ? endpoint : await verifiedPredecessor(previous, workDir, options.predecessorIp);
  if (retired.status !== "retired" || retired.retirementCertificate?.payloadDigest !== finalized.retirementCertificate.payloadDigest) {
    throw new Error("Predecessor has not confirmed the signed retirement");
  }
  writeJson(path.join(workDir, "retired-predecessor.json"), retired);
  return { finalizeStatus: finalized.status, activationProofDigest: activationProof.payloadDigest };
}

function checkPredecessorEndpoint(expected, live) {
  // Only the original epoch-1 pair lacks a nonce bound to the served leaf.
  // Keep its original TLS identity across the reserved-IP move.
  if (expected.imageDigest !== live.imageDigest || expected.lineageDigest !== live.lineageDigest
      || expected.instance !== live.instance || expected.governanceKeyId !== live.governanceKeyId
      || (isMigrationPredecessor(live.imageDigest, live.lineageDigest)
        && expected.certificateFingerprint !== live.certificateFingerprint)) {
    throw new Error("Predecessor identity changed during handoff");
  }
}

async function verifiedPredecessor(previous, workDir, address) {
  const expected = readEvidence(workDir, "serving-predecessor.json");
  const live = await verifyHandoffEndpoint({
    address: address || "public", imageDigest: previous.activeImageDigest, lineage: previous.lineageDigest, instance: expected.instance,
  });
  checkPredecessorEndpoint(expected, live);
  return live;
}

// Unwind a handoff whose candidate never applied: the candidate's decline, or
// (--expired, once the candidate is gone) the expiry of the pending certificate.
async function abortStage(options, workDir) {
  const predecessor = readEvidence(workDir, "predecessor-governance.json");
  const previous = validateGovernanceManifestForReconciliation(predecessor, {
    pinnedGovernanceLineageDigest: options.predecessorLineageDigest,
  });
  if (readEvidence(workDir, "activation-apply-response.json", { optional: true })?.activationProof) {
    throw new Error("Cannot abort a handoff with a recorded successor proof");
  }
  const { activationNonce } = readEvidence(workDir, "activation-offer-response.json");
  const endpoint = await verifiedPredecessor(previous, workDir, options.predecessorIp);
  const { pending } = endpoint;
  if (endpoint.status !== "activating_successor" || pending?.activationNonce !== activationNonce
      || pending.activationProof) throw new Error("No matching unproven pending activation");
  // Even if the activation-complete reply was lost, the manifest contains
  // the signed certificate. Verify it before asking any candidate to decline.
  const certificate = pending.successorCertificate;
  verifyLineage([...predecessor.payload.lineage, certificate]);
  const approved = certificate.payload;
  const saved = readEvidence(workDir, "activation-complete-response.json", { optional: true });
  if (pending.successorPayloadDigest !== certificate.payloadDigest
      || (saved && saved.successorCertificate?.payloadDigest !== certificate.payloadDigest)
      || approved.predecessorGovernanceKeyId !== previous.governanceKeyId
      || approved.candidateAttestationNonce !== activationNonce
      || approved.candidateImageDigest !== pending.candidateImageDigest
      || approved.successorGovernanceKeyId !== pending.candidateGovernanceKeyId
      || approved.successorGovernancePublicKeyPem !== pending.candidateGovernancePublicKeyPem
      || approved.successorActivationPublicKeyPem !== pending.candidateActivationPublicKeyPem) {
    throw new Error("Pending activation does not match the signed successor");
  }
  let body;
  if (options.expired) {
    if (!(Date.now() >= Date.parse(approved.expiresAt) + 300_000)) throw new Error("The signed activation has not expired plus grace");
    body = { expired: true, activationNonce };
  } else {
    const candidate = await verifyBrokerTls({
      address: options.candidateIp, state: "inactive", imageDigest: pending.candidateImageDigest,
      instance: `auth-broker-tee-a-${pending.candidateImageDigest.slice(7, 19)}`,
    });
    if (candidate.governanceKeyId !== pending.candidateGovernanceKeyId) throw new Error("Pending candidate key changed");
    const declined = await connectBroker(candidate, options.candidateIp)("/governance/activation-decline", { activationNonce });
    checkDecline({ ...candidate, governancePublicKeyPem: pending.candidateGovernancePublicKeyPem }, activationNonce, declined.decline);
    writeJson(path.join(workDir, "activation-decline-response.json"), declined);
    body = { decline: declined.decline };
  }
  const aborted = await connectBroker(endpoint, options.predecessorIp || "public")("/governance/activation-abort", body);
  if (aborted.status !== "active" || aborted.abortedActivation?.activationNonce !== activationNonce
      || aborted.abortedActivation.reason !== (options.expired ? "expired" : "declined")
      || aborted.abortedActivation.successorPayloadDigest !== pending.successorPayloadDigest) {
    throw new Error("Predecessor did not confirm the requested abort");
  }
  writeJson(path.join(workDir, "activation-abort-response.json"), aborted);
  return { abortStatus: aborted.status, abortReason: aborted.abortedActivation?.reason || null };
}

function readEvidence(workDir, name, { optional = false } = {}) {
  const file = path.join(workDir, name);
  if (!fs.existsSync(file)) {
    if (optional) return null;
    throw new Error(`${name} is missing from ${workDir}`);
  }
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

export function parseArgs(argv) {
  const options = {
    stage: "handoff",
    teeUrl: DEFAULT_TEE_URL,
    imageRepository: DEFAULT_IMAGE_REPOSITORY,
    candidateIp: "",
    predecessorIp: "",
    expired: false,
    workDir: "",
    workflowRunId: "",
    complianceSummary: "",
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--stage") options.stage = argv[++i];
    else if (arg === "--tee-url") options.teeUrl = stripTrailingSlash(argv[++i]);
    else if (arg === "--candidate-ip") options.candidateIp = argv[++i];
    else if (arg === "--predecessor-ip") options.predecessorIp = argv[++i];
    else if (arg === "--pinned-predecessor-lineage-digest") options.predecessorLineageDigest = argv[++i];
    else if (arg === "--expired") options.expired = true;
    else if (arg === "--image-digest") options.imageDigest = argv[++i];
    else if (arg === "--image-repository") options.imageRepository = argv[++i];
    else if (arg === "--workflow-run-id") options.workflowRunId = argv[++i];
    else if (arg === "--compliance-summary") options.complianceSummary = argv[++i];
    else if (arg === "--work-dir") options.workDir = argv[++i];
    else throw new Error(`unknown argument: ${arg}`);
  }
  if (options.help) return options;
  if (options.teeUrl !== DEFAULT_TEE_URL || options.imageRepository !== DEFAULT_IMAGE_REPOSITORY) {
    throw new Error("Use the pinned broker and Artifact Registry origins");
  }
  if (!["handoff", "finalize", "abort"].includes(options.stage)) {
    throw new Error("--stage must be handoff, finalize or abort");
  }
  for (const [flag, value] of [["--candidate-ip", options.candidateIp], ["--predecessor-ip", options.predecessorIp]]) {
    if (value && !isIPv4(value)) throw new Error(`${flag} must be an IPv4 address`);
  }
  if (options.stage === "finalize" && !options.predecessorIp) {
    throw new Error("--predecessor-ip is required for finalization after public cutover");
  }
  if (!isSha256Digest(options.predecessorLineageDigest)) throw new Error("--pinned-predecessor-lineage-digest must be a sha256 digest");
  if (options.stage === "handoff") {
    if (!options.complianceSummary || !options.workDir) throw new Error("--compliance-summary and --work-dir with verified build and predecessor evidence are required");
    if (!options.candidateIp) throw new Error("--candidate-ip is required");
    if (!isSha256Digest(options.imageDigest)) throw new Error("--image-digest must be a sha256 digest");
    if (!/^[0-9]+$/.test(options.workflowRunId)) {
      throw new Error("--workflow-run-id is required");
    }
  } else {
    if (!options.workDir) throw new Error(`--work-dir with the handoff evidence is required for --stage ${options.stage}`);
    if (options.stage === "abort" && !options.expired && !options.candidateIp) {
      throw new Error("--candidate-ip is required to ask the candidate to decline (or pass --expired)");
    }
  }
  return options;
}

export function buildSourceBundle({ complianceSummaryPath, build, workflowRunId, imageDigest }) {
  const complianceSummary = JSON.parse(fs.readFileSync(complianceSummaryPath, "utf8"));
  const headSha = run("git", ["rev-parse", "HEAD"]).trim();
  validateComplianceSummary(complianceSummary, headSha, build.rulesDigest);
  if (build.imageDigest !== imageDigest || build.headSha !== headSha || build.workflowRunId !== workflowRunId
      || build.complianceSummaryDigest !== sha256Digest(canonicalStringify(complianceSummary))
      || ![build.buildPredicateDigest, build.adjudicationDigest, build.reviewer?.imageDigest,
        build.reviewer?.lineageDigest, build.reviewer?.promptDigest].every(isSha256Digest)) {
    throw new Error("Successor evidence differs from the verified push predicate");
  }
  const files = {};
  for (const file of GOVERNANCE_CRITICAL_SOURCE_FILES) {
    // Read the Git blob at the signed revision, independent of checkout
    // filters or anything generated on the runner after checkout.
    files[file] = run("git", ["show", `${headSha}:${file}`]);
  }
  return {
    requireCompleteGovernanceCriticalSource: true,
    complianceRulesDigest: complianceSummary.compliance_rules_digest || null,
    complianceSummaryDigest: sha256Digest(canonicalStringify(complianceSummary)),
    complianceSummary,
    workflowRunId,
    headSha,
    buildPredicateDigest: build.buildPredicateDigest,
    reviewer: build.reviewer,
    adjudicationDigest: build.adjudicationDigest,
    promptDigest: FIRST_PRINCIPLES_PROMPT_DIGEST,
    modelPolicyDigest: FIRST_PRINCIPLES_MODEL_POLICY_DIGEST,
    provenanceDigest: sha256Digest(canonicalStringify({
      workflowRunId,
      headSha,
    })),
    sourceImageBindingDigest: sha256Digest(canonicalStringify({
      sourceRevision: headSha,
      imageDigest,
    })),
    files,
  };
}

function run(command, args) {
  const result = spawnSync(command, args, { encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`${command} failed (exit ${result.status})`);
  }
  return result.stdout;
}

function writeJson(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function saveManifest(dir, name, { payload, payloadDigest }) {
  writeJson(path.join(dir, name), { payload, payloadDigest });
}

function isSha256Digest(value) {
  return typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
}

function stripTrailingSlash(value) {
  return String(value).replace(/\/+$/, "");
}

function usage() {
  return `Usage: node scripts/activate-successor.mjs [--stage handoff|finalize|abort] [options]

Stages:
  handoff        preapprove, offer, candidate readiness, complete, candidate apply (default)
  finalize       finalize from the saved evidence (fetches the successor's proof if the apply response is missing)
  abort          the candidate declines, then the predecessor aborts; with --expired, abort an expired activation

Options:
  --tee-url <url>              TEE URL (host name for TLS). Default: ${DEFAULT_TEE_URL}
  --candidate-ip <ip>          Address of the candidate (successor) TEE.
  --predecessor-ip <ip>        Address of the predecessor, when the URL no longer resolves to it.
  --expired                    abort stage: abort without a decline once the pending certificate has expired.
  --image-digest <digest>      Candidate image digest (handoff).
  --pinned-predecessor-lineage-digest <digest>  Approved predecessor lineage (all stages).
  --image-repository <path>    Artifact Registry repository path. Default: ${DEFAULT_IMAGE_REPOSITORY}
  --workflow-run-id <id>       GitHub Actions run id containing compliance-summary artifact.
  --compliance-summary <path>  Local compliance summary JSON.
  --work-dir <path>            Evidence directory; handoff requires verified-build.json and serving-predecessor.json.

Governance credentials are minted in memory by the authorized GitHub workflow.
`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
