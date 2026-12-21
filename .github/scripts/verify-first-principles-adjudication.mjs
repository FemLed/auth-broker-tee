#!/usr/bin/env node
import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { canonicalStringify, sha256Digest } from "../../src/canonical-json.js";
import { ADJUDICATION_AUDIENCE, verifyConfidentialSpaceAttestation } from "../../src/confidential-space-attestation.js";
import { isMigrationPredecessor, isPinnedMigrationLeaf, MIGRATION_LINEAGE, verifySignedBrokerWorkload } from "./verify-broker-tls.mjs";
import { validateComplianceSummary } from "./verify-successor-build.mjs";

const REPO = "FemLed/auth-broker-tee";
const WORKFLOWS = new Map([
  ["push", "build-and-attest"],
  ["pull_request_target", "tee-first-principles-review"],
  ["workflow_dispatch", "operator-genesis"],
]);
const isDigest = (value) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
const digest = (value) => sha256Digest(canonicalStringify(value));

// Verify what the serving broker reviewed, including the exact compliance
// bytes submitted on push. Only the old epoch-1 pair uses the original audience.
export async function verifyAdjudication({
  request, response, reviewer, imageDigest, promptDigest, lineage, eventName, workflowRunId, sha, fetchImpl = fetch,
}) {
  const workflow = WORKFLOWS.get(eventName);
  const genesis = eventName === "workflow_dispatch";
  const workflowRef = `${REPO}/.github/workflows/${workflow}.yml@refs/heads/master`;
  if (!genesis && !lineage && isMigrationPredecessor(imageDigest, MIGRATION_LINEAGE)) lineage = MIGRATION_LINEAGE;
  const legacy = !genesis && isMigrationPredecessor(imageDigest, lineage);
  if (!workflow || !isDigest(imageDigest) || !isDigest(promptDigest)
      || reviewer.imageDigest !== imageDigest || !reviewer.certificateFingerprint
      || (legacy ? !isPinnedMigrationLeaf(reviewer.certificateFingerprint) : reviewer.tls?.fingerprint !== reviewer.certificateFingerprint)
      || (genesis ? reviewer.status !== "inactive" || reviewer.epoch !== 0
        : reviewer.status !== "active" || !isDigest(lineage) || reviewer.lineageDigest !== lineage)) {
    throw new Error("Missing or mismatched reviewer pins");
  }
  if (request.repository !== REPO || request.eventName !== eventName
      || !/^[1-9]\d*$/.test(workflowRunId) || request.workflowRunId !== workflowRunId
      || !/^[a-f0-9]{40}$/.test(request.headSha) || !/^[a-f0-9]{40}$/.test(request.baseSha)
      || (eventName === "pull_request_target" ? request.baseSha : request.headSha) !== sha
      || !/^[a-zA-Z0-9_-]{43}$/.test(request.nonce) || Object.hasOwn(request, "diff")
      || typeof request.complianceSummary !== "string"
      || request.complianceSummaryDigest !== sha256Digest(request.complianceSummary)) {
    throw new Error("Invalid review request or compliance summary");
  }
  if (eventName === "push") {
    validateComplianceSummary(JSON.parse(request.complianceSummary), sha, request.complianceRulesDigest);
  }
  const { payload, payloadDigest, attestationToken } = response;
  const oidc = payload?.githubOidc;
  if (payload?.schema !== "femled.first_principles.adjudication.v1" || payloadDigest !== digest(payload)
      || payload.promptDigest !== promptDigest || oidc?.repository !== REPO || oidc.workflowRef !== workflowRef
      || oidc.eventName !== eventName || oidc.runId !== workflowRunId || oidc.sha !== sha || oidc.ref !== "refs/heads/master"
      || !Array.isArray(payload.changedFiles) || payload.changedFilesDigest !== digest(payload.changedFiles)
      || ![payload.diffDigest, payload.sourceEvidenceDigest, payload.sourceFilesDigest].every(isDigest)) {
    throw new Error("Review provenance, evidence or prompt mismatch");
  }
  for (const key of ["repository", "eventName", "pullNumber", "baseSha", "headSha", "workflowRunId",
    "workflowRunUrl", "nonce", "complianceSummaryDigest", "complianceRulesDigest"]) {
    if (payload[key] !== request[key]) throw new Error(`Adjudication ${key} mismatch`);
  }
  const issued = Date.parse(payload.issuedAt);
  const expires = Date.parse(payload.expiresAt);
  if (!(issued <= Date.now() + 60_000 && expires > Date.now() && issued < expires && expires - issued <= 30 * 60_000)) {
    throw new Error("Invalid adjudication lifetime");
  }
  const claims = await verifyConfidentialSpaceAttestation(attestationToken, {
    expectedNonce: payloadDigest, expectedImageDigest: imageDigest,
    expectedAudience: legacy ? "https://oauth-tee.femled.ai" : ADJUDICATION_AUDIENCE,
    fetchImpl: (url, init) => fetchImpl(url, { ...init, redirect: "error" }),
  });
  const instance = verifySignedBrokerWorkload(claims);
  if (instance !== reviewer.instance || !["a", "b"].some((slot) =>
    instance === `auth-broker-tee-${slot}-${imageDigest.slice(7, 19)}`)) {
    throw new Error("Adjudication came from another broker instance");
  }
  if (payload.decision !== "APPROVE" || !Array.isArray(payload.violatedPrinciples) || payload.violatedPrinciples.length) {
    throw new Error("TEE did not approve this change");
  }
  return {
    decision: payload.decision, mode: genesis ? "genesis" : "active-tee", payload_digest: payloadDigest,
    image_digest: imageDigest, lineage_digest: genesis ? "" : lineage, prompt_digest: promptDigest,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { values } = parseArgs({ options: {
      request: { type: "string" }, response: { type: "string" }, "require-approve": { type: "boolean" },
    } });
    if (!values["require-approve"]) throw new Error();
    const read = (file) => JSON.parse(readFileSync(file, "utf8"));
    const result = await verifyAdjudication({
      request: read(values.request), response: read(values.response), reviewer: read("first-principles-reviewer.json"),
      imageDigest: process.env.FIRST_PRINCIPLES_TEE_EXPECTED_IMAGE_DIGEST,
      promptDigest: process.env.FIRST_PRINCIPLES_EXPECTED_PROMPT_DIGEST,
      lineage: process.env.SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST,
      eventName: process.env.GITHUB_EVENT_NAME, workflowRunId: process.env.GITHUB_RUN_ID, sha: process.env.GITHUB_SHA,
    });
    for (const [key, value] of Object.entries(result)) appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${value}\n`);
    console.log(`TEE First Principles decision verified: ${result.decision}`);
  } catch {
    // Never forward arbitrary response strings to the Actions log parser.
    console.error("::error::First Principles approval, evidence or reviewer verification failed");
    process.exitCode = 1;
  }
}
