#!/usr/bin/env node
// A rerun authorizes an existing push build. Check the signed predicate for
// that build attempt, even when other attestations exist for the same digest.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { canonicalStringify, sha256Digest } from "../../src/canonical-json.js";
import {
  assertGtsLaunchPolicy, BROKER_IMAGE_PATH, BROKER_IMAGE_REPOSITORY as REPOSITORY, BROKER_REGISTRY, checkedManifest, verifyBrokerImage,
} from "../../src/broker-image.js";
import { readBoundedText } from "../../src/http-helpers.js";

const WORKFLOW = "FemLed/auth-broker-tee/.github/workflows/build-and-attest.yml@refs/heads/master";
const GENESIS_WORKFLOW = "FemLed/auth-broker-tee/.github/workflows/genesis-build.yml@refs/heads/master";
const PREDICATE_TYPE = "https://femled.ai/attestations/auth-broker-compliance/v1";
// Keep in sync with the approved production WIF signer. Rotate explicitly
// with the two WIF providers (SUPPLY_CHAIN_BOOTSTRAP.md).
export const IMAGE_SIGNER_FINGERPRINT = "e41658834408211a32fb97a2859d7ab1db9d5a508804da09334f36f7bab76f73";
const CHECKS = ["semgrep", "check_routes", "check_secrets", "check_imports", "check_route_integrity",
  "checker_self_tests", "branch_protection", "sbom", "vuln_scan"];
const isDigest = (value) => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
const digest = (value) => sha256Digest(canonicalStringify(value));

// Only the activator reads OCI evidence. The enclave can verify the same bytes
// against the proposed (or hardware-attested genesis) digest without IAM.
function registryToken() {
  const command = process.platform === "win32" ? ["cmd.exe", "/d", "/c", "gcloud.cmd"] : ["gcloud"];
  return execFileSync(command[0], [...command.slice(1), "auth", "print-access-token"], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000,
  }).trim();
}

export async function fetchBrokerImage(imageDigest, tokenProvider = registryToken, fetchImpl = fetch) {
  if (!isDigest(imageDigest)) throw new Error("Invalid broker image digest");
  let token;
  try {
    token = await tokenProvider();
    if (!token) throw new Error();
  } catch {
    throw new Error("Missing registry credential");
  }
  const get = async (path, headers = {}) => {
    let response;
    try {
      response = await fetchImpl(`https://${BROKER_REGISTRY}/v2/${BROKER_IMAGE_PATH}/${path}`, {
        headers: { ...headers, Authorization: `Bearer ${token}` },
        redirect: "error", signal: AbortSignal.timeout(30_000),
      });
    } catch {
      throw new Error("Broker registry request failed");
    }
    if (!response.ok) throw new Error(`Broker registry request failed (${response.status})`);
    const text = await readBoundedText(response, 4 * 1024 * 1024);
    if (!text) throw new Error("Missing or oversized broker registry response");
    return text;
  };
  const manifestText = await get(`manifests/${imageDigest}`, {
    Accept: "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
  });
  const manifest = checkedManifest(manifestText, imageDigest);
  const configText = await get(`blobs/${manifest.config.digest}`);
  return verifyBrokerImage({ imageDigest, manifestText, configText });
}

export async function verifyLaunchForBuild(build, readImage = fetchBrokerImage) {
  const image = await readImage(build.imageDigest);
  if (image.manifestDigest !== build.imageDigest) throw new Error("Unexpected image for approved build");
  assertGtsLaunchPolicy(image, build.headSha);
  return { ...build, configDigest: image.manifest.config.digest };
}

export function validateComplianceSummary(summary, headSha, rulesDigest) {
  if (!/^[a-f0-9]{40}$/.test(headSha) || summary?.commit_sha !== headSha
      || summary.ref !== "refs/heads/master" || summary.workflow_ref !== WORKFLOW
      || !isDigest(rulesDigest) || summary.compliance_rules_digest !== rulesDigest
      || summary.overall_status !== "passed" || !Number.isFinite(Date.parse(summary.generated_at))
      || !Array.isArray(summary.skips) || summary.skips.length
      || !Array.isArray(summary.failures) || summary.failures.length
      || !CHECKS.every((name) => summary.results?.[name]?.status === "passed")
      || !Object.values(summary.results).every((check) => check?.status === "passed")) {
    throw new Error("Require complete passing compliance evidence for this exact master push");
  }
}

export function checkBuildStatements(statements, { summary, imageDigest, headSha, workflowRunId, buildAttempt, rulesDigest, reviewer }) {
  validateComplianceSummary(summary, headSha, rulesDigest);
  if (!isDigest(imageDigest) || !/^[1-9]\d*$/.test(workflowRunId) || !/^[1-9]\d*$/.test(buildAttempt)) {
    throw new Error("Missing push build identity");
  }
  if (![reviewer?.imageDigest, reviewer?.lineageDigest, reviewer?.promptDigest].every(isDigest)
      || reviewer.imageDigest === imageDigest) throw new Error("Missing distinct serving reviewer pins");
  for (const statement of statements) {
    const p = statement.predicate;
    const review = p?.tee_first_principles_review;
    if (statement.predicateType !== PREDICATE_TYPE
        || !Array.isArray(statement.subject) || statement.subject.length !== 1
        || statement.subject[0]?.name !== REPOSITORY || statement.subject[0]?.digest?.sha256 !== imageDigest.slice(7)
        || p?.image_reference !== REPOSITORY || p.image_digest !== imageDigest
        || p.run_id !== workflowRunId || p.run_attempt !== buildAttempt
        || p.reproducible_build?.status !== "passed" || p.reproducible_build.digest_attempts_matched !== 2
        || p.cosign_kms_signature?.status !== "passed" || p.cosign_kms_signature.key_fingerprint !== IMAGE_SIGNER_FINGERPRINT
        || p.cosign_kms_signature.signature_algorithm !== "ECDSA_P256_SHA256"
        || review?.mode !== "active-tee" || review.status !== "APPROVE" || !isDigest(review.payload_digest)
        || review.image_digest !== reviewer.imageDigest || review.lineage_digest !== reviewer.lineageDigest
        || review.prompt_digest !== reviewer.promptDigest) continue;
    // The signing job augments the exact summary with these seven fields.
    // Compare both ways: deleting a field from the download must also fail.
    const signedSummary = { ...p };
    for (const key of ["image_reference", "image_digest", "run_id", "run_attempt", "reproducible_build",
      "cosign_kms_signature", "tee_first_principles_review"]) delete signedSummary[key];
    if (digest(signedSummary) !== digest(summary)) continue;
    return {
      imageDigest, workflowRunId, buildAttempt, headSha, rulesDigest,
      reviewer, adjudicationDigest: review.payload_digest,
      complianceSummaryDigest: digest(summary), buildPredicateDigest: digest(p),
    };
  }
  throw new Error("No matching signed build and compliance predicate");
}

function verifiedStatements({ imageDigest, headSha }, workflow, event, cosign) {
  if (!isDigest(imageDigest) || !/^[a-f0-9]{40}$/.test(headSha)) throw new Error("Invalid build pins");
  const args = [
    "--certificate-identity", `https://github.com/${workflow}`,
    "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
    "--certificate-github-workflow-trigger", event, "--certificate-github-workflow-sha", headSha,
    "--output", "json", `${REPOSITORY}@${imageDigest}`,
  ];
  const run = (...cmd) => execFileSync(cosign, [...cmd, ...args], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000, maxBuffer: 16 * 1024 * 1024,
  });
  run("verify");
  const envelopes = run("verify-attestation", "--type", PREDICATE_TYPE);
  return envelopes.trim().split(/\r?\n/).map((line) =>
    JSON.parse(Buffer.from(JSON.parse(line).payload, "base64").toString("utf8")));
}

export function verifySuccessorBuild(options, cosign = "cosign") {
  validateComplianceSummary(options.summary, options.headSha, options.rulesDigest);
  return checkBuildStatements(verifiedStatements(options, WORKFLOW, "push", cosign), options);
}

// A genesis predicate can never satisfy checkBuildStatements. It belongs
// only to the separately reviewed, empty-lineage ceremony.
export function checkGenesisStatements(statements, { imageDigest, headSha }) {
  const signed = statements.find(({ subject, predicateType, predicate: p }) =>
    predicateType === PREDICATE_TYPE && subject?.length === 1
    && subject[0].name === REPOSITORY && subject[0].digest?.sha256 === imageDigest.slice(7)
    && p?.schema === "femled.auth_broker_tee.operator_genesis_build.v1" && p.build_kind === "operator-approved-genesis"
    && p.image_reference === REPOSITORY && p.image_digest === imageDigest && p.commit_sha === headSha
    && p.workflow_ref === GENESIS_WORKFLOW && /^[1-9]\d*$/.test(p.run_id)
    && p.cosign_kms_signature?.status === "passed" && p.cosign_kms_signature.key_fingerprint === IMAGE_SIGNER_FINGERPRINT
    && p.cosign_kms_signature.signature_algorithm === "ECDSA_P256_SHA256");
  if (!signed) throw new Error("Missing signed genesis build");
  return { imageDigest, headSha, buildPredicateDigest: digest(signed.predicate), workflowRunId: signed.predicate.run_id };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { GITHUB_SHA: headSha, GITHUB_RUN_ID: workflowRunId } = process.env;
    if (process.argv[2] === "--genesis") {
      if (process.env.GITHUB_WORKFLOW_REF !== "FemLed/auth-broker-tee/.github/workflows/operator-genesis.yml@refs/heads/master"
          || process.env.GITHUB_EVENT_NAME !== "workflow_dispatch") throw new Error();
      const pins = { headSha, imageDigest: process.argv[3] };
      const statements = verifiedStatements(pins, GENESIS_WORKFLOW, "workflow_dispatch", "cosign");
      const build = checkGenesisStatements(statements, pins);
      console.log(JSON.stringify(await verifyLaunchForBuild(build), null, 2));
    } else {
      const [file, rulesDigest, imageDigest, buildAttempt] = process.argv.slice(2);
      const summary = JSON.parse(readFileSync(file, "utf8"));
      if (process.argv.length === 4) validateComplianceSummary(summary, headSha, rulesDigest);
      else {
        const build = verifySuccessorBuild({
          summary, imageDigest, headSha, workflowRunId, buildAttempt, rulesDigest,
          reviewer: {
            imageDigest: process.env.PREDECESSOR_IMAGE_DIGEST,
            lineageDigest: process.env.PREDECESSOR_LINEAGE_DIGEST,
            promptDigest: process.env.FIRST_PRINCIPLES_EXPECTED_PROMPT_DIGEST,
          },
        });
        console.log(JSON.stringify(await verifyLaunchForBuild(build), null, 2));
      }
    }
  } catch {
    console.error("Could not verify the build, signing identity or required evidence");
    process.exitCode = 1;
  }
}
