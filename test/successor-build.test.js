import assert from "node:assert/strict";
import test from "node:test";
import { canonicalStringify, sha256Digest } from "../src/canonical-json.js";
import { inspectCandidateImageEvidence } from "../src/governance-image-inspection.js";
import { brokerImageFixture } from "./broker-image-fixture.js";
import {
  checkBuildStatements, checkGenesisStatements, fetchBrokerImage, IMAGE_SIGNER_FINGERPRINT, validateComplianceSummary, verifyLaunchForBuild,
} from "../.github/scripts/verify-successor-build.mjs";

const repository = "us-west1-docker.pkg.dev/prod-femled-couple-router/auth-broker/auth-broker-tee";
const imageDigest = sha256Digest("signed image");
const headSha = "1".repeat(40);
const rulesDigest = sha256Digest("rules");
const checks = ["semgrep", "check_routes", "check_secrets", "check_imports", "check_route_integrity",
  "checker_self_tests", "branch_protection", "sbom", "vuln_scan"];
const summary = {
  commit_sha: headSha, workflow_ref: "FemLed/auth-broker-tee/.github/workflows/build-and-attest.yml@refs/heads/master",
  ref: "refs/heads/master", generated_at: "2026-12-20T12:34:56.000Z", compliance_rules_digest: rulesDigest,
  overall_status: "passed", skips: [], failures: [],
  results: Object.fromEntries(checks.map((key) => [key, { status: "passed" }])),
};
const reviewer = { imageDigest: sha256Digest("previous"), lineageDigest: sha256Digest("lineage"), promptDigest: sha256Digest("prompt") };
const adjudicationDigest = sha256Digest("adjudication");
const identity = { summary, headSha, rulesDigest, imageDigest, workflowRunId: "123", buildAttempt: "2", reviewer };

test("the activator fetches only pinned OCI bytes and the reviewer independently verifies both digests", async () => {
  const { config, configText, manifest, manifestText, manifestDigest: image } = brokerImageFixture(headSha);
  const tokenProvider = () => "private-registry-token";
  const base = `https://${repository.replace("/", "/v2/")}`;
  const calls = [];
  const fetchImpl = async (url, init) => {
    assert.equal(init.redirect, "error");
    assert.ok(init.signal);
    assert.equal(init.headers.Authorization, "Bearer private-registry-token");
    calls.push(url);
    return new Response(url.includes("/manifests/") ? manifestText : configText);
  };
  const evidence = await fetchBrokerImage(image, tokenProvider, fetchImpl);
  assert.deepEqual(calls, [`${base}/manifests/${image}`, `${base}/blobs/${manifest.config.digest}`]);
  assert.deepEqual(evidence, { config, manifest, manifestDigest: image, configText, manifestText });
  const inspect = (changes) => inspectCandidateImageEvidence({
    ...evidence, candidateImageReference: `${repository}@${image}`, candidateImageDigest: image,
    sourceBundle: { files: { "src/server.js": "export {};" }, headSha }, requireVerifiedImage: true, ...changes,
  });
  assert.equal((await inspect({})).candidateManifestDigest, image);
  for (const change of [{ manifestText: undefined }, { configText: configText + " " }, { manifest: {} },
    { config: {} }, { manifestDigest: imageDigest }, { candidateImageReference: null },
    { candidateImageReference: "https://other.invalid/image" }, { sourceBundle: { headSha: "b".repeat(40) } }]) {
    await assert.rejects(inspect(change));
  }
  await assert.rejects(fetchBrokerImage("latest", () => assert.fail("Invalid digest"), fetchImpl), /digest/);
  await assert.rejects(fetchBrokerImage(imageDigest, tokenProvider, fetchImpl), /manifest digest/);
  assert.equal(calls.length, 3);
  for (const fail of [
    async () => { throw new Error(tokenProvider()); },
    async () => new Response(tokenProvider(), { status: 302 }),
    async () => new Response(tokenProvider().repeat(250_000)),
  ]) {
    await assert.rejects(fetchBrokerImage(image, tokenProvider, fail), (error) => {
      assert.doesNotMatch(String(error), /private-registry-token/);
      return true;
    });
  }
});

test("the activator and in-enclave reviewer require fixed production TLS and replica-only launch overrides", async () => {
  const good = brokerImageFixture(headSha);
  const build = { imageDigest: good.manifestDigest, headSha };
  const checked = await verifyLaunchForBuild(build, async () => good);
  assert.equal(checked.configDigest, good.manifest.config.digest);
  await assert.rejects(verifyLaunchForBuild({ ...build, imageDigest }, async () => good), /Unexpected image/);
  for (const change of [
    ({ Labels }) => { Labels["org.opencontainers.image.revision"] = "b".repeat(40); },
    ({ Labels }) => { delete Labels["tee.launch_policy.log_redirect"]; },
    ({ Labels }) => { Labels["tee.launch_policy.log_redirect"] = "always"; },
    ({ Labels }) => { Labels["tee.launch_policy.allow_cmd_override"] = "true"; },
    ({ Labels }) => { Labels["tee.launch_policy.allow_env_override"] += ",ACME_RENEWER_DRY_RUN"; },
    ({ Labels }) => { Labels["tee.launch_policy.allow_env_override"] += ",EXTRA"; },
    ({ Env }) => { Env.push("ACME_RENEWER_DRY_RUN=true"); },
    ({ Env }) => { Env.push("NODE_ENV=test"); },
    ({ Env }) => { Env.push("NODE_TLS_REJECT_UNAUTHORIZED=0"); },
    ({ Env }) => { Env.push("NODE_EXTRA_CA_CERTS=/tmp/other.pem"); },
    ({ Env }) => { Env.push("NODE_OPTIONS=--use-openssl-ca"); },
    ({ Env }) => { Env.push("SSL_CERT_FILE=/tmp/other.pem"); },
    ({ Env }) => { Env[1] = "GCP_PROJECT_ID=other-project"; },
    ({ Env }) => { Env[2] = "GCP_PROJECT_NUMBER=123"; },
    ({ Env }) => { Env[3] = Env[3].replace("cryptoKeyVersions/1", "cryptoKeyVersions/2"); },
    ({ Env }) => { Env.push(Env[3]); },
    ({ Env }) => { Env.pop(); },
  ]) {
    const image = brokerImageFixture(headSha, change);
    const candidateImageDigest = image.manifestDigest;
    await assert.rejects(verifyLaunchForBuild({ imageDigest: candidateImageDigest, headSha }, async () => image), /launch policy/);
    await assert.rejects(inspectCandidateImageEvidence({
      ...image, candidateImageReference: `${repository}@${candidateImageDigest}`, candidateImageDigest,
      sourceBundle: { headSha }, requireVerifiedImage: true,
    }), /launch policy/);
  }
});

function statement(attempt = "2") {
  return {
    predicateType: "https://femled.ai/attestations/auth-broker-compliance/v1",
    subject: [{ name: repository, digest: { sha256: imageDigest.slice(7) } }],
    predicate: {
      ...structuredClone(summary), image_reference: repository, image_digest: imageDigest, run_id: "123", run_attempt: attempt,
      reproducible_build: { status: "passed", digest_attempts_matched: 2 },
      cosign_kms_signature: { status: "passed", key_fingerprint: IMAGE_SIGNER_FINGERPRINT, signature_algorithm: "ECDSA_P256_SHA256" },
      tee_first_principles_review: {
        mode: "active-tee", status: "APPROVE", payload_digest: adjudicationDigest,
        image_digest: reviewer.imageDigest, lineage_digest: reviewer.lineageDigest, prompt_digest: reviewer.promptDigest,
      },
    },
  };
}

test("an approved rerun finds the exact signed build among multiple predicates for one digest", () => {
  const selected = statement();
  const report = checkBuildStatements([statement("1"), selected, statement("3")], identity);
  const { summary, ...expected } = identity;
  assert.deepEqual(report, {
    ...expected, adjudicationDigest, complianceSummaryDigest: sha256Digest(canonicalStringify(summary)),
    buildPredicateDigest: sha256Digest(canonicalStringify(selected.predicate)),
  });
  assert.throws(() => checkBuildStatements([statement("1"), statement("3")], identity), /No matching/);
  for (const bad of [{ workflowRunId: "" }, { buildAttempt: "2.0" }, { imageDigest: "latest" }]) {
    assert.throws(() => checkBuildStatements([selected], { ...identity, ...bad }), /identity/);
  }
  for (const invalid of [undefined, {}, { ...reviewer, imageDigest }]) {
    assert.throws(() => checkBuildStatements([selected], { ...identity, reviewer: invalid }), /reviewer pins/);
  }
});

test("a signed push predicate must bind all evidence and the approved signing identities", () => {
  for (const edit of [
    (s) => { s.predicateType = "other"; },
    (s) => { s.subject[0].digest.sha256 = "2".repeat(64); },
    (s) => { s.subject[0].name += "-worker"; },
    (s, p) => { p.image_digest = sha256Digest("another image"); },
    (s, p) => { p.image_reference += "-worker"; },
    (s, p) => { p.commit_sha = "2".repeat(40); },
    (s, p) => { p.ref = "refs/heads/feature"; },
    (s, p) => { p.workflow_ref = "different"; },
    (s, p) => { p.run_id = "122"; },
    (s, p) => { p.run_attempt = "3"; },
    (s, p) => { p.reproducible_build.digest_attempts_matched = 1; },
    (s, p) => { p.cosign_kms_signature.key_fingerprint = "a".repeat(64); },
    (s, p) => { p.cosign_kms_signature.signature_algorithm = "other"; },
    (s, p) => { p.tee_first_principles_review.mode = "genesis"; },
    (s, p) => { p.tee_first_principles_review.status = "REQUEST_CHANGES"; },
    (s, p) => { p.tee_first_principles_review.lineage_digest = sha256Digest("another lineage"); },
    (s, p) => { p.tee_first_principles_review.image_digest = imageDigest; },
    (s, p) => { p.tee_first_principles_review.prompt_digest = sha256Digest("another prompt"); },
    (s, p) => { delete p.tee_first_principles_review.payload_digest; },
    (s, p) => { p.results.semgrep.matches = 3; },
    (s, p) => { p.compliance_rules_digest = sha256Digest("other rules"); },
    (s, p) => { p.additional_evidence = "deleted from download"; },
  ]) {
    const altered = statement();
    edit(altered, altered.predicate);
    assert.throws(() => checkBuildStatements([altered], identity), /No matching/);
  }
  const downloaded = structuredClone(summary);
  downloaded.results.sbom.hash = "edited";
  assert.throws(() => checkBuildStatements([statement()], { ...identity, summary: downloaded }), /No matching/);
});

test("the signed genesis predicate cannot authorize a successor or a different revision", () => {
  const signed = statement();
  assert.throws(() => checkGenesisStatements([signed], identity));
  Object.assign(signed.predicate, {
    schema: "femled.auth_broker_tee.operator_genesis_build.v1",
    build_kind: "operator-approved-genesis",
    workflow_ref: summary.workflow_ref.replace("build-and-attest", "genesis-build"),
  });
  assert.equal(checkGenesisStatements([signed], identity).headSha, headSha);
  assert.throws(() => checkBuildStatements([signed], identity));
  assert.throws(() => checkGenesisStatements([signed], { ...identity, headSha: "a".repeat(40) }));
  assert.throws(() => checkGenesisStatements([signed], { ...identity, imageDigest: sha256Digest("wrong image") }));
  signed.predicate.cosign_kms_signature.key_fingerprint = "1".repeat(64);
  assert.throws(() => checkGenesisStatements([signed], identity));
});

test("the signing gate rejects incomplete, skipped, failed or misattributed compliance results", () => {
  for (const mutate of [
    ...checks.map((key) => (s) => { delete s.results[key]; }),
    (s) => { s.results.sbom.status = "skipped"; }, (s) => { s.results.extra = { status: "failed" }; },
    (s) => { s.skips.push("vuln_scan"); }, (s) => { s.failures.push("branch_protection"); },
    (s) => { s.commit_sha = "a".repeat(40); }, (s) => { s.ref = "refs/pull/1/merge"; },
    (s) => { s.workflow_ref = "other"; }, (s) => { s.compliance_rules_digest = sha256Digest("changed"); },
    (s) => { delete s.generated_at; },
  ]) {
    const tampered = structuredClone(summary);
    mutate(tampered);
    assert.throws(() => validateComplianceSummary(tampered, headSha, rulesDigest), /complete passing/);
  }
});
