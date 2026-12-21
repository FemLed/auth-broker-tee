import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  buildIamOperations,
  candidateWifPrincipal,
  SECRET_ACCESSOR_SECRETS,
} from "../scripts/reconcile-candidate-resource-iam.mjs";

const DIGEST = "sha256:" + "a".repeat(64);

test("candidate resource IAM script constructs only expected bindings", () => {
  const operations = buildIamOperations({
    operation: "grant",
    candidateImageDigest: DIGEST,
  });
  const member = candidateWifPrincipal(DIGEST);

  // Only the activator reads OCI evidence. The VM launcher pulls the image.
  assert.equal(operations.length, SECRET_ACCESSOR_SECRETS.length + 2);
  assert.ok(operations.every((operation) => operation.command.some((part) => part === `--member=${member}`)));

  const secretAccessorOps = operations.filter((operation) => operation.role === "roles/secretmanager.secretAccessor");
  assert.deepEqual(secretAccessorOps.map((operation) => operation.resource), [...SECRET_ACCESSOR_SECRETS]);
  const allowlist = JSON.parse(readFileSync(".compliance/secrets-allowlist.json", "utf8"));
  assert.deepEqual(SECRET_ACCESSOR_SECRETS, Object.values(allowlist.read));
  assert.deepEqual(allowlist.aux_read, {});
  assert.deepEqual(allowlist.write, {});
  assert.doesNotMatch(JSON.stringify(operations), /tls|acme-account-key|secretVersionAdder|storage\.|bucket/);

  // The only KMS grants a successor candidate gets are the renewer signer
  // (signerVerifier + viewer). The retired tls-sealing key and the
  // governance-signer (genesis-only) must NOT appear.
  const kmsOps = operations.filter((operation) => operation.kind === "kmsKey");
  assert.equal(kmsOps.length, 2);
  assert.ok(kmsOps.every((operation) => /renewer-governance-signer$/.test(operation.resource)),
    "successor candidate KMS grants must be the renewer signer only");
  assert.deepEqual(
    kmsOps.map((operation) => operation.role).sort(),
    ["roles/cloudkms.signerVerifier", "roles/cloudkms.viewer"],
  );
  assert.ok(!operations.some((operation) => /tls-sealing/.test(operation.resource)),
    "the retired tls-sealing key must never be granted to a candidate");
  assert.ok(!operations.some((operation) => /tls-capsule/.test(operation.resource)),
    "there is no TLS capsule to grant object access to");
  assert.ok(!operations.some((operation) => /\/governance-signer$/.test(operation.resource)),
    "no candidate is granted the retired KMS governance signer");

  assert.ok(operations.every((op) => ["kmsKey", "secret"].includes(op.kind) && op.command.includes("--condition=None")));
  const revoke = buildIamOperations({ operation: "revoke", candidateImageDigest: DIGEST });
  assert.deepEqual(revoke, operations.map((op) => ({
    ...op, command: op.command.map((arg) => arg === "add-iam-policy-binding" ? "remove-iam-policy-binding" : arg),
  })));
});

test("a genesis candidate gets exactly the successor bindings: no governance key or capsule access", () => {
  const successor = buildIamOperations({ operation: "grant", candidateImageDigest: DIGEST });
  const genesis = buildIamOperations({ operation: "grant", candidateImageDigest: DIGEST, genesis: true });
  assert.deepEqual(genesis, successor);
  assert.ok(!genesis.some((operation) => /\/governance-signer$|capsules\/latest-pointer/.test(operation.resource)));
});

test("candidate resource IAM script rejects arbitrary operations and invalid digests", () => {
  assert.throws(
    () => buildIamOperations({ operation: "set-owner", candidateImageDigest: DIGEST }),
    /operation must be grant or revoke/
  );
  assert.throws(
    () => candidateWifPrincipal("sha256:" + "g".repeat(64)),
    /candidate image digest/
  );
});

function dryRun(overrides) {
  return spawnSync("bash", ["scripts/reconcile-candidate-project-roles.sh"], {
    encoding: "utf8",
    env: {
      ...process.env,
      DRY_RUN: "true",
      RECONCILE_OPERATION: "grant",
      CANDIDATE_IMAGE_DIGEST: DIGEST,
      ...overrides,
    },
  });
}

test("project role grant and revoke pin only the broker WIF digest, including Public CA", () => {
  for (const operation of ["grant", "revoke"]) {
    const result = dryRun({ RECONCILE_OPERATION: operation });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.operation, operation);
    assert.deepEqual(report.roles, [
      "roles/aiplatform.user",
      "roles/serviceusage.serviceUsageConsumer",
      "roles/publicca.externalAccountKeyCreator",
    ]);
    assert.equal(report.candidateImageDigest, DIGEST);
    assert.equal(report.memberDigest, "sha256:" + createHash("sha256").update(candidateWifPrincipal(DIGEST)).digest("hex"));
  }
});

test("candidate project role reconciler rejects invalid operations, digests and job overrides", () => {
  const invalidOperation = dryRun({ RECONCILE_OPERATION: "owner" });
  assert.notEqual(invalidOperation.status, 0);
  assert.match(invalidOperation.stderr, /grant or revoke/);

  const invalidDigest = dryRun({ CANDIDATE_IMAGE_DIGEST: "latest" });
  assert.notEqual(invalidDigest.status, 0);
  assert.match(invalidDigest.stderr, /sha256/);
  for (const name of ["PROJECT_ID", "PROJECT_NUMBER", "WIF_POOL_ID"]) {
    const result = dryRun({ [name]: "other" });
    assert.equal(result.status, 64);
    assert.match(result.stderr, /fixed auth-broker/);
  }
});

test("Terraform keeps GTS access on promotion and preserves the historical secret and locked bucket", () => {
  const acme = readFileSync("terraform/acme-renewer.tf", "utf8");
  const main = readFileSync("terraform/main.tf", "utf8");
  const job = readFileSync("terraform/successor-activation.tf", "utf8");
  const bucket = readFileSync("terraform/governance-state-capsule.tf", "utf8");
  assert.match(main, /service\s*=\s*"publicca.googleapis.com"/);
  assert.match(main, /broker_wif_principals\s*=\s*toset\(concat\(\[local\.wif_principal\], local\.candidate_wif_principals\)\)/);
  assert.match(acme, /for_each\s*=\s*local\.broker_wif_principals[^}]+roles\/publicca\.externalAccountKeyCreator[^}]+member\s*=\s*each\.value/);
  assert.doesNotMatch(main, /candidate_wif_artifact_reader|google_project_iam_member" "broker_artifact_reader/);
  assert.match(main, /google_artifact_registry_repository_iam_member" "broker_artifact_reader"/);
  assert.match(acme, /removed\s*\{\s*from = google_secret_manager_secret\.acme_account_key\s*lifecycle\s*\{\s*destroy = false/);
  assert.match(acme, /condition\s*=\s*!local\.legacy_broker_serving/);
  assert.equal(main.match(/accepted_image_signer_celset\}\.exists\(/g).length, 2);
  assert.doesNotMatch(main, /enforce_signed_image_in_wif\s*\?/);
  assert.match(bucket, /prevent_destroy = true/);
  assert.match(bucket, /is_locked\s*=\s*true/);
  assert.doesNotMatch(main + job + acme + bucket, /secretVersionAdder|tls_mint_log|storage\.objectAdmin|storage\.buckets\.setIamPolicy/);
  assert.match(job, /command\s*=\s*\[\s*"\/usr\/bin\/env", "-i",[^]+?"\/bin\/bash", "-ceu",.*reconcile-candidate-project-roles\.sh/);
  const genesis = readFileSync("scripts/promote-genesis.sh", "utf8");
  assert.match(genesis, /audit-tls-iam\.mjs/);
  assert.match(genesis, /SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST/);
  assert.doesNotMatch(genesis, /retire-digest|variable (delete|set)|set-iam-policy|remove-iam-policy-binding/);
});
