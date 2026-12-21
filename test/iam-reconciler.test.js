import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { canonicalStringify, sha256Digest } from "../src/canonical-json.js";
import { createInMemoryGovernanceKeyMaterial } from "../src/governance-crypto.js";
import { auditBrokerIam, auditTlsIam } from "../scripts/audit-tls-iam.mjs";
import { candidateWifPrincipal, PROJECT_ID, SECRET_ACCESSOR_SECRETS } from "../scripts/reconcile-candidate-resource-iam.mjs";
import {
  signGenesisCertificate,
  signSuccessorCertificate,
} from "../src/governance-certificates.js";
import {
  buildTerraformInputs,
  parseArgs,
  renderTerraformVarsJson,
  validateGovernanceManifestForReconciliation,
} from "../scripts/reconcile-active-tee-iam.mjs";

test("IAM reconciler accepts active successor lineage with pinned predecessor", () => {
  const { manifest, successorImageDigest, predecessorLineageDigest } = successorManifest();

  const decision = validateGovernanceManifestForReconciliation(manifest, {
    expectedImageDigest: successorImageDigest,
    pinnedPredecessorLineageDigest: predecessorLineageDigest,
    minGovernanceEpoch: 2,
  });

  assert.equal(decision.status, "accepted");
  assert.equal(decision.activeImageDigest, successorImageDigest);
  assert.equal(decision.predecessorLineageDigest, predecessorLineageDigest);
  assert.equal(decision.epoch, 2);
});

test("IAM reconciler rejects inactive, wrong digest, and non-extending lineage", () => {
  const { manifest, predecessorImageDigest, successorImageDigest, predecessorLineageDigest } = successorManifest();

  assert.throws(
    () => validateGovernanceManifestForReconciliation({
      ...manifest,
      payload: { ...manifest.payload, status: "inactive" },
      payloadDigest: sha256Digest(canonicalStringify({ ...manifest.payload, status: "inactive" })),
    }, { expectedImageDigest: successorImageDigest }),
    /must be active/
  );
  assert.throws(
    () => validateGovernanceManifestForReconciliation(manifest, { expectedImageDigest: predecessorImageDigest }),
    /does not match expected/
  );
  assert.throws(
    () => validateGovernanceManifestForReconciliation(manifest, {
      expectedImageDigest: successorImageDigest,
      pinnedPredecessorLineageDigest: sha256Digest("wrong predecessor"),
    }),
    /does not match pinned/
  );
  assert.throws(
    () => validateGovernanceManifestForReconciliation(genesisManifest(), {
      requireSuccessorLineage: true,
    }),
    /requires successor lineage/
  );
  assert.throws(
    () => validateGovernanceManifestForReconciliation({
      ...manifest,
      payloadDigest: sha256Digest("not the payload"),
    }, { expectedImageDigest: successorImageDigest }),
    /payloadDigest mismatch/
  );
});

test("IAM reconciler emits Terraform inputs that promote active digest and clean candidates", () => {
  const active = digestOf("active-image");
  const stale = digestOf("stale-candidate");
  const inputs = buildTerraformInputs({
    activeImageDigest: active,
    candidateImageDigests: [stale, active, stale],
  });

  assert.deepEqual(inputs, {
    container_image_digest: active,
    candidate_image_digests: [stale],
  });
  assert.equal(renderTerraformVarsJson(inputs), `${JSON.stringify(inputs, null, 2)}\n`);
});

test("IAM reconciler requires explicit image or lineage pin unless overridden", () => {
  assert.throws(
    () => parseArgs(["--skip-verifier"]),
    /requires --expected-image-digest/
  );
  assert.equal(parseArgs(["--allow-unpinned-active", "--skip-verifier"]).allowUnpinnedActive, true);
});

test("writing active Terraform inputs requires the public verified successor and all handoff evidence", () => {
  const pins = [
    ["--expected-image-digest", digestOf("approved")],
    ["--pinned-governance-lineage-digest", digestOf("current")],
    ["--pinned-predecessor-lineage-digest", digestOf("previous")],
    ["--pinned-rules-digest", digestOf("rules")],
    ["--handoff-evidence", "evidence"],
  ];
  for (const write of [["--write-default-tfvars-json"], ["--write-tfvars-json", "local.json"]]) {
    assert.equal(parseArgs([...write, ...pins.flat()]).requireSuccessorLineage, true);
    for (const omitted of pins) {
      assert.throws(() => parseArgs([...write, ...pins.filter((p) => p !== omitted).flat()]), /Verified cutover/);
    }
    for (const args of [["--skip-verifier"], ["--allow-unpinned-active"], ["--verifier-bin", "/bin/true"],
      ["--verifier-dir", "."], ["--tee-url", "https://another.example"]]) {
      assert.throws(() => parseArgs([...write, ...pins.flat(), ...args]), /Verified cutover/);
    }
  }
});

const policy = (...bindings) => ({ etag: "test", bindings });
const active = digestOf("active");
const member = candidateWifPrincipal(active);
const creator = "roles/publicca.externalAccountKeyCreator";
const activator = `serviceAccount:auth-broker-activator@${PROJECT_ID}.iam.gserviceaccount.com`;
const binding = (role, ...members) => ({ role, members });
const otherTee = member.replace("auth-broker-tee-pool", "other-tee-pool");

test("the IAM audit requires exactly the expected unconditional broker Public CA grants", () => {
  const expected = [active, digestOf("staged")];
  const correct = binding(creator, otherTee, ...expected.map(candidateWifPrincipal));
  const check = (...bindings) => auditTlsIam({
    secret: { etag: "empty" }, bucket: policy(), project: policy(...bindings),
  }, expected);
  const good = check(correct);
  assert.equal(good.matches, true);
  assert.equal(good.publicCa.length, 2);
  assert.deepEqual(check(binding(creator, otherTee)).missing, expected.map(candidateWifPrincipal));
  const conditional = check({ ...correct, condition: { expression: "true" } });
  assert.equal(conditional.unexpected.length, 2);
  assert.equal(conditional.missing.length, 2);
  for (const principal of [activator, activator.replace("activator", "tee"), candidateWifPrincipal(digestOf("stale")),
    member.split("/attribute.")[0] + "/*", "allUsers", "allAuthenticatedUsers"]) {
    const report = check(correct, binding(creator, principal));
    assert.equal(report.matches, false);
    assert.equal(report.unexpected[0].member, principal);
  }
});

test("IAM audit detects legacy account, ledger, project and activator access without reading credentials", () => {
  const report = auditTlsIam({
    secret: policy(binding("roles/secretmanager.secretAccessor", member),
      binding("roles/secretmanager.secretVersionAdder", member),
      binding(`projects/${PROJECT_ID}/roles/authBrokerSuccessorSecretIam`, activator)),
    bucket: policy({ ...binding("roles/storage.objectAdmin", member),
      condition: { title: "Ledger objects", expression: "resource.name.startsWith('projects/_/buckets/test/objects/')" } },
    binding(`projects/${PROJECT_ID}/roles/authBrokerSuccessorBucketIam`, activator)),
    project: policy(binding(creator, member), binding("roles/secretmanager.admin", activator),
      binding("roles/storage.admin", member), binding("roles/owner", member), binding("roles/editor", activator),
      binding("roles/serviceusage.serviceUsageConsumer", member)),
  }, [active]);
  assert.equal(report.matches, false);
  assert.equal(report.legacy.length, 9);
  assert.ok(report.legacy.some((b) => b.condition?.title === "Ledger objects" && b.condition.expression.includes("/objects/")));
  assert.deepEqual(report.missing, []);
  const script = fs.readFileSync("scripts/audit-tls-iam.mjs", "utf8");
  assert.doesNotMatch(script, /versions|set-iam-policy|add-iam-policy|remove-iam-policy|objects get/);
});

test("the IAM audit never reports a clean result for incomplete policy reads", () => {
  const inputs = { project: policy(binding(creator, member)), secret: policy(), bucket: policy() };
  for (const key of Object.keys(inputs)) {
    for (const malformed of [null, {}, { bindings: [] }, { etag: "x", bindings: "partial" },
      policy({ role: creator }), policy(binding(creator, null)), policy({ ...binding(creator, member), condition: {} })]) {
      assert.throws(() => auditTlsIam({ ...inputs, [key]: malformed }, [active]), /Invalid/);
    }
  }
  assert.throws(() => auditTlsIam(inputs, ["latest"]), /candidate image digest/);
});

test("the full IAM audit catches stale broker grants and gaps in required access across all 20 policies", () => {
  const vm = activator.replace("auth-broker-activator", "auth-broker-tee");
  const reconciler = activator.replace("auth-broker-activator", "candidate-role-reconciler");
  const role = (suffix) => `projects/${PROJECT_ID}/roles/authBroker${suffix}`;
  const conditional = (grant, expression) => ({ ...grant, condition: { expression } });
  const next = digestOf("candidate");
  const pair = [member, candidateWifPrincipal(next)];
  const stale = candidateWifPrincipal(digestOf("stale"));
  const grants = (role) => binding(role, otherTee, ...pair);
  const signer = "auth-broker-acme-renewer/renewer-governance-signer";
  const job = "auth-broker-candidate-role-reconciler";
  const repair = "auth-broker-tee-repair-worker";
  const stop = ["a", "b"].map((slot) => `resource.name.endsWith('/instances/auth-broker-tee-${slot}-${active.slice(7, 19)}')`);
  const condition = fs.readFileSync("terraform/successor-activation.tf", "utf8").match(/expression = "(api\.getAttribute[^"]+)"/)[1];
  const policies = {
    project: policy(grants(creator), grants("roles/aiplatform.user"), grants("roles/serviceusage.serviceUsageConsumer"),
      binding("roles/datastore.user", vm), binding("roles/logging.logWriter", vm), binding("roles/confidentialcomputing.workloadUser", vm),
      binding(role("SuccessorCompute"), activator), binding(role("CandidateRoleReconcilerStatus"), activator),
      conditional(binding(role("CandidateRoleReconciler"), reconciler), condition),
      conditional(binding(role("ReplicaFailoverStop"), activator), `resource.type == 'compute.googleapis.com/Instance' && (${stop.join(" || ")})`)),
    bucket: policy(), secret: policy(),
    [signer]: policy(grants("roles/cloudkms.viewer"), grants("roles/cloudkms.signerVerifier"), binding(role("SuccessorKmsIam"), activator)),
    "auth-broker-acme-renewer/tls-sealing": policy(),
    "auth-broker-governance/governance-signer": policy(),
    "auth-broker": policy(binding("roles/artifactregistry.reader", vm, activator)),
    [job]: policy(binding(role("CandidateRoleReconcilerInvoker"), activator)),
    [repair]: policy(binding(role("RepairLauncher"), member)),
    ...Object.fromEntries(SECRET_ACCESSOR_SECRETS.map((id) =>
      [id, policy(grants("roles/secretmanager.secretAccessor"), binding(role("SuccessorSecretIam"), activator))])),
  };
  const audit = (input) => auditBrokerIam(input, [active, next]);
  const good = audit(policies);
  assert.equal(good.policiesChecked, 20);
  assert.equal(good.matches, true);
  for (const id of Object.keys(policies)) assert.throws(() => audit({ ...policies, [id]: {} }), /Invalid/);
  for (const [id, grant] of [
    ...SECRET_ACCESSOR_SECRETS.map((id) => [id, binding("roles/secretmanager.secretAccessor", stale)]),
    [signer, binding("roles/cloudkms.signerVerifier", stale)],
    [job, binding(role("RepairLauncher"), member)],
    [job, binding("roles/run.invoker", otherTee)],
    [repair, binding(role("RepairLauncher"), pair[1])],
    ["project", binding(role("RepairLauncher"), member)],
    ["project", binding(role("CandidateRoleReconcilerInvoker"), activator)],
    ["project", binding(role("CandidateRoleReconciler"), reconciler)],
    ["project", conditional(binding("roles/compute.instanceAdmin.v1", stale), "true")],
    ["auth-broker", binding("roles/artifactregistry.reader", member)],
    ["auth-broker", binding(role("SuccessorArtifactIam"), activator)],
    ["auth-broker-acme-renewer/tls-sealing", binding("roles/cloudkms.viewer", member)],
  ]) {
    const result = audit({ ...policies, [id]: policy(...policies[id].bindings, grant) });
    assert.equal(result.matches, false);
    assert.equal(result.otherAccess.unexpected[0].role, grant.role);
  }
  const altered = structuredClone(policies);
  altered[signer].bindings[0].members.pop();
  altered.project.bindings.at(-2).condition.expression += " || true";
  altered.project.bindings.at(-1).condition.expression = "true";
  const result = audit(altered);
  assert.equal(result.matches, false);
  assert.equal(result.otherAccess.missing.length, 3);
  assert.equal(result.otherAccess.unexpected.length, 2);
});

test("IAM reconciler does not contain direct broad IAM mutation commands", () => {
  const script = fs.readFileSync("scripts/reconcile-active-tee-iam.mjs", "utf8");
  assert.doesNotMatch(script, /setIamPolicy/);
  assert.doesNotMatch(script, /add-iam-policy-binding/);
  assert.doesNotMatch(script, /roles\/iam\.serviceAccountAdmin/);
  assert.doesNotMatch(script, /roles\/owner|roles\/editor/);
});

function successorManifest() {
  const predecessorKeys = createInMemoryGovernanceKeyMaterial();
  const successorKeys = createInMemoryGovernanceKeyMaterial();
  const predecessorImageDigest = digestOf("predecessor-image");
  const successorImageDigest = digestOf("successor-image");
  const genesis = signGenesisCertificate({
    keyMaterial: predecessorKeys,
    imageDigest: predecessorImageDigest,
    routeRegistryStatus: {},
    now: new Date("2026-05-10T00:00:00Z"),
  });
  const successor = signSuccessorCertificate({
    keyMaterial: predecessorKeys,
    predecessorEpoch: 1,
    successorEpoch: 2,
    candidateImageDigest: successorImageDigest,
    candidateAttestationDigest: digestOf("candidate-attestation"),
    candidateAttestationNonce: digestOf("activation-nonce"),
    preapprovalPayloadDigest: digestOf("preapproval"),
    successorDecisionPacketDigest: digestOf("successor-decision"),
    successorArbitrationDigest: digestOf("successor-arbitration"),
    successorGovernancePublicKeyPem: successorKeys.governancePublicKeyPem,
    successorGovernanceKeyId: successorKeys.governanceKeyId,
    successorActivationPublicKeyPem: successorKeys.activationPublicKeyPem,
    now: new Date("2026-05-10T00:01:00Z"),
  });
  const lineage = [genesis, successor];
  const predecessorLineageDigest = sha256Digest(canonicalStringify([genesis]));
  const payload = {
    schema: "femled.tee.governance.manifest.v1",
    status: "active",
    epoch: 2,
    governanceKeyId: successorKeys.governanceKeyId,
    imageDigest: successorImageDigest,
    lineage,
    lineageDigest: sha256Digest(canonicalStringify(lineage)),
  };
  return {
    manifest: {
      payload,
      payloadDigest: sha256Digest(canonicalStringify(payload)),
      attestationToken: "test-only",
    },
    predecessorImageDigest,
    successorImageDigest,
    predecessorLineageDigest,
  };
}

function genesisManifest() {
  const keys = createInMemoryGovernanceKeyMaterial();
  const imageDigest = digestOf("genesis-image");
  const genesis = signGenesisCertificate({
    keyMaterial: keys,
    imageDigest,
    routeRegistryStatus: {},
    now: new Date("2026-05-10T00:00:00Z"),
  });
  const lineage = [genesis];
  const payload = {
    schema: "femled.tee.governance.manifest.v1",
    status: "active",
    epoch: 1,
    governanceKeyId: keys.governanceKeyId,
    imageDigest,
    lineage,
    lineageDigest: sha256Digest(canonicalStringify(lineage)),
  };
  return {
    payload,
    payloadDigest: sha256Digest(canonicalStringify(payload)),
    attestationToken: "test-only",
  };
}

function digestOf(value) {
  return sha256Digest(value);
}
