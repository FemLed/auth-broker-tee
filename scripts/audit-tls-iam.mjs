#!/usr/bin/env node
// Read IAM policies only. Never access a secret version or a storage object.
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import {
  ARTIFACT_LOCATION, ARTIFACT_REPOSITORY, buildIamOperations, candidateWifPrincipal,
  PROJECT_ID, PROJECT_NUMBER, RENEWER_SIGNER_KMS_KEY, SECRET_ACCESSOR_SECRETS, WIF_POOL_ID,
} from "./reconcile-candidate-resource-iam.mjs";

const SECRET = "auth-broker-tee-acme-account-key";
const BUCKET = `gs://${PROJECT_ID}-auth-broker-tee-governance-capsules`;
const PUBLIC_CA = "roles/publicca.externalAccountKeyCreator";
const POOL = `/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL_ID}/`;
const BROKER_ACCOUNTS = ["auth-broker-tee", "auth-broker-activator", "candidate-role-reconciler"]
  .map((name) => `serviceAccount:${name}@${PROJECT_ID}.iam.gserviceaccount.com`);
const [VM, ACTIVATOR, RECONCILER] = BROKER_ACCOUNTS;
const REPAIR_JOB = "auth-broker-tee-repair-worker";
const IAM_JOB = "auth-broker-candidate-role-reconciler";
const SIGNER = `${RENEWER_SIGNER_KMS_KEY.keyRing}/${RENEWER_SIGNER_KMS_KEY.key}`;
const customRole = (role) => `projects/${PROJECT_ID}/roles/authBroker${role}`;
const RECONCILER_CONDITION = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/aiplatform.user', 'roles/serviceusage.serviceUsageConsumer', 'roles/publicca.externalAccountKeyCreator'])";

function brokerMember(member) {
  return member.includes(POOL) || BROKER_ACCOUNTS.includes(member)
    || member === "allUsers" || member === "allAuthenticatedUsers";
}

function bindings(resource, policy, includeAll = false) {
  // An empty IAM policy may omit bindings. Never mistake an unreadable
  // resource, a partial response or an unexpected binding for a clean audit.
  if (typeof policy?.etag !== "string" || !policy.etag || (policy.bindings !== undefined && !Array.isArray(policy.bindings))) {
    throw new Error(`Invalid ${resource} IAM policy`);
  }
  return (policy.bindings || []).flatMap(({ role, members, condition }) => {
    if (typeof role !== "string" || !role || !Array.isArray(members) || !members.length
        || members.some((member) => typeof member !== "string" || !member)
        || (condition !== undefined && (typeof condition?.expression !== "string" || !condition.expression.trim()))) {
      throw new Error(`Invalid ${resource} binding`);
    }
    return members.filter((member) => includeAll || brokerMember(member)).map((member) => ({
      resource, member, role, ...(condition ? { condition } : {}),
    }));
  });
}

export function auditTlsIam({ secret, bucket, project }, expectedDigests = []) {
  const expected = [...new Set(expectedDigests.map(candidateWifPrincipal))];
  const projectBindings = bindings("project", project);
  const legacy = [
    ...bindings(SECRET, secret),
    ...bindings(BUCKET, bucket),
    ...projectBindings.filter(({ role }) =>
      /^roles\/(secretmanager\.|storage\.|owner$|editor$)/.test(role) || /authBrokerSuccessor(Secret|Bucket)Iam$/.test(role)),
  ];
  const publicCa = projectBindings.filter(({ role }) => role === PUBLIC_CA);
  const unexpected = publicCa.filter(({ member, condition }) => condition || !expected.includes(member));
  const missing = expected.filter((required) => !publicCa.some(({ member, condition }) => member === required && !condition));
  return {
    project: PROJECT_ID, scope: "tls", legacy, publicCa, unexpected, missing,
    matches: !legacy.length && !unexpected.length && !missing.length,
  };
}

// Check the rest of the broker's direct grants after a handoff. A digest
// absent from the account and ledger can still retain bootstrap or DNS access.
// Inspect every direct member on the two dedicated jobs, including identities
// outside the broker pool. Shared resources have other legitimate users.
const EXTRA_POLICIES = new Map([
  ...SECRET_ACCESSOR_SECRETS.map((id) => [id, ["secrets", "get-iam-policy", id]]),
  ...[SIGNER, "auth-broker-acme-renewer/tls-sealing", "auth-broker-governance/governance-signer"].map((id) => {
    const [ring, key] = id.split("/");
    return [id, ["kms", "keys", "get-iam-policy", key, `--keyring=${ring}`, `--location=${ARTIFACT_LOCATION}`]];
  }),
  [ARTIFACT_REPOSITORY, ["artifacts", "repositories", "get-iam-policy", ARTIFACT_REPOSITORY, `--location=${ARTIFACT_LOCATION}`]],
  ...[REPAIR_JOB, IAM_JOB].map((job) => [job, ["run", "jobs", "get-iam-policy", job, `--region=${ARTIFACT_LOCATION}`]]),
]);

function expectedAccess(digests) {
  const expected = [];
  const need = (resource, member, role, expression) =>
    expected.push({ resource, member, role, ...(expression ? { condition: { expression } } : {}) });
  const unique = [...new Set(digests)];
  for (const candidateImageDigest of unique) {
    const principal = candidateWifPrincipal(candidateImageDigest);
    for (const { resource, role } of buildIamOperations({ candidateImageDigest, operation: "grant" })) {
      need(resource, principal, role);
    }
    need("project", principal, "roles/aiplatform.user");
    need("project", principal, "roles/serviceusage.serviceUsageConsumer");
  }
  for (const secret of SECRET_ACCESSOR_SECRETS) need(secret, ACTIVATOR, customRole("SuccessorSecretIam"));
  need(SIGNER, ACTIVATOR, customRole("SuccessorKmsIam"));
  need(ARTIFACT_REPOSITORY, ACTIVATOR, "roles/artifactregistry.reader");
  need(ARTIFACT_REPOSITORY, VM, "roles/artifactregistry.reader");
  for (const role of ["roles/confidentialcomputing.workloadUser", "roles/logging.logWriter", "roles/datastore.user"]) {
    need("project", VM, role);
  }
  need("project", ACTIVATOR, customRole("SuccessorCompute"));
  need("project", ACTIVATOR, customRole("CandidateRoleReconcilerStatus"));
  need("project", RECONCILER, customRole("CandidateRoleReconciler"), RECONCILER_CONDITION);
  need(IAM_JOB, ACTIVATOR, customRole("CandidateRoleReconcilerInvoker"));
  if (unique.length) {
    const active = unique[0];
    const slots = ["a", "b"].map((slot) => `resource.name.endsWith('/instances/auth-broker-tee-${slot}-${active.slice(7, 19)}')`);
    need("project", ACTIVATOR, customRole("ReplicaFailoverStop"),
      `resource.type == 'compute.googleapis.com/Instance' && (${slots.join(" || ")})`);
    need(REPAIR_JOB, candidateWifPrincipal(active), customRole("RepairLauncher"));
  }
  return expected;
}

export function auditBrokerIam(policies, digests = []) {
  const tls = auditTlsIam(policies, digests);
  const actual = [
    ...bindings("project", policies.project).filter(({ role }) => role !== PUBLIC_CA),
    ...[...EXTRA_POLICIES.keys()].flatMap((id) => bindings(id, policies[id], id === REPAIR_JOB || id === IAM_JOB)),
  ];
  const missing = expectedAccess(digests);
  const unexpected = [];
  for (const grant of actual) {
    const index = missing.findIndex((expected) => grant.resource === expected.resource && grant.member === expected.member
      && grant.role === expected.role && grant.condition?.expression === expected.condition?.expression);
    if (index < 0) unexpected.push(grant);
    else missing.splice(index, 1);
  }
  return {
    ...tls, scope: "broker", policiesChecked: EXTRA_POLICIES.size + 3, expectedDigests: digests,
    otherAccess: { unexpected, missing },
    matches: Boolean(digests.length && tls.matches && !unexpected.length && !missing.length),
  };
}

function readPolicy(args) {
  // All arguments are fixed here. The supplied digests are used only for
  // local comparison. The Windows SDK entry point is a command file.
  const command = process.platform === "win32" ? ["cmd.exe", "/d", "/c", "gcloud.cmd"] : ["gcloud"];
  const result = spawnSync(command[0], [
    ...command.slice(1), ...args, `--project=${PROJECT_ID}`, "--format=json", "--quiet",
  ], { encoding: "utf8", timeout: 60_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.status !== 0) throw new Error(`Unable to read ${args[0]} IAM policy`);
  return JSON.parse(result.stdout);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const full = process.argv[2] === "--full";
    const expected = process.argv.slice(full ? 3 : 2);
    expected.forEach(candidateWifPrincipal);
    const policies = {
      secret: readPolicy(["secrets", "get-iam-policy", SECRET]),
      bucket: readPolicy(["storage", "buckets", "get-iam-policy", BUCKET]),
      project: readPolicy(["projects", "get-iam-policy", PROJECT_ID]),
    };
    if (full) {
      for (const [name, command] of EXTRA_POLICIES) policies[name] = readPolicy(command);
    }
    const report = full ? auditBrokerIam(policies, expected) : auditTlsIam(policies, expected);
    console.log(JSON.stringify(report, null, 2));
    if (!report.matches) process.exitCode = 1;
  } catch {
    console.error("Incomplete IAM audit. Check the SHA-256 digests and read access to every policy in the selected scope.");
    process.exitCode = 2;
  }
}
