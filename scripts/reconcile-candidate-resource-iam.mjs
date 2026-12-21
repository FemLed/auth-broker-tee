#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export const PROJECT_ID = "prod-femled-couple-router";
export const PROJECT_NUMBER = "125139120897";
export const WIF_POOL_ID = "auth-broker-tee-pool";
export const ARTIFACT_LOCATION = "us-west1";
export const ARTIFACT_REPOSITORY = "auth-broker";

export const SECRET_ACCESSOR_SECRETS = Object.freeze([
  "cloudflare-access-google-oauth-client-id",
  "cloudflare-access-google-oauth-client-secret",
  "auth-broker-hmac-secret",
  "broker-api-key",
  "femled-code-agent-github-app-id",
  "femled-code-agent-github-app-private-key",
  "github-org-webhook-secret",
  "auth-broker-deploy-route-bundle",
  "APNS_COACH_AUTH_KEY_P8",
  "APNS_COACH_AUTH_KEY_ID",
  "APPLE_TEAM_ID",
]);

export const RENEWER_SIGNER_KMS_KEY = Object.freeze({
  keyRing: "auth-broker-acme-renewer",
  key: "renewer-governance-signer",
  location: "us-west1",
});

const VALID_OPERATIONS = new Set(["grant", "revoke"]);

export function parseArgs(argv = process.argv.slice(2)) {
  const options = {
    operation: "",
    candidateImageDigest: "",
    dryRun: false,
    genesis: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) throw new Error(`${arg} requires a value`);
      return argv[i];
    };
    if (arg === "--operation") options.operation = next();
    else if (arg === "--candidate-image-digest") options.candidateImageDigest = next();
    else if (arg === "--dry-run") options.dryRun = true;
    else if (arg === "--genesis") options.genesis = true;
    else if (arg === "--help" || arg === "-h") options.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return options;
}

export function candidateWifPrincipal(candidateImageDigest) {
  if (!isSha256Digest(candidateImageDigest)) {
    throw new Error("candidate image digest must be sha256:<64 lowercase hex chars>");
  }
  return `principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL_ID}/attribute.image_digest/${candidateImageDigest}`;
}

export function buildIamOperations({ operation, candidateImageDigest }) {
  if (!VALID_OPERATIONS.has(operation)) {
    throw new Error("operation must be grant or revoke");
  }
  const member = candidateWifPrincipal(candidateImageDigest);
  const secretCommand = operation === "grant"
    ? "add-iam-policy-binding"
    : "remove-iam-policy-binding";
  return [
    ...SECRET_ACCESSOR_SECRETS.map((secret) => ({
      kind: "secret",
      resource: secret,
      role: "roles/secretmanager.secretAccessor",
      command: [
        "secrets",
        secretCommand,
        secret,
        `--project=${PROJECT_ID}`,
        `--member=${member}`,
        "--role=roles/secretmanager.secretAccessor",
        "--condition=None",
        "--quiet",
      ],
    })),
    // DNS-01 still needs the renewer signer. The constrained project-role
    // reconciler supplies Public CA access. No account secret or bucket IAM.
    kmsKeyGrant(RENEWER_SIGNER_KMS_KEY, "roles/cloudkms.signerVerifier", secretCommand, member),
    kmsKeyGrant(RENEWER_SIGNER_KMS_KEY, "roles/cloudkms.viewer", secretCommand, member),
  ];
}

function kmsKeyGrant(keySpec, role, command, member) {
  return {
    kind: "kmsKey",
    resource: `${keySpec.keyRing}/${keySpec.key}`,
    role,
    command: [
      "kms", "keys", command, keySpec.key,
      `--keyring=${keySpec.keyRing}`,
      `--location=${keySpec.location}`,
      `--project=${PROJECT_ID}`,
      `--member=${member}`,
      `--role=${role}`,
      "--condition=None",
      "--quiet",
    ],
  };
}

export function isSha256Digest(value) {
  return typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
}

function runGcloud(args) {
  const result = spawnSync("gcloud", args, { encoding: "utf8", timeout: 60_000, stdio: "ignore" });
  if (result.status !== 0) {
    throw new Error(`gcloud ${args[0]} IAM reconciliation failed`);
  }
}

function usage() {
  return `Usage: node scripts/reconcile-candidate-resource-iam.mjs --operation <grant|revoke> --candidate-image-digest <sha256:digest> [--dry-run] [--genesis]
  --genesis  accepted for compatibility; a genesis candidate gets the same bindings as a successor (no governance key or capsule access).`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const options = parseArgs();
    if (options.help) {
      console.log(usage());
      process.exit(0);
    }
    const operations = buildIamOperations(options);
    const report = {
      schema: "femled.auth_broker.candidate_resource_iam_reconciliation.v1",
      operation: options.operation,
      candidateImageDigest: options.candidateImageDigest,
      candidateMember: candidateWifPrincipal(options.candidateImageDigest),
      dryRun: options.dryRun,
      genesis: options.genesis,
      operations: operations.map(({ command, ...summary }) => summary),
    };
    if (!options.dryRun) {
      const failures = [];
      for (const op of operations) {
        try {
          runGcloud(op.command);
        } catch (error) {
          if (options.operation === "grant") throw error;
          failures.push(`${op.resource} (${op.role})`);
        }
      }
      if (failures.length) throw new Error(`Check candidate IAM removal for: ${failures.join(", ")}`);
    }
    console.log(JSON.stringify(report, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
