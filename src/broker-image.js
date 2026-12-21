// The activator reads the exact OCI bytes. A successor review can authenticate
// them again in the enclave without giving either broker registry credentials.
import { sha256Digest } from "./canonical-json.js";

export const BROKER_REGISTRY = "us-west1-docker.pkg.dev";
export const BROKER_IMAGE_PATH = "prod-femled-couple-router/auth-broker/auth-broker-tee";
export const BROKER_IMAGE_REPOSITORY = `${BROKER_REGISTRY}/${BROKER_IMAGE_PATH}`;
export const REPLICA_OVERRIDES = Object.freeze(["REPLICA_ROLE", "REPLICA_PEER_URL", "REPLICA_PEER_INSTANCE"]);
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const ISSUANCE_ENV = [
  "NODE_ENV=production",
  "GCP_PROJECT_ID=prod-femled-couple-router",
  "GCP_PROJECT_NUMBER=125139120897",
  "RENEWER_KMS_SIGNER_KEY_VERSION=projects/prod-femled-couple-router/locations/us-west1/keyRings/auth-broker-acme-renewer/cryptoKeys/renewer-governance-signer/cryptoKeyVersions/1",
  "ACME_RENEWER_ENABLED=true",
];

function hasIssuancePolicy(env) {
  if (!Array.isArray(env) || env.some((entry) => typeof entry !== "string")) return false;
  // Reject duplicate definitions, alternate signer/project settings, and
  // baked-in changes to Node's TLS verification or trust store.
  const settings = env.filter((entry) =>
    /^(?:ACME_|RENEWER_|GCP_PROJECT_|NODE_(?:ENV|OPTIONS|EXTRA_CA_CERTS|TLS_REJECT_UNAUTHORIZED|USE_SYSTEM_CA)=|SSL_CERT_(?:DIR|FILE)=)/.test(entry));
  return settings.length === ISSUANCE_ENV.length && ISSUANCE_ENV.every((entry) => settings.includes(entry));
}

function checkedJson(text, digest, kind) {
  if (typeof text !== "string" || !DIGEST.test(digest) || sha256Digest(text) !== digest) {
    throw new Error(`Broker image ${kind} digest mismatch`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`Invalid broker image ${kind}`);
  }
}

export function checkedManifest(manifestText, imageDigest) {
  const manifest = checkedJson(manifestText, imageDigest, "manifest");
  if (manifest?.schemaVersion !== 2 || !DIGEST.test(manifest.config?.digest)) {
    throw new Error("Missing broker image config digest");
  }
  return manifest;
}

export function verifyBrokerImage({ imageDigest, manifestText, configText }) {
  const manifest = checkedManifest(manifestText, imageDigest);
  const config = checkedJson(configText, manifest.config.digest, "config");
  const revision = config?.config?.Labels?.["org.opencontainers.image.revision"];
  if (typeof revision !== "string" || !/^[a-f0-9]{40}$/.test(revision)) {
    throw new Error("Missing broker image revision");
  }
  return { manifest, manifestDigest: imageDigest, config, manifestText, configText };
}

// Check the signed image before granting it any WIF access, and again inside
// the reviewer. A running VM's env_override claim only lists the overrides
// actually requested on that VM, not everything the image permits.
export function assertGtsLaunchPolicy(image, revision) {
  const { Labels: labels, Env: env } = image.config.config;
  if (labels["org.opencontainers.image.revision"] !== revision
      || labels["tee.launch_policy.log_redirect"] !== "never"
      || labels["tee.launch_policy.allow_cmd_override"] !== "false"
      || labels["tee.launch_policy.allow_env_override"] !== REPLICA_OVERRIDES.join(",")
      || !hasIssuancePolicy(env)) {
    throw new Error("Unexpected broker image revision or GTS launch policy");
  }
}
