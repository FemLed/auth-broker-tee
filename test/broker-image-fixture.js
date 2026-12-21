import { sha256Digest } from "../src/canonical-json.js";

// Recompute both OCI digests for each policy variant. The negative fixtures
// have consistent bytes and hashes even when the launch policy is unsafe.
export function brokerImageFixture(revision, change = () => {}) {
  const config = {
    config: {
      Labels: {
        "org.opencontainers.image.revision": revision,
        "tee.launch_policy.log_redirect": "never",
        "tee.launch_policy.allow_cmd_override": "false",
        "tee.launch_policy.allow_env_override": "REPLICA_ROLE,REPLICA_PEER_URL,REPLICA_PEER_INSTANCE",
      },
      Env: [
        "NODE_ENV=production", "GCP_PROJECT_ID=prod-femled-couple-router", "GCP_PROJECT_NUMBER=125139120897",
        "RENEWER_KMS_SIGNER_KEY_VERSION=projects/prod-femled-couple-router/locations/us-west1/keyRings/auth-broker-acme-renewer/cryptoKeys/renewer-governance-signer/cryptoKeyVersions/1",
        "ACME_RENEWER_ENABLED=true",
      ],
    },
  };
  change(config.config);
  const configText = JSON.stringify(config, null, 2);
  const manifest = { schemaVersion: 2, config: { digest: sha256Digest(configText) } };
  const manifestText = JSON.stringify(manifest);
  return { config, configText, manifest, manifestText, manifestDigest: sha256Digest(manifestText) };
}
