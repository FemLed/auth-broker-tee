# TEE First Principles Bootstrap

Do not put a First Principles signing private key in the same GCP project that
runs the TEE VM. A project owner could grant themselves access to the key or
replace its Secret Manager version, which would make the GCP owner part of the
trust root.

The First Principles trust root is instead the Google Confidential Space
attestation token bound to each canonical adjudication or policy payload. The
TEE asks the Confidential Space launcher for an attestation token whose
`eat_nonce` is `sha256:<canonical-payload-hash>`. Verifiers check Google's
signature, signed workload identity, audience, nonce binding and lifetime.
GTS images use `https://oauth-tee.femled.ai/first-principles-adjudication`
for decisions. This audience is separate from the public policy manifest
and caller-chosen nonces on `/attestation`.

Bootstrap steps:

1. For an established broker, verify a predecessor-signed successor using
   [GTS_ROLLOUT.md](../../GTS_ROLLOUT.md). A new trust root needs a separate
   [genesis](../../GENESIS.md) ceremony.
2. Set the GitHub Actions repository variable
   `FIRST_PRINCIPLES_TEE_EXPECTED_IMAGE_DIGEST` to the verified serving digest
   and `SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST` to its accepted lineage digest.
3. Set the GitHub Actions repository variable
   `FIRST_PRINCIPLES_EXPECTED_PROMPT_DIGEST` to the digest exported by
   `src/first-principles-review.js`.
4. **Initial admission only:** in each tenant project, seed both audited digests as the pins-only
   bootstrap variant of the single trust anchor
   `TEE_ACCEPTED_BROKER_TRUST_STATE_JSON` (the former separate
   `TEE_EXPECTED_IMAGE_DIGEST` / `TEE_EXPECTED_FIRST_PRINCIPLES_PROMPT_DIGEST`
   secrets are retired). Both digests are required; the tenant's first broker
   trust poll accepts the live broker only if its image AND prompt digests
   match these pins, then upgrades the anchor to the full
   `femled.tenant.auth_broker_trust_state.v1` state:

   ```bash
   printf '{"legacyPinsOnly":true,"imageDigest":"sha256:<image-digest>","firstPrinciplesPromptDigest":"sha256:<prompt-digest>"}' |
     gcloud secrets versions add TEE_ACCEPTED_BROKER_TRUST_STATE_JSON \
       --project=<tenant-project> --data-file=-
   ```
5. Verify `https://oauth-tee.femled.ai/.well-known/femled-tee-policy.json`.
   Its `attestationToken` must be a valid Google Confidential Space token whose
   `eat_nonce` matches the policy payload digest and whose image digest matches
   the tenant and GitHub pins.
