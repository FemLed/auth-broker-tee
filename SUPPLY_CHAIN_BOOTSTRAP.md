# Broker supply-chain verification and maintenance

The production broker already has an accepted governance lineage. Use
[GTS_ROLLOUT.md](GTS_ROLLOUT.md) for deployment. Keep the current primary,
custodian, DNS admission and restart permissions available until signed
retirement. A new trust root requires the independent [genesis ceremony](GENESIS.md).

## Identities and permissions

- Use FemLed-CI for repository writes. Enforce signed commits, pull requests,
  the strict `compliance gate` and `tee-first-principles-review` on `master`.
  A PR review runs trusted base code; the broker reads the proposed commit
  directly from GitHub. The push gate obtains a new approval for the merged
  SHA and its complete compliance summary. Review refusal stops the build.
- `terraform/supply-chain.tf` constrains GitHub OIDC by repository, ref,
  workflow and event. The normal publisher identity is
  `FemLed/auth-broker-tee/.github/workflows/build-and-attest.yml@refs/heads/master`
  on `push`. Its service account writes the `auth-broker` repository and
  signs with the specific image-signing key. The separate genesis publisher
  requires `genesis-build.yml` on `workflow_dispatch` and the protected
  environment. Its attestation cannot authorize a successor.
- The activator provisions replicas and narrow resource grants. Its Cloud
  Run job invocation permission belongs on the named job only. The job's
  service account can modify only the three candidate project roles listed in
  `terraform/successor-activation.tf`. Check for stale project-wide invoker
  grants and direct project policy write access through inherited roles.
  Enrollment, failover and operator genesis use their own workflow identities.
- The VM service account pulls images from the `auth-broker` repository.
  The activator reads the exact OCI manifest and config for the reviewer.
  The reviewer verifies both digests and the source revision. Neither
  operation requires a repository IAM writer. The broker's federated
  identity has no repository role after migration.
- Only the serving broker digest may invoke the separate repair-worker
  job. Pin the deployed worker digest when changing IAM. Grant
  `authBrokerRepairLauncher` on that job alone. An override must never let
  the broker invoke the project-role reconciler.
- The VM service account has no Public CA or secret access. The broker uses
  launcher evidence to federate through `auth-broker-tee-pool`. Both GCA
  and ITA providers require the approved image signature, workload project,
  service account and stable Confidential Space. Grants to
  `attribute.image_digest/sha256:…` limit access to the intended images.
- The DNS renewer signer authorizes scoped challenge requests. Keep it
  separate from the image signer, governance keys, ephemeral ACME account
  key and ephemeral leaf key.

## Check the image signer

Use an authorized read-only identity. Hash the public key's DER encoding:

```bash
set -euo pipefail
cosign public-key --key gcpkms://projects/prod-femled-couple-router/locations/us-west1/keyRings/auth-broker-cosign/cryptoKeys/image-signer \
  | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

Compare the hex value to the independently approved fingerprint,
`expected_image_signer_fingerprint`, `IMAGE_SIGNER_FINGERPRINT` in
`.github/scripts/verify-successor-build.mjs`, both live WIF conditions
and the running image's attested `image_signatures[].key_id`. The KMS
signature must carry the launcher's `dev.cosignproject.cosign/sigalg`
and `dev.cosignproject.cosign/pub` annotations. Inspect `tee-signed-image-repos`
on each replica and verify the exact image digest. Signature discovery
supplies claims; WIF enforces the pin. Terraform rejects disabled settings.

Audit key-level and inherited IAM, service account impersonation and KMS
Data Access logs. Configure `kms_audit_log_sink_destination` to an independently
administered destination and verify the sink writer can deliver records.
Inspect any change to key access or to an accepted fingerprint.

## Check a signed push build

Use the verified Cosign v2.6.6 binary, a read-only authenticated `gcloud`
identity and a Docker credential helper for `us-west1-docker.pkg.dev`.
Set `GITHUB_SHA` and `GITHUB_RUN_ID`
from the reviewed `master` push, `PREDECESSOR_IMAGE_DIGEST`,
`PREDECESSOR_LINEAGE_DIGEST` and `FIRST_PRINCIPLES_EXPECTED_PROMPT_DIGEST`
from the previously accepted reviewer. Export these variables. Supply the
unaltered `summary.json` from that run's compliance job, the independently
verified rules digest, the full candidate manifest digest and the attempt
that **built** it:

```bash
node .github/scripts/verify-successor-build.mjs "$SUMMARY" "$RULES" "$IMAGE" "$BUILD_ATTEMPT"
```

The verifier requires the canonical GitHub workflow, issuer
`https://token.actions.githubusercontent.com`, event and commit for both
the image signature and in-toto attestation. It selects the matching build
attempt, compares the full signed summary, checks two matching builds and
verifies that the predicate records the expected serving reviewer, prompt
and approval digest. It reads the manifest and configuration by digest and
checks the revision, production TLS settings and replica-only launch policy
before any candidate grants. Compare the approval digest to the adjudication artifact. A
historical approval cannot be submitted as a fresh review.

The image and predicate establish build provenance. Only the live
predecessor can approve a new lineage link. A valid public certificate,
repository setting or KMS signature alone cannot replace that link.

## KMS key rotation procedure

Schedule a separately reviewed change outside a broker handoff. Inventory
all workloads and verification scripts that depend on the old fingerprint.
Verify the proposed public key and approval independently. Plan a bounded
dual-fingerprint window using `expected_image_signer_fingerprint_old` in
both WIF providers. The current workflow verifier expects a single approved
signer: review and test the corresponding verifier change for the serving
and candidate images **before** switching keys. Do not proceed if the
serving pair cannot restart or pass review during that window.

After approval, sign through the canonical pipeline, verify both signatures
and the running attestation, and use a normal predecessor-approved handoff.
Only once no serving image relies on the previous signer may a reviewed
change clear the old fingerprint. Key disablement or destruction requires
separate authorization.

## Ongoing verification

Publish the source revision, image, rules and lineage digests, prompt and
model policy digests, build run and attempt, Rekor entry and verifier
checksum. Run the pinned Go verifier and GTS readiness check from an
independent machine; alert on failures and impending expiry. See
[VERIFICATION.md](VERIFICATION.md). Tenants independently verify the lineage
extension and refresh their own trust anchors after public cutover.
