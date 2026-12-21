# GTS rollout for `oauth-tee.femled.ai`

This is a **lineage continuation**. The live primary and its custodian must
survive the entire handoff. Keep `auth-broker-tee-oauth-ip` (`34.182.15.231`,
`us-west1`) and the A record unchanged. Only the attachment of the reserved
address moves. Allow for a short connection interruption during that move.

Obtain explicit approval for production changes. Separate the broker and DNS
releases, the handoff, post-handoff IAM and VM cleanup, and irreversible
account retirement. Do not activate from a local build, a tag or an estimated
digest. Never restart both replicas, force a fresh genesis, weaken WIF, or
replace a serving VM to resolve a failed check.

## 1. Establish the starting state

Use the accepted pins from the previous release. For the first GTS handoff,
the epoch-1 reference is:

```bash
export PREDECESSOR_IMAGE_DIGEST=sha256:66e1bd77a7b2d74a5a05fdd433568fb2e91600962c3fe91a718e7d9481bbf477
export PREDECESSOR_LINEAGE_DIGEST=sha256:7422178261a7ea624679714236951e58accaf7b927ccbc661e4464170eb0f3b5
export FIRST_PRINCIPLES_EXPECTED_PROMPT_DIGEST=sha256:395d129f6f53113ec41d75f5fd2972e15f4b27ded75c241ca2fcfab56c86f403
```

- Verify the live image, rules and lineage using the [Go verifier](verifier/).
  Check the address holder, both slot names, zones, peer URLs, serials,
  current acknowledgment and governance health. Investigate degradation or
  pending transfers before scheduling a change. Record the current public
  certificate fingerprint. For the confirmed holder `$OLD_PRIMARY`, run:

  ```bash
  node .github/scripts/verify-broker-tls.mjs public "$PREDECESSOR_IMAGE_DIGEST" predecessor \
    --instance "$OLD_PRIMARY" --lineage "$PREDECESSOR_LINEAGE_DIGEST" > before-handoff.json
  ROUTES=$(jq -er .routeDigest before-handoff.json)
  ```

  `routeDigest` covers the attested trust anchors, source bundle and route
  policy. Confirm the intended routes are working and hold tenant admission
  and route updates stable for the transfer. Refresh this evidence immediately
  before the handoff. Do not export the underlying route documents.

  Only that exact epoch-1 image and lineage predate GTS readiness and the
  dedicated decision audience. Preserve the verified leaf throughout the
  handoff, including when the predecessor receives a temporary address.
  The verifier pins the original SHA-256 fingerprint. After an independently
  verified epoch-1 rotation or failover, obtain approval to set
  `SUCCESSOR_LEGACY_TLS_FINGERPRINT` locally and as a repository variable
  to the new uppercase, colon-separated fingerprint. Recheck the address
  holder, image and lineage first. Never change the pin during a handoff.
  Later images require fresh, challenge-bound GTS evidence.
- Check CAA at the hostname and ancestors, reachability of all four
  authoritative servers, the broker renewer KMS fingerprint and recent DNS
  mutations. Preserve the predecessor's issuance path. The existing parent
  policy must permit GTS DNS-01 before a candidate can start.
- Run `node scripts/audit-tls-iam.mjs --full "$PREDECESSOR_IMAGE_DIGEST"`.
  This reads 20 direct IAM policies: the project, account secret, bucket,
  11 bootstrap secrets, three KMS keys, repository and two jobs. It compares
  the first digest as active and any further digests as approved candidates
  against the **post-handoff** policy. Before migration expect exit 1,
  including missing EAB access for epoch 1. Do not grant it to that image.
  Record the exact roles, members and conditions. Exit 2 means incomplete
  evidence; stop and fix read access. Also review inherited permissions,
  custom role definitions, service account impersonation and IAP separately.
- Confirm the correct Terraform state and workspace. The reconciled
  `container_image_digest` must be the live digest. Keep
  `candidate_image_digests = []` for the workflow-managed window. Never
  initialize empty state against existing resources or copy a candidate
  into the active pin to get a plan through. A local `.terraform` directory
  or generated variables file alone does not establish state ownership.

## 2. Build once and hold

Use signed FemLed-CI commits and the protected PR checks. Keep
`ENABLE_SUCCESSOR_ACTIVATION=false` and `SUCCESSOR_APPROVED_IMAGE_DIGEST`
unset. Verify the serving image, prompt and lineage in the repository
variables `FIRST_PRINCIPLES_TEE_EXPECTED_IMAGE_DIGEST`,
`FIRST_PRINCIPLES_EXPECTED_PROMPT_DIGEST` and
`SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST`. The old image has a fixed lineage
fallback for review only. Activation, failover and enrollment require the
explicit pin.

The `master` push must pass strict compliance, tests and the active TEE's
review. Require matching builds, Sigstore and KMS signatures, and the full
signed predicate. Follow the [signed-build check](SUPPLY_CHAIN_BOOTSTRAP.md#check-a-signed-push-build).
Record the push SHA, run ID, compliance artifact, build attempt, image
digest `$IMAGE`, rules digest `$RULES`, approval and predicate digests.
Keep `check successor approval` on hold. A successful build alone must
create no VMs or candidate grants.

## 3. Stage the minimum infrastructure

In `prod-femled-couple-router` (`125139120897`), verify both signed-image WIF
providers, the activator's resource permissions and the two Cloud Run jobs.
Use Terraform 1.7+ in the existing managed workspace. While epoch 1 is pinned,
a full plan is intentionally blocked. Inventory `terraform state list` and
check the identities in state against the live resources. Import pre-existing
objects at their correct addresses where needed. Keep a protected backup.

Pin the **currently deployed** repair worker for every plan. Its publisher
updates `latest` independently of the broker. Remove the obsolete
`repair_worker_image_tag` input. Verify the job image against the approved
worker release, then set `repair_worker_image_digest` in protected variables
or use `-var` as below. Keep `enable_repair_worker=true` on this installation.

```bash
worker=$(gcloud run jobs describe auth-broker-tee-repair-worker \
  --region=us-west1 --project=prod-femled-couple-router \
  --format='value(spec.template.spec.template.spec.containers[0].image)')
[[ "$worker" =~ ^us-west1-docker\.pkg\.dev/prod-femled-couple-router/auth-broker/auth-broker-tee-repair-worker@(sha256:[0-9a-f]{64})$ ]] || exit 1
WORKER_DIGEST=${BASH_REMATCH[1]}

terraform -chdir=terraform plan -out="$PRIVATE_PLAN" \
  -var="repair_worker_image_digest=$WORKER_DIGEST" \
  -target=google_project_service.public_ca \
  -target=google_cloud_run_v2_job.candidate_project_role_reconciler \
  -target=google_cloud_run_v2_job_iam_member.successor_activator_reconciler_invoker \
  -target=google_project_iam_member.successor_activator_reconciler_status \
  -target=google_cloud_run_v2_job_iam_member.auth_broker_wif_repair_launcher \
  -target=google_artifact_registry_repository_iam_member.broker_artifact_reader
```

Use an absolute path in protected storage for `$PRIVATE_PLAN`. Review
dependencies and imports, including the job service account's IAM condition.
Reject changes to the repair-worker image, serving credentials, historical
bucket, WIF signer, VMs, address or unrelated workloads. Apply only the
approved saved plan. Verify the following narrow grants **before** removing
the corresponding project-wide grants in a separately reviewed change:

| Principal | Required scope | Role |
| --- | --- | --- |
| VM service account `auth-broker-tee` | `auth-broker` repository | `roles/artifactregistry.reader` |
| Active broker digest in `auth-broker-tee-pool` | `auth-broker-tee-repair-worker` job | `authBrokerRepairLauncher` |
| `auth-broker-activator` | `auth-broker-candidate-role-reconciler` job | `authBrokerCandidateRoleReconcilerInvoker` |

These are different IAM resources; do not move project members to job or
repository addresses in state. The activator needs the new project-level
read-only `authBrokerCandidateRoleReconcilerStatus` for execution and
operation status. Preserve its repository reader for OCI evidence. Verify
that the serving broker cannot launch the IAM job, the activator cannot
launch the repair worker and the IAM job's runtime account has no
unconditional project policy write grant. Preserve the old image's
resource-level permissions for restart and preapproval until retirement.

The job must be ready at its observed generation, have one task and the
exact digest, command and service account in `terraform/successor-activation.tf`.
The command clears its environment and accepts only the operation and exact
digest. Its allowed grant set is `roles/aiplatform.user`,
`roles/serviceusage.serviceUsageConsumer` and
`roles/publicca.externalAccountKeyCreator`. Run
`bash scripts/candidate-replicas.sh check "$IMAGE"` for a read-only preflight.

**Failover prerequisites:** separately review and authorize the
`google_project_iam_member.replica_failover_stop` target and, for the old
epoch-1 pair only, `google_iap_tunnel_instance_iam_member.legacy_replica_promotion`
and its IAP API dependency. Confirm the two exact instance names and zone
before granting TCP 8080 tunnel access. The stop permission follows the
serving digest. Recheck it after reconciliation. Avoid a handoff without a
working failover procedure.

## 4. Admit the exact signed broker digest in DNS

In `authoritative-dns-tee`, include the challenge-bound admission proof and
add `$IMAGE` for `auth-broker-tee` to **both** static registries:

- `src/external-tee-renewer-auth.js` → `EXTERNAL_TEE_RENEWERS` →
  `acceptedCallerImageDigests`
- `src/sibling-tee-registry.js` → `SIBLING_TEE_REGISTRY` →
  `acceptedImageDigests`

Keep the predecessor, signer, renewer audience, `_acme-challenge.oauth-tee.femled.ai.`
TXT scope and current issuer policy. Do not include the later CAA change.
Use the DNS project's signed build and existing predecessor-approved rollout.
Verify the DNS lineage extends the accepted one, then independently pin
the new DNS image and lineage in `DNS_TEE_EXPECTED_IMAGE_DIGEST` and
`DNS_TEE_EXPECTED_LINEAGE_DIGEST` locally and in the broker repository.

```bash
node .github/scripts/verify-dns-admission.mjs "$IMAGE" "$PREDECESSOR_IMAGE_DIGEST"
```

Require all four slots to attest their own challenge under
`https://ns1.femled.ai/renewer-admission`, both static broker digests, active
membership and the same image, lineage, epoch, zone serial, zone digest and
DNSSEC public key. A partial rollout or a dynamic sibling observation is
insufficient. The admission proof grants no DNS mutation capability.

## 5. Authorize one handoff

Confirm `SUCCESSOR_ACTIVATION_SERVICE_ACCOUNT` is
`auth-broker-activator@prod-femled-couple-router.iam.gserviceaccount.com`,
`ENABLE_SUCCESSOR_CANDIDATE_CREATE=true` and `SUCCESSOR_CANDIDATE_IP` is
unset. Validate both zones, machine type and attestation mode. The existing
pair uses `us-west1-b`, `c3-standard-4` and `gca`. Preserve the ability to
run both pairs simultaneously.

After explicit approval set `SUCCESSOR_APPROVED_IMAGE_DIGEST` to the full
verified `$IMAGE` and `ENABLE_SUCCESSOR_ACTIVATION=true`. Re-run **only
the `check successor approval` job and its dependent job on the original
push**. Use `gh run rerun --job "$APPROVAL_JOB_ID"` within GitHub's
[30-day rerun window](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs).
GitHub retains the successful upstream outputs, event and SHA. The approval
job must run on the same attempt as activation. A new build requires its
own verification and approval. Record the separate activation
attempt number. Clear approval and return the enable flag to `false` after
the attempt, including on failure.

The activation job:

1. Rechecks DNS, signed build and reviewer evidence, live primary, custody,
   reconciler and vacant replica slots. It opens only the candidate's
   digest-specific resource and project grants. No persistent ACME key or
   bucket grant is required.
2. Creates separate inactive slots `a` and `b`. Slot `a` obtains a fresh
   EAB using WIF and orders a GTS certificate. Each peer must approve and
   reload the same signed TXT envelope. GTS validates DNS-01. Slot `b`
   waits for custody without issuing a certificate.
3. Verifies GTS HTTPS, exact inactive image, instance and key identities on
   the temporary IP with SNI `oauth-tee.femled.ai`. Sensitive workflow
   requests use a fresh OIDC credential, fixed route, verified leaf and
   separate review or governance audience.
4. Supplies the exact Git source, OCI config and manifest, compliance and
   signed-build evidence to the active predecessor. Requires its signed
   preapproval, key-bound candidate readiness, activation-time arbitration
   and signed successor certificate. Only the attested candidate applies
   the single-use encrypted transfer and produces the signed proof.
5. Waits for the new custodian to acknowledge the current serial and for
   tenant routes to load. Checks active GTS, both identities, the exact
   successor lineage, the predecessor's route digest and expected holder
   before moving the address. A previously accepted tenant route must still
   be valid and match its recorded version and digest. After repeating the
   checks **publicly**, the job compares both live route digests again
   before asking the predecessor to sign its retirement.

## 6. Verify and reconcile

Retain `successor-activation-evidence-<activation_attempt>` and any recovery
evidence. Compare `dns-admission.json`, `verified-build.json`,
`serving-predecessor.json`, the signed preapproval and successor certificate,
activation proof, `public-cutover.json`, `activation-finalize-response.json`
and `retired-predecessor.json`. Never archive bearer credentials, EABs,
account keys, TLS private keys or encrypted state transfer material.

For this migration, require epoch 2 and the epoch-1 lineage as the exact
prefix. From a trusted checkout use the independently verified new lineage
`$LINEAGE`, VM names and evidence directory. Compare `$ROUTES` with the
handoff record while route updates are still on hold:

```bash
test "$ROUTES" = "$(jq -er .predecessorRouteDigest "$EVIDENCE/activation-report.json")" || exit 1
node .github/scripts/verify-broker-tls.mjs public "$IMAGE" active \
  --lineage "$LINEAGE" --extends "$PREDECESSOR_LINEAGE_DIGEST" --routes "$ROUTES" \
  --instance "$PRIMARY" --custodian "$CUSTODIAN"

pins=(--expected-image-digest "$IMAGE" --pinned-rules-digest "$RULES"
      --pinned-governance-lineage-digest "$LINEAGE"
      --pinned-predecessor-lineage-digest "$PREDECESSOR_LINEAGE_DIGEST"
      --handoff-evidence "$EVIDENCE")
node scripts/reconcile-active-tee-iam.mjs "${pins[@]}"
```

Check actual OAuth service health without logging user data. Verify the
independent Go and Cosign checks, public TLS, acknowledgment and signed
retirement in the dry run. After approval, repeat the reconciliation command
with `--write-default-tfvars-json`. This writes local Terraform inputs only.

- With the approved worker digest still pinned, adopt the workflow's grants
  in the correct state. For each grant compare the **member, resource,
  role and condition**. Use a reviewed state move only for the same grant
  under an old address. Import unmanaged grants; never manage a single
  binding at two addresses. The member `P` is the full `principalSet://…`
  from `node scripts/reconcile-candidate-resource-iam.mjs --dry-run
  --operation grant --candidate-image-digest "$IMAGE"`. The new addresses are:

  | Resource | Instance key |
  | --- | --- |
  | `google_secret_manager_secret_iam_member.wif_read` | `"<secret-id>\|<lowercase hex SHA-256 of P>"` for each of the 11 bootstrap reads |
  | `google_kms_crypto_key_iam_member.renewer_signer` and `renewer_signer_viewer` | `P` |
  | `google_project_iam_member.wif_vertex_ai_user`, `wif_service_usage_consumer` and `public_ca_binding_creator` | `P` |

  Hash the UTF-8 member string with no trailing newline. The same keys
  apply before and after candidate promotion. Check for old `candidate_wif_*`
  and `renewer_signer*_candidates` entries. An entry for the predecessor
  belongs to a different principal and cannot become a successor grant via
  a state move.
- Review a full plan. Stop if it would revoke the successor's
  access, replace replicas, mutate the address, destroy the old secret or
  alter locked retention. STS, IAM and KMS audit policies are shared across
  the project. Confirm state ownership for each service and preserve
  `ADMIN_READ`, `DATA_READ` and `DATA_WRITE` without exemptions. STS
  `ExchangeToken` uses `ADMIN_READ`. The old secret must be **forgotten without
  destruction**. Preserve the successor's signer, bootstrap reads, service
  usage, Vertex AI and Public CA grants. A candidate grant that is also
  required by the new active digest must stay in place; never run a blanket
  candidate revoke for the new primary.
- Reconcile stale out-of-state grants separately after approval. Remove old
  and abandoned broker digest grants, including account readers/writers,
  conditional `roles/storage.objectAdmin` on `tls/mint-log.v1.json`,
  activator IAM access on that old secret and bucket, and the old IAP
  instance grants. Match exact members and conditions. Preserve other TEEs'
  grants and activator access on required bootstrap resources and the DNS
  signer. Remove broker WIF repository readers, obsolete activator
  `authBrokerSuccessorArtifactIam` and any stale VM reset permission.
  Verify `node scripts/audit-tls-iam.mjs --full "$IMAGE"` exits 0 with
  one broker EAB principal and no legacy, unexpected or missing grants.
  Missing or unreadable policies fail.
- Update the repository's serving image, lineage and prompt pins as one
  coordinated change. Clear `SUCCESSOR_LEGACY_TLS_FINGERPRINT` if present.
  Verify steady-state monitoring and tenant-local
  trust polling extend the accepted lineage. Confirm the address holder
  and both new replicas again. Retired VMs require separate removal approval.
  Keep the old pair available until evidence and recovery needs are settled.

## 7. Restrict CAA and retire legacy credentials separately

Only after verified public GTS, custody and predecessor retirement, obtain
approval for a **second** reviewed DNS rollout. Keep the A record and set
only `oauth-tee.femled.ai.` to:

```dns
oauth-tee.femled.ai. IN CAA 0 issue "pki.goog; validationmethods=dns-01"
oauth-tee.femled.ai. IN CAA 0 issuewild ";"
```

Verify A, CAA, SOA serials, RRSIGs, denial-of-existence coverage and DNSSEC
validation across all four authorities and validating resolvers. Verify
the new DNS lineage and refresh its pins. Remove retired renewer digests
from both registries only after checking every remaining dependency.

The original Let's Encrypt account and `auth-broker-tee-acme-account-key`
are outside the new workload. **Do not read or export the key for rollout.**
Record successful GTS issuance and continuity first. Deactivation requires
separate explicit approval and a reviewed, narrowly authorized, attested
one-time retirement workload. Look up only the existing account, verify the
account identity, request deactivation and record the non-secret confirmation.
Remove temporary access. Secret version disablement and irreversible
destruction each need explicit authorization. Do not destroy the retained
bucket, rewrite historical objects or weaken retention.

## Failure and recovery

- **Issuance trouble:** keep the primary and custodian running. Check WIF,
  service enablement, CA quotas, DNS admission, CAA, TXT visibility and
  cleanup at each authority. Never enable an alternate issuer. Google
  [Public CA quotas](https://docs.cloud.google.com/certificate-manager/docs/quotas#public-ca-request-quotas)
  are shared across the project (100 new accounts and 100 new orders per
  hour). Each DNS signer has 24 mutations per 24 hours per authority;
  normally two are used per order. Do not repeatedly reboot or rerun jobs.
  Boot uses at most six attempts per cycle, backs off 20/40/80/120/120
  seconds, and retries failed cycles after 15 minutes. `Retry-After` and
  repeated DNS failures can defer issuance longer. Renewal checks run
  daily within 30 days of expiry. Alert on expiry risk and verify live
  rotation through the changed leaf and `lastRotatedAt`.
- **Before activation-complete:** cleanup checks the active predecessor,
  run-attempt ownership of both slots and address ownership. Audit partial
  IAM failures. A timeout, cancellation or missing response never proves
  a candidate is safe to delete.
- **Uncertain transfer:** freeze further activations. Preserve both pairs,
  DNS admission, IAM and evidence. Check the signed pending certificate,
  nonce, keys, proof, current address holder and connectivity. Never replay
  encrypted state. If the candidate is active, obtain its signed proof,
  verify the exact extension, GTS and custody, then complete the approved
  address move if necessary. `scripts/move-reserved-ip.sh` requires the
  original holder, target name/zone, image, lineage, predecessor lineage
  and `--expect-routes "$ROUTES"`. If routes have changed, verify the
  updated admission and route evidence at both ends and obtain approval
  before using a new pin. Restore egress to the predecessor if needed.
  Never detach an unknown holder.
- **Late finalization:** dispatch `successor-recovery.yml` on `master` with
  the original `activation_run_id`, actual `activation_attempt`, an explicit
  `operator-authorized successor recovery` statement, `stage=finalize` and
  the predecessor's current `predecessor_ip`. It checks the public successor
  and retrieves missing proof or signed retirement evidence. A proof created
  within the certificate window can finalize later.
- **Never applied:** only a matching inactive candidate may sign a decline.
  Use `stage=abort` with `candidate_ip`. If the candidate is confirmed lost
  and no proof exists, expiry abort requires `expired=true` and certificate
  expiry plus five minutes. Once proof is known, finalize. Verify the
  predecessor is active and in custody before any cleanup.
- **Replica loss:** verify image and lineage pins. With explicit authorization,
  `replica-failover.yml` checks the custodian, fences the lost primary,
  waits for the quiet period and promotes using OIDC encrypted to the
  attested activation key. The exact epoch-1 pair uses the restricted IAP
  tunnel. Promotion must establish HTTPS before moving the IP. Verify the
  surviving primary before removing a fenced VM. Use `replica-enroll.yml`
  only for an empty slot at the same image and expected zone. Require a new
  acknowledgment. A replacement primary with an unattached IP needs a
  separately approved address move. Losing both copies of a lineage key
  requires stopping operations and reporting the loss.
