# Establishing an independent broker lineage

**Stop if a broker is already trusted.** A TLS migration, failed review,
lost certificate or failed handoff uses [GTS_ROLLOUT.md](GTS_ROLLOUT.md).
The active predecessor must approve its successor. A surviving custodian
can retain the same lineage through failover.

Genesis starts an independent epoch 1. Losing both copies of a governance
key makes the old lineage unrecoverable. Any decision to abandon it needs
explicit, separate authorization and each relying party's consent. The
workflows below require an uninitialized deployment. Never clear serving
pins, delete a replica or detach an address to make these checks pass.

## Ceremony for an uninitialized deployment

1. Verify the `genesis` GitHub Environment has required human reviewers and
   is limited to `master`. Verify the [signing identities and WIF policies](SUPPLY_CHAIN_BOOTSTRAP.md).
   The reserved IP must be unattached. No broker replica or serving image
   or lineage pin may exist. Record the reviewed source commit, compliance
   results, prompt digest, model policy digest and approval.
2. After explicit approval, dispatch `genesis-build.yml` at that exact
   `master` SHA. Both workflows require `source_revision` equal to the
   dispatched commit and an `operator_statement` containing
   `operator-authorized re-genesis`. Review its KMS and Sigstore signatures
   and `femled.auth_broker_tee.operator_genesis_build.v1` predicate. This
   predicate cannot satisfy the successor build verifier.
3. **Before starting a VM**, have all four DNS TEEs admit the signed
   image digest in both registries. Verify their shared image, lineage,
   membership, zone and DNSSEC key per [GTS_ROLLOUT.md](GTS_ROLLOUT.md).
   For this ceremony only, run
   `node .github/scripts/verify-dns-admission.mjs "$IMAGE" --genesis`.
   Configure the reviewed prompt and DNS pins, dedicated activator, Public
   CA API and constrained reconciler. The candidate requires no ledger,
   persistent account, governance KMS key or storage grants.
4. Dispatch `operator-genesis.yml` at the same SHA with that digest and
   repository. Review the environment approval separately. The workflow
   verifies the genesis build, DNS evidence and empty deployment before
   granting digest-specific access. Slot `a` establishes GTS HTTPS while
   inactive. The workflow verifies its attested decision. The enclave
   accepts only a self-review it recorded while inactive, bound to the
   exact running revision and authorized workflow. Verify epoch 1 and a
   fresh custody acknowledgment from slot `b`.
5. Preserve `operator-genesis-evidence-<attempt>`. Before bootstrap, failure
   cleanup is limited to that run's unbootstrapped candidate. After any
   bootstrap attempt, preserve VMs and IAM, including on a timeout. Resolve
   the live identity and custody before any further operation.
6. With explicit address-move approval and the independently verified initial
   lineage, use `bash scripts/move-reserved-ip.sh --to "$PRIMARY" --to-zone
   "$ZONE" --expect-digest "$IMAGE" --expect-holder none --expect-lineage
   "$LINEAGE"`. Verify public HTTPS, identity and both replicas. The
   **read-only** `bash scripts/promote-genesis.sh --image-digest "$IMAGE"
   --lineage-digest "$LINEAGE"` checks an uninitialized set of pins, public
   epoch-1 custody and TLS IAM. An unreadable policy stops the check.
7. Each relying party must explicitly accept the initial image, prompt,
   keys and lineage. Tenants issue fresh admission envelopes in their own
   projects. A verifier using `--require-successor-lineage` or a previous
   lineage pin must reject this genesis. Record the independent acceptance
   before setting the initial serving pins, reconciling the existing grants
   into Terraform and enabling normal successor review. Preserve the active
   digest's access. The successor IAM tool requires a signed retirement and
   cannot initialize a genesis.

Keep all credentials in the intended secret or attestation boundary.
Store public evidence and signed decisions separately from private keys,
OIDC credentials and state transfer material.
