# How FemLed Protects Your Identity

You are considering a service that requires access to your Google Calendar
and Gmail. You want assurance that the people who built this service --
including FemLed's own employees -- cannot learn who you are.

This document explains the problem, the solution, and how you or your
security team can independently verify everything.

## The Problem

FemLed's AI coaching requires access to your Google Calendar and Gmail.
To obtain that access, you sign in with Google through an industry-standard
OAuth flow. During this flow, Google returns authentication tokens that
identify your account.

Normally, the service that processes this OAuth flow sees your email
address. This is how virtually every "Sign in with Google" implementation
works. The service always receives your real email.

For a service like FemLed -- which is deeply personal and serves clients
who are extremely sensitive about their privacy -- this is unacceptable.
If FemLed's infrastructure were breached, or if a FemLed employee acted
maliciously, the identities of every couple using the service could be
exposed.

## The Solution

FemLed's OAuth broker runs inside
[Google Cloud Confidential Space](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/confidential-space-overview),
a hardware-sealed environment powered by Intel TDX memory encryption.

Confidential Space is not a software policy or a corporate promise. It is
a physical property of the hardware. The Intel processor encrypts the
broker's memory with keys that are inaccessible to the operating system,
the hypervisor, Google Cloud itself, and FemLed's operators.

Concretely, this means:

- **FemLed cannot SSH into the machine.** The Confidential Space production
  image blocks all remote access.
- **FemLed cannot read the machine's memory.** Intel TDX encrypts it at the
  hardware level. Not even the hypervisor can decrypt it.
- **FemLed cannot enable logging.** The broker's code includes a hardware-
  enforced launch policy that blocks the operator from capturing any output.
- **FemLed cannot modify the running code.** The sealed environment runs a
  specific container image. Any change to the code produces a different
  cryptographic fingerprint that is immediately detectable.
- **TLS terminates inside the sealed environment.** The public hostname
  points to a reserved IP on the serving replica. The broker generates its
  HTTPS key inside that replica.

Your Google tokens pass through this sealed environment and are deposited
directly into your couple's private, isolated infrastructure. The broker
never stores your information from Google (email, calendar, etc...) and 
never logs them.

Tenant routing is dynamic but not trusted to mutable infrastructure. Public
route records may be transported through Firestore, GCS, or another operator-
controlled store, but the broker accepts them only when they contain a
TEE-signed tenant admission certificate and a tenant-key-signed route envelope.
The tenant route private key lives in the tenant's own project, preferably as a
non-exportable KMS signing key, not in FemLed's central broker project.
Verification still depends on image, rules, and governance lineage digests
rather than repository metadata or operator statements.

## What This Means For You

FemLed never learns your email address and no one at FemLed has access to 
your email or calendar. This is not a policy decision that could be reversed. 
It is enforced by hardware that FemLed does not control and cannot circumvent.

Even in a worst-case scenario -- a complete breach of FemLed's cloud
infrastructure, combined with a malicious insider with full administrative
access -- your identity remains protected. There is nothing to find.

## Don't Trust, Verify

You do not need to take FemLed's word for any of this. The entire system
is independently verifiable:

1. **The source code is public.** You are reading it right now. Have your
   security team review it and confirm that it does not log, store, or
   transmit your email address.

2. **The build is reproducible.** Anyone can clone this repository, build
   the container image, and produce the same cryptographic fingerprint.

3. **The running code is attestable.** Google's attestation service
   produces a cryptographically signed token that proves the exact code
   running inside the sealed environment. Your security team can compare
   this against the image they built themselves.

4. **Every build is signed twice.** The image digest is bound to a
   specific commit on `master`, the specific workflow file at
   [`.github/workflows/build-and-attest.yml`](.github/workflows/build-and-attest.yml),
   and an in-toto attestation predicate that records every compliance
   check's result. The pipeline produces two complementary signatures:
   - a **keyless Sigstore signature** (Fulcio cert + Rekor entry)
     bound to GitHub's OIDC identity for that workflow run -- this is
     the public, append-only transparency layer that customers and
     external watchers verify with the standalone
     [`verifier/`](verifier/) binary.
   - a **KMS-key signature** produced with a Terraform-managed Google
     Cloud KMS asymmetric key. `cloudkms.signer` on that key is granted
     **only** to the GitHub Actions service account that builds from
     `master`. This is the signature Confidential Space's launcher and
     the Workload Identity Federation condition mechanically check.

5. **The broker requires a signed image for cloud access.** Every replica
   launches with `tee-signed-image-repos` for signature discovery. Both
   Workload Identity Federation (WIF) providers require the attested
   `signature_algorithm:key_id` to match the approved image signer. Resource
   grants further limit access to exact image digests. An unsigned image
   can start a process, but cannot obtain the broker's federated credentials.
   [Terraform](terraform/variables.tf) rejects attempts to disable either
   requirement. [SUPPLY_CHAIN_BOOTSTRAP.md](SUPPLY_CHAIN_BOOTSTRAP.md)
   describes how to check the live configuration.

   **Honest trust trade-off.** Confidential Space cannot mechanically
   verify keyless Sigstore signatures today (its signed-image flow
   keys off fixed public-key fingerprints, not Fulcio cert SANs). So
   the launch-time enforcement layer trusts a GCP KMS key. A
   future-FemLed-operator with full GCP admin can still substitute a
   malicious image, but only by:
   - granting themselves `cloudkms.signer` on the KMS key (a
     Terraform diff and a Cloud Audit Logs entry, AND a sink-export
     event if `kms_audit_log_sink_destination` is configured to a
     non-FemLed destination per the bootstrap runbook), AND
   - committing a new image's source code and running it through the
     public CI pipeline so that a Rekor entry exists (otherwise the
     external verifier on customer cron alerts), OR
   - rotating the KMS key fingerprint pinned in `terraform.tfvars`
     (another Terraform diff).

   These signatures are artifact evidence, not governance authority. After
   trusted genesis, a replacement is accepted as FemLed's TEE only if the
   current active TEE signs a successor lineage after activation-time Gemini
   arbitration over the candidate. A future FemLed operator can still deny
   service by shutting the TEE down or breaking the substrate, but cannot make
   a fresh parallel genesis accepted as the current TEE without breaking the
   predecessor-signed lineage checks that verifiers pin.

A small Go binary at [`verifier/`](verifier/) automates the end-to-end
check (JWT signature -> Sigstore signature -> Fulcio cert SAN -> Rekor
entry -> compliance predicate). Run it from a machine you control to
continuously prove the chain is intact.

## Public HTTPS: Google Trust Services

The TLS private key for `oauth-tee.femled.ai` **lives only in enclave
memory** and has **no at-rest form at all**. It is minted fresh in-enclave on
every cold boot and rotated in place on renewal; nothing is sealed to KMS or
written to GCS, Secret Manager, or disk.

**Why not seal it?** Confidential Space exposes no vTPM or hardware sealing key
to workloads, so any at-rest form of the key must be unwrappable by some Cloud
KMS key -- and a GCP project/org IAM owner can self-grant decrypt on any key in
their project. A sealed TLS capsule would therefore let a malicious operator
recover the live private key and silently intercept the OAuth flow, defeating
the anonymity guarantee. Skipping persistence entirely removes that ciphertext:
there is nothing for an owner to decrypt. This makes TLS confidentiality
against a hostile owner a **prevented** property, not merely an audited one.
(The previous `tls-sealing` KMS key and `tls/…tls-capsule…` object are
retired.)

This revision uses Google Trust Services (GTS) exclusively. The issuing
directory, hostname, Public CA project, contact and DNS peers are fixed in
the image. The launch policy permits only replica discovery and initial role
settings. Check the actual deployment with [VERIFICATION.md](VERIFICATION.md).

1. Before binding port 443, the primary (including an inactive successor)
   [starts an ACME order](src/acme-renewal.js). Each order gets a new
   in-memory account key, [single-use External Account Binding](src/gts-eab.js)
   from Google Public CA using the workload's WIF token, and a separate
   leaf key. The broker has no persistent ACME account or issuance counter.
2. A [KMS-signed, attestation-bound request](src/renewer-governance-signer.js)
   authorizes only a TXT change at `_acme-challenge.oauth-tee.femled.ai.`.
   All four authoritative DNS TEEs must report approval and reload for that
   exact envelope. GTS independently checks DNS-01. The broker requests
   removal of the same TXT value even after a partial failure.
3. [Certificate validation](src/gts-certificate.js) checks the exact DNS
   name, server authentication, private key, validity and chain to a bundled
   GTS root. Renewals are checked daily within 30 days of expiry. A verified
   replacement takes effect on new connections via `server.setSecureContext()`.
   A failed order leaves the existing listener and certificate in place.

`/health` reports adoption, issuer and timestamps under
`femled.auth_broker_tee.tls_runtime.v2`. A verifier can bind the observed
certificate fingerprint to a fresh, attested governance manifest. HTTPS
readiness alone cannot authorize an inactive candidate to process OAuth.
Custodians retain governance state without a public TLS key or renewal loop.
After signed retirement a GTS predecessor keeps its current listener for
verification and stops placing orders.

Boot still depends on Public CA quotas and all four DNS peers. Retries respect
`Retry-After` and slow down after DNS failures. The [GTS rollout runbook](GTS_ROLLOUT.md)
covers digest admission, cutover, recovery and the separate CAA change.

**For the complete technical verification walkthrough, see
[VERIFICATION.md](VERIFICATION.md). For the supply-chain trust model
specifically, see Step 4 and Step 5 there, and the build pipeline at
[.github/workflows/build-and-attest.yml](.github/workflows/build-and-attest.yml).**

## Governance Key Custody

The governance signing key is an Ed25519 key generated in enclave memory when
the broker boots ([`src/governance-crypto.js`](src/governance-crypto.js)). It
has no at-rest form: it is never written to disk, Cloud Storage, Secret
Manager or Cloud KMS, so nobody who administers the GCP project holds a key
that can sign for the broker's lineage. In production the broker refuses to
establish governance on key material held anywhere else
([`src/governance-state.js`](src/governance-state.js)).

Successor activation hands governance to a new image without the key ever
leaving an enclave: the predecessor signs a successor certificate naming the
candidate's own in-enclave key, and encrypts the transferred state (lineage,
epoch, accepted tenant route policy) to the candidate's attested X25519
activation key. Before it does, the candidate proves it holds those keys
(`/governance/activation-readiness`): a statement signed with its governance
key, plus a Confidential Space token, under an audience `/attestation` never
requests, whose nonce the candidate computed over its own key ids. Offering
the predecessor someone else's keys therefore fails. A handoff that stops
halfway is finished by a late finalize, or unwound by the candidate's signed
decline or, for a lost candidate, by an abort after expiry plus five
minutes. A predecessor that has seen the successor's proof never aborts
(`successor-recovery.yml` runs either from a failed run's evidence).

Two replicas of the same image keep the broker alive through a restart
([`src/governance-replica-custody.js`](src/governance-replica-custody.js)).
The primary serves; the custodian holds the same key and a current copy of
the state, mints no certificate and serves no broker route. A replica that
restarts comes back `inactive` and asks its peer for custody over the private
network. The peer seals the key to the restarted replica's activation key only
after a Confidential Space attestation proves that the replica runs the same
image, in this project, as the broker's service account, and that it holds
that activation key: the attestation's nonce is computed inside the enclave
over its own key ids, in answer to a single-use challenge. The primary releases
no governance change (a signed certificate, a status change) until the
custodian has acknowledged it, and reverts any change it did not, so the
surviving replica always holds everything that was released. Launch metadata
only tells a replica where its peer is. When the primary is lost, an operator
runs `replica-failover.yml`: it stops the lost primary, and the custodian
accepts promotion only after three minutes without a heartbeat from it. The
operator then enrolls a replacement (`replica-enroll.yml`).

Losing both replicas loses every copy of the key. An independent
[genesis](GENESIS.md) cannot restore that lineage. Each relying party would
have to explicitly admit the new identity.

Earlier images signed governance with a Cloud KMS key and persisted state in
GCS capsules. Both were removed: anyone administering the project could use
the KMS key directly to sign as the broker, and the capsules' data key was
derivable from fields stored in the capsule itself.
