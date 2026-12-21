# ============================================================================
# In-TEE ACME renewer (DNS-01 via authoritative-dns-tee). TLS is EPHEMERAL.
#
# This file provisions:
#   - ECDSA P-256 governance signer key in Cloud KMS, image-baked-fingerprinted
#     into authoritative-dns-tee's EXTERNAL_TEE_RENEWERS.
#   - Public CA external account binding creation for the attested active
#     and candidate images. Each order uses a fresh account in enclave memory.
#
# TLS private keys have NO at-rest form. The leaf key+cert are minted fresh in
# enclave memory on every cold boot (src/acme-renewal.js) and rotated in place
# via setSecureContext; nothing is sealed to KMS or written to GCS/Secret
# Manager. This deliberately removes the previous sealed-TLS capsule so that a
# GCP project/org IAM owner -- who can self-grant KMS decrypt -- has no
# ciphertext to unwrap. Each public-service boot consumes a GTS order.
#
# Keep the retired `tls-sealing` key without IAM grants.
# ============================================================================

resource "google_kms_key_ring" "acme_renewer" {
  name       = "auth-broker-acme-renewer"
  location   = var.region
  depends_on = [google_project_service.cloudkms]
}

resource "google_kms_crypto_key" "renewer_governance_signer" {
  name     = "renewer-governance-signer"
  key_ring = google_kms_key_ring.acme_renewer.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "renewer_signer" {
  for_each      = local.broker_wif_principals
  crypto_key_id = google_kms_crypto_key.renewer_governance_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = each.value
}

resource "google_kms_crypto_key_iam_member" "renewer_signer_viewer" {
  for_each      = local.broker_wif_principals
  crypto_key_id = google_kms_crypto_key.renewer_governance_signer.id
  role          = "roles/cloudkms.viewer"
  member        = each.value
}

# Use a single set keyed by principal so promoting a candidate never removes
# its EAB role. Other workloads in this project manage their own grants.
resource "google_project_iam_member" "public_ca_binding_creator" {
  for_each   = local.broker_wif_principals
  project    = var.project_id
  role       = "roles/publicca.externalAccountKeyCreator"
  member     = each.value
  depends_on = [google_project_service.public_ca]

  lifecycle {
    # With the old digest still active, a full apply would remove the secret
    # and ledger grants it needs on restart. Stage only the prerequisites.
    precondition {
      condition     = !local.legacy_broker_serving
      error_message = "The epoch-1 broker is still pinned. Stage only the prerequisites in GTS_ROLLOUT.md; reconcile the active digest after signed retirement."
    }
  }
}

# Keep the legacy key for separately approved in-enclave account deactivation.
# The full apply removes predecessor IAM; perform it only after the handoff.
removed {
  from = google_secret_manager_secret.acme_account_key
  lifecycle {
    destroy = false
  }
}

# The former TLS capsule key has no grants. Historical retention and key
# retirement require separate review; GTS rollout never destroys key versions
# or objects.
resource "google_kms_crypto_key" "tls_sealing" {
  name     = "tls-sealing"
  key_ring = google_kms_key_ring.acme_renewer.id
  purpose  = "ENCRYPT_DECRYPT"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "SOFTWARE"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Surface the renewer signer key version so authoritative-dns-tee operators
# can read the public key fingerprint to image-bake into EXTERNAL_TEE_RENEWERS.
output "renewer_governance_signer_key_version" {
  value = "${google_kms_crypto_key.renewer_governance_signer.id}/cryptoKeyVersions/1"
}
