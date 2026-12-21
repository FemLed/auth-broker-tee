# ============================================================================
# Retired governance KMS key and retention-locked historical bucket.
#
# The broker signs governance with a key generated in enclave memory; no
# principal is granted the KMS governance signer, and no governance state is
# written to Cloud Storage. Earlier images used both: anyone administering the
# project could self-grant `cloudkms.signerVerifier` on the key and sign as the
# broker, and the capsules' data key was derivable from fields stored in the
# capsule. Version 1 of the key is disabled and scheduled for destruction
# outside Terraform.
#
# KMS keys cannot be deleted, so the key ring and key stay declared with no
# IAM bindings. Preserve the bucket and its locked retention policy. Neither
# the broker nor its activator needs bucket access after the GTS handoff.
# ============================================================================

resource "google_kms_key_ring" "governance" {
  name       = "auth-broker-governance"
  location   = var.region
  depends_on = [google_project_service.cloudkms]
}

resource "google_kms_crypto_key" "governance_signer" {
  name     = "governance-signer"
  key_ring = google_kms_key_ring.governance.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_storage_bucket" "governance_state_capsules" {
  name                        = "${var.project_id}-auth-broker-tee-governance-capsules"
  location                    = var.region
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  lifecycle {
    prevent_destroy = true
  }

  versioning {
    enabled = true
  }

  # Locked in production since 2026-07-03; the lock is irreversible.
  retention_policy {
    retention_period = 3024000 # 35 days, in seconds
    is_locked        = true
  }

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      num_newer_versions = 30
      with_state         = "ARCHIVED"
    }
  }

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age        = 45
      with_state = "ANY"
    }
  }
}
