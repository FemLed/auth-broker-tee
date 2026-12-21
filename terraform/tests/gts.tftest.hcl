# Plan only with mocked providers. No state, credentials or live resources.
mock_provider "google" {}

variables {
  container_image_digest            = "sha256:66e1bd77a7b2d74a5a05fdd433568fb2e91600962c3fe91a718e7d9481bbf477"
  expected_image_signer_fingerprint = "e41658834408211a32fb97a2859d7ab1db9d5a508804da09334f36f7bab76f73"
  enable_repair_worker              = false
  candidate_image_digests           = []
}

run "stage_prerequisites_with_epoch_one_still_serving" {
  command = plan
  variables {
    enable_repair_worker       = true
    repair_worker_image_digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  }
  plan_options {
    target = [
      google_project_service.public_ca,
      google_cloud_run_v2_job.candidate_project_role_reconciler,
      google_cloud_run_v2_job_iam_member.successor_activator_reconciler_invoker,
      google_project_iam_member.successor_activator_reconciler_status,
      google_cloud_run_v2_job_iam_member.auth_broker_wif_repair_launcher,
      google_artifact_registry_repository_iam_member.broker_artifact_reader,
    ]
  }
  assert {
    condition = (
      google_cloud_run_v2_job_iam_member.auth_broker_wif_repair_launcher[0].name == "auth-broker-tee-repair-worker" &&
      google_cloud_run_v2_job_iam_member.auth_broker_wif_repair_launcher[0].member == local.wif_principal &&
      google_cloud_run_v2_job.auth_broker_repair_worker[0].template[0].template[0].containers[0].image == "${var.repair_worker_image}@${var.repair_worker_image_digest}" &&
      google_cloud_run_v2_job_iam_member.successor_activator_reconciler_invoker.name == "auth-broker-candidate-role-reconciler" &&
      google_cloud_run_v2_job_iam_member.successor_activator_reconciler_invoker.member == "serviceAccount:${var.successor_activation_service_account_email}" &&
      google_artifact_registry_repository_iam_member.broker_artifact_reader.repository == "auth-broker"
    )
    error_message = "The active TEE and activator must invoke separate jobs. VM pulls must use the broker repository."
  }

  assert {
    condition     = google_project_service.public_ca.service == "publicca.googleapis.com"
    error_message = "The constrained job needs the Public CA API."
  }
}

run "reject_unpinned_repair_worker" {
  command = plan
  variables {
    container_image_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    enable_repair_worker   = true
  }
  expect_failures = [google_cloud_run_v2_job.auth_broker_repair_worker]
}

run "block_full_apply_before_handoff" {
  command         = plan
  expect_failures = [google_project_iam_member.public_ca_binding_creator]
}

run "successor_and_next_candidate" {
  command = plan
  variables {
    container_image_digest  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    candidate_image_digests = ["sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
  }

  assert {
    condition = length(google_project_iam_member.public_ca_binding_creator) == 2 && alltrue([
      for grant in google_project_iam_member.public_ca_binding_creator :
      grant.role == "roles/publicca.externalAccountKeyCreator" && contains([
        for digest in concat([var.container_image_digest], var.candidate_image_digests) :
        "principalSet://iam.googleapis.com/projects/125139120897/locations/global/workloadIdentityPools/auth-broker-tee-pool/attribute.image_digest/${digest}"
      ], grant.member)
    ])
    error_message = "Only the exact active and candidate WIF principals may create EABs."
  }
  assert {
    condition     = length(google_iap_tunnel_instance_iam_member.legacy_replica_promotion) == 0
    error_message = "The legacy promotion path must close after migration."
  }
  assert {
    condition = alltrue([
      for policy in [
        google_project_iam_audit_config.sts_audit,
        google_project_iam_audit_config.iam_audit,
        google_project_iam_audit_config.kms_audit,
      ] : toset(policy.audit_log_config[*].log_type) == toset(["ADMIN_READ", "DATA_READ", "DATA_WRITE"])
    ])
    error_message = "Retain all three audit log types for WIF token exchanges, IAM and signing."
  }
  assert {
    condition = alltrue([
      for principal in local.broker_wif_principals :
      google_project_iam_member.wif_vertex_ai_user[principal].member == principal &&
      google_project_iam_member.wif_service_usage_consumer[principal].member == principal &&
      google_kms_crypto_key_iam_member.renewer_signer[principal].member == principal &&
      google_kms_crypto_key_iam_member.renewer_signer_viewer[principal].member == principal &&
      length([for grant in google_secret_manager_secret_iam_member.wif_read : grant if grant.member == principal]) == 11
    ])
    error_message = "Active and candidate digests must retain their own signer, bootstrap and project grants."
  }
}

run "reject_unsigned_wif" {
  command = plan
  variables {
    container_image_digest      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    enforce_signed_image_in_wif = false
  }
  expect_failures = [var.enforce_signed_image_in_wif]
}
