# ---------------------------------------------------------------------------
# Successor activation automation
#
# `auth-broker-activator` may prepare resource-level candidate IAM bindings and
# create inactive candidate VMs, but it must not receive raw project IAM
# mutation authority. Project-level candidate grants are delegated to this
# constrained Cloud Run Job, whose runtime code hardcodes the only accepted
# roles and derives the candidate WIF principal from a sha256 digest.
# ---------------------------------------------------------------------------

variable "successor_activation_service_account_email" {
  description = "Existing service account used by build-and-attest successor activation. It may invoke the constrained project-role reconciler but must not hold resourcemanager.projects.setIamPolicy directly."
  type        = string
  default     = "auth-broker-activator@prod-femled-couple-router.iam.gserviceaccount.com"
}

resource "google_service_account" "candidate_project_role_reconciler" {
  account_id   = "candidate-role-reconciler"
  display_name = "Auth Broker Candidate Project Role Reconciler"
  description  = "Constrained job that grants/revokes only allowed project roles for auth-broker successor candidate WIF principals"
}

resource "google_project_iam_custom_role" "candidate_project_role_reconciler" {
  role_id     = "authBrokerCandidateRoleReconciler"
  title       = "Auth Broker Candidate Role Reconciler"
  description = "Can edit project IAM only for the hardcoded candidate WIF project-role reconciler job"
  permissions = [
    "resourcemanager.projects.getIamPolicy",
    "resourcemanager.projects.setIamPolicy",
  ]
}

resource "google_project_iam_member" "candidate_project_role_reconciler" {
  project = var.project_id
  role    = google_project_iam_custom_role.candidate_project_role_reconciler.id
  member  = "serviceAccount:${google_service_account.candidate_project_role_reconciler.email}"
  # Restrict setIamPolicy in IAM as well as in the pinned job. The attribute
  # is absent on getIamPolicy, which does not modify grants.
  condition {
    title      = "Only the three broker candidate roles"
    expression = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/aiplatform.user', 'roles/serviceusage.serviceUsageConsumer', 'roles/publicca.externalAccountKeyCreator'])"
  }
}

resource "google_cloud_run_v2_job" "candidate_project_role_reconciler" {
  name                = "auth-broker-candidate-role-reconciler"
  location            = var.region
  project             = var.project_id
  deletion_protection = false

  lifecycle {
    precondition {
      condition     = var.project_id == "prod-femled-couple-router" && var.project_number == "125139120897" && google_iam_workload_identity_pool.auth_broker.workload_identity_pool_id == "auth-broker-tee-pool"
      error_message = "The candidate role reconciler is restricted to the broker project and WIF pool."
    }
  }

  depends_on = [
    google_project_service.cloud_run,
    google_project_service.public_ca,
    google_project_iam_member.candidate_project_role_reconciler,
  ]

  template {
    task_count = 1

    template {
      service_account = google_service_account.candidate_project_role_reconciler.email
      timeout         = "600s"

      containers {
        # Cloud SDK 596.0.1 slim, linux/amd64. Update the preflight pin with it.
        image = "gcr.io/google.com/cloudsdktool/google-cloud-cli@sha256:9599ac3ca5efd0c9f3828be8bd142ccb33cd0076a3783c7923288458c62acd53"
        # runWithOverrides permits both environment and argument overrides.
        # Clear the inherited environment before bash/gcloud, bake the script
        # into command, and accept only the operation and digest as arguments.
        command = [
          "/usr/bin/env", "-i", "HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin:/google-cloud-sdk/bin",
          "/bin/bash", "-ceu", replace(file("${path.module}/../scripts/reconcile-candidate-project-roles.sh"), "\r\n", "\n"), "--"
        ]

        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }
      }
    }
  }
}

resource "google_project_iam_custom_role" "candidate_project_role_reconciler_invoker" {
  role_id     = "authBrokerCandidateRoleReconcilerInvoker"
  title       = "Auth Broker Candidate Role Reconciler Invoker"
  description = "Can invoke the constrained auth-broker candidate project-role reconciler job"
  permissions = [
    "run.jobs.get",
    "run.jobs.run",
    "run.jobs.runWithOverrides",
  ]
}

# Only this job accepts overrides from the activator. Waiting for asynchronous
# execution also needs read access to regional operations and executions.
resource "google_cloud_run_v2_job_iam_member" "successor_activator_reconciler_invoker" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.candidate_project_role_reconciler.name
  role     = google_project_iam_custom_role.candidate_project_role_reconciler_invoker.id
  member   = "serviceAccount:${var.successor_activation_service_account_email}"
}

resource "google_project_iam_custom_role" "candidate_project_role_reconciler_status" {
  role_id     = "authBrokerCandidateRoleReconcilerStatus"
  title       = "Auth Broker Candidate Role Reconciler Status"
  permissions = ["run.executions.get", "run.operations.get"]
}

resource "google_project_iam_member" "successor_activator_reconciler_status" {
  project = var.project_id
  role    = google_project_iam_custom_role.candidate_project_role_reconciler_status.id
  member  = "serviceAccount:${var.successor_activation_service_account_email}"
}

# Explicit promotion must fence the lost primary first. The existing
# authBrokerSuccessorCompute role lacks stop. Restrict this one permission
# to the two slot names for the reconciled serving digest.
resource "google_project_iam_custom_role" "replica_failover_stop" {
  role_id     = "authBrokerReplicaFailoverStop"
  title       = "Auth Broker Replica Failover Stop"
  permissions = ["compute.instances.stop"]
}

resource "google_project_iam_member" "replica_failover_stop" {
  project = var.project_id
  role    = google_project_iam_custom_role.replica_failover_stop.id
  member  = "serviceAccount:${var.successor_activation_service_account_email}"
  condition {
    title = "Only the active broker replica pair"
    expression = "resource.type == 'compute.googleapis.com/Instance' && (${join(" || ", [
      for slot in ["a", "b"] : "resource.name.endsWith('/instances/auth-broker-tee-${slot}-${substr(var.container_image_digest, 7, 12)}')"
    ])})"
  }
}

# The original epoch-1 image only accepts the workflow's bearer on port
# 8080. Keep that credential off the public network during the transition.
# Remove these grants when the active digest advances to the GTS successor.
locals {
  legacy_broker_serving = var.container_image_digest == "sha256:66e1bd77a7b2d74a5a05fdd433568fb2e91600962c3fe91a718e7d9481bbf477"
}

resource "google_project_service" "legacy_replica_iap" {
  count              = local.legacy_broker_serving ? 1 : 0
  project            = var.project_id
  service            = "iap.googleapis.com"
  disable_on_destroy = false
}

resource "google_iap_tunnel_instance_iam_member" "legacy_replica_promotion" {
  for_each = local.legacy_broker_serving ? toset(["a", "b"]) : toset([])
  project  = var.project_id
  zone     = "us-west1-b"
  instance = "auth-broker-tee-${each.key}-66e1bd77a7b2"
  role     = "roles/iap.tunnelResourceAccessor"
  member   = "serviceAccount:${var.successor_activation_service_account_email}"
  condition {
    title      = "Legacy broker custody port only"
    expression = "destination.port == 8080"
  }
  depends_on = [google_project_service.legacy_replica_iap]
}

output "candidate_project_role_reconciler_job_name" {
  description = "Cloud Run Job for candidate aiplatform.user, serviceusage.serviceUsageConsumer and publicca.externalAccountKeyCreator bindings"
  value       = google_cloud_run_v2_job.candidate_project_role_reconciler.name
}

output "candidate_project_role_reconciler_service_account" {
  description = "Service account that owns the constrained project IAM mutation authority"
  value       = google_service_account.candidate_project_role_reconciler.email
}
