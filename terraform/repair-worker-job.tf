# ---------------------------------------------------------------------------
# Auth Broker TEE repair worker
#
# This job is intentionally an untrusted candidate builder. It may create
# source branches and PRs, but it does not receive governance keys, activation
# authority, KMS signer rights, WIF policy rights, route-registry mutation
# rights, or Cloud Run/Compute traffic update permissions.
# ---------------------------------------------------------------------------

resource "google_project_service" "cloud_run" {
  service            = "run.googleapis.com"
  disable_on_destroy = false
}

variable "enable_repair_worker" {
  description = "Provision the untrusted auth-broker repair-worker Cloud Run Job."
  type        = bool
  default     = true
}

variable "repair_worker_image_digest" {
  description = "Exact approved repair-worker digest. During a broker IAM change pin the currently deployed job image."
  type        = string
  default     = ""
  validation {
    condition     = var.repair_worker_image_digest == "" || can(regex("^sha256:[a-f0-9]{64}$", var.repair_worker_image_digest))
    error_message = "repair_worker_image_digest must be empty or a sha256 digest."
  }
}

variable "repair_worker_image" {
  description = "Repair-worker image repository path without digest."
  type        = string
  default     = "us-west1-docker.pkg.dev/prod-femled-couple-router/auth-broker/auth-broker-tee-repair-worker"
}

resource "google_service_account" "auth_broker_repair_worker" {
  count        = var.enable_repair_worker ? 1 : 0
  account_id   = "auth-broker-repair-worker"
  display_name = "Auth Broker TEE Repair Worker"
  description  = "Untrusted mini-swe-agent candidate builder for auth-broker-tee repair proposals"
}

locals {
  repair_worker_roles = var.enable_repair_worker ? toset([
    "roles/aiplatform.user",
    "roles/artifactregistry.reader",
    "roles/cloudbuild.builds.viewer",
    "roles/logging.logWriter",
  ]) : toset([])
}

resource "google_project_iam_member" "auth_broker_repair_worker_roles" {
  for_each = local.repair_worker_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.auth_broker_repair_worker[0].email}"
}

resource "google_cloud_run_v2_job" "auth_broker_repair_worker" {
  count               = var.enable_repair_worker ? 1 : 0
  name                = "auth-broker-tee-repair-worker"
  location            = var.region
  project             = var.project_id
  deletion_protection = false

  # Reconciliation must never roll the worker to a mutable tag or plan to
  # delete the job and its grants because an image lookup failed.
  lifecycle {
    precondition {
      condition     = var.repair_worker_image_digest != ""
      error_message = "Pin the approved repair_worker_image_digest before planning changes to the enabled worker."
    }
  }

  depends_on = [
    google_project_service.cloud_run,
    google_project_iam_member.auth_broker_repair_worker_roles,
  ]

  template {
    task_count = 1

    template {
      service_account = google_service_account.auth_broker_repair_worker[0].email
      timeout         = "5400s"

      containers {
        image = "${var.repair_worker_image}@${var.repair_worker_image_digest}"

        resources {
          limits = {
            cpu    = "2"
            memory = "4Gi"
          }
        }

        env {
          name  = "GCP_PROJECT_ID"
          value = var.project_id
        }

        env {
          name  = "VERTEXAI_PROJECT"
          value = var.project_id
        }

        env {
          name  = "VERTEXAI_LOCATION"
          value = "global"
        }

        env {
          name  = "GITHUB_REPO_OWNER"
          value = split("/", var.gh_repo)[0]
        }

        env {
          name  = "GITHUB_REPO_NAME"
          value = split("/", var.gh_repo)[1]
        }

        # TEE_REPAIR_JOB_ID, TEE_REPAIR_PROPOSAL_DIGEST, TEE_REPAIR_PROMPT,
        # TEE_REPAIR_CALLBACK_URL, and TEE_REPAIR_CALLBACK_TOKEN are per-run
        # overrides supplied by the orchestrator after it verifies an active
        # TEE signed repair proposal. GitHub write tokens are intentionally not
        # passed through Cloud Run job environment overrides.
      }
    }
  }
}

resource "google_project_iam_custom_role" "auth_broker_repair_launcher" {
  count       = var.enable_repair_worker ? 1 : 0
  role_id     = "authBrokerRepairLauncher"
  title       = "Auth Broker Repair Launcher"
  description = "Allow the active broker to launch the pre-provisioned repair worker with job-specific inputs"
  permissions = [
    "run.jobs.run",
    "run.jobs.runWithOverrides",
  ]
}

# Never let the serving workload run the IAM reconciler with overrides.
resource "google_cloud_run_v2_job_iam_member" "auth_broker_wif_repair_launcher" {
  count    = var.enable_repair_worker ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.auth_broker_repair_worker[0].name
  role     = google_project_iam_custom_role.auth_broker_repair_launcher[0].id
  member   = local.wif_principal
}

output "auth_broker_repair_worker_job_name" {
  description = "Cloud Run Job name for the untrusted auth-broker repair worker"
  value       = var.enable_repair_worker ? google_cloud_run_v2_job.auth_broker_repair_worker[0].name : "(disabled)"
}

output "auth_broker_repair_worker_image_digest" {
  description = "Approved repair-worker image digest used by the Cloud Run Job"
  value       = var.enable_repair_worker ? var.repair_worker_image_digest : ""
}
