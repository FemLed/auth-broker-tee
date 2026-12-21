#!/usr/bin/env bash
# Check both slots across all zones before touching IAM. Cleanup may only
# remove VMs created by this run attempt, before an activation or after abort.
set -euo pipefail
operation="${1:-}"
digest="${2:-}"
project=prod-femled-couple-router
if [[ ! "$digest" =~ ^sha256:[a-f0-9]{64}$ || ! "$operation" =~ ^(check|cleanup)$ ]]; then
  echo "usage: $0 check|cleanup sha256:<64 lowercase hex>" >&2
  exit 64
fi
if [[ "$operation" == check ]]; then
  # A deployment with the previous job would open only part of the window.
  gcloud run jobs describe auth-broker-candidate-role-reconciler \
    --project="$project" --region=us-west1 --format=json |
    jq -e --rawfile script "$(dirname "$0")/reconcile-candidate-project-roles.sh" \
      '.spec.template.spec as $job | $job.template.spec as $task |
       (.metadata.generation > 0 and .metadata.generation == .status.observedGeneration) and
       any(.status.conditions[]; .type == "Ready" and .status == "True") and
       $job.taskCount == 1 and
       $task.serviceAccountName == "candidate-role-reconciler@prod-femled-couple-router.iam.gserviceaccount.com" and
       ($task.containers | length) == 1 and
       (($task.containers[0].env // []) | length) == 0 and
       (($task.containers[0].args // []) | length) == 0 and
       $task.containers[0].image == "gcr.io/google.com/cloudsdktool/google-cloud-cli@sha256:9599ac3ca5efd0c9f3828be8bd142ccb33cd0076a3783c7923288458c62acd53" and
       $task.containers[0].command ==
       ["/usr/bin/env", "-i", "HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin:/google-cloud-sdk/bin",
        "/bin/bash", "-ceu", ($script | gsub("\r\n"; "\n")), "--"]' >/dev/null || {
        echo "Check the pinned candidate project-role reconciler before opening IAM" >&2
        exit 1
      }
else
  [[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]
fi

hex="${digest#sha256:}"
owned=()
for slot in a b; do
  name="auth-broker-tee-${slot}-${hex:0:12}"
  # The description is set at instance creation. No setLabels permission or
  # access to the instance's potentially sensitive metadata is needed.
  result=$(gcloud compute instances list --project="$project" --filter="name=${name}" \
    --format='value(zone.basename(),description)')
  if [[ -z "$result" ]]; then continue; fi
  zone="${result%%$'\t'*}"
  if [[ "$operation" == check || ! "$zone" =~ ^us-west1-[a-c]$ ||
        "$result" != "${zone}"$'\t'"broker-run:${GITHUB_RUN_ID:-}-${GITHUB_RUN_ATTEMPT:-}" ]]; then
    echo "Existing or ambiguous replica ${name}; leave its VM and IAM untouched" >&2
    exit 1
  fi
  owned+=("${name}:${zone}")
done
if (( ${#owned[@]} )); then
  holder=$(gcloud compute addresses describe auth-broker-tee-oauth-ip \
    --project="$project" --region=us-west1 --format='value(users[0])')
  if [[ "${holder##*/}" =~ ^auth-broker-tee-[ab]-${hex:0:12}$ ]]; then
    echo "Refusing cleanup: the candidate holds the reserved address" >&2
    exit 1
  fi
fi
for pair in "${owned[@]}"; do
  gcloud compute instances delete "${pair%%:*}" --project="$project" --zone="${pair##*:}" --quiet
done
