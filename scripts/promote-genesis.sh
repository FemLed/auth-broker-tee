#!/usr/bin/env bash
# Read-only check for the initial trust ceremony. No IAM changes, replacement
# of a serving pin or write to Terraform state. Successors use the signed
# retirement checks in reconcile-active-tee-iam.mjs.
set -euo pipefail
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image=""
lineage=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --image-digest) image="$2"; shift 2 ;;
    --lineage-digest) lineage="$2"; shift 2 ;;
    --dry-run) shift ;;
    *) echo "Usage: $0 --image-digest <initial image> --lineage-digest <initial lineage>" >&2; exit 64 ;;
  esac
done
if [[ ! "$image" =~ ^sha256:[a-f0-9]{64}$ || ! "$lineage" =~ ^sha256:[a-f0-9]{64}$ ||
      -e "$dir/../terraform/active-tee.reconciled.auto.tfvars.json" ]]; then
  echo "Require both initial pins and an uninitialized deployment" >&2
  exit 1
fi
gh api --paginate --slurp 'repos/FemLed/auth-broker-tee/actions/variables?per_page=100' |
  jq -e 'length > 0 and all(.[]; (.variables | type) == "array") and
    all(.[].variables[]; .name != "FIRST_PRINCIPLES_TEE_EXPECTED_IMAGE_DIGEST" and
      .name != "SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST")' >/dev/null || {
    echo "Existing broker pins or incomplete variable audit; stop" >&2
    exit 1
  }
short="${image:7:12}"
node "$dir/../.github/scripts/verify-broker-tls.mjs" public "$image" active \
  --lineage "$lineage" --instance "auth-broker-tee-a-$short" --custodian "auth-broker-tee-b-$short" |
  jq -e '.epoch == 1 and .tls.issuer == "google_trust_services"' >/dev/null
node "$dir/audit-tls-iam.mjs" "$image"
echo "Verified initial pins for independent admission. No changes made."
echo "FIRST_PRINCIPLES_TEE_EXPECTED_IMAGE_DIGEST=$image"
echo "SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST=$lineage"
