#!/usr/bin/env bash
# Check the actual GTS listener and attested lineage before removing either
# access config. Recheck through the public name before permitting retirement.
set -euo pipefail

PROJECT=prod-femled-couple-router
REGION=us-west1
ADDRESS_NAME=auth-broker-tee-oauth-ip
VERIFY="$(dirname "$0")/../.github/scripts/verify-broker-tls.mjs"
TO=""
TO_ZONE=""
EXPECT_DIGEST=""
EXPECT_HOLDER=""
LINEAGE=""
PREVIOUS=""
ROUTES=""
MODE=active

while [[ $# -gt 0 ]]; do
  case "$1" in
    --to) TO="$2"; shift 2 ;;
    --to-zone) TO_ZONE="$2"; shift 2 ;;
    --expect-digest) EXPECT_DIGEST="$2"; shift 2 ;;
    --expect-holder) EXPECT_HOLDER="$2"; shift 2 ;;
    --expect-lineage) LINEAGE="$2"; shift 2 ;;
    --expect-predecessor-lineage) PREVIOUS="$2"; shift 2 ;;
    --expect-routes) ROUTES="$2"; shift 2 ;;
    --failover) MODE=failover; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
hex="${EXPECT_DIGEST#sha256:}"
if [[ ! "$EXPECT_DIGEST" =~ ^sha256:[a-f0-9]{64}$ || ! "$TO" =~ ^auth-broker-tee-[ab]-${hex:0:12}$ ||
      ! "$TO_ZONE" =~ ^us-west1-[a-c]$ || ! "$EXPECT_HOLDER" =~ ^(none|auth-broker-tee-[ab]-[a-f0-9]{12})$ ||
      ! "$LINEAGE" =~ ^sha256:[a-f0-9]{64}$ ||
      ( -n "$PREVIOUS" && ( ! "$PREVIOUS" =~ ^sha256:[a-f0-9]{64}$ || "$MODE" == failover || ! "$ROUTES" =~ ^sha256:[a-f0-9]{64}$ ) ) ||
      ( -z "$PREVIOUS" && -n "$ROUTES" ) ]]; then
  echo "usage: $0 --to <vm> --to-zone <zone> --expect-digest <digest> --expect-holder <vm|none> --expect-lineage <digest> [--expect-predecessor-lineage <digest> --expect-routes <digest> | --failover]" >&2
  exit 2
fi

pin=(--lineage "$LINEAGE")
if [[ -n "$PREVIOUS" ]]; then pin+=(--extends "$PREVIOUS" --routes "$ROUTES"); fi
if [[ "$TO" == auth-broker-tee-a-* ]]; then other=b; else other=a; fi
peer="auth-broker-tee-${other}-${hex:0:12}"
if [[ "$MODE" == active ]]; then
  if [[ -z "$PREVIOUS" && "$EXPECT_HOLDER" != none ]]; then
    echo "Replacing a serving broker requires its pinned predecessor lineage" >&2
    exit 1
  fi
  pin+=(--custodian "$peer")
elif [[ "$EXPECT_HOLDER" != none && "$EXPECT_HOLDER" != "$peer" ]]; then
  echo "Failover must stay within the serving replica pair" >&2
  exit 1
fi
verify() {
  node "$VERIFY" "$1" "$EXPECT_DIGEST" "$MODE" --instance "$TO" "${pin[@]}"
}
holder_url() {
  gcloud compute addresses describe "$ADDRESS_NAME" --region "$REGION" --project "$PROJECT" --format='value(users[0])'
}
external_ip() {
  gcloud compute instances describe "$1" --zone "$2" --project "$PROJECT" \
    --format='value(networkInterfaces[0].accessConfigs[0].natIP)'
}

IP=$(gcloud compute addresses describe "$ADDRESS_NAME" --region "$REGION" --project "$PROJECT" --format='value(address)')
[[ "$IP" == 34.182.15.231 ]] || { echo "Reserved broker IP mismatch" >&2; exit 1; }
TO_IP=$(external_ip "$TO" "$TO_ZONE")
[[ -n "$TO_IP" ]] || { echo "Missing target IP" >&2; exit 1; }
if [[ "$TO_IP" == "$IP" ]]; then
  holder=$(holder_url)
  [[ "$holder" == */zones/"$TO_ZONE"/instances/"$TO" ]]
  verify public
  exit 0
fi
verify "$TO_IP"
holder=$(holder_url)
holder_name="${holder##*/}"
if [[ "${holder_name:-none}" != "$EXPECT_HOLDER" ]]; then
  echo "Reserved address holder changed; refusing to move it" >&2
  exit 1
fi
TO_AC=$(gcloud compute instances describe "$TO" --zone "$TO_ZONE" --project "$PROJECT" \
  --format='value(networkInterfaces[0].accessConfigs[0].name)')
[[ -n "$TO_AC" ]]
if [[ -n "$holder" ]]; then
  holder_zone=$(sed -E 's#.*/zones/([^/]+)/.*#\1#' <<<"$holder")
  [[ "$holder_zone" =~ ^us-west1-[a-c]$ && "$holder_name" != "$TO" ]]
  holder_ac=$(gcloud compute instances describe "$holder_name" --zone "$holder_zone" --project "$PROJECT" \
    --format='value(networkInterfaces[0].accessConfigs[0].name)')
  [[ -n "$holder_ac" ]]
fi

# An API error need not mean the operation was lost. Restore an unattached
# address only; never remove an address from a new or unknown holder.
restore_on_failure() {
  trap - ERR
  local owner current
  if owner=$(holder_url) && [[ -n "$holder" ]]; then
    if [[ -z "$owner" ]]; then
      gcloud compute instances add-access-config "$holder_name" --zone "$holder_zone" --project "$PROJECT" \
        --access-config-name "$holder_ac" --address "$IP" --quiet || echo "Failed to restore the original address" >&2
    elif [[ "$owner" == */zones/"$TO_ZONE"/instances/"$TO" ]] &&
         current=$(external_ip "$holder_name" "$holder_zone") && [[ -z "$current" ]]; then
      # An add that succeeded but lost its reply still leaves the outgoing
      # primary without egress. It must be reachable for late finalization.
      gcloud compute instances add-access-config "$holder_name" --zone "$holder_zone" --project "$PROJECT" \
        --access-config-name "$holder_ac" --quiet || echo "Failed to restore predecessor egress" >&2
    fi
  fi
  if current=$(external_ip "$TO" "$TO_ZONE") && [[ -z "$current" ]]; then
    gcloud compute instances add-access-config "$TO" --zone "$TO_ZONE" --project "$PROJECT" \
      --access-config-name "$TO_AC" --quiet || echo "Failed to restore target egress" >&2
  fi
  echo "Address change failed. Verify both replicas and IP ownership before recovery." >&2
  exit 1
}
date -u +"move start %H:%M:%SZ"
trap restore_on_failure ERR
gcloud compute instances delete-access-config "$TO" --zone "$TO_ZONE" --project "$PROJECT" \
  --access-config-name "$TO_AC" --quiet
if [[ -n "$holder" ]]; then
  gcloud compute instances delete-access-config "$holder_name" --zone "$holder_zone" --project "$PROJECT" \
    --access-config-name "$holder_ac" --quiet
fi
gcloud compute instances add-access-config "$TO" --zone "$TO_ZONE" --project "$PROJECT" \
  --access-config-name "$TO_AC" --address "$IP" --quiet
trap - ERR
date -u +"move end %H:%M:%SZ"
# The outgoing predecessor needs an ephemeral address to receive the proof.
if [[ -n "$holder" ]]; then
  gcloud compute instances add-access-config "$holder_name" --zone "$holder_zone" --project "$PROJECT" \
    --access-config-name "$holder_ac" --quiet || {
      echo "Previous holder needs egress restored" >&2
      if [[ -n "$PREVIOUS" ]]; then exit 1; fi
    }
  echo "previous holder ${holder_name}: $(external_ip "$holder_name" "$holder_zone")"
fi

deadline=$((SECONDS + 180))
while (( SECONDS < deadline )); do
  if verify public; then exit 0; fi
  sleep 5
done
echo "Public GTS and governance checks failed after moving to ${TO}; keep both replicas" >&2
exit 1
