import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const read = (path) => readFileSync(path, "utf8").replaceAll("\r\n", "\n");
const workflow = (name) => read(`.github/workflows/${name}.yml`);
const build = workflow("build-and-attest");
const digest = `sha256:${"a".repeat(64)}`;
const lineage = `sha256:${"b".repeat(64)}`;
const previous = `sha256:${"c".repeat(64)}`;
const routes = `sha256:${"d".repeat(64)}`;
const target = "auth-broker-tee-a-aaaaaaaaaaaa";
const peer = "auth-broker-tee-b-aaaaaaaaaaaa";
const old = "auth-broker-tee-a-111111111111";
const zone = "us-west1-b";
const reserved = "34.182.15.231";

function ordered(text, ...markers) {
  let start = 0;
  for (const marker of markers) {
    const pos = text.indexOf(marker, start);
    assert.notEqual(pos, -1, `missing or out of order: ${marker}`);
    start = pos + marker.length;
  }
}

test("only a subsequent attempt of the approved master push can open a handoff", (t) => {
  const approval = build.slice(build.indexOf("\n  successor-approval:"), build.indexOf("\n  successor-activation:"));
  assert.match(approval, /github.event_name == 'push' && github.ref == 'refs\/heads\/master'/);
  const shell = approval.split("        run: |\n")[1];
  assert.ok(shell);
  const dir = mkdtempSync(join(tmpdir(), "broker-approval-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const output = join(dir, "output");
  const gate = (overrides) => {
    writeFileSync(output, "");
    const result = spawnSync("bash", ["-euc", shell], {
      encoding: "utf8",
      env: {
        PATH: process.env.PATH, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: join(dir, "summary"),
        CANDIDATE: digest, APPROVED: digest, ENABLE: "true", BUILD_ATTEMPT: "2", GITHUB_RUN_ATTEMPT: "3", ...overrides,
      },
    });
    assert.equal(result.status, overrides.CANDIDATE === "latest" ? 1 : 0, result.stderr);
    return read(output).trim();
  };
  assert.equal(gate({}), "approved=true\napproved_attempt=3");
  for (const change of [{ ENABLE: "false" }, { APPROVED: "" }, { APPROVED: lineage }, { BUILD_ATTEMPT: "3" },
    { GITHUB_RUN_ATTEMPT: "2" }, { CANDIDATE: "latest", APPROVED: "latest" }]) {
    assert.equal(gate(change), "");
  }
  assert.match(build, /artifact=compliance-summary-\$\{GITHUB_RUN_ATTEMPT\}/);
  assert.match(build, /build_attempt=\$\{GITHUB_RUN_ATTEMPT\}/);
  assert.match(build, /needs\.successor-approval\.outputs\.approved_attempt == github\.run_attempt/);
  assert.equal(build.match(/github-token: \$\{\{ github\.token \}\}\s+run-id: \$\{\{ github\.run_id \}\}\s+name: \$\{\{ needs\.compliance\.outputs\.artifact \}\}/g).length, 3);
  assert.doesNotMatch(build, /crane delete\b/);
});

test("signing, four-slot admission, IAM, custody, public TLS and retirement are ordered", () => {
  const job = build.slice(build.indexOf("\n  successor-activation:"));
  ordered(job, "needs.successor-approval.outputs.approved == 'true'", "vars.SUCCESSOR_APPROVED_IMAGE_DIGEST ==",
    "verify-dns-admission.mjs", "verified-build.json", "serving-predecessor.json", "candidate-replicas.sh check",
    "--operation grant", '--args="grant,', "compute instances create", "--description=\"broker-run:",
    "inactive \\", "--stage handoff", ".predecessorRouteDigest", "active \\", '--routes "${routes}"',
    '--custodian "${CUSTODIAN_NAME}" --extends', "move-reserved-ip.sh", "--expect-routes", ".predecessorRouteDigest",
    "--expect-predecessor-lineage", "--stage finalize", "retired-predecessor.json",
    "Recover a failed handoff", "successor-activation-evidence-${{ github.run_attempt }}");
  const recovery = job.slice(job.indexOf("cleanup_inactive()"));
  ordered(recovery, 'predecessor \\', "candidate-replicas.sh cleanup", '--args="revoke,', "--operation revoke",
    "activation-readiness-response.json", "activation-apply-response.json", "--stage abort", "cleanup_inactive",
    "Unknown handoff outcome", "exit 1", "activation-finalize-response.json", "--stage finalize");
  assert.doesNotMatch(job, /instances delete|instances stop|terraform apply|--expired|--insecure|--skip-verifier/);
  const genesis = workflow("operator-genesis");
  ordered(genesis, "environment: genesis", '-n "${SERVING_LINEAGE}"', "verify-dns-admission.mjs",
    "verify-successor-build.mjs --genesis", "Broker already provisioned", "candidate-replicas.sh check", "--operation grant",
    "instances create", "verify-broker-tls.mjs", "request-first-principles.mjs self-review",
    "verify-first-principles-adjudication.mjs", "--require-approve", "request-first-principles.mjs genesis-bootstrap", "--custodian");
  assert.doesNotMatch(genesis, /token=.*GITHUB_OUTPUT|Authorization:|OIDC_TOKEN:|genesis-bootstrap-body/);
  for (const review of [build, workflow("tee-first-principles-review")]) {
    ordered(review, "create-first-principles-request.mjs", "request-first-principles.mjs review",
      "verify-first-principles-adjudication.mjs", "--require-approve");
    assert.doesNotMatch(review, /ACTIONS_ID_TOKEN_REQUEST_TOKEN|review-mode|BOOTSTRAP_BUILD|BOOTSTRAP_WITHOUT|decision=APPROVE/);
  }
  ordered(build, "decision: ${{ steps.verify.outputs.decision }}", "verify-first-principles-adjudication.mjs",
    "needs.tee-first-principles-review.outputs.decision == 'APPROVE'", "payload_digest: $review_payload",
    "lineage_digest: $reviewer_lineage");
  assert.match(workflow("tee-first-principles-review"), /ref: \$\{\{ github\.event\.pull_request\.base\.sha \}\}/);
  assert.match(workflow("genesis-build"), /-n "\$\{SERVING_LINEAGE\}"/);
  const failover = workflow("replica-failover");
  ordered(failover, "promote-replica.mjs check", "instances stop", '== "TERMINATED"', "promote-replica.mjs promote",
    "verify-broker-tls.mjs", "move-reserved-ip.sh");
  assert.doesNotMatch(failover, /curl |Authorization:|instances delete/);
  const recoveryJob = workflow("successor-recovery");
  ordered(recoveryJob, 'attempts/${ATTEMPT}', 'successor-activation-evidence-${ATTEMPT}', "authorizedRunId",
    "--pinned-predecessor-lineage-digest", "activate-successor.mjs");
  for (const text of [job, recoveryJob, genesis, failover, workflow("replica-enroll")]) {
    assert.match(text, /group: auth-broker-tee-custody\s+cancel-in-progress: false/);
  }
});

function reconciler() {
  const container = {
    image: "gcr.io/google.com/cloudsdktool/google-cloud-cli@sha256:9599ac3ca5efd0c9f3828be8bd142ccb33cd0076a3783c7923288458c62acd53",
    command: ["/usr/bin/env", "-i", "HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin:/google-cloud-sdk/bin",
      "/bin/bash", "-ceu", read("scripts/reconcile-candidate-project-roles.sh"), "--"],
  };
  const task = { containers: [container], serviceAccountName: "candidate-role-reconciler@prod-femled-couple-router.iam.gserviceaccount.com" };
  const job = { taskCount: 1, template: { spec: task } };
  const result = {
    metadata: { generation: 4 }, status: { observedGeneration: 4, conditions: [{ type: "Ready", status: "True" }] },
    spec: { template: { spec: job } },
  };
  return { container, task, job, result };
}

// Exercise the actual shell scripts against local files representing addresses
// and instances. No SDK credentials, live VMs or network calls are involved.
function simulate(t, script, args, overrides = {}, job = reconciler().result) {
  const dir = mkdtempSync(join(tmpdir(), "broker-rollout-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const put = (name, content) => writeFileSync(join(dir, name), content, { mode: 0o700 });
  const get = (name) => read(join(dir, name)).trim();
  put("calls", "");
  put("job", JSON.stringify(job));
  put("holder", overrides.HOLDER ?? old);
  put(old, reserved);
  put(target, "192.0.2.3");
  put("node", `#!/bin/bash
echo "verify $*" >> "$DIR/calls"
[[ "$2" != "$REFUSE" ]]
`);
  put("gcloud", `#!/bin/bash
set -eu
echo "$*" >> "$DIR/calls"
case "$1 $2 $3" in
  "run jobs describe") cat "$DIR/job" ;;
  "compute instances list")
    [[ "$FAULT" != list ]] || exit 1
    if [[ "$*" == *tee-a-* ]]; then echo "$A"; else echo "$B"; fi ;;
  "compute instances delete") ;;
  "compute addresses describe")
    if [[ "$*" == *'value(address)'* ]]; then echo "$IP"; exit; fi
    holder=$(cat "$DIR/holder")
    if [[ -n "$holder" ]]; then echo "projects/test/zones/${zone}/instances/$holder"; fi ;;
  "compute instances describe")
    if [[ "$*" == *'.name)'* ]]; then echo "External NAT"; else cat "$DIR/$4"; fi ;;
  "compute instances delete-access-config")
    if [[ "$4" == "$OLD" ]]; then : > "$DIR/holder"; fi
    : > "$DIR/$4"
    [[ "$FAULT" != "detach-$4" ]] ;;
  "compute instances add-access-config")
    if [[ "$*" == *" --address $IP "* ]]; then
      if [[ "$4" == "$TARGET" ]]; then
        if [[ "$FAULT" == foreign ]]; then echo foreign > "$DIR/holder"; exit 1; fi
        [[ "$FAULT" != refused ]] || exit 1
      fi
      echo "$4" > "$DIR/holder"
      echo "$IP" > "$DIR/$4"
      [[ "$FAULT" != lost-reply ]] || exit 1
    else echo "192.0.2.5" > "$DIR/$4"; fi ;;
  *) exit 64 ;;
esac
`);
  const result = spawnSync("bash", [`scripts/${script}.sh`, ...args], {
    encoding: "utf8", timeout: 8_000,
    env: {
      PATH: `${dir}:/usr/bin:/bin`, DIR: dir, OLD: old, TARGET: target, IP: reserved,
      A: "", B: "", REFUSE: "", FAULT: "", GITHUB_RUN_ID: "312", GITHUB_RUN_ATTEMPT: "2", ...overrides,
    },
  });
  assert.ifError(result.error);
  return { ...result, calls: get("calls"), holder: get("holder"), oldIp: get(old), targetIp: get(target) };
}

test("preflight requires the current ready, single-task, locked-down project reconciler and vacant slots", (t) => {
  const check = (options, job) => simulate(t, "candidate-replicas", ["check", digest], options, job);
  const good = check();
  assert.equal(good.status, 0, good.stderr);
  assert.match(good.calls, /instances list.*tee-b-/);
  for (const change of [
    ({ result }) => { result.status.observedGeneration--; },
    ({ result }) => { result.status.conditions[0].status = "False"; },
    ({ container }) => { container.image = "gcr.io/google.com/cloudsdktool/google-cloud-cli:slim"; },
    ({ container }) => { container.command[6] += "\necho additional"; },
    ({ container }) => { container.env = [{ name: "PROJECT_ID", value: "unexpected" }]; },
    ({ container }) => { container.args = ["grant", digest]; },
    ({ task }) => { task.serviceAccountName = "another"; },
    ({ task }) => { task.containers.push({}); },
    ({ job }) => { job.taskCount = 2; },
  ]) {
    const config = reconciler();
    change(config);
    const result = check({}, config.result);
    assert.notEqual(result.status, 0);
    assert.doesNotMatch(result.calls, /instances/);
  }
  for (const env of [{ A: zone }, { B: zone }, { FAULT: "list" }]) assert.notEqual(check(env).status, 0);
});

test("cleanup checks both slots for this exact attempt before deleting either replica", (t) => {
  const owned = `${zone}\tbroker-run:312-2`;
  const cleanup = (options) => simulate(t, "candidate-replicas", ["cleanup", digest], { A: owned, B: owned, ...options });
  for (const options of [{ B: zone }, { B: `${zone}\tbroker-run:312-1` }, { A: `${owned}\n${owned}` },
    { GITHUB_RUN_ID: "" }, { GITHUB_RUN_ATTEMPT: "3" }, { FAULT: "list" }, { HOLDER: target }, { HOLDER: peer }]) {
    const result = cleanup(options);
    assert.notEqual(result.status, 0);
    assert.doesNotMatch(result.calls, /instances delete/);
  }
  const partial = cleanup({ B: "" });
  assert.equal(partial.status, 0, partial.stderr);
  assert.match(partial.calls, new RegExp(`instances delete ${target} `));
  assert.doesNotMatch(partial.calls, new RegExp(`instances delete ${peer} `));
  const both = cleanup({});
  assert.equal(both.status, 0, both.stderr);
  assert.equal(both.calls.match(/instances delete /g).length, 2);
});

function move(t, options, holder = old, extra = ["--expect-predecessor-lineage", previous, "--expect-routes", routes]) {
  return simulate(t, "move-reserved-ip", ["--to", target, "--to-zone", zone, "--expect-holder", holder,
    "--expect-digest", digest, "--expect-lineage", lineage, ...extra], options);
}

test("address movement checks custody, lineage, holder and GTS before detach and after cutover", (t) => {
  for (const result of [move(t, { REFUSE: "192.0.2.3" }), move(t, {}, "none"),
    move(t, {}, old, ["--expect-predecessor-lineage", previous]), move(t, {}, old, ["--expect-routes", routes]),
    move(t, { IP: "192.0.2.10" }), move(t, {}, old, ["--failover"]), move(t, {}, old, [])]) {
    assert.notEqual(result.status, 0);
    assert.doesNotMatch(result.calls, /delete-access-config|add-access-config/);
  }
  const ok = move(t);
  assert.equal(ok.status, 0, ok.stderr);
  ordered(ok.calls, `192.0.2.3 ${digest} active`, `--lineage ${lineage} --extends ${previous} --routes ${routes} --custodian ${peer}`,
    `delete-access-config ${target}`, `delete-access-config ${old}`, `add-access-config ${target}`,
    `--address ${reserved}`, `add-access-config ${old}`, `public ${digest} active`, `--routes ${routes}`);
  assert.equal(ok.holder, target);
  assert.equal(ok.targetIp, reserved);
  assert.equal(ok.oldIp, "192.0.2.5");
});

test("a failed address operation restores reachability without taking an address from a new holder", (t) => {
  for (const fault of [`detach-${target}`, `detach-${old}`, "refused", "lost-reply", "foreign"]) {
    const result = move(t, { FAULT: fault });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Address change failed/);
    if (fault === "lost-reply") {
      assert.equal(result.holder, target);
      assert.equal(result.targetIp, reserved);
      assert.equal(result.oldIp, "192.0.2.5");
    } else if (fault === "foreign") {
      assert.equal(result.holder, "foreign");
      assert.doesNotMatch(result.calls, new RegExp(`add-access-config ${old}|delete-access-config foreign`));
    } else {
      assert.equal(result.holder, old);
      assert.equal(result.oldIp, reserved);
      assert.equal(result.targetIp, "192.0.2.5");
    }
  }
});
