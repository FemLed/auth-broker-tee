#!/usr/bin/env node
// The review audience and the governance audience are distinct. Obtain a
// fresh OIDC token only after the receiving endpoint passed the TLS checks.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { connectBroker } from "./broker-request.mjs";
import { fetchBrokerImage } from "./verify-successor-build.mjs";
import { isMigrationPredecessor, MIGRATION_LINEAGE, verifyBrokerTls } from "./verify-broker-tls.mjs";

const read = (name) => JSON.parse(readFileSync(`${name}.json`, "utf8"));
const save = (name, value) => writeFileSync(`${name}.json`, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });

export async function servingReviewer(imageDigest, lineage) {
  // The first push still needs review from the live, previously verified
  // epoch-1 primary. All subsequent images require an explicit lineage pin.
  if (!lineage && isMigrationPredecessor(imageDigest, MIGRATION_LINEAGE)) lineage = MIGRATION_LINEAGE;
  return verifyBrokerTls({ address: "public", state: "review", imageDigest, lineage });
}

async function main(stage) {
  const request = read("first-principles-request");
  if (stage === "review") {
    const identity = await servingReviewer(process.env.FIRST_PRINCIPLES_TEE_EXPECTED_IMAGE_DIGEST,
      process.env.SUCCESSOR_PREDECESSOR_LINEAGE_DIGEST);
    const review = await connectBroker(identity)("/first-principles/adjudicate", request);
    save("first-principles-reviewer", identity);
    save("first-principles-response", review);
    return;
  }
  if (!["self-review", "genesis-bootstrap"].includes(stage)
      || process.env.GITHUB_WORKFLOW_REF !== "FemLed/auth-broker-tee/.github/workflows/operator-genesis.yml@refs/heads/master"
      || process.env.GITHUB_EVENT_NAME !== "workflow_dispatch" || request.headSha !== process.env.GITHUB_SHA) {
    throw new Error("Unexpected workflow");
  }
  const address = process.env.CANDIDATE_IP;
  const candidate = await verifyBrokerTls({
    address, imageDigest: process.env.IMAGE_DIGEST, state: "inactive", instance: process.env.VM_NAME,
  });
  const expected = read("inactive-manifest");
  for (const field of ["certificateFingerprint", "instance", "imageDigest", "governanceKeyId", "activationKeyId"]) {
    if (candidate[field] !== expected[field]) throw new Error("Inactive candidate changed");
  }
  const call = connectBroker(candidate, address);
  if (stage === "self-review") {
    const review = await call("/first-principles/adjudicate", request);
    save("first-principles-reviewer", candidate);
    save("first-principles-response", review);
    return;
  }
  const response = read("first-principles-response");
  const { manifestText, configText } = await fetchBrokerImage(candidate.imageDigest);
  const { status, manifest, authority } = await call("/governance/genesis-bootstrap", {
    request, response, manifestText, configText,
  });
  if (status !== "active" || manifest?.epoch !== 1 || manifest.governanceKeyId !== candidate.governanceKeyId
      || manifest.imageDigest !== candidate.imageDigest) throw new Error("Unexpected genesis result");
  const { epoch, lineage, lineageDigest, governanceKeyId } = manifest;
  save("genesis-bootstrap-response", { status, authority, manifest: { epoch, lineage, lineageDigest, governanceKeyId } });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv[2]).catch(() => {
    console.error("Broker TLS, reviewer identity or adjudication request failed");
    process.exitCode = 1;
  });
}
