import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function allowedEnvOverrides() {
  const dockerfile = fs.readFileSync(path.join(root, "Dockerfile"), "utf8");
  const match = dockerfile.match(/LABEL\s+"tee\.launch_policy\.allow_env_override"="([^"]*)"/);
  assert.ok(match, "Dockerfile must declare tee.launch_policy.allow_env_override");
  return new Set(match[1].split(",").map((name) => name.trim()).filter(Boolean));
}

// The Confidential Space launcher refuses to start the container when launch
// metadata sets a tee-env-* variable outside the image's allowlist, so a
// workflow that sets one creates VMs that never serve.
test("workflows set only tee-env-* variables the image's launch policy allows", () => {
  const allowed = allowedEnvOverrides();
  const workflowsDir = path.join(root, ".github", "workflows");
  const offenders = [];
  for (const file of fs.readdirSync(workflowsDir).filter((name) => /\.ya?ml$/.test(name))) {
    const text = fs.readFileSync(path.join(workflowsDir, file), "utf8");
    for (const [, name] of text.matchAll(/tee-env-([A-Za-z_][A-Za-z0-9_]*)=/g)) {
      if (!allowed.has(name)) offenders.push(`${file}: ${name}`);
    }
  }
  assert.deepEqual(offenders, [], `allowed overrides: ${[...allowed].join(", ")}`);
});
