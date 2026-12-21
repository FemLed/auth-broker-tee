#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { verifyBrokerTls } from "../.github/scripts/verify-broker-tls.mjs";
import { checkRetirement, validateGovernanceManifestForReconciliation } from "./verify-handoff.mjs";
export { validateGovernanceManifestForReconciliation };

const DEFAULT_TEE_URL = "https://oauth-tee.femled.ai";
const DEFAULT_TERRAFORM_OUTPUT_PATH = "terraform/active-tee.reconciled.auto.tfvars.json";
const REPORT_SCHEMA = "femled.tee.iam_reconciliation.report.v1";
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export async function main(argv = process.argv.slice(2)) {
  const options = parseArgs(argv);
  if (options.help) {
    console.log(usage());
    return;
  }

  const manifest = await fetchJson(`${options.teeUrl}/.well-known/femled-tee-governance.json`);
  const decision = validateGovernanceManifestForReconciliation(manifest, options);
  const verifier = options.skipVerifier
    ? { status: "skipped", warning: "manifest attestation was not independently verified" }
    : runExistingVerifier(options, decision.activeImageDigest);
  const terraformInputs = buildTerraformInputs({
    activeImageDigest: decision.activeImageDigest,
    candidateImageDigests: loadCandidateImageDigests(options),
  });
  let publicCutover = null;
  if (options.handoffEvidence) {
    if (terraformInputs.candidate_image_digests.length) {
      throw new Error("Reconciliation cannot grant additional unverified candidates");
    }
    const read = (file) => JSON.parse(fs.readFileSync(path.join(options.handoffEvidence, file), "utf8"));
    const predecessor = read("predecessor-governance.json");
    validateGovernanceManifestForReconciliation(predecessor, {
      pinnedGovernanceLineageDigest: options.pinnedPredecessorLineageDigest,
    });
    publicCutover = await verifyBrokerTls({
      address: "public", state: "active", imageDigest: decision.activeImageDigest,
      lineage: decision.lineageDigest, extends: decision.predecessorLineageDigest,
    });
    checkRetirement(predecessor, publicCutover, read("activation-finalize-response.json"));
  }

  const report = {
    schema: REPORT_SCHEMA,
    generatedAt: new Date().toISOString(),
    teeUrl: options.teeUrl,
    dryRun: !options.writeTfvarsJson,
    verifier,
    publicCutover,
    decision,
    terraformInputs,
    writePath: options.writeTfvarsJson || null,
  };

  if (options.writeTfvarsJson) {
    const outputPath = path.resolve(REPO_ROOT, options.writeTfvarsJson);
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    const temp = `${outputPath}.${process.pid}.tmp`;
    fs.writeFileSync(temp, renderTerraformVarsJson(terraformInputs), { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, outputPath);
  }

  console.log(JSON.stringify(report, null, 2));
}

export function parseArgs(argv) {
  const options = {
    teeUrl: DEFAULT_TEE_URL,
    expectedImageDigest: "",
    pinnedGovernanceLineageDigest: "",
    pinnedPredecessorLineageDigest: "",
    pinnedRulesDigest: "",
    handoffEvidence: "",
    minGovernanceEpoch: 0,
    requireSuccessorLineage: false,
    candidateImageDigests: [],
    terraformInputJson: "",
    writeTfvarsJson: "",
    verifierBin: "",
    verifierDir: "verifier",
    skipVerifier: false,
    allowUnpinnedActive: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) throw new Error(`${arg} requires a value`);
      return argv[i];
    };
    if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--tee-url") options.teeUrl = stripTrailingSlash(next());
    else if (arg === "--expected-image-digest") options.expectedImageDigest = requireDigest(next(), arg);
    else if (arg === "--pinned-governance-lineage-digest") options.pinnedGovernanceLineageDigest = requireDigest(next(), arg);
    else if (arg === "--pinned-predecessor-lineage-digest") options.pinnedPredecessorLineageDigest = requireDigest(next(), arg);
    else if (arg === "--pinned-rules-digest") options.pinnedRulesDigest = requireDigest(next(), arg);
    else if (arg === "--handoff-evidence") options.handoffEvidence = next();
    else if (arg === "--min-governance-epoch") options.minGovernanceEpoch = numberArg(arg, next());
    else if (arg === "--require-successor-lineage") options.requireSuccessorLineage = true;
    else if (arg === "--candidate-image-digest") options.candidateImageDigests.push(requireDigest(next(), arg));
    else if (arg === "--candidate-image-digests") options.candidateImageDigests.push(...parseDigestList(next(), arg));
    else if (arg === "--terraform-input-json") options.terraformInputJson = next();
    else if (arg === "--write-tfvars-json") options.writeTfvarsJson = next() || DEFAULT_TERRAFORM_OUTPUT_PATH;
    else if (arg === "--write-default-tfvars-json") options.writeTfvarsJson = DEFAULT_TERRAFORM_OUTPUT_PATH;
    else if (arg === "--verifier-bin") options.verifierBin = next();
    else if (arg === "--verifier-dir") options.verifierDir = next();
    else if (arg === "--skip-verifier") options.skipVerifier = true;
    else if (arg === "--allow-unpinned-active") options.allowUnpinnedActive = true;
    else throw new Error(`unknown argument: ${arg}`);
  }

  if (!options.help && !hasLineageOrImagePin(options)) {
    throw new Error("reconciliation requires --expected-image-digest, a lineage pin, or --allow-unpinned-active");
  }
  if (!options.help && (options.writeTfvarsJson || options.handoffEvidence)) {
    if (options.skipVerifier || options.allowUnpinnedActive || options.teeUrl !== DEFAULT_TEE_URL
        || options.verifierBin || options.verifierDir !== "verifier"
        || !options.expectedImageDigest || !options.pinnedPredecessorLineageDigest
        || !options.pinnedGovernanceLineageDigest || !options.pinnedRulesDigest || !options.handoffEvidence) {
      throw new Error("Verified cutover requires the public broker, verifier, image, both lineage pins, rules and --handoff-evidence");
    }
    options.requireSuccessorLineage = true;
  }
  return options;
}

export function buildTerraformInputs({ activeImageDigest, candidateImageDigests = [] } = {}) {
  const active = requireDigest(activeImageDigest, "activeImageDigest");
  const remainingCandidates = uniqueDigests(candidateImageDigests).filter((digest) => digest !== active);
  return {
    container_image_digest: active,
    candidate_image_digests: remainingCandidates,
  };
}

export function renderTerraformVarsJson(terraformInputs) {
  return `${JSON.stringify(terraformInputs, null, 2)}\n`;
}

function runExistingVerifier(options, activeImageDigest) {
  const args = [
    "--tee-url", options.teeUrl,
    "--pinned-image-digest", activeImageDigest,
  ];
  if (options.pinnedGovernanceLineageDigest) {
    args.push("--pinned-governance-lineage-digest", options.pinnedGovernanceLineageDigest);
  }
  if (options.pinnedPredecessorLineageDigest) {
    args.push("--pinned-predecessor-lineage-digest", options.pinnedPredecessorLineageDigest);
  }
  if (options.pinnedRulesDigest) args.push("--pinned-rules-digest", options.pinnedRulesDigest);
  if (options.requireSuccessorLineage || options.pinnedPredecessorLineageDigest) {
    args.push("--require-successor-lineage");
  }
  if (options.minGovernanceEpoch > 0) {
    args.push("--min-governance-epoch", String(options.minGovernanceEpoch));
  }

  const verifierDir = path.resolve(REPO_ROOT, options.verifierDir);
  const command = options.verifierBin || "go";
  const commandArgs = options.verifierBin ? args : ["run", ".", ...args];
  const result = spawnSync(command, commandArgs, {
    cwd: options.verifierBin ? REPO_ROOT : verifierDir,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(`Verifier failed (${result.status}); check the image, compliance and lineage pins`);
  }
  return {
    status: "passed",
    command: [command, ...commandArgs].join(" "),
  };
}

async function fetchJson(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000), redirect: "error" });
  if (!response.ok) throw new Error(`Manifest request failed (${response.status})`);
  return response.json().catch(() => { throw new Error("Invalid governance response"); });
}

function loadCandidateImageDigests(options) {
  const fromArgs = uniqueDigests(options.candidateImageDigests);
  if (!options.terraformInputJson) return fromArgs;
  const inputPath = path.resolve(REPO_ROOT, options.terraformInputJson);
  const parsed = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  return uniqueDigests([
    ...fromArgs,
    ...(Array.isArray(parsed.candidate_image_digests) ? parsed.candidate_image_digests : []),
  ]);
}

function parseDigestList(value, label) {
  return String(value)
    .split(",")
    .map((digest) => digest.trim())
    .filter(Boolean)
    .map((digest) => requireDigest(digest, label));
}

function uniqueDigests(values) {
  return [...new Set((values || []).map((value) => requireDigest(value, "image digest")))];
}

function hasLineageOrImagePin(options) {
  return options.allowUnpinnedActive
    || options.expectedImageDigest
    || options.pinnedGovernanceLineageDigest
    || options.pinnedPredecessorLineageDigest;
}

function numberArg(label, value) {
  const number = Number.parseInt(value, 10);
  if (!Number.isInteger(number) || number < 0) throw new Error(`${label} must be a non-negative integer`);
  return number;
}

function requireDigest(value, label) {
  if (!isSha256Digest(value)) throw new Error(`${label} must be a sha256 digest`);
  return value.toLowerCase();
}

function isSha256Digest(value) {
  return typeof value === "string" && /^sha256:[a-f0-9]{64}$/i.test(value);
}

function stripTrailingSlash(value) {
  return String(value || "").replace(/\/+$/, "");
}

function usage() {
  return `Usage: node scripts/reconcile-active-tee-iam.mjs [options]

Fetches the live TEE governance manifest, verifies the active successor evidence,
and emits Terraform variable input that promotes the active image digest.

Writes require the public URL, all four pins, a successful verifier, fresh GTS
and custodian evidence, and the signed handoff. Dry runs can use fewer pins.
  --expected-image-digest <sha256>              Exact active image digest expected after handoff.
  --pinned-predecessor-lineage-digest <sha256>  Require lineage to extend this predecessor digest.
  --pinned-governance-lineage-digest <sha256>   Require exact current lineage digest.
  --pinned-rules-digest <sha256>                Pin the signed build's compliance rules.
  --handoff-evidence <dir>                      Directory with predecessor and finalization evidence.

Options:
  --tee-url <url>                               Default: ${DEFAULT_TEE_URL}
  --min-governance-epoch <n>                    Minimum accepted governance epoch.
  --require-successor-lineage                   Reject fresh genesis lineage.
  --candidate-image-digest <sha256>             Candidate digest to remove if now active. Repeatable.
  --candidate-image-digests <csv>               Comma-separated candidate digests.
  --terraform-input-json <path>                 Existing JSON tfvars input to read candidate list from.
  --write-tfvars-json <path>                    Write reconciled JSON tfvars to path.
  --write-default-tfvars-json                   Write ${DEFAULT_TERRAFORM_OUTPUT_PATH}.
  --verifier-bin <path>                         Diagnostic dry run only. Writes run go run . in verifier/.
  --verifier-dir <path>                         Diagnostic dry run only. Default: verifier
  --skip-verifier                               Diagnostic dry run only; attestation unchecked.
  --allow-unpinned-active                       Diagnostic dry run only; no image or lineage pin.
`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
