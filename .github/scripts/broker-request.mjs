// Never put a broker credential in a command line, workflow output or file.
// Each request uses a new socket and the leaf from the attested TLS check.
import https from "node:https";
import { isIPv4 } from "node:net";
import { checkServerIdentity, rootCertificates } from "node:tls";
import { readBoundedJson } from "../../src/http-helpers.js";
import { GTS_CA, isMigrationPredecessor, isPinnedMigrationLeaf } from "./verify-broker-tls.mjs";

export const BROKER_URL = "https://oauth-tee.femled.ai";
const MANIFEST = "/.well-known/femled-tee-governance.json";
const REVIEW = "/first-principles/adjudicate";
const PROOF = "/governance/activation-proof";
const ROUTES = new Set([
  MANIFEST, REVIEW, PROOF, "/governance/challenge", "/governance/preapprove", "/governance/genesis-bootstrap",
  ...["offer", "readiness", "complete", "apply", "finalize", "decline", "abort"].map((op) => `/governance/activation-${op}`),
]);

// Epoch 1 decodes each incoming chunk as UTF-8 independently. An escaped
// ASCII wire representation preserves the signed digest across any split,
// including splits inside a non-ASCII character in a source file.
export function encodeBrokerBody(route, body) {
  const payload = JSON.stringify(body).replace(/[^\x00-\x7f]/g, (c) =>
    `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
  const limitMiB = route === REVIEW ? 1 : 2;
  if (payload.length > limitMiB * 1024 * 1024) throw new Error(`Broker request exceeds the ${limitMiB} MiB limit`);
  return payload;
}

export async function requestGitHubActionsOidcToken(purpose = "governance") {
  if (!["governance", "first-principles"].includes(purpose)
      || !process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || !process.env.ACTIONS_ID_TOKEN_REQUEST_URL) {
    throw new Error("Run from an authorized GitHub workflow with id-token: write");
  }
  try {
    const url = new URL(process.env.ACTIONS_ID_TOKEN_REQUEST_URL);
    if (url.protocol !== "https:" || url.username || url.password || url.port
        || !url.hostname.endsWith(".actions.githubusercontent.com")) throw new Error();
    url.searchParams.set("audience", `${BROKER_URL}/${purpose}`);
    const response = await fetch(url, {
      redirect: "error", signal: AbortSignal.timeout(10_000),
      headers: { Authorization: `bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
    });
    if (!response.ok) throw new Error();
    const payload = await readBoundedJson(response, 64 * 1024);
    if (typeof payload?.value !== "string" || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(payload.value)) {
      throw new Error();
    }
    return payload.value;
  } catch {
    throw new Error("GitHub Actions OIDC token request failed");
  }
}

export function connectBroker(verified, address = "public") {
  const fingerprint = verified.certificateFingerprint;
  const legacy = isMigrationPredecessor(verified.imageDigest, verified.lineageDigest);
  if (!fingerprint || (legacy ? !isPinnedMigrationLeaf(fingerprint) : verified.tls?.fingerprint !== fingerprint || !GTS_CA.length)
      || (address !== "public" && !isIPv4(address))) {
    throw new Error("Missing verified broker TLS endpoint");
  }
  return async (route, body = null) => {
    const method = body === null ? "GET" : "POST";
    if (!ROUTES.has(route) || (method === "GET") !== (route === MANIFEST || route === PROOF)) {
      throw new Error("Unexpected broker request");
    }
    const payload = body === null ? null : encodeBrokerBody(route, body);
    const headers = payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {};
    if (route !== MANIFEST) {
      const token = await requestGitHubActionsOidcToken(route === REVIEW ? "first-principles" : "governance");
      headers.Authorization = `Bearer ${token}`;
    }
    // The active enclave's Gemini review can run for 15 minutes. node:https
    // avoids the shorter Undici headers timeout and never follows redirects.
    const timeout = route === REVIEW || route === "/governance/preapprove" || route === "/governance/activation-complete"
      ? 910_000 : 90_000;
    return new Promise((resolve, reject) => {
      const request = https.request(`${BROKER_URL}${route}`, {
        method, headers, agent: false, rejectUnauthorized: true, ca: legacy ? rootCertificates : GTS_CA,
        checkServerIdentity: (host, cert) => checkServerIdentity(host, cert)
          || (cert.fingerprint256 !== fingerprint ? new Error("Broker TLS certificate changed") : undefined),
        signal: AbortSignal.timeout(timeout),
        ...(address === "public" ? {} : {
          lookup: (_, options, cb) => options.all ? cb(null, [{ address, family: 4 }]) : cb(null, address, 4),
        }),
      }, async (response) => {
        if (response.statusCode !== 200) {
          response.destroy();
          return reject(new Error(`${method} ${route} returned ${response.statusCode}`));
        }
        const result = await readBoundedJson(response, 4 * 1024 * 1024);
        if (!result || typeof result !== "object") return reject(new Error(`Invalid ${route} response`));
        resolve(result);
      });
      request.on("error", () => reject(new Error(`${method} ${route} failed; recheck TLS and handoff state`)));
      request.end(payload);
    });
  };
}
