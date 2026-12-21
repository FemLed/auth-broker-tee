import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter, once } from "node:events";
import http from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import { afterEach, beforeEach, test } from "node:test";
import acme from "acme-client";
import * as x509 from "@peculiar/x509";
import { canonicalStringify } from "../src/canonical-json.js";
import { primeLauncherClaimsForTests, primeWifTokenForTests } from "../src/gcp-auth.js";
import { getGovernanceState, resetGovernanceForTests, setReplicaRole } from "../src/governance-state.js";
import { getCurrentTlsMaterial, resetTlsMaterialForTests, setTlsServer } from "../src/tls-material.js";

// Only ACME's HTTP adapter, the launcher and Google/DNS transports are
// simulated. Exercise the actual ACME client, CSR, EAB JWS and TLS listener.
process.env.RENEWER_KMS_SIGNER_KEY_VERSION = "test-signer";
process.env.ACME_DIRECTORY_URL = "https://unexpected.invalid/directory";
process.env.ACME_CONTACT_EMAIL = "unexpected@example.invalid";
process.env.DNS_TEE_RENEWER_URLS = "http://unexpected.invalid";
process.env.RENEWER_ATTESTATION_AUDIENCE = "https://unexpected.invalid/renewer";
const {
  bootstrapTls, runForcedRenewal, runOnce, getTlsRuntimeStatus, relinquishPublicTls, startRenewalLoop,
  resetTlsSupervisorForTests, setRenewerDriversForTests,
} = await import("../src/acme-renewal.js");
const { assertIssuedCertificate, googleTrustRoots } = await import("../src/gts-certificate.js");

const HOST = "oauth-tee.femled.ai";
const GTS = "https://dv.acme-v02.api.pki.goog";
const EAB = "https://publicca.googleapis.com/v1/projects/prod-femled-couple-router/locations/global/externalAccountKeys";
const DIGEST = `sha256:${"b".repeat(64)}`;
const DAY = 86_400_000;
const adapter = acme.axios.defaults.adapter;
const sha = (value, encoding) => crypto.createHash("sha256").update(value).digest(encoding);
const unpack = (value) => JSON.parse(Buffer.from(value, "base64url"));
const keyPair = () => crypto.webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);

async function certificate({ subject, issuer = subject, publicKey, signingKey, ca = false, names = [],
  usage = x509.ExtendedKeyUsage.serverAuth, from = -DAY, to = 90 * DAY }) {
  const extensions = [new x509.BasicConstraintsExtension(ca, undefined, true)];
  if (names.length) extensions.push(new x509.SubjectAlternativeNameExtension(names.map((value) => ({ type: "dns", value }))));
  if (!ca) extensions.push(new x509.ExtendedKeyUsageExtension([usage]));
  const cert = await x509.X509CertificateGenerator.create({
    subject, issuer, publicKey, signingKey, extensions,
    signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
    notBefore: new Date(Date.now() + from), notAfter: new Date(Date.now() + to),
  }, crypto.webcrypto);
  return cert.toString("pem");
}

const rootKeys = await keyPair();
const issuerKeys = await keyPair();
const root = new crypto.X509Certificate(await certificate({
  subject: "CN=Local test root", publicKey: rootKeys.publicKey, signingKey: rootKeys.privateKey, ca: true,
}));
const intermediate = (overrides) => certificate({
  subject: "CN=Test issuer", issuer: "CN=Local test root", publicKey: issuerKeys.publicKey,
  signingKey: rootKeys.privateKey, ca: true, ...overrides,
});
const issuer = await intermediate();
const leaf = (publicKey, overrides) => certificate({
  subject: `CN=${HOST}`, issuer: "CN=Test issuer", publicKey,
  signingKey: issuerKeys.privateKey, names: [HOST], ...overrides,
});

beforeEach(() => {
  process.env.ACME_RENEWER_ENABLED = "true";
  process.env.ACME_RENEWER_DRY_RUN = "false";
  process.env.RENEWER_KMS_SIGNER_KEY_VERSION = "test-signer";
  primeWifTokenForTests("private-wif-token");
  primeLauncherClaimsForTests({ submods: { container: { image_digest: DIGEST } } });
  resetGovernanceForTests();
  setReplicaRole("primary");
});

afterEach(() => {
  primeWifTokenForTests(null);
  primeLauncherClaimsForTests(null);
  resetGovernanceForTests();
  resetTlsMaterialForTests();
  resetTlsSupervisorForTests();
  setRenewerDriversForTests(null);
  acme.axios.defaults.adapter = adapter;
});

test("only Google's bundled roots qualify; a server-provided root cannot establish trust", async () => {
  const roots = googleTrustRoots();
  assert.ok(roots.length > 0);
  assert.ok(roots.every((cert) => cert.ca && /Google Trust Services LLC\nCN=GTS Root R[1-4]$/.test(cert.subject)));
  const keys = await keyPair();
  const leafKeyPem = crypto.KeyObject.from(keys.privateKey).export({ format: "pem", type: "pkcs8" });
  const certPem = `${await leaf(keys.publicKey)}\n${issuer}\n${root.toString()}`;
  assert.throws(() => assertIssuedCertificate({ certPem, leafKeyPem }), /trusted Google/);
  assert.throws(() => assertIssuedCertificate({ certPem, leafKeyPem, trustedRoots: [] }), /trusted Google/);
  const verified = assertIssuedCertificate({ certPem, leafKeyPem, trustedRoots: [root] });
  assert.ok(verified.expiresAt);
  assert.ok(!verified.certPem.includes(root.toString().trim()));
});

test("certificate checks reject an incorrect key, SAN, purpose, validity period, CA or chain signature", async () => {
  const keys = await keyPair();
  const leafKeyPem = crypto.KeyObject.from(keys.privateKey).export({ format: "pem", type: "pkcs8" });
  const check = (certPem) => assertIssuedCertificate({ certPem, leafKeyPem, trustedRoots: [root] });
  const good = await leaf(keys.publicKey);
  const wrongKey = await leaf((await keyPair()).publicKey);
  check(`${good}\n${issuer}`);
  assert.throws(() => check(""), /Invalid/);
  assert.throws(() => check(`${good}\n${issuer}\nextra`), /Invalid/);
  assert.throws(() => check(good), /trusted Google/);
  assert.throws(() => check(`${wrongKey}\n${issuer}`), /key generated/);
  for (const options of [
    { names: ["other.femled.ai"] }, { names: [] }, { names: ["*.femled.ai"] },
    { names: [HOST, "other.femled.ai"] }, { ca: true }, { usage: x509.ExtendedKeyUsage.clientAuth },
    { from: DAY }, { to: -10_000 }, { signingKey: rootKeys.privateKey },
  ]) {
    const bad = await leaf(keys.publicKey, options);
    assert.throws(() => check(`${bad}\n${issuer}`));
  }
  for (const options of [{ ca: false }, { to: -10_000 }, { from: DAY }, { signingKey: issuerKeys.privateKey }]) {
    const bad = await intermediate(options);
    assert.throws(() => check(`${good}\n${bad}`));
  }
});

// Exchange test tokens over a simulated launcher socket. The real envelope
// builder sends a digest to the fake KMS signer; check it against the payload.
function offlineIssuer(t) {
  const state = {
    requests: [], bindings: [], registrations: [], orders: [], signatures: [],
    dns: [], sleeps: [], challenges: [], attestations: [], logs: [],
    authz: { type: "dns", value: HOST }, type: "dns-01", status: "pending",
  };
  const signer = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
  const sleep = async (delay) => { state.sleeps.push(delay); };
  setRenewerDriversForTests({ sleep, trustedRoots: [root] });
  for (const method of ["log", "error", "warn"]) {
    t.mock.method(console, method, (...args) => state.logs.push(args));
  }
  t.mock.method(http, "request", (opts, callback) => {
    const request = new EventEmitter();
    request.write = (body) => state.attestations.push(JSON.parse(body));
    request.end = () => {
      callback(Object.assign(Readable.from(["private-attestation"]), { statusCode: 200 }));
    };
    return request;
  });
  t.mock.method(globalThis, "fetch", async (url, init) => {
    state.requests.push(url);
    if (url === EAB) {
      if (state.eabFailure) return state.eabFailure();
      const key = crypto.randomBytes(32);
      state.bindings.push(key);
      return Response.json({ keyId: `kid-${state.bindings.length}`, b64MacKey: Buffer.from(key.toString("base64url")).toString("base64") });
    }
    if (url === "https://cloudkms.googleapis.com/v1/test-signer/publicKey") {
      return Response.json({ pem: signer.export({ format: "pem", type: "spki" }) });
    }
    if (url === "https://cloudkms.googleapis.com/v1/test-signer:asymmetricSign") {
      const digest = JSON.parse(init.body).digest.sha256;
      state.signatures.push(digest);
      return Response.json({ signature: digest });
    }
    if (url.startsWith("http://ns")) {
      if (init.redirect !== "error" || !init.signal) throw new Error("DNS transport must be bounded and must reject redirects");
      const { envelope } = JSON.parse(init.body);
      state.dns.push({ url, envelope });
      if (state.deny && url.includes("ns4.") && envelope.payload.change.op === "add") {
        return Response.json({ decision: "DENY", reason: "private-attestation" });
      }
      if (state.failRemoval && envelope.payload.change.op === "remove") throw new Error("private-attestation");
      const envelopePayloadDigest = state.stale ? `sha256:${"0".repeat(64)}` : envelope.payloadDigest;
      return Response.json({
        decision: "APPROVE", dnsReloaded: !state.noReload, applied: { rendererAuthorization: { envelopePayloadDigest } },
      });
    }
    throw new Error("Unexpected network call");
  });
  let chain;
  acme.axios.defaults.adapter = async (config) => {
    const reply = (data, status = 200, headers = {}) => ({ data, status, headers, config });
    const { url } = config;
    if (config.maxRedirects !== 0 || config.timeout !== 60_000 || config.proxy !== false || !config.signal) {
      throw new Error("ACME transport policy");
    }
    state.requests.push(url);
    if (state.redirect) return reply("private-wif-token", 302, { location: "https://unexpected.invalid" });
    if (url === `${GTS}/directory`) return reply({
      newNonce: `${GTS}/nonce`, newAccount: state.accountUrl || `${GTS}/account`, newOrder: `${GTS}/order`,
    });
    if (url === `${GTS}/nonce`) return reply("", 200, { "replay-nonce": crypto.randomBytes(16).toString("base64url") });
    const jws = JSON.parse(config.data);
    const payload = jws.payload && unpack(jws.payload);
    switch (url) {
      case `${GTS}/account`:
        if (state.throttled) {
          // Like the real HTTP adapter, let acme-client's Axios interceptor
          // process the rejected response before the broker sees the status.
          const response = reply("private-wif-token", 429, { "retry-after": "1800" });
          throw Object.assign(new Error("private-wif-token"), { config, response });
        }
        state.registrations.push({ jwk: unpack(jws.protected).jwk, payload });
        return reply({ status: "valid" }, 201, { location: `${GTS}/acct/1` });
      case `${GTS}/order`:
        state.orders.push(payload);
        return reply({ status: "pending", authorizations: [`${GTS}/authz`], finalize: `${GTS}/finalize` }, 201, { location: `${GTS}/order/1` });
      case `${GTS}/order/1`:
        if (state.orderInvalid) return reply({ status: "invalid", error: "private-wif-token" });
        if (state.pollDelay) {
          const retryAfter = state.pollDelay;
          state.pollDelay = null;
          return reply({ status: "pending" }, 200, { "retry-after": retryAfter });
        }
        if (state.processing) return reply({ status: "valid", certificate: `${GTS}/certificate` });
        return reply({ status: "ready" });
      case `${GTS}/authz`:
        return reply({ identifier: state.authz, status: state.status,
          challenges: [{ type: state.type, token: "challenge-token", status: state.challengeStatus || "pending", url: `${GTS}/challenge` }] });
      case `${GTS}/challenge`:
        state.challenges.push(payload);
        if (state.challengeDelay) return reply({ status: "processing" }, 200, { "retry-after": state.challengeDelay });
        return reply({ status: "valid" });
      case `${GTS}/finalize`: {
        const csr = new x509.Pkcs10CertificateRequest(Buffer.from(payload.csr, "base64url"));
        if (!await csr.verify()) throw new Error("Invalid CSR signature");
        chain = `${await leaf(csr.publicKey, state.leafOptions)}\n${issuer}\n`;
        if (state.asyncIssuance) {
          state.processing = true;
          return reply({ status: "processing" }, 200, { "retry-after": "3" });
        }
        return reply({ status: "valid", certificate: `${GTS}/certificate` });
      }
      case `${GTS}/certificate`:
        if (state.changeRole) setReplicaRole("custodian");
        return reply(chain);
      default:
        throw new Error("Unexpected ACME target");
    }
  };
  return state;
}

test("six cold boots use six independent GTS accounts, EABs and leaf keys without storage or a weekly limit", async (t) => {
  const state = offlineIssuer(t);
  assert.equal(getGovernanceState().status, "inactive");
  const leaves = new Set();
  for (let index = 0; index < 6; index++) {
    resetTlsMaterialForTests();
    resetTlsSupervisorForTests();
    const result = await bootstrapTls();
    assert.equal(result.status, "minted");
    const status = getTlsRuntimeStatus();
    assert.equal(status.issuer, "google_trust_services");
    assert.equal(status.material.adopted, true);
    assert.equal(status.material.expiresAt, result.expiresAt);
    assert.equal(status.mintLog, undefined);
    leaves.add(getCurrentTlsMaterial().keyPem);
    const disclosure = JSON.stringify([state.logs, status, result]);
    assert.doesNotMatch(disclosure, /PRIVATE KEY|private-wif-token|private-attestation|hmacKey|b64MacKey|kid-/);
    assert.ok(!disclosure.includes(state.bindings[index].toString("base64url")));
  }
  assert.equal(leaves.size, 6);
  assert.equal(state.bindings.length, 6);
  assert.equal(state.registrations.length, 6);
  assert.equal(new Set(state.registrations.map(({ jwk }) => JSON.stringify(jwk))).size, 6);
  assert.equal(state.orders.length, 6);
  assert.equal(state.dns.length, 6 * 8);
  assert.ok(state.requests.every((url) => url === EAB || url.startsWith(`${GTS}/`) ||
    url.startsWith("https://cloudkms.googleapis.com/v1/test-signer") || /^http:\/\/ns[1-4]\.femled\.ai:8080\//.test(url)));
  for (const [index, { jwk, payload }] of state.registrations.entries()) {
    assert.deepEqual(payload.contact, ["mailto:engineering@femled.ai"]);
    assert.equal(payload.termsOfServiceAgreed, true);
    const eab = payload.externalAccountBinding;
    assert.equal(unpack(eab.protected).kid, `kid-${index + 1}`);
    assert.deepEqual(unpack(eab.payload), jwk);
    const mac = crypto.createHmac("sha256", state.bindings[index]).update(`${eab.protected}.${eab.payload}`);
    assert.equal(eab.signature, mac.digest("base64url"));
    assert.deepEqual(state.orders[index].identifiers, [{ type: "dns", value: HOST }]);
  }
});

test("DNS-01 publishes and cleans up the exact ACME TXT through four attested KMS-signed peers", async (t) => {
  const state = offlineIssuer(t);
  await bootstrapTls();
  const thumbprint = sha(JSON.stringify(state.registrations[0].jwk), "base64url");
  const value = sha(`challenge-token.${thumbprint}`, "base64url");
  assert.deepEqual(state.sleeps, [15_000]);
  assert.equal(state.dns.length, 8);
  assert.equal(state.signatures.length, 2);
  for (const [i, { url, envelope }] of state.dns.entries()) {
    const op = i < 4 ? "add" : "remove";
    const index = i < 4 ? 0 : 1;
    const { payload } = envelope;
    assert.equal(url, `http://ns${i % 4 + 1}.femled.ai:8080/governance/routine-zone-change-renewer`);
    assert.equal(payload.callerImageDigest, DIGEST);
    assert.equal(payload.callerName, "auth-broker-tee");
    assert.equal(payload.attestationToken, "private-attestation");
    assert.deepEqual(state.attestations[index].nonces, [payload.requestNonce]);
    assert.equal(state.attestations[index].audience, "https://ns1.femled.ai/renewer");
    assert.equal(state.signatures[index], sha(canonicalStringify(payload), "base64"));
    assert.deepEqual(payload.change, { class: "IN", op, name: `_acme-challenge.${HOST}.`, type: "TXT", ttl: 60, values: [value] });
  }
});

test("one DNS refusal blocks challenge completion and still cleans up every peer", async (t) => {
  const state = offlineIssuer(t);
  state.deny = true;
  await assert.rejects(runForcedRenewal(), /issuance or validation failed/);
  assert.equal(state.dns.length, 8);
  assert.equal(state.challenges.length, 0);
  assert.ok(!state.requests.includes(`${GTS}/finalize`));
  assert.equal(getCurrentTlsMaterial(), null);
  assert.doesNotMatch(JSON.stringify(state.logs), /private-attestation/);
});

test("a stale or unloaded DNS change cannot advance an order or exhaust daily mutations in a boot loop", async (t) => {
  const state = offlineIssuer(t);
  state.stale = true;
  await assert.rejects(runForcedRenewal());
  state.stale = false;
  state.noReload = true;
  await assert.rejects(bootstrapTls(), /issuance or validation failed/);
  const count = state.requests.length;
  assert.equal(state.challenges.length, 0);
  assert.equal(state.dns.length, 16);
  assert.equal(state.orders.length, 2);
  assert.equal(state.dns.filter(({ envelope }) => envelope.payload.change.op === "remove").length, 8);
  await assert.rejects(bootstrapTls(), /DNS-01 retry is deferred/);
  assert.equal((await runOnce()).status, "skipped");
  assert.equal(state.requests.length, count);
});

test("no HTTP challenge, wrong name, reused authorization, or off-origin account URL can issue", async (t) => {
  const state = offlineIssuer(t);
  state.type = "http-01";
  await assert.rejects(runForcedRenewal());
  state.type = "dns-01";
  state.authz = { type: "dns", value: "other.femled.ai" };
  await assert.rejects(runForcedRenewal());
  state.authz = { type: "dns", value: HOST };
  state.status = "valid";
  await assert.rejects(runForcedRenewal());
  state.status = "pending";
  state.challengeStatus = "valid";
  await assert.rejects(runForcedRenewal());
  state.challengeStatus = "pending";
  state.accountUrl = "https://unexpected.invalid/account";
  await assert.rejects(runForcedRenewal());
  state.accountUrl = null;
  state.redirect = true;
  await assert.rejects(runForcedRenewal());
  assert.ok(!state.requests.some((url) => url.includes("unexpected.invalid")));
  assert.ok(!state.requests.includes(`${GTS}/finalize`));
  assert.equal(state.dns.length, 0);
  assert.equal(state.challenges.length, 0);
});

test("GTS polling honors Retry-After on pending and processing orders without creating new accounts", async (t) => {
  const state = offlineIssuer(t);
  state.pollDelay = "10";
  state.asyncIssuance = true;
  state.failRemoval = true;
  assert.equal((await bootstrapTls()).status, "minted");
  assert.equal(state.bindings.length, 1);
  assert.equal(state.orders.length, 1);
  assert.equal(state.dns.length, 8);
  assert.equal(state.sleeps.length, 3);
  assert.ok(state.sleeps[1] <= 10_000 && state.sleeps[1] > 9000);
  assert.ok(state.sleeps[2] <= 3000 && state.sleeps[2] > 2000);
  assert.match(JSON.stringify(state.logs), /failed to remove/);
  assert.doesNotMatch(JSON.stringify(state.logs), /private-attestation/);
});

test("an invalid order fails before finalization and releases the TXT on all four peers", async (t) => {
  const state = offlineIssuer(t);
  state.orderInvalid = true;
  await assert.rejects(runForcedRenewal(), /issuance or validation failed/);
  assert.equal(state.dns.length, 8);
  assert.ok(!state.requests.includes(`${GTS}/finalize`));
  assert.doesNotMatch(JSON.stringify(state.logs), /private-wif-token/);
});

test("a long challenge Retry-After defers polling and new orders but never defers TXT cleanup", async (t) => {
  const state = offlineIssuer(t);
  state.challengeDelay = "3600";
  await assert.rejects(bootstrapTls());
  assert.ok(!state.requests.includes(`${GTS}/order/1`));
  assert.equal(state.dns.filter(({ envelope }) => envelope.payload.change.op === "remove").length, 4);
  await assert.rejects(bootstrapTls(), /Retry-After/);
  assert.equal(state.bindings.length, 1);
});

test("production cannot override the bundled TLS trust anchors", () => {
  const previous = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = "production";
    assert.throws(() => setRenewerDriversForTests({ trustedRoots: [root] }), /production TLS/);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test("a custodian issues only after promotion; re-keying during boot prevents adoption", async (t) => {
  const state = offlineIssuer(t);
  setReplicaRole("custodian");
  await assert.rejects(bootstrapTls(), /custodian/);
  assert.equal((await runOnce()).status, "skipped");
  assert.equal(state.requests.length, 0);
  assert.equal(getTlsRuntimeStatus().issuer, null);
  setReplicaRole("primary");
  state.changeRole = true;
  await assert.rejects(bootstrapTls());
  assert.equal(getCurrentTlsMaterial(), null);
  state.changeRole = false;
  setReplicaRole("primary");
  assert.equal((await bootstrapTls()).status, "minted");
});

test("retirement prevents new orders and releases a pending TXT without replacing the serving leaf", async (t) => {
  const state = offlineIssuer(t);
  setReplicaRole(null);
  assert.equal((await runForcedRenewal()).status, "skipped");
  assert.equal(state.bindings.length, 0);
  setReplicaRole("primary");
  getGovernanceState().status = "activating_successor";
  await bootstrapTls();
  const serving = getCurrentTlsMaterial();
  setRenewerDriversForTests({
    trustedRoots: [root],
    sleep: async () => { getGovernanceState().status = "retired"; },
  });
  await assert.rejects(runOnce({ now: new Date(Date.now() + 70 * DAY) }), /issuance or validation failed/);
  assert.equal(state.challenges.length, 1);
  assert.deepEqual(state.dns.slice(8).map(({ envelope }) => envelope.payload.change.op),
    ["add", "add", "add", "add", "remove", "remove", "remove", "remove"]);
  const before = state.requests.length;
  assert.equal((await runOnce()).status, "skipped");
  await assert.rejects(bootstrapTls(), /retired/);
  assert.equal(state.requests.length, before);
  assert.equal(getCurrentTlsMaterial(), serving);
});

test("disabled, unconfigured and dry-run boot paths never attempt an order", async (t) => {
  const state = offlineIssuer(t);
  process.env.ACME_RENEWER_ENABLED = "false";
  await assert.rejects(bootstrapTls(), /ACME_RENEWER_ENABLED/);
  assert.equal((await runOnce()).status, "skipped");
  process.env.ACME_RENEWER_ENABLED = "true";
  delete process.env.RENEWER_KMS_SIGNER_KEY_VERSION;
  await assert.rejects(bootstrapTls(), /RENEWER_KMS_SIGNER_KEY_VERSION/);
  process.env.RENEWER_KMS_SIGNER_KEY_VERSION = "test-signer";
  process.env.ACME_RENEWER_DRY_RUN = "true";
  await assert.rejects(bootstrapTls(), /DRY_RUN/);
  assert.deepEqual(state.requests, []);
  assert.equal((await runOnce()).status, "dry_run_complete");
  assert.equal(getCurrentTlsMaterial(), null);
});

test("a late custody transfer closes the public listener and forgets TLS until promotion", async (t) => {
  const state = offlineIssuer(t);
  await bootstrapTls();
  const { keyPem, certPem } = getCurrentTlsMaterial();
  const server = https.createServer({ key: keyPem, cert: certPem });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  setTlsServer(server);
  startRenewalLoop();
  await new Promise((resolve) => setImmediate(resolve));
  setReplicaRole("custodian");
  const closing = once(server, "close");
  relinquishPublicTls();
  await closing;
  assert.equal(server.listening, false);
  assert.equal(getCurrentTlsMaterial(), null);
  assert.deepEqual(getTlsRuntimeStatus().material, { adopted: false });
  assert.equal((await runOnce()).status, "skipped");
  assert.equal(state.orders.length, 1);
  setReplicaRole("primary");
  await bootstrapTls();
  assert.notEqual(getCurrentTlsMaterial().keyPem, keyPem);
  assert.equal(state.orders.length, 2);
});

test("bootstrap failures back off and exhaust a bounded budget without fallback or secret logging", async (t) => {
  const state = offlineIssuer(t);
  state.eabFailure = () => new Response("private-wif-token", { status: 503 });
  await assert.rejects(bootstrapTls(), /503/);
  assert.deepEqual(state.requests, Array(6).fill(EAB));
  assert.deepEqual(state.sleeps, [20_000, 40_000, 80_000, 120_000, 120_000]);
  assert.doesNotMatch(JSON.stringify(state.logs), /private-wif-token/);
  assert.equal(getCurrentTlsMaterial(), null);
});

test("a long Retry-After at either Public CA or ACME suppresses subsequent bootstrap cycles", async (t) => {
  const state = offlineIssuer(t);
  state.eabFailure = () => new Response("private-wif-token", { status: 429, headers: { "Retry-After": "1800" } });
  for (const source of ["Public CA", "GTS ACME"]) {
    await assert.rejects(bootstrapTls(), new RegExp(`${source}.*429`));
    const requests = state.requests.length;
    assert.equal(state.requests.filter((url) => url === `${GTS}/account`).length, source === "Public CA" ? 0 : 1);
    await assert.rejects(bootstrapTls(), /Retry-After/);
    assert.equal((await runOnce()).status, "skipped");
    assert.equal(state.requests.length, requests);
    assert.equal(getCurrentTlsMaterial(), null);
    resetTlsSupervisorForTests();
    state.eabFailure = null;
    state.throttled = true;
  }
  assert.doesNotMatch(JSON.stringify(state.logs), /private-wif-token/);
});

test("renewal rotates a real HTTPS listener in place and keeps the old context on validation failure", async (t) => {
  const state = offlineIssuer(t);
  await bootstrapTls();
  const { certPem, keyPem } = getCurrentTlsMaterial();
  const server = https.createServer({ cert: certPem, key: keyPem }, (_, res) => res.end("ok"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  setTlsServer(server);
  const fingerprint = () => new Promise((resolve, reject) => {
    https.get({ host: "127.0.0.1", port: server.address().port, servername: HOST, ca: root.toString(), agent: false }, (res) => {
      resolve(res.socket.getPeerCertificate().fingerprint256);
      res.resume();
    }).on("error", reject);
  });
  const initial = await fingerprint();
  assert.equal((await runOnce()).status, "not_due");
  assert.equal(state.orders.length, 1);
  const now = new Date(Date.now() + 61 * DAY);
  state.leafOptions = { names: ["other.femled.ai"] };
  await assert.rejects(runOnce({ now }));
  assert.equal(getCurrentTlsMaterial().keyPem, keyPem);
  assert.equal(await fingerprint(), initial);
  state.leafOptions = {};
  const renewal = runOnce({ now });
  assert.equal((await runOnce({ now })).status, "skipped_inflight");
  assert.equal((await renewal).status, "renewed");
  assert.notEqual(await fingerprint(), initial);
  assert.ok(getTlsRuntimeStatus().material.lastRotatedAt);
  assert.equal(state.orders.length, 3);
  const current = getCurrentTlsMaterial();
  setTlsServer({ setSecureContext: () => { throw new Error("context refused"); } });
  await assert.rejects(runOnce({ now }), /context refused/);
  assert.equal(getCurrentTlsMaterial(), current);
});
