import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import {
  computeRefreshDelayMs,
  GCA_DEFAULT_TOKEN_PATH,
  getLauncherTokenEndpoint,
  isItaAttestationMode,
  LAUNCHER_SOCKET,
  requestAttestationToken,
  requestDefaultAttestationToken,
  retryLauncherCall,
} from "../src/attestation.js";
import {
  GCA_ISSUER,
  ITA_ISSUER,
  resetJwksCacheForTests,
  verifyConfidentialSpaceAttestation,
} from "../src/confidential-space-attestation.js";
import {
  getAttestedImageDigest,
  getLauncherAttestationClaims,
  getWifAccessToken,
  primeLauncherClaimsForTests,
  primeWifTokenForTests,
  resolveWifProviderIdForClaims,
} from "../src/gcp-auth.js";

function makeRsaKeyPair(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, use: "sig" };
  return { jwk, privateKey };
}

function signJwt({ header, payload, privateKey }) {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = Buffer.from(`${h}.${p}`);
  const sig = header.alg === "PS384"
    ? crypto.sign("sha384", signingInput, {
      key: privateKey,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
    })
    : crypto.sign("RSA-SHA256", signingInput, privateKey);
  return `${h}.${p}.${sig.toString("base64url")}`;
}

function makeMockFetch({ gcaJwk, itaJwk }) {
  const requestedUrls = [];
  const fetchImpl = async (url) => {
    const u = String(url);
    requestedUrls.push(u);
    if (u === `${GCA_ISSUER}/.well-known/openid-configuration`) {
      return { ok: true, status: 200, json: async () => ({ jwks_uri: "https://gca.example/jwks" }) };
    }
    if (u === "https://gca.example/jwks") {
      return { ok: true, status: 200, json: async () => ({ keys: [gcaJwk] }) };
    }
    if (u === `${ITA_ISSUER}/.well-known/openid-configuration`) {
      return { ok: true, status: 200, json: async () => ({ jwks_uri: "https://ita.example/certs" }) };
    }
    if (u === "https://ita.example/certs") {
      return { ok: true, status: 200, json: async () => ({ keys: [itaJwk] }) };
    }
    throw new Error(`unexpected fetch URL: ${u}`);
  };
  return { fetchImpl, requestedUrls };
}

function baseClaims(issuer, overrides = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const claims = {
    iss: issuer,
    aud: "https://oauth-tee.femled.ai",
    iat: nowSec,
    exp: nowSec + 300,
    swname: "CONFIDENTIAL_SPACE",
    dbgstat: "disabled-since-boot",
    eat_nonce: ["nonce-12345678"],
    submods: {
      confidential_space: { support_attributes: ["LATEST", "STABLE", "USABLE"] },
      container: {
        image_digest: "sha256:" + "a".repeat(64),
        image_reference: "us-west1-docker.pkg.dev/prod-femled-couple-router/auth-broker/auth-broker-tee@sha256:" + "a".repeat(64),
      },
      gce: {
        project_id: "prod-femled-couple-router",
        project_number: "125139120897",
        instance_name: "auth-broker-tee-a-aaaaaaaaaaaa",
      },
    },
    google_service_accounts: ["auth-broker-tee@prod-femled-couple-router.iam.gserviceaccount.com"],
  };
  if (issuer === ITA_ISSUER) {
    claims.hwmodel = "INTEL_TDX";
    claims.tdx = {
      cvm_compliance_status: "gcp_compliant_cvm",
      attester_tcb_status: "UpToDate",
    };
  }
  return { ...claims, ...overrides };
}

test("dual-issuer verifier accepts valid GCA RS256 and ITA RS256/PS384 tokens and pins discovery by issuer", async () => {
  resetJwksCacheForTests();
  const gca = makeRsaKeyPair("gca-key-1");
  const ita = makeRsaKeyPair("ita-key-1");
  const { fetchImpl, requestedUrls } = makeMockFetch({ gcaJwk: gca.jwk, itaJwk: ita.jwk });

  const gcaJwt = signJwt({
    header: { alg: "RS256", kid: "gca-key-1", typ: "JWT" },
    payload: baseClaims(GCA_ISSUER, { eat_nonce: "nonce-12345678" }),
    privateKey: gca.privateKey,
  });
  const itaRs256Jwt = signJwt({
    header: { alg: "RS256", kid: "ita-key-1", jku: "https://evil.example/certs", typ: "JWT" },
    payload: baseClaims(ITA_ISSUER),
    privateKey: ita.privateKey,
  });
  const itaPs384Jwt = signJwt({
    header: { alg: "PS384", kid: "ita-key-1", typ: "JWT" },
    payload: baseClaims(ITA_ISSUER),
    privateKey: ita.privateKey,
  });

  const verifiedGca = await verifyConfidentialSpaceAttestation(gcaJwt, {
    expectedNonce: "nonce-12345678",
    expectedImageDigest: "sha256:" + "a".repeat(64),
    fetchImpl,
  });
  assert.equal(verifiedGca.iss, GCA_ISSUER);

  const verifiedItaRs = await verifyConfidentialSpaceAttestation(itaRs256Jwt, {
    expectedNonce: "nonce-12345678",
    expectedImageDigest: "sha256:" + "a".repeat(64),
    fetchImpl,
  });
  assert.equal(verifiedItaRs.iss, ITA_ISSUER);
  assert.equal(verifiedItaRs.hwmodel, "INTEL_TDX");

  const verifiedItaPs = await verifyConfidentialSpaceAttestation(itaPs384Jwt, {
    expectedNonce: "nonce-12345678",
    expectedImageDigest: "sha256:" + "a".repeat(64),
    fetchImpl,
  });
  assert.equal(verifiedItaPs.iss, ITA_ISSUER);

  // Must never fetch untrusted header.jku URL.
  assert.ok(!requestedUrls.some((u) => u.includes("evil.example")));
});

test("dual-issuer verifier rejects untrusted issuers and non-compliant ITA TDX claims", async () => {
  resetJwksCacheForTests();
  const gca = makeRsaKeyPair("gca-key-1");
  const ita = makeRsaKeyPair("ita-key-1");
  const { fetchImpl, requestedUrls } = makeMockFetch({ gcaJwk: gca.jwk, itaJwk: ita.jwk });

  const rogueJwt = signJwt({
    header: { alg: "RS256", kid: "ita-key-1", typ: "JWT" },
    payload: baseClaims("https://rogue.example.com"),
    privateKey: ita.privateKey,
  });
  await assert.rejects(
    verifyConfidentialSpaceAttestation(rogueJwt, { fetchImpl }),
    /untrusted attestation JWT issuer/,
  );
  assert.equal(requestedUrls.length, 0, "untrusted issuer must fail before any discovery fetch");

  const nonTdxItaJwt = signJwt({
    header: { alg: "RS256", kid: "ita-key-1", typ: "JWT" },
    payload: baseClaims(ITA_ISSUER, { hwmodel: "GCP_AMD_SEV" }),
    privateKey: ita.privateKey,
  });
  await assert.rejects(
    verifyConfidentialSpaceAttestation(nonTdxItaJwt, { fetchImpl }),
    /hwmodel must be INTEL_TDX/,
  );

  const badComplianceJwt = signJwt({
    header: { alg: "RS256", kid: "ita-key-1", typ: "JWT" },
    payload: baseClaims(ITA_ISSUER, { tdx: { cvm_compliance_status: "non_compliant", attester_tcb_status: "UpToDate" } }),
    privateKey: ita.privateKey,
  });
  await assert.rejects(
    verifyConfidentialSpaceAttestation(badComplianceJwt, { fetchImpl }),
    /cvm_compliance_status must be gcp_compliant_cvm/,
  );

  const staleTcbJwt = signJwt({
    header: { alg: "RS256", kid: "ita-key-1", typ: "JWT" },
    payload: baseClaims(ITA_ISSUER, { tdx: { cvm_compliance_status: "gcp_compliant_cvm", attester_tcb_status: "OutOfDate" } }),
    privateKey: ita.privateKey,
  });
  await assert.rejects(
    verifyConfidentialSpaceAttestation(staleTcbJwt, { fetchImpl }),
    /attester_tcb_status must be UpToDate/,
  );
});

test("attestation mode detection and TTL-aware refresh handle 5-minute ITA tokens and 1-hour GCA tokens", () => {
  assert.equal(isItaAttestationMode({ existsSync: (p) => p === LAUNCHER_SOCKET }), true);
  assert.equal(getLauncherTokenEndpoint({ existsSync: (p) => p === LAUNCHER_SOCKET }), "/v1/intel/token");
  assert.equal(isItaAttestationMode({ existsSync: (p) => p === GCA_DEFAULT_TOKEN_PATH || p === LAUNCHER_SOCKET }), false);
  assert.equal(getLauncherTokenEndpoint({ existsSync: (p) => p === GCA_DEFAULT_TOKEN_PATH || p === LAUNCHER_SOCKET }), "/v1/token");

  const nowMs = 1_800_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const fakeJwt = (expSec) => `h.${Buffer.from(JSON.stringify({ exp: expSec })).toString("base64url")}.s`;
  // 5-minute ITA token -> refresh at 2.5 minutes (150,000 ms)
  assert.equal(computeRefreshDelayMs(fakeJwt(nowSec + 300), nowMs), 150_000);
  // 1-hour GCA token -> capped at 10 minutes (600,000 ms)
  assert.equal(computeRefreshDelayMs(fakeJwt(nowSec + 3600), nowMs), 600_000);
});

test("getWifAccessToken routes ITA launcher tokens to attestation-verifier-ita and caches claims for synchronous getters", async () => {
  primeWifTokenForTests(null);
  primeLauncherClaimsForTests(null);
  const digest = "sha256:" + "b".repeat(64);
  const itaClaims = baseClaims(ITA_ISSUER, {
    aud: "https://sts.googleapis.com",
    submods: {
      confidential_space: { support_attributes: ["STABLE"] },
      container: { image_digest: digest, image_reference: `us-west1-docker.pkg.dev/prod-femled-couple-router/auth-broker/auth-broker-tee@${digest}` },
      gce: { project_id: "prod-femled-couple-router", project_number: "125139120897", instance_name: "auth-broker-tee-a-bbbbbbbbbbbb" },
    },
  });
  const itaToken = `h.${Buffer.from(JSON.stringify(itaClaims)).toString("base64url")}.s`;

  assert.equal(resolveWifProviderIdForClaims({ iss: ITA_ISSUER }), "attestation-verifier-ita");
  assert.equal(resolveWifProviderIdForClaims({ iss: GCA_ISSUER }), "attestation-verifier");

  let capturedBody = null;
  let requestedEndpoint = null;
  const accessToken = await getWifAccessToken({
    existsSync: () => false,
    requestDefaultToken: async ({ endpointPath }) => {
      requestedEndpoint = endpointPath;
      return itaToken;
    },
    fetchImpl: async (_url, opts) => {
      capturedBody = JSON.parse(opts.body);
      assert.equal(opts.redirect, "error");
      assert.ok(opts.signal);
      return Response.json({ access_token: "ya29.test-ita", expires_in: 3600 });
    },
  });

  assert.equal(accessToken, "ya29.test-ita");
  assert.equal(requestedEndpoint, "/v1/intel/token");
  assert.match(capturedBody.audience, /\/providers\/attestation-verifier-ita$/);
  assert.equal(getLauncherAttestationClaims().iss, ITA_ISSUER);
  assert.equal(getAttestedImageDigest(), digest);

  primeWifTokenForTests(null);
  primeLauncherClaimsForTests(null);
});

test("getWifAccessToken coalesces concurrent cold-cache callers into a single ITA launcher and STS call", async () => {
  primeWifTokenForTests(null);
  primeLauncherClaimsForTests(null);
  const digest = "sha256:" + "c".repeat(64);
  const itaClaims = baseClaims(ITA_ISSUER, {
    aud: "https://sts.googleapis.com",
    submods: {
      confidential_space: { support_attributes: ["STABLE"] },
      container: { image_digest: digest },
      gce: { project_id: "prod-femled-couple-router", project_number: "125139120897", instance_name: "auth-broker-tee-b-cccccccccccc" },
    },
  });
  const itaToken = `h.${Buffer.from(JSON.stringify(itaClaims)).toString("base64url")}.s`;

  let launcherCalls = 0;
  let stsCalls = 0;
  const opts = {
    existsSync: () => false,
    requestDefaultToken: async () => {
      launcherCalls += 1;
      await new Promise((resolve) => setTimeout(resolve, 15));
      return itaToken;
    },
    fetchImpl: async () => {
      stsCalls += 1;
      await new Promise((resolve) => setTimeout(resolve, 15));
      return Response.json({ access_token: "ya29.coalesced", expires_in: 3600 });
    },
  };

  const results = await Promise.all(Array.from({ length: 12 }, () => getWifAccessToken(opts)));
  assert.deepEqual(results, Array(12).fill("ya29.coalesced"));
  assert.equal(launcherCalls, 1);
  assert.equal(stsCalls, 1);

  primeWifTokenForTests(null);
  primeLauncherClaimsForTests(null);
});

test("retryLauncherCall backs off on transient 429/5xx launcher errors and fails fast on 400", async () => {
  const delays = [];
  let attempts = 0;
  const token = await retryLauncherCall(
    async () => {
      attempts += 1;
      if (attempts < 3) {
        throw new Error('Launcher returned 500: failed to retrieve attestation service token: HTTP request failed with status code 429, response body {"message": "Too many requests, limit exceeded."}');
      }
      return "jwt-ok";
    },
    { baseDelayMs: 100, sleepMs: async (ms) => { delays.push(ms); } },
  );
  assert.equal(token, "jwt-ok");
  assert.equal(attempts, 3);
  assert.deepEqual(delays, [100, 200]);

  let badReqAttempts = 0;
  await assert.rejects(
    retryLauncherCall(
      async () => {
        badReqAttempts += 1;
        throw new Error("Launcher returned 400: invalid nonce");
      },
      { baseDelayMs: 100, sleepMs: async () => {} },
    ),
    /Launcher returned 400/,
  );
  assert.equal(badReqAttempts, 1);
});

test("oversized or interrupted launcher replies fail both token paths without leaking partial data", async (t) => {
  let response;
  t.mock.method(http, "request", (options, callback) => {
    assert.ok(options.signal);
    const request = new EventEmitter();
    request.write = () => {};
    request.end = () => callback(response);
    return request;
  });
  async function* interrupted() {
    yield "private-token";
    throw new Error("private-token");
  }
  for (const issue of [() => requestDefaultAttestationToken(), () => requestAttestationToken(["challenge"])]) {
    for (const source of [[" "], ["private-token", "x".repeat(128 * 1024)], interrupted()]) {
      response = Object.assign(Readable.from(source), { statusCode: 200 });
      await assert.rejects(issue(), /^Error: Invalid launcher response$/);
    }
    response = Object.assign(Readable.from(["private-token"]), { statusCode: 400 });
    await assert.rejects(issue(), /^Error: Launcher returned 400$/);
  }
});

test("a malformed or oversized STS response never enters the WIF cache", async (t) => {
  primeWifTokenForTests(null);
  t.after(() => {
    primeWifTokenForTests(null);
    primeLauncherClaimsForTests(null);
  });
  for (const value of [
    { access_token: "private-token", expires_in: "invalid" },
    { access_token: ["private-token"], expires_in: 3600 },
    { access_token: "private-token".repeat(11000), expires_in: 3600 },
  ]) {
    await assert.rejects(getWifAccessToken({
      existsSync: () => false,
      requestDefaultToken: async () => "h.e30.s",
      fetchImpl: async () => Response.json(value),
    }), /^Error: Invalid WIF STS token response$/);
  }
});

test("requestAttestationToken coalesces concurrent default calls and clears in-flight state after settlement", async () => {
  const sockPath = path.join(os.tmpdir(), `ab-att-${process.pid}-${Date.now()}.sock`);
  let callCount = 0;
  let failNext = false;
  const server = http.createServer((_req, res) => {
    callCount += 1;
    const seq = callCount;
    setTimeout(() => {
      if (failNext) {
        failNext = false;
        res.writeHead(400, { "Content-Type": "text/plain" });
        res.end("simulated failure");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/jwt" });
      res.end(`token-${seq}`);
    }, 20);
  });
  await new Promise((resolve) => server.listen(sockPath, resolve));
  try {
    // 1. Concurrent no-nonce calls coalesce into a single launcher request.
    const batch1 = await Promise.all([
      requestAttestationToken([], { socketPath: sockPath, endpointPath: "/v1/intel/token" }),
      requestAttestationToken([], { socketPath: sockPath, endpointPath: "/v1/intel/token" }),
      requestAttestationToken([], { socketPath: sockPath, endpointPath: "/v1/intel/token" }),
    ]);
    assert.deepEqual(batch1, ["token-1", "token-1", "token-1"]);
    assert.equal(callCount, 1);

    // 2. Subsequent call after settlement MUST issue a fresh request (no stuck promise).
    const fresh = await requestAttestationToken([], { socketPath: sockPath, endpointPath: "/v1/intel/token" });
    assert.equal(fresh, "token-2");
    assert.equal(callCount, 2);

    // 3. Rejection also clears in-flight state so the next call recovers.
    failNext = true;
    await assert.rejects(
      requestAttestationToken([], { socketPath: sockPath, endpointPath: "/v1/intel/token" }),
      /Launcher returned 400/,
    );
    const recovered = await requestAttestationToken([], { socketPath: sockPath, endpointPath: "/v1/intel/token" });
    assert.equal(recovered, "token-4");
    assert.equal(callCount, 4);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    try { fs.unlinkSync(sockPath); } catch {}
  }
});
