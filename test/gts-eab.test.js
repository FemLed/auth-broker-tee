import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { primeWifTokenForTests } from "../src/gcp-auth.js";
import { GTS_DIRECTORY_URL, macKeyForAcme, mintExternalAccountBinding } from "../src/gts-eab.js";

const mac = randomBytes(32).toString("base64url");
const wire = Buffer.from(mac).toString("base64");
const tokenProvider = async () => "federated-test-token";

test("Public CA protobuf bytes decode exactly once, with no partial base64 decode", () => {
  assert.equal(macKeyForAcme(wire), mac);
  assert.equal(macKeyForAcme(mac), mac);
  for (const value of [false, null, "", {}, "short", wire + "!", " ".repeat(64), Buffer.alloc(48, 255).toString("base64")]) {
    assert.throws(() => macKeyForAcme(value), /Invalid Public CA/);
  }
});

test("each EAB uses the broker WIF token at the fixed Public CA endpoint, without redirects", async (t) => {
  assert.equal(GTS_DIRECTORY_URL, "https://dv.acme-v02.api.pki.goog/directory");
  const calls = [];
  primeWifTokenForTests(await tokenProvider());
  t.after(() => primeWifTokenForTests(null));
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return Response.json({ keyId: `binding-${calls.length}`, b64MacKey: wire });
  };
  for (let n = 1; n <= 2; n++) {
    assert.deepEqual(await mintExternalAccountBinding({ fetchImpl }), { kid: `binding-${n}`, hmacKey: mac });
  }
  assert.equal(calls.length, 2);
  for (const { url, init } of calls) {
    assert.equal(url, "https://publicca.googleapis.com/v1/projects/prod-femled-couple-router/locations/global/externalAccountKeys");
    assert.equal(init.method, "POST");
    assert.equal(init.headers.Authorization, "Bearer federated-test-token");
    assert.equal(init.body, "{}");
    assert.equal(init.redirect, "error");
    assert.ok(init.signal instanceof AbortSignal);
  }
});

test("malformed, refused and failed EAB requests never disclose response bodies or credentials", async () => {
  for (const fetchImpl of [
    async () => new Response(wire, { status: 403 }),
    async () => new Response(`{"keyId":"${mac}`),
    async () => Response.json({ keyId: " ", b64MacKey: wire }),
    async () => Response.json({ keyId: mac, b64MacKey: "invalid" }),
    async () => Response.json({ keyId: "x".repeat(16384), b64MacKey: wire }),
    async () => Response.json({ keyId: 1, b64MacKey: wire }),
    async () => { throw new Error(`federated-test-token ${mac}`); },
  ]) {
    await assert.rejects(mintExternalAccountBinding({ fetchImpl, tokenProvider }), (error) => {
      assert.match(error.message, /Public CA/);
      assert.ok(![mac, wire, "federated-test-token"].some((secret) => error.stack.includes(secret)));
      return true;
    });
  }
  let called = false;
  await assert.rejects(mintExternalAccountBinding({
    tokenProvider: async () => { throw new Error("sensitive WIF failure"); },
    fetchImpl: async () => { called = true; },
  }), /^Error: Public CA externalAccountKeys.create request failed$/);
  assert.equal(called, false);
});

test("Public CA honors both forms of Retry-After and backs off on an unqualified 429", async () => {
  const future = new Date(Date.now() + 7200_000).toUTCString();
  for (const [status, header, delay] of [[429, "180", 180_000], [503, future, 7198_000], [429, "invalid", 60_000]]) {
    const started = Date.now();
    await assert.rejects(mintExternalAccountBinding({
      tokenProvider, fetchImpl: async () => new Response(mac, { status, headers: { "Retry-After": header } }),
    }), (error) => {
      assert.equal(error.message, `Public CA externalAccountKeys.create failed (${status})`);
      assert.ok(error.retryAt >= started + delay);
      return true;
    });
  }
});
