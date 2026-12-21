import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { createInMemoryGovernanceKeyMaterial, PROMOTION_AUDIENCE, promotionAad, signGovernancePayload } from "../src/governance-crypto.js";
import { signRetirementCertificate } from "../src/governance-certificates.js";
import {
  getGovernanceState,
  initializeGovernance,
  issueTenantAdmissionCertificate,
  mayServePath,
  recordAcceptedRouteVersion,
  replicateGovernanceState,
  resetGovernanceForTests,
  setGovernanceStateReplicator,
  setReplicaRole,
} from "../src/governance-state.js";
import {
  buildKeyAttestation,
  buildReplicaManifest,
  issueCustodyChallenge,
  parsePeerZoneFromUrl,
  PROMOTION_QUIET_MS,
  promoteToPrimary,
  pullCustodyFromPeer,
  receiveHeartbeat,
  receiveSyncBundle,
  REPLICA_CUSTODY_AUDIENCE,
  replicaConfig,
  replicateToCustodian,
  resetReplicaCustodyForTests,
  sendHeartbeatToPeer,
  serveCustodyRequest,
  setReplicaCustodyDependenciesForTests,
  superviseOnce,
  watchGovernanceChanges,
} from "../src/governance-replica-custody.js";
import {
  handleReplicaCustodyChallenge,
  handleReplicaCustodyRequest,
  handleReplicaManifest,
  handleReplicaPromote,
  resetGovernanceRouteSecurityForTests,
  setGovernanceOidcVerifierForTests,
} from "../src/governance-routes.js";

const SERVICE_ACCOUNT = "auth-broker-tee@prod-femled-couple-router.iam.gserviceaccount.com";
const A_INSTANCE = "auth-broker-tee-a-bc6e49d016f4";
const B_INSTANCE = "auth-broker-tee-b-bc6e49d016f4";
const DEFAULT_ZONE = "us-west1-a";
const A_ADDRESS = "10.138.0.11";
const B_ADDRESS = "10.138.0.12";
const TENANT = "019a8314-3e69-7bb1-b8ee-19bc54723979";
const OTHER_TENANT = "019a8314-3e69-7bb1-b8ee-19bc54723980";
const TENANT_ROUTE_PUBLIC_KEY_PEM = createInMemoryGovernanceKeyMaterial().governancePublicKeyPem;

// One process plays both replicas: each replica is its own governance state
// object, swapped in while that replica runs. Peer HTTP calls are routed to the
// target replica's custody functions with its state swapped in.
function createHarness(t) {
  const replicas = new Map();
  const traffic = [];
  let running = null;
  let clock = Date.parse("2026-10-14T12:00:00Z");

  const harness = {
    traffic,
    // The caller only gets a redacted HTTP status. Check the refusal reason
    // at the simulated peer, without requiring it in logs or public health.
    async expectRefusal(request, reason) {
      await assert.rejects(request, /returned 409/);
      assert.match(JSON.parse(traffic.at(-1).response).error, reason);
    },
    advance(ms) {
      clock += ms;
    },
    add(name, { instanceName, zone = DEFAULT_ZONE, address, peer, genesis = false }) {
      resetGovernanceForTests(null);
      const state = genesis
        ? initializeGovernance({ mode: "genesis", now: new Date("2026-05-05T00:00:00Z") })
        : initializeGovernance();
      resetGovernanceForTests(null);
      const replica = {
        name,
        instanceName,
        zone,
        address,
        url: `http://${address}:8080`,
        config: {
          bootRole: genesis ? "primary" : "custodian",
          peerUrl: `http://${peer.address}:8080`,
          peerInstance: peer.instanceName,
          peerZone: peer.zone || DEFAULT_ZONE,
        },
        state,
        down: false,
        dropReplies: false,
      };
      replicas.set(name, replica);
      return replica;
    },
    async as(name, fn) {
      const previous = running;
      running = replicas.get(name);
      resetGovernanceForTests(running.state);
      try {
        return await fn(running);
      } finally {
        running = previous;
        resetGovernanceForTests(previous ? previous.state : null);
      }
    },
  };

  setGovernanceStateReplicator(replicateToCustodian);
  setReplicaCustodyDependenciesForTests({
    now: () => new Date(clock),
    sleeper: async () => {},
    tokenRequester: async (nonces, { audience }) => JSON.stringify({
      instance: running.instanceName,
      zone: running.zone,
      nonce: nonces[0],
      audience,
      imageDigest: getGovernanceState().imageDigest,
    }),
    attestationVerifier: async (token, { expectedNonce, expectedImageDigest, expectedAudience }) => {
      const claims = JSON.parse(token);
      if (claims.nonce !== expectedNonce) throw new Error("attestation nonce mismatch");
      if (claims.audience !== expectedAudience) throw new Error("attestation audience mismatch");
      if (claims.imageDigest !== expectedImageDigest) throw new Error("attestation image digest mismatch");
      return {
        submods: {
          gce: {
            project_id: "prod-femled-couple-router",
            project_number: "125139120897",
            instance_name: claims.instance,
            zone: claims.zone,
          },
          confidential_space: { support_attributes: ["LATEST", "STABLE", "USABLE"] },
          container: { image_digest: claims.imageDigest },
        },
        google_service_accounts: [SERVICE_ACCOUNT],
      };
    },
    peerFetcher: async (url, options = {}) => {
      const { origin, pathname } = new URL(url);
      const target = [...replicas.values()].find((replica) => replica.url === origin);
      if (!target || target.down) throw new Error(`connect ECONNREFUSED ${origin}`);
      const caller = running;
      const body = options.body ? JSON.parse(options.body) : null;
      let status = 200;
      let result;
      try {
        result = await harness.as(target.name, async () => {
          switch (pathname) {
            case "/replica/custody-challenge":
              return issueCustodyChallenge();
            case "/replica/custody-request":
              return serveCustodyRequest({ ...body, requesterAddress: caller.address }, { config: target.config });
            case "/replica/sync":
              return receiveSyncBundle(body);
            case "/replica/heartbeat":
              return receiveHeartbeat(body);
            case "/replica/manifest":
              return buildReplicaManifest();
            default:
              throw new Error(`no route ${pathname}`);
          }
        });
      } catch (error) {
        status = 409;
        result = { error: error.message };
      }
      if (harness.tamper && status === 200) result = await harness.tamper(pathname, result);
      const text = JSON.stringify(result);
      traffic.push({ pathname, request: options.body || "", response: text });
      if (target.dropReplies) throw new Error("socket hang up");
      return { ok: status < 300, status, text: async () => text };
    },
  });

  t.after(() => {
    resetReplicaCustodyForTests();
    setGovernanceStateReplicator(null);
    resetGovernanceForTests(null);
  });
  return harness;
}

function addPrimaryAndCustodian(harness) {
  const a = harness.add("a", { instanceName: A_INSTANCE, address: A_ADDRESS, genesis: true, peer: { instanceName: B_INSTANCE, address: B_ADDRESS } });
  const b = harness.add("b", { instanceName: B_INSTANCE, address: B_ADDRESS, peer: { instanceName: A_INSTANCE, address: A_ADDRESS } });
  a.state.replicaRole = "primary";
  b.state.replicaRole = "custodian";
  return { a, b };
}

async function enrolledPair(harness) {
  const pair = addPrimaryAndCustodian(harness);
  await harness.as("b", () => pullCustodyFromPeer({ config: pair.b.config }));
  return pair;
}

function tenantAdmissionFields(tenant = TENANT) {
  return {
    tenant,
    tenantRouteSigningKeys: [{ keyId: `route-key-${tenant.slice(-4)}`, alg: "Ed25519", publicKeyPem: TENANT_ROUTE_PUBLIC_KEY_PEM }],
    minRouteVersion: 2,
    allowedApiHosts: [`api-${tenant}.femled.ai`],
    allowedAppHosts: [`app-${tenant}.femled.ai`],
    allowedBrokerAudiences: ["https://oauth-tee.femled.ai"],
  };
}

function admittedTenants(replica) {
  return replica.state.transferredState.routePolicy.admittedTenants;
}

test("a fresh replica pulls custody from the primary and becomes its custodian", async (t) => {
  const harness = createHarness(t);
  const { a, b } = addPrimaryAndCustodian(harness);
  const ownActivationKeyId = b.state.keyMaterial.activationKeyId;

  const manifest = await harness.as("b", () => pullCustodyFromPeer({ config: b.config }));

  assert.equal(manifest.status, "active");
  assert.equal(b.state.status, "active");
  assert.equal(b.state.epoch, a.state.epoch);
  assert.equal(b.state.replicaRole, "custodian");
  assert.equal(b.state.keyMaterial.governanceKeyId, a.state.keyMaterial.governanceKeyId);
  assert.equal(b.state.keyMaterial.activationKeyId, ownActivationKeyId);
  assert.deepEqual(b.state.lineage, a.state.lineage);
  assert.equal(b.state.replicaPeer.instanceName, A_INSTANCE);
  assert.equal(b.state.replicaPeer.role, "primary");
  assert.equal(a.state.replicaPeer.instanceName, B_INSTANCE);
  assert.equal(a.state.replicaPeer.role, "custodian");
  assert.equal(a.state.replicaPeer.syncUrl, `http://${B_ADDRESS}:8080`);
  assert.equal(a.state.replicaHealth.lastAcknowledgedAt, null);
  await harness.as("a", () => sendHeartbeatToPeer());
  assert.ok(a.state.replicaHealth.lastAcknowledgedAt);
  assert.equal(a.state.replicaHealth.peerSerial, b.state.replicaSerial);
  for (const exchange of harness.traffic) {
    assert.doesNotMatch(exchange.request + exchange.response, /PRIVATE KEY/);
  }
});

test("a lost custody transfer cannot be mistaken for an acknowledgment at cutover", async (t) => {
  const harness = createHarness(t);
  const { a, b } = addPrimaryAndCustodian(harness);
  harness.tamper = (pathname, result) => pathname === "/replica/custody-request" ? {} : result;
  await assert.rejects(harness.as("b", () => pullCustodyFromPeer({ config: b.config })));
  assert.equal(a.state.replicaPeer.instanceName, B_INSTANCE);
  assert.equal(b.state.status, "inactive");
  await assert.rejects(harness.as("a", () => sendHeartbeatToPeer()));
  assert.equal(a.state.replicaHealth.lastAcknowledgedAt, null);
});

test("a late reply from the old activation key cannot confirm a replacement custodian", async (t) => {
  const harness = createHarness(t);
  const { a } = await enrolledPair(harness);
  const replacement = createInMemoryGovernanceKeyMaterial();
  harness.tamper = (path, result) => {
    if (path === "/replica/heartbeat") {
      a.state.replicaPeer = { ...a.state.replicaPeer, activationKeyId: replacement.activationKeyId,
        activationPublicKeyPem: replacement.activationPublicKeyPem };
    }
    return result;
  };
  await assert.rejects(harness.as("a", () => sendHeartbeatToPeer()), /binding verification/);
  assert.equal(a.state.replicaHealth.lastAcknowledgedAt, null);
});

test("only a matching heartbeat state can mark custody ready; a newer sync wins a race", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  b.state.status = "activating_successor";
  await assert.rejects(harness.as("a", () => sendHeartbeatToPeer()), /out of sync/);
  assert.equal(a.state.replicaHealth.lastAcknowledgedAt, null);
  b.state.status = "active";
  await harness.as("a", () => superviseOnce({ config: a.config }));
  assert.ok(a.state.replicaHealth.lastAcknowledgedAt);
  harness.tamper = async (path, result) => {
    if (path === "/replica/heartbeat") {
      harness.advance(1000);
      await replicateGovernanceState();
    }
    return result;
  };
  assert.equal(await harness.as("a", () => sendHeartbeatToPeer()), null);
  assert.equal(a.state.replicaHealth.peerSerial, a.state.replicaSerial);
  assert.equal(a.state.replicaHealth.peerSerial, b.state.replicaSerial);
});

test("a newly received heartbeat during the failover probes blocks promotion", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  harness.advance(PROMOTION_QUIET_MS + 1000);
  a.down = true;
  setReplicaCustodyDependenciesForTests({
    sleeper: async () => { await harness.as("a", () => sendHeartbeatToPeer()); },
  });
  await assert.rejects(harness.as("b", () => promoteToPrimary({ config: b.config })), /made contact/);
  assert.equal(b.state.replicaRole, "custodian");
});

test("custody goes only to the configured peer instance", async (t) => {
  const harness = createHarness(t);
  harness.add("a", { instanceName: A_INSTANCE, address: A_ADDRESS, genesis: true, peer: { instanceName: B_INSTANCE, address: B_ADDRESS } });
  const c = harness.add("c", { instanceName: "auth-broker-tee-c-bc6e49d016f4", address: "10.138.0.13", peer: { instanceName: A_INSTANCE, address: A_ADDRESS } });

  await harness.expectRefusal(
    harness.as("c", () => pullCustodyFromPeer({ config: c.config })),
    /not the configured peer/,
  );
  assert.equal(c.state.status, "inactive");
  assert.equal(c.state.lineage.length, 0);
});

test("a replica with no configured peer re-keys nobody", async (t) => {
  const harness = createHarness(t);
  const { a, b } = addPrimaryAndCustodian(harness);
  a.config.peerInstance = null;

  await harness.expectRefusal(
    harness.as("b", () => pullCustodyFromPeer({ config: b.config })),
    /no configured peer/,
  );
  assert.equal(b.state.status, "inactive");
  assert.equal(a.state.replicaPeer, null);
});

test("custody is refused to a replica of a different image", async (t) => {
  const harness = createHarness(t);
  const { b } = addPrimaryAndCustodian(harness);
  b.state.imageDigest = `sha256:${"1".repeat(64)}`;

  await harness.expectRefusal(
    harness.as("b", () => pullCustodyFromPeer({ config: b.config })),
    /different image/,
  );
  assert.equal(b.state.status, "inactive");
});

test("custody requires an attestation bound to the requester's own keys and a fresh challenge", async (t) => {
  const harness = createHarness(t);
  const { a } = addPrimaryAndCustodian(harness);
  const attacker = createInMemoryGovernanceKeyMaterial();

  const { challenge } = await harness.as("a", () => issueCustodyChallenge());
  const evidence = await harness.as("b", () => buildKeyAttestation({ purpose: "custody-request", challenge }));
  assert.equal(JSON.parse(evidence.attestationToken).audience, REPLICA_CUSTODY_AUDIENCE);
  const forged = { ...evidence, activationPublicKeyPem: attacker.activationPublicKeyPem };
  await assert.rejects(
    harness.as("a", () => serveCustodyRequest({ challenge, evidence: forged, requesterAddress: B_ADDRESS }, { config: a.config })),
    /nonce mismatch/,
  );
  // The challenge was consumed by the failed attempt.
  await assert.rejects(
    harness.as("a", () => serveCustodyRequest({ challenge, evidence, requesterAddress: B_ADDRESS }, { config: a.config })),
    /unknown or expired custody challenge/,
  );
  const unchallenged = await harness.as("b", () => buildKeyAttestation({ purpose: "custody-request", challenge: "never-issued" }));
  await assert.rejects(
    harness.as("a", () => serveCustodyRequest({ challenge: "never-issued", evidence: unchallenged, requesterAddress: B_ADDRESS }, { config: a.config })),
    /unknown or expired custody challenge/,
  );
  assert.equal(a.state.replicaPeer, null);
});

test("a custody bundle is applied only with the sender's own attestation", async (t) => {
  const harness = createHarness(t);
  const { b } = addPrimaryAndCustodian(harness);
  const c = harness.add("c", { instanceName: "auth-broker-tee-c-bc6e49d016f4", address: "10.138.0.13", peer: { instanceName: A_INSTANCE, address: A_ADDRESS } });

  harness.tamper = (pathname, result) => (pathname === "/replica/custody-request" ? { ...result, senderAttestation: undefined } : result);
  await assert.rejects(harness.as("b", () => pullCustodyFromPeer({ config: b.config })), /does not answer this custody-send challenge/);

  // A genuine attestation, but from another broker instance, over the bundle.
  harness.tamper = (pathname, result) => {
    if (pathname !== "/replica/custody-request") return result;
    const elsewhere = { ...result };
    return harness.as("c", async () => ({
      ...elsewhere,
      senderAttestation: await buildKeyAttestation({ purpose: "custody-send", challenge: result.bundle.payloadDigest }),
    }));
  };
  await assert.rejects(harness.as("b", () => pullCustodyFromPeer({ config: b.config })), /not the configured peer/);
  assert.equal(b.state.status, "inactive");
  assert.equal(c.state.status, "inactive");
});

test("custody is applied only by a fresh inactive replica", async (t) => {
  const harness = createHarness(t);
  const { b } = await enrolledPair(harness);

  assert.equal(await harness.as("b", () => pullCustodyFromPeer({ config: b.config })), null);
  assert.equal(b.state.status, "active");
});

test("every released change has been acknowledged by the custodian", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);

  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields()));

  assert.equal(b.state.replicaSerial, a.state.replicaSerial);
  assert.deepEqual(admittedTenants(b), admittedTenants(a));
  assert.ok(admittedTenants(b)[TENANT]);
  const syncBundle = JSON.parse(harness.traffic.findLast((exchange) => exchange.pathname === "/replica/sync").request).bundle;
  assert.doesNotMatch(JSON.stringify(syncBundle), /PRIVATE KEY|routePolicy/);

  await assert.rejects(harness.as("b", () => receiveSyncBundle({ bundle: syncBundle })), /not newer/);
  const foreign = await signGovernancePayload(syncBundle.payload, createInMemoryGovernanceKeyMaterial());
  await assert.rejects(harness.as("b", () => receiveSyncBundle({ bundle: foreign })));
  await assert.rejects(harness.as("a", () => receiveSyncBundle({ bundle: syncBundle })), /only a custodian/);
});

test("a change the custodian does not acknowledge is reverted and never released", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  b.down = true;

  await assert.rejects(
    harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields())),
    /not acknowledged by the custodian/,
  );
  assert.equal(admittedTenants(a)[TENANT], undefined);
  assert.equal(a.state.replicaHealth.lastError.includes("ECONNREFUSED"), true);

  b.down = false;
  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields()));
  assert.ok(admittedTenants(a)[TENANT]);
  assert.deepEqual(admittedTenants(b), admittedTenants(a));
});

test("a lost acknowledgement does not wedge subsequent commits while confirmed tenants cannot be dropped", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  b.dropReplies = true;

  await assert.rejects(
    harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields())),
    /not acknowledged/,
  );
  // The custodian applied the unconfirmed change; the primary reverted and never released it.
  assert.ok(admittedTenants(b)[TENANT]);
  assert.equal(admittedTenants(a)[TENANT], undefined);

  // Subsequent unrelated commits on the primary succeed because the lost-ack
  // serial was never confirmed as released.
  b.dropReplies = false;
  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields(OTHER_TENANT)));
  assert.equal(b.state.replicaSerial, a.state.replicaSerial);
  assert.deepEqual(admittedTenants(b), admittedTenants(a));
  assert.equal(admittedTenants(b)[TENANT], undefined);
  assert.ok(admittedTenants(b)[OTHER_TENANT]);

  // Once acknowledged and confirmed, dropping OTHER_TENANT is permanently rejected.
  await harness.as("a", () => sendHeartbeatToPeer());
  assert.ok(b.state.confirmedAdmittedTenants[OTHER_TENANT]);
});

test("bookkeeping changed outside a commit reaches the custodian in the background", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields()));
  watchGovernanceChanges();

  await harness.as("a", () => recordAcceptedRouteVersion({ tenant: TENANT, routeVersion: 7, routeDigest: `sha256:${"7".repeat(64)}` }));
  assert.equal(admittedTenants(b)[TENANT].latestAcceptedRouteVersion || 0, 0);
  await harness.as("a", () => superviseOnce({ config: a.config }));

  assert.equal(admittedTenants(b)[TENANT].latestAcceptedRouteVersion, 7);
  assert.equal(b.state.replicaSerial, a.state.replicaSerial);
});

test("a retired custodian re-keys nobody", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  a.state.status = "retired";
  await harness.as("a", () => replicateGovernanceState());
  assert.equal(b.state.status, "retired");

  const restarted = harness.add("a", { instanceName: A_INSTANCE, address: A_ADDRESS, peer: { instanceName: B_INSTANCE, address: B_ADDRESS } });
  restarted.config.bootRole = "primary";
  await harness.expectRefusal(
    harness.as("a", () => pullCustodyFromPeer({ config: restarted.config })),
    /does not hold the lineage key/,
  );
  assert.equal(restarted.state.status, "inactive");
});

test("a restarted primary is re-keyed by its custodian after silence and fences the old primary", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields()));

  const restarted = harness.add("a", { instanceName: A_INSTANCE, address: A_ADDRESS, peer: { instanceName: B_INSTANCE, address: B_ADDRESS } });
  restarted.config.bootRole = "primary";

  // Before the quiet period elapses, the custodian refuses to re-key a primary.
  await harness.expectRefusal(
    harness.as("a", () => pullCustodyFromPeer({ config: restarted.config })),
    /re-keying a primary is allowed after/,
  );
  assert.equal(restarted.state.status, "inactive");

  harness.advance(PROMOTION_QUIET_MS + 1000);
  const manifest = await harness.as("a", () => pullCustodyFromPeer({ config: restarted.config }));

  assert.equal(manifest.status, "active");
  assert.equal(restarted.state.replicaRole, "primary");
  assert.equal(restarted.state.keyMaterial.governanceKeyId, a.state.keyMaterial.governanceKeyId);
  assert.notEqual(restarted.state.keyMaterial.activationKeyId, a.state.keyMaterial.activationKeyId);
  assert.deepEqual(restarted.state.lineage, a.state.lineage);
  assert.deepEqual(admittedTenants(restarted), admittedTenants(a));
  assert.equal(restarted.state.replicaPeer.syncUrl, `http://${B_ADDRESS}:8080`);
  assert.equal(b.state.replicaPeer.role, "primary");
  assert.equal(b.state.fencedActivationKeyIds.has(a.state.keyMaterial.activationKeyId), true);

  // The restarted primary's commits reach the same custodian.
  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields(OTHER_TENANT)));
  assert.ok(admittedTenants(b)[OTHER_TENANT]);
});

test("heartbeats keep the custodian from being promoted while the primary lives", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);

  const reply = await harness.as("a", () => sendHeartbeatToPeer());
  assert.equal(reply.replicaSerial, a.state.replicaSerial);
  harness.advance(PROMOTION_QUIET_MS - 1000);
  a.down = true;
  await assert.rejects(harness.as("b", () => promoteToPrimary({ config: b.config })), /promotion is allowed after/);
  assert.equal(b.state.replicaRole, "custodian");
});

test("promotion needs a custodian, a silent primary, and no primary answering", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  harness.advance(PROMOTION_QUIET_MS + 1000);

  await assert.rejects(harness.as("a", () => promoteToPrimary({ config: a.config })), /only a custodian/);
  await assert.rejects(harness.as("b", () => promoteToPrimary({ config: b.config })), /still serving/);

  a.down = true;
  const manifest = await harness.as("b", () => promoteToPrimary({ config: b.config }));
  assert.equal(manifest.status, "active");
  assert.equal(b.state.replicaRole, "primary");
  assert.equal(b.state.replicaPeer, null);
  assert.equal(await harness.as("b", () => mayServePath("/login")), true);
});

test("an old primary that survives a promotion can commit nothing", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  harness.advance(PROMOTION_QUIET_MS + 1000);
  a.down = true;
  await harness.as("b", () => promoteToPrimary({ config: b.config }));
  a.down = false;

  await harness.expectRefusal(
    harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields())),
    /only a custodian accepts/,
  );
  assert.equal(admittedTenants(a)[TENANT], undefined);
  assert.equal(admittedTenants(b)[TENANT], undefined);

  // The promoted replica commits on its own until a new custodian enrolls.
  await harness.as("b", () => issueTenantAdmissionCertificate(tenantAdmissionFields()));
  assert.ok(admittedTenants(b)[TENANT]);
});

test("a custodian serves no public routes until promoted", async (t) => {
  const harness = createHarness(t);
  await enrolledPair(harness);

  await harness.as("b", () => {
    assert.equal(mayServePath("/login"), false);
    assert.equal(mayServePath("/governance/tenant-admission"), false);
    assert.equal(mayServePath("/health"), true);
    assert.equal(mayServePath("/.well-known/femled-tee-governance.json"), true);
  });
});

test("replica custody endpoints refuse public callers and promotion requires the failover workflow", async (t) => {
  const harness = createHarness(t);
  await enrolledPair(harness);
  resetGovernanceRouteSecurityForTests();
  t.after(() => resetGovernanceRouteSecurityForTests());

  await harness.as("a", async () => {
    const publicChallenge = createMockResponse();
    await handleReplicaCustodyChallenge(replicaRequest({ method: "GET", remoteAddress: "198.51.100.40" }), publicChallenge);
    assert.equal(publicChallenge.statusCode, 403);

    const privateChallenge = createMockResponse();
    await handleReplicaCustodyChallenge(replicaRequest({ method: "GET", remoteAddress: `::ffff:${B_ADDRESS}` }), privateChallenge);
    assert.equal(privateChallenge.statusCode, 200);

    const publicRequest = createMockResponse();
    await handleReplicaCustodyRequest(replicaRequest({ body: {}, remoteAddress: "198.51.100.41" }), publicRequest);
    assert.equal(publicRequest.statusCode, 403);
  });

  const seen = [];
  setGovernanceOidcVerifierForTests(async (authHeader, expected) => {
    seen.push(expected);
    if (authHeader !== "Bearer failover-workflow") throw new Error("invalid test OIDC token");
    return { event_name: "workflow_dispatch", job_workflow_ref: expected.workflowRefs[0] };
  });
  await harness.as("b", async () => {
    const unauthenticated = createMockResponse();
    const remoteAddress = "198.51.100.42";
    await handleReplicaPromote(replicaRequest({ body: {}, authorization: "Bearer failover-workflow", remoteAddress }), unauthenticated);
    assert.equal(unauthenticated.statusCode, 401);
    assert.equal(seen.length, 0);
    const manifest = createMockResponse();
    const request = replicaRequest({ method: "GET", remoteAddress });
    const challenge = "a".repeat(43);
    request.url = `/replica/manifest?promotionChallenge=${challenge}`;
    await handleReplicaManifest(request, manifest);
    const { payload, payloadDigest, attestationToken } = JSON.parse(manifest.body);
    assert.equal(payload.challenge, challenge);
    assert.equal(JSON.parse(attestationToken).audience, PROMOTION_AUDIENCE);
    assert.equal(JSON.parse(attestationToken).nonce, payloadDigest);
    const sender = createInMemoryGovernanceKeyMaterial();
    const seal = (aad) => sender.encryptStateFor(payload.activationPublicKeyPem, { token: "failover-workflow" }, aad);
    const wrongLineage = createMockResponse();
    const altered = { ...promotionAad(payload), lineageDigest: "wrong" };
    await handleReplicaPromote(replicaRequest({ body: { envelope: seal(altered) }, remoteAddress }), wrongLineage);
    assert.equal(wrongLineage.statusCode, 401);
    assert.equal(seen.length, 0);
    const envelope = seal(promotionAad(payload));
    assert.doesNotMatch(JSON.stringify(envelope), /failover-workflow/);
    const tooSoon = createMockResponse();
    await handleReplicaPromote(replicaRequest({ body: { envelope }, remoteAddress }), tooSoon);
    assert.equal(tooSoon.statusCode, 409);
    assert.match(tooSoon.body, /promotion is allowed after/);
    assert.doesNotMatch(tooSoon.body, /failover-workflow/);
    assert.equal(getGovernanceState().replicaRole, "custodian");
  });
  assert.deepEqual(seen.at(-1).workflowRefs, ["FemLed/auth-broker-tee/.github/workflows/replica-failover.yml@refs/heads/master"]);
  assert.deepEqual([...seen.at(-1).allowedEvents], ["workflow_dispatch"]);
});

test("setReplicaRole accepts only the two replica roles", () => {
  resetGovernanceForTests(null);
  initializeGovernance();
  assert.throws(() => setReplicaRole("leader"), /unknown replica role/);
  setReplicaRole("custodian");
  assert.equal(getGovernanceState().replicaRole, "custodian");
  resetGovernanceForTests(null);
});

test("replicaConfig derives peerZone from GCE internal DNS and rejects mismatches", () => {
  assert.equal(
    parsePeerZoneFromUrl("http://auth-broker-tee-b-766b5005746d.us-west1-a.c.prod-femled-couple-router.internal:8080"),
    "us-west1-a",
  );
  const derived = replicaConfig({
    REPLICA_ROLE: "primary",
    REPLICA_PEER_URL: "http://auth-broker-tee-b-766b5005746d.us-west1-a.c.prod-femled-couple-router.internal:8080",
    REPLICA_PEER_INSTANCE: "auth-broker-tee-b-766b5005746d",
  });
  assert.equal(derived.peerZone, "us-west1-a");
  assert.throws(() => replicaConfig({
    REPLICA_PEER_URL: "http://auth-broker-tee-b-766b5005746d.us-west1-a.c.prod-femled-couple-router.internal:8080",
    REPLICA_PEER_ZONE: "us-west1-c",
  }), /disagrees/);
});

test("custody refuses a duplicate instance name running in a different GCE zone", async (t) => {
  const harness = createHarness(t);
  const { a } = addPrimaryAndCustodian(harness);
  const rogue = harness.add("rogue", {
    instanceName: B_INSTANCE,
    zone: "us-west1-c",
    address: "10.138.0.99",
    peer: { instanceName: A_INSTANCE, address: A_ADDRESS, zone: DEFAULT_ZONE },
  });

  await harness.expectRefusal(
    harness.as("rogue", () => pullCustodyFromPeer({ config: rogue.config })),
    /not the configured peer zone/,
  );
  assert.equal(rogue.state.status, "inactive");
  assert.equal(a.state.replicaPeer, null);
});

test("custodian refuses to re-key a primary while the existing primary is still serving", async (t) => {
  const harness = createHarness(t);
  const { a } = await enrolledPair(harness);
  const roguePrimary = harness.add("rogue-primary", {
    instanceName: A_INSTANCE,
    zone: DEFAULT_ZONE,
    address: "10.138.0.88",
    peer: { instanceName: B_INSTANCE, address: B_ADDRESS, zone: DEFAULT_ZONE },
  });
  harness.advance(PROMOTION_QUIET_MS + 1000);

  await harness.expectRefusal(
    harness.as("rogue-primary", () => pullCustodyFromPeer({ config: roguePrimary.config })),
    /still serving; re-keying a primary refused/,
  );
  assert.equal(roguePrimary.state.status, "inactive");
  assert.equal(a.state.status, "active");
});

test("a spoofed plain-HTTP sync or heartbeat acknowledgement is rejected", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);

  // MITM strips or spoofs the custodian's X25519 sync ack.
  harness.tamper = (pathname, result) => (pathname === "/replica/sync"
    ? { status: result.status, epoch: result.epoch, replicaSerial: result.replicaSerial }
    : result);
  await assert.rejects(
    harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields())),
    /acknowledgement is missing/,
  );
  assert.equal(admittedTenants(a)[TENANT], undefined);

  // MITM tries to forge an ack using a different X25519 key.
  const attacker = createInMemoryGovernanceKeyMaterial();
  harness.tamper = (pathname, result) => {
    if (pathname !== "/replica/sync") return result;
    return {
      ...result,
      ack: attacker.encryptStateFor(a.state.keyMaterial.activationPublicKeyPem, { replicaSerial: result.replicaSerial }, {}),
    };
  };
  await assert.rejects(
    harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields())),
    /not from the enrolled custodian/,
  );

  // MITM spoofs a heartbeat reply.
  harness.tamper = (pathname, result) => (pathname === "/replica/heartbeat"
    ? { status: "active", replicaSerial: result.replicaSerial }
    : result);
  await assert.rejects(
    harness.as("a", () => sendHeartbeatToPeer()),
    /heartbeat acknowledgement is missing/,
  );
  assert.equal(b.state.replicaRole, "custodian");
});

test("custodian rejects syncs from wrong sender key and rejects non-monotonic state rollbacks", async (t) => {
  const harness = createHarness(t);
  const { a, b } = await enrolledPair(harness);
  await harness.as("a", () => issueTenantAdmissionCertificate(tenantAdmissionFields()));

  const buildTamperedSync = async (mutator, senderKeys = a.state.keyMaterial) => {
    const snap = structuredClone({
      schema: "femled.tee.governance.replica_snapshot.v1",
      status: a.state.status,
      epoch: a.state.epoch,
      lineage: a.state.lineage,
      transferredState: a.state.transferredState,
      latestPreapproval: a.state.latestPreapproval,
      latestSuccessorCertificate: a.state.latestSuccessorCertificate,
      latestRetirementCertificate: a.state.latestRetirementCertificate,
      pendingSuccessorActivation: a.state.pendingSuccessorActivation,
      latestActivationProof: a.state.latestActivationProof || null,
      latestAbortedActivation: a.state.latestAbortedActivation || null,
      expiredSuccessorActivation: a.state.expiredSuccessorActivation || null,
      replicaSerial: (b.state.replicaSerial || 0) + 10,
    });
    mutator(snap);
    const lineageDigest = JSON.parse(harness.traffic.findLast((e) => e.pathname === "/replica/sync").request).bundle.payload.aad.lineageDigest;
    const aad = {
      schema: "femled.auth_broker.replica_sync_bundle.v1",
      lineageDigest,
      epoch: snap.epoch,
      imageDigest: a.state.imageDigest,
      replicaSerial: snap.replicaSerial,
      lastConfirmedReplicaSerial: a.state.confirmedReplicaSerial,
      senderActivationKeyId: senderKeys.activationKeyId,
      recipientActivationKeyId: b.state.keyMaterial.activationKeyId,
      ackNonce: "test-nonce-1234567890",
    };
    const encryptedState = senderKeys.encryptStateFor(b.state.keyMaterial.activationPublicKeyPem, snap, aad);
    return signGovernancePayload({
      schema: "femled.auth_broker.replica_sync_bundle.v1",
      aad,
      encryptedState,
      issuedAt: "2026-10-14T12:00:00.000Z",
      expiresAt: "2026-10-14T12:05:00.000Z",
    }, a.state.keyMaterial);
  };

  // 1. Wrong sender activation key (even with valid lineage signature).
  const wrongSenderBundle = await buildTamperedSync(() => {}, createInMemoryGovernanceKeyMaterial());
  await assert.rejects(
    harness.as("b", () => receiveSyncBundle({ bundle: wrongSenderBundle })),
    /not from the enrolled primary peer/,
  );

  // 2. Decreasing minRouteVersion is rejected.
  const lowerVersionBundle = await buildTamperedSync((snap) => {
    snap.transferredState.routePolicy.admittedTenants[TENANT].minRouteVersion = 1;
  });
  await assert.rejects(
    harness.as("b", () => receiveSyncBundle({ bundle: lowerVersionBundle })),
    /cannot decrease minRouteVersion/,
  );

  // 3. Dropping a confirmed admitted tenant is rejected.
  const dropTenantBundle = await buildTamperedSync((snap) => {
    delete snap.transferredState.routePolicy.admittedTenants[TENANT];
  });
  await assert.rejects(
    harness.as("b", () => receiveSyncBundle({ bundle: dropTenantBundle })),
    /cannot drop admitted tenant/,
  );

  // 4. Clearing a recorded activationProof without retiring to that successor is rejected.
  b.state.status = "activating_successor";
  b.state.pendingSuccessorActivation = {
    successorPayloadDigest: `sha256:${"a".repeat(64)}`,
    activationProof: { payloadDigest: `sha256:${"b".repeat(64)}` },
  };
  const clearProofBundle = await buildTamperedSync((snap) => {
    snap.status = "active";
    snap.pendingSuccessorActivation = null;
  });
  await assert.rejects(
    harness.as("b", () => receiveSyncBundle({ bundle: clearProofBundle })),
    /cannot clear or replace a recorded successor activationProof/,
  );

  // 5. Rolling RETIRED back to ACTIVE is rejected, while an idempotent
  // retirement retry for the same successor with a fresh retiredAt timestamp
  // succeeds (preventing finalizeActivation deadlock after a lost ack).
  const successorDigest = `sha256:${"c".repeat(64)}`;
  const successorKeyId = `sha256:${"d".repeat(64)}`;
  const ret1 = await signRetirementCertificate({
    keyMaterial: a.state.keyMaterial,
    retiredEpoch: a.state.epoch,
    successorEpoch: a.state.epoch + 1,
    successorGovernanceKeyId: successorKeyId,
    successorPayloadDigest: successorDigest,
    now: new Date("2026-10-14T12:00:00Z"),
  });
  b.state.status = "retired";
  b.state.latestRetirementCertificate = ret1;
  b.state.pendingSuccessorActivation = null;

  const unretireBundle = await buildTamperedSync((snap) => {
    snap.status = "active";
  });
  await assert.rejects(
    harness.as("b", () => receiveSyncBundle({ bundle: unretireBundle })),
    /cannot roll back retired status/,
  );

  const retDifferentSuccessor = await signRetirementCertificate({
    keyMaterial: a.state.keyMaterial,
    retiredEpoch: a.state.epoch,
    successorEpoch: a.state.epoch + 1,
    successorGovernanceKeyId: successorKeyId,
    successorPayloadDigest: `sha256:${"e".repeat(64)}`,
    now: new Date("2026-10-14T12:00:10Z"),
  });
  const swapSuccessorBundle = await buildTamperedSync((snap) => {
    snap.status = "retired";
    snap.latestRetirementCertificate = retDifferentSuccessor;
  });
  await assert.rejects(
    harness.as("b", () => receiveSyncBundle({ bundle: swapSuccessorBundle })),
    /different successor/,
  );

  const retRetry = await signRetirementCertificate({
    keyMaterial: a.state.keyMaterial,
    retiredEpoch: a.state.epoch,
    successorEpoch: a.state.epoch + 1,
    successorGovernanceKeyId: successorKeyId,
    successorPayloadDigest: successorDigest,
    now: new Date("2026-10-14T12:00:20Z"),
  });
  assert.notEqual(retRetry.payloadDigest, ret1.payloadDigest);
  const retrySameSuccessorBundle = await buildTamperedSync((snap) => {
    snap.status = "retired";
    snap.latestRetirementCertificate = retRetry;
  });
  const retryResult = await harness.as("b", () => receiveSyncBundle({ bundle: retrySameSuccessorBundle }));
  assert.equal(retryResult.status, "retired");
});

function replicaRequest({ method = "POST", body = null, authorization = null, remoteAddress }) {
  const req = Readable.from(body === null ? [] : [JSON.stringify(body)]);
  req.method = method;
  req.headers = authorization ? { authorization } : {};
  req.socket = { remoteAddress };
  return req;
}

function createMockResponse() {
  return {
    statusCode: 0,
    headers: {},
    body: "",
    writeHead(status, headers = {}) {
      this.statusCode = status;
      this.headers = headers;
    },
    end(chunk = "") {
      this.body += chunk;
    },
  };
}
