// 96 API public client tests — mock server only, no network, no secrets.
import assert from "node:assert/strict";
import { createApi96Client, actionDigest, Api96Error } from "./client.mjs";

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log("ok -", name);
}

function mockFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    calls.push({ url, method: opts.method, body });
    const out = handler(url, body);
    return {
      ok: out.status >= 200 && out.status < 300,
      status: out.status,
      json: async () => out.json,
    };
  };
  return { fetchImpl, calls };
}

const digest = await actionDigest(
  "photo-vault-96", "delete", "item-1", "customer-name");

await test("approval success echoes exact binding", async () => {
  const { fetchImpl, calls } = mockFetch(() => ({
    status: 200,
    json: {
      approved: true, app: "photo-vault-96", action: "delete",
      digest, approver: "customer-name", approval_token: "tok",
      expires_in: 120, deviceBound: true,
    },
  }));
  const api = createApi96Client({ fetchImpl });
  const res = await api.requestAppApproval({
    username: "customer-name", app: "photo-vault-96", action: "delete",
    target: "item-1", digest, gateToken: "proof",
  });
  assert.equal(res.approved, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].body.gateToken, "proof");
  assert.equal("content" in calls[0].body, false);
});

await test("cross-product echo is refused", async () => {
  const { fetchImpl } = mockFetch(() => ({
    status: 200,
    json: {
      approved: true, app: "meeting-notes-96", action: "delete",
      digest, approver: "customer-name", approval_token: "tok",
    },
  }));
  const api = createApi96Client({ fetchImpl });
  await assert.rejects(
    api.requestAppApproval({
      username: "customer-name", app: "photo-vault-96", action: "delete",
      target: "item-1", digest, gateToken: "proof",
    }),
    (e) => e instanceof Api96Error && e.code === "approval_mismatch");
});

await test("wrong digest never reaches the server", async () => {
  const { fetchImpl, calls } = mockFetch(() => ({ status: 200, json: {} }));
  const api = createApi96Client({ fetchImpl });
  await assert.rejects(
    api.requestAppApproval({
      username: "customer-name", app: "photo-vault-96", action: "delete",
      target: "item-1", digest: "0".repeat(64), gateToken: "proof",
    }),
    (e) => e.code === "digest_mismatch");
  assert.equal(calls.length, 0);
});

await test("target with whitespace or filename-like text is refused", async () => {
  const api = createApi96Client({
    fetchImpl: async () => { throw new Error("must not be called"); },
  });
  await assert.rejects(
    api.requestAppApproval({
      username: "customer-name", app: "photo-vault-96", action: "delete",
      target: "my photo.jpg", digest, gateToken: "proof",
    }),
    (e) => e.code === "bad_target");
});

await test("server refusal fails closed with clean words", async () => {
  const { fetchImpl } = mockFetch(() => ({
    status: 400, json: { ok: false, error: "approval refused" },
  }));
  const api = createApi96Client({ fetchImpl });
  await assert.rejects(
    api.requestAppApproval({
      username: "customer-name", app: "photo-vault-96", action: "delete",
      target: "item-1", digest, gateToken: "proof",
    }),
    (e) => e.message === "That did not confirm. Nothing was changed.");
});

await test("offline fails closed", async () => {
  const api = createApi96Client({
    fetchImpl: async () => { throw new Error("offline"); },
  });
  await assert.rejects(api.approvalHealth(), (e) => e.code === "unreachable");
});

await test("non-https base is refused", async () => {
  assert.throws(
    () => createApi96Client({ baseUrl: "http://example.com" }),
    (e) => e.code === "bad_base_url");
});

await test("five device/work routes are present and live", async () => {
  const api = createApi96Client({
    fetchImpl: async () => { throw new Error("must not be called"); },
  });
  for (const name of ["deviceRegister", "deviceChallenge", "ignition",
    "workAssign", "workStatus"]) assert.equal(name in api, true, name);
  assert.equal(api.capabilities.deviceIgnition, "live");
  assert.equal(api.capabilities.workAssign, "live");
});

await test("capabilities state honest status", async () => {
  const api = createApi96Client({
    fetchImpl: async () => { throw new Error("unused"); },
  });
  assert.equal(api.capabilities.appApproval,
    "live-server-phone-test-pending");
  assert.equal("deviceRegister" in api.capabilities, false);
  assert.equal(api.capabilities.webhooks, "live-server-phone-test-pending");
  assert.equal(api.capabilities.developerKeys, "live-server-phone-test-pending");
  assert.equal(api.capabilities.sealedDataSync, "live-server-phone-test-pending");
  assert.equal(api.capabilities.products, "live");
  assert.equal(api.capabilities.selfCheck, "live");
  assert.equal(api.capabilities.custodianRecovery,
    "live-persistence-notice-not-wired");
});

const b64 = size => Buffer.alloc(size).toString("base64url");
const envelope = { product:"photo-vault-96", version:1, record_id:"record-id-0123456",
  account_ref:"account-ref-0123456", suite_id:"96-NEON-1", epoch:1, size_bucket:1024,
  ciphertext:b64(1052), wrapped_dek_owner:b64(60), wrapped_dek_recovery:null, created_minute:1 };
const catalog18 = Array.from({ length: 18 }, (_, i) =>
  ({ id: "p" + i, actions: ["delete"] }));

await test("catalog requires exactly 18 products", async () => {
  const good = createApi96Client({ fetchImpl: mockFetch(() => ({
    status: 200, json: { ok: true, count: 18, products: catalog18,
      productionReady: false } })).fetchImpl });
  assert.equal((await good.products96()).count, 18);
  const short = createApi96Client({ fetchImpl: mockFetch(() => ({
    status: 200, json: { ok: true, count: 17,
      products: catalog18.slice(0, 17) } })).fetchImpl });
  await assert.rejects(short.products96(), (e) => e.code === "bad_catalog");
});

await test("product and actions echoes are exact", async () => {
  const { fetchImpl } = mockFetch((url) => url.endsWith("/actions")
    ? { status: 200, json: { ok: true, product: "ott-96", count: 1,
        actions: ["publish"] } }
    : { status: 200, json: { ok: true,
        product: { id: "ott-96", actions: ["publish"] } } });
  const api = createApi96Client({ fetchImpl });
  assert.equal((await api.product96("ott-96")).id, "ott-96");
  assert.deepEqual((await api.productActions96("ott-96")).actions, ["publish"]);
  const wrong = createApi96Client({ fetchImpl: mockFetch(() => ({
    status: 200, json: { ok: true, product: { id: "radio96" } } })).fetchImpl });
  await assert.rejects(wrong.product96("ott-96"),
    (e) => e.code === "bad_product_echo");
});

await test("fresh-approval check sends no gate token, never approves", async () => {
  const { fetchImpl, calls } = mockFetch((url, body) => ({
    status: 200, json: { ok: true, approved: false,
      product: body.product, action: body.action, digest: body.digest } }));
  const api = createApi96Client({ fetchImpl });
  const res = await api.freshApprovalCheck({ username: "customer-name",
    product: "photo-vault-96", action: "delete", target: "item-1" });
  assert.equal(res.approved, false);
  assert.equal("gateToken" in calls[0].body, false);
  const liar = createApi96Client({ fetchImpl: mockFetch((url, body) => ({
    status: 200, json: { ok: true, approved: true,
      product: body.product, action: body.action, digest: body.digest } })).fetchImpl });
  await assert.rejects(liar.freshApprovalCheck({ username: "customer-name",
    product: "photo-vault-96", action: "delete", target: "item-1" }),
    (e) => e.code === "check_mismatch");
});

await test("verify, sealed, custodian and self-check fail closed on mismatch", async () => {
  const { fetchImpl } = mockFetch((url, body) => {
    if (url.endsWith("/fresh-approval/verify")) return { status: 200,
      json: { ok: true, approved: true, product: body.product, action: body.action } };
    if (url.endsWith("/sealed/validate")) return { status: 200,
      json: { ok: true, product: body.product, stored: false,
        decryptableByServer: false } };
    if (url.endsWith("/custodian/status")) return { status: 200,
      json: { ok: true, custodiansRequired: 3, threshold: 2,
        soloRecovery: false, productionReady: false } };
    return { status: 200, json: { ok: true, products: 18, actions: 63,
      endpoints: [], checks: [], productionReady: false } };
  });
  const api = createApi96Client({ fetchImpl });
  assert.equal((await api.verifyFreshApproval({ token: "t",
    product: "photo-vault-96", action: "delete", digest,
    approver: "customer-name" })).approved, true);
  assert.equal((await api.sealedValidate({ product: "photo-vault-96",
    envelope })).stored, false);
  assert.equal((await api.custodianStatus96()).threshold, 2);
  assert.equal((await api.selfCheck96()).productionReady, false);
  const stored = createApi96Client({ fetchImpl: mockFetch(() => ({
    status: 200, json: { ok: true, product: "photo-vault-96",
      stored: true, decryptableByServer: false } })).fetchImpl });
  await assert.rejects(stored.sealedValidate({ product: "photo-vault-96",
    envelope }), (e) => e.code === "sealed_mismatch");
});

await test("integration: dev key auth header, webhook, sync references", async () => {
  const headers = [];
  const fetchImpl = async (url, opts) => {
    headers.push(opts.headers);
    const body = opts.body ? JSON.parse(opts.body) : {};
    const json = url.endsWith("/integration/status")
      ? { ok: true, endpoints: [], productionReady: false }
      : url.endsWith("/dev-keys/verify")
        ? { ok: true, product: body.product, scope: body.scope }
        : url.endsWith("/webhooks/register")
          ? { ok: true, webhookId: "wh_1", signingSecret: "whsec_test" }
          : url.endsWith("/events")
            ? { ok: true, eventId: "evt_1", type: body.type }
            : { ok: true, version: body.version, contentStored: false,
                decryptableByServer: false };
    return { ok: true, status: 200, json: async () => json };
  };
  const api = createApi96Client({ fetchImpl });
  const devKey = "mk96_live_0123456789abcdef.test-secret";
  assert.equal((await api.integrationStatus96()).ok, true);
  assert.equal((await api.verifyDevKey({ devKey, product: "ott-96",
    scope: "sync:write" })).scope, "sync:write");
  assert.equal(headers.at(-1).Authorization, "Bearer " + devKey);
  assert.equal((await api.registerWebhook({ devKey, product: "ott-96",
    url: "https://hooks.example.com/96", events: ["sync.updated"] })).webhookId, "wh_1");
  assert.equal((await api.emitEvent({ devKey, product: "ott-96",
    type: "sync.updated", subjectHash: "a".repeat(64) })).eventId, "evt_1");
  assert.equal((await api.syncPut({ devKey, product: "ott-96",
    recordRefHash: "a".repeat(64), version: 1, blobHash: "b".repeat(64),
    deviceIdHash: "c".repeat(64),
    updatedAt: "2026-12-26T12:00:00Z" })).contentStored, false);
  await assert.rejects(api.syncPut({ devKey, product: "ott-96",
    recordRefHash: "not-a-hash", version: 1, blobHash: "b".repeat(64),
    deviceIdHash: "c".repeat(64), updatedAt: "2026-12-26T12:00:00Z" }),
    (e) => e.code === "bad_sync_input");
  await assert.rejects(api.registerWebhook({ devKey, product: "ott-96",
    url: "http://hooks.example.com/96", events: ["sync.updated"] }),
    (e) => e.code === "bad_webhook_input");
});

await test("private JWK keys and incompatible envelopes are refused before network", async () => {
  let calls = 0;
  const api = createApi96Client({fetchImpl: async () => { calls++; throw Error("unexpected"); }});
  await assert.rejects(api.deviceRegister({publicKeyJwk:{kty:"EC",crv:"P-256",x:"a".repeat(43),y:"b".repeat(43),d:"private"}}), e=>e.code==="bad_public_key");
  for(const row of [{...envelope, note:"plaintext"}, {...envelope, ciphertext:"short"}, {...envelope, product:"other"}]) {
    await assert.rejects(api.sealedValidate({product:"photo-vault-96",envelope:row}),e=>e.code==="bad_envelope");
  }
  assert.equal(calls,0);
});
await test("approval requires device-bound true and exact TTL", async () => {
  for(const changes of [{deviceBound:false},{deviceBound:undefined},{expires_in:0},{expires_in:121}]){
    const api=createApi96Client({fetchImpl:mockFetch(()=>({status:200,json:{approved:true,app:"photo-vault-96",action:"delete",digest,approver:"customer-name",approval_token:"tok",expires_in:120,deviceBound:true,...changes}})).fetchImpl});
    await assert.rejects(api.requestAppApproval({username:"customer-name",app:"photo-vault-96",action:"delete",target:"item-1",digest,gateToken:"proof"}), e=>e.code==="approval_mismatch");
  }
});
console.log(`\n${passed}/${passed} pass`);
