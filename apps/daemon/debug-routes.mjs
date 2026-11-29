const { createHttpServer } = await import("./dist/index.js");
const { Relay, StaticFeeSchedule, DedupCache } = await import("../../packages/relay/dist/index.js");

class FakeSubmitter {
  async lock() { return true; }
  async unlock() {}
  async estimateGas() { return 100n; }
  async submit() { return "0x" + "ab".repeat(32); }
}

const feeSchedule = new StaticFeeSchedule({
  chainId: 31337,
  broadcasterRailgunAddress: "0x" + "0f".repeat(20),
  transferFee: "1",
  unshieldFee: "2",
  feeTtlSeconds: 60,
  feeBufferBps: 0,
});

const relay = new Relay(
  {
    chainId: 31337,
    pool: "0x0000000000000000000000000000000000000001",
    adjudicator: "0x0000000000000000000000000000000000000003",
    usdc: "0x0000000000000000000000000000000000000002",
    relayerIdentity: "relayer",
    feeTtlSeconds: 60,
    feeBufferBps: 0,
    transferFee: "1",
    unshieldFee: "2",
  },
  new FakeSubmitter(),
  feeSchedule,
  new DedupCache(),
);

const server = createHttpServer({
  relay,
  feeSchedule,
  chainId: 31337,
  relayerAddress: "0x" + "0f".repeat(20),
  getChainHead: async () => 0,
});
const port = await server.start(0);
const base = "http://127.0.0.1:" + port;

const payload = {
  chainId: 31337,
  to: "0x0000000000000000000000000000000000000001",
  data: "0x" + "10a87540" + "00".repeat(28),
  feesCacheId: "cache-1",
  idempotencyKey: "key-1",
};

function show(label, res, body) {
  console.log(label + " status:", res.status);
  console.log(label + " body:", JSON.stringify(body));
}

const res = await fetch(base + "/relay", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(payload),
});
const resBody = await res.json();
show("relay-happy", res, resBody);

const neg = await fetch(base + "/relay", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ ...payload, idempotencyKey: "key-neg" })
});
const negBody = await neg.json();
show("relay-negative", neg, negBody);

const missing = await fetch(base + "/relay", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ chainId: 31337 }),
});
const missingBody = await missing.json();
show("relay-missing", missing, missingBody);

const fees = await fetch(base + "/fees");
const feesBody = await fees.json();

const bad = await fetch(base + "/fees?chainId=999");
const badBody = await bad.json();

const health = await fetch(base + "/health");
const healthBody = await health.json();

const status = await fetch(base + "/status/" + resBody.txHash);
const statusBody = await status.json();

const replay = await fetch(base + "/relay", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(payload),
});
const replayBody = await replay.json();

console.log("--- summary ---");
console.log("fees 200:", fees.status, "| 404:", bad.status, "supported:", JSON.stringify(badBody.supported));
console.log("missing 400:", missing.status, "msg:", missingBody.error);
console.log("happy 200 txHash:", resBody.txHash, "| replay:", replay.status, replayBody.txHash === resBody.txHash);
console.log("negative:", neg.status, "code:", negBody.code, "| status:", status.status, "health:", health.status, healthBody.status);

await server.stop();
