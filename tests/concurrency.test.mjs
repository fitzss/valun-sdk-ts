// 32-way concurrency regressions for SDK-owned seq allocation and seen_mask replay windows.
// Usage: node --test tests/concurrency.test.mjs

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import test from "node:test";

import {
  HEADER_PAYMENT_REQUIRED,
  HEADER_PAYMENT_RESPONSE,
  HEADER_PAYMENT_SIGNATURE,
  X402_ASSET_BTC_SAT,
  createValunFetch,
  decodePaymentRequired,
  decodePaymentResponse,
  decodePaymentSignature,
  signPaymentForRequirement,
} from "../src/client.mjs";
import { createValunMiddleware } from "../src/server.mjs";

const CUSTOM_PREDICATE_HASH = "11".repeat(32);
const PARALLEL = 32;
const PRICE = 10n;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function jitterMs(max = 25) {
  return Math.floor(Math.random() * (max + 1));
}

async function startNodeServer(handler) {
  const server = http.createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    server,
    baseUrl: `http://127.0.0.1:${port}`,
    async close() {
      server.closeAllConnections?.();
      server.close();
      await once(server, "close").catch(() => {});
    },
  };
}

function makeAgentKey() {
  const agentSk = randomBytes(32);
  agentSk[0] &= 0x7f;
  return agentSk;
}

async function startPaidServer({ vaultId, price = PRICE } = {}) {
  const mw = createValunMiddleware({
    payTo: "merchant:concurrency",
    vaultId,
    latticeScale: 1n,
    warrantyRequired: false,
    predicateHash: CUSTOM_PREDICATE_HASH,
    routes: {
      "/v1/paid": { price, methods: ["POST"], warrantyRequired: false },
    },
  });
  const srv = await startNodeServer(async (req, res) => {
    const ok = await mw(req, res);
    if (!ok) return;
    res.writeHead(201, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, tx: req.valunPayment?.transaction }));
  });
  return { mw, srv, url: `${srv.baseUrl}/v1/paid` };
}

async function fetchChallenge(url) {
  const res = await fetch(url, { method: "POST" });
  assert.equal(res.status, 402);
  const header = res.headers.get(HEADER_PAYMENT_REQUIRED);
  assert.ok(header);
  return decodePaymentRequired(header);
}

function signChallenge({ challenge, url, agentSk, mandateId16, seq }) {
  return signPaymentForRequirement(challenge.accepts[0], challenge.resource, {
    agentSecretKey: agentSk,
    url,
    method: "POST",
    mandateId16,
    seq,
    latticeScale: 1n,
  });
}

async function postSigned(url, signed) {
  const res = await fetch(url, {
    method: "POST",
    headers: { [HEADER_PAYMENT_SIGNATURE]: signed.paymentSignatureHeader },
  });
  const prHdr = res.headers.get(HEADER_PAYMENT_RESPONSE);
  const paymentResponse = prHdr ? decodePaymentResponse(prHdr) : null;
  return { res, paymentResponse };
}

function shuffle(items) {
  const out = items.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

test("Test C1: 32 parallel async signPayment calls reserve distinct seqs with exact spend", async () => {
  const agentSk = makeAgentKey();
  const vaultId = "aa".repeat(32);
  const mandateId16 = "bb".repeat(16);
  const { srv, url } = await startPaidServer({ vaultId });
  const reservedSeqs = [];
  const signedSeqs = [];

  try {
    const vf = createValunFetch({
      maxSpendSats: PRICE * BigInt(PARALLEL),
      perTxMaxSats: PRICE,
      expectedAsset: X402_ASSET_BTC_SAT,
      expectedLatticeScale: 1n,
      signPayment: async (input) => {
        reservedSeqs.push(input.seq);
        await sleep(jitterMs());
        const signed = signPaymentForRequirement(input.requirement, input.resource, {
          agentSecretKey: agentSk,
          url: input.url,
          method: input.method,
          mandateId16,
          seq: input.seq,
          latticeScale: input.latticeScale,
        });
        const decoded = decodePaymentSignature(signed.paymentSignatureHeader);
        signedSeqs.push(decoded.payload.voucher.seq);
        return { paymentSignatureHeader: signed.paymentSignatureHeader };
      },
    });

    const results = await Promise.all(
      Array.from({ length: PARALLEL }, () => vf(url, { method: "POST" })),
    );

    const statuses = results.map((r) => r.status);
    const replayed = results.filter((r) => r.paymentResponse?.errorReason === "nonce_replay");
    assert.deepEqual(statuses, Array(PARALLEL).fill(201));
    assert.equal(replayed.length, 0);
    assert.equal(new Set(reservedSeqs).size, PARALLEL);
    assert.equal(new Set(signedSeqs).size, PARALLEL);
    assert.deepEqual(
      reservedSeqs.slice().sort((a, b) => a - b),
      Array.from({ length: PARALLEL }, (_, i) => i + 1),
    );
    assert.equal(vf.getSpentSats(), PRICE * BigInt(PARALLEL));
    assert.equal(vf.getRemainingSats(), 0n);
  } finally {
    await srv.close();
  }
});

test("Test C2: 32 parallel proxyClient.pay calls receive distinct SDK-reserved seqs", async () => {
  const agentSk = makeAgentKey();
  const vaultId = "ac".repeat(32);
  const mandateId16 = "bd".repeat(16);
  const { srv, url } = await startPaidServer({ vaultId });
  const proxySeqs = [];

  try {
    const vf = createValunFetch({
      maxSpendSats: PRICE * BigInt(PARALLEL),
      perTxMaxSats: PRICE,
      expectedAsset: X402_ASSET_BTC_SAT,
      expectedLatticeScale: 1n,
      proxyClient: {
        async pay(opts) {
          proxySeqs.push(opts.seq);
          await sleep(jitterMs());
          const paymentRequired = decodePaymentRequired(opts.paymentRequired);
          const signed = signPaymentForRequirement(paymentRequired.accepts[0], paymentRequired.resource, {
            agentSecretKey: agentSk,
            url: opts.url,
            method: opts.method,
            mandateId16,
            seq: opts.seq,
            latticeScale: 1n,
          });
          return {
            ok: true,
            x402: { payment_signature_header: signed.paymentSignatureHeader },
          };
        },
      },
    });

    const results = await Promise.all(
      Array.from({ length: PARALLEL }, () => vf(url, { method: "POST" })),
    );
    assert.deepEqual(
      results.map((r) => r.status),
      Array(PARALLEL).fill(201),
    );
    assert.equal(new Set(proxySeqs).size, PARALLEL);
    assert.deepEqual(
      proxySeqs.slice().sort((a, b) => a - b),
      Array.from({ length: PARALLEL }, (_, i) => i + 1),
    );
    assert.equal(vf.getSpentSats(), PRICE * BigInt(PARALLEL));
  } finally {
    await srv.close();
  }
});

test("Test C3: seen_mask accepts 32 vouchers in reverse and shuffled order", async () => {
  const agentSk = makeAgentKey();
  const vaultId = "ae".repeat(32);
  const mandateId16 = "bf".repeat(16);

  async function deliver(order) {
    const { srv, url } = await startPaidServer({ vaultId });
    try {
      const signedBySeq = new Map();
      for (let seq = 1; seq <= PARALLEL; seq++) {
        const challenge = await fetchChallenge(url);
        signedBySeq.set(seq, signChallenge({ challenge, url, agentSk, mandateId16, seq }));
      }
      for (const seq of order) {
        const { res, paymentResponse } = await postSigned(url, signedBySeq.get(seq));
        assert.equal(res.status, 201, `expected 201 for seq=${seq}, got ${res.status} ${paymentResponse?.errorReason}`);
        assert.equal(paymentResponse?.success, true);
      }
    } finally {
      await srv.close();
    }
  }

  await deliver(Array.from({ length: PARALLEL }, (_, i) => PARALLEL - i));
  await deliver(shuffle(Array.from({ length: PARALLEL }, (_, i) => i + 1)));
});

test("Test C4: seen_mask rejects duplicate seq as nonce_replay and seq < maxSeq-63 as too old", async () => {
  const agentSk = makeAgentKey();
  const vaultId = "a1".repeat(32);
  const mandateId16 = "b1".repeat(16);
  const { srv, url } = await startPaidServer({ vaultId });

  try {
    const first = await fetchChallenge(url);
    const signed1 = signChallenge({ challenge: first, url, agentSk, mandateId16, seq: 1 });
    const accepted = await postSigned(url, signed1);
    assert.equal(accepted.res.status, 201);

    const dupChallenge = await fetchChallenge(url);
    const dupSigned = signChallenge({ challenge: dupChallenge, url, agentSk, mandateId16, seq: 1 });
    const dup = await postSigned(url, dupSigned);
    assert.equal(dup.res.status, 402);
    assert.equal(dup.paymentResponse?.success, false);
    assert.equal(dup.paymentResponse?.errorReason, "nonce_replay");

    const highChallenge = await fetchChallenge(url);
    const highSigned = signChallenge({ challenge: highChallenge, url, agentSk, mandateId16, seq: 65 });
    const high = await postSigned(url, highSigned);
    assert.equal(high.res.status, 201, `seq 65 should slide the 64-seq window, got ${high.paymentResponse?.errorReason}`);

    const oldChallenge = await fetchChallenge(url);
    const oldSigned = signChallenge({ challenge: oldChallenge, url, agentSk, mandateId16, seq: 1 });
    const tooOld = await postSigned(url, oldSigned);
    assert.equal(tooOld.res.status, 402);
    assert.equal(tooOld.paymentResponse?.success, false);
    assert.equal(tooOld.paymentResponse?.errorReason, "nonce_replay");
    assert.match(String(tooOld.paymentResponse?.errorMessage ?? ""), /older than the 64-seq replay window/);
  } finally {
    await srv.close();
  }
});

test("Test C5: reserved seq is not recycled when an intermediate signPayment call throws", async () => {
  const agentSk = makeAgentKey();
  const vaultId = "a2".repeat(32);
  const mandateId16 = "b2".repeat(16);
  const { srv, url } = await startPaidServer({ vaultId });
  const reservedSeqs = [];
  let calls = 0;

  try {
    const vf = createValunFetch({
      maxSpendSats: PRICE * 4n,
      perTxMaxSats: PRICE,
      expectedAsset: X402_ASSET_BTC_SAT,
      expectedLatticeScale: 1n,
      signPayment: async (input) => {
        calls += 1;
        reservedSeqs.push(input.seq);
        await sleep(jitterMs(10));
        if (calls === 2) {
          throw new Error("deliberate intermediate signing failure");
        }
        const signed = signPaymentForRequirement(input.requirement, input.resource, {
          agentSecretKey: agentSk,
          url: input.url,
          method: input.method,
          mandateId16,
          seq: input.seq,
          latticeScale: input.latticeScale,
        });
        return { paymentSignatureHeader: signed.paymentSignatureHeader };
      },
    });

    const first = await vf(url, { method: "POST" });
    assert.equal(first.status, 201);
    await assert.rejects(() => vf(url, { method: "POST" }), { code: "E_SIGNING_FAILED" });
    assert.equal(vf.getSpentSats(), PRICE);
    const third = await vf(url, { method: "POST" });
    assert.equal(third.status, 201);
    assert.deepEqual(reservedSeqs, [1, 2, 3]);
    assert.equal(vf.getSpentSats(), PRICE * 2n);
  } finally {
    await srv.close();
  }
});
