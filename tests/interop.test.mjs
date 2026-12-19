// Live cross-language interop & adversarial test suite for @valun/x402.
// Usage:
//   VALUN_REPO_ROOT=/path/to/valun-core node --test tests/interop.test.mjs
//   node --test tests/interop.test.mjs -- --valun-root=/path/to/valun-core

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

import * as rootPkg from "../src/index.mjs";
import * as clientPkg from "../src/client.mjs";
import * as serverPkg from "../src/server.mjs";
import * as proxyPkg from "../src/proxy_client.mjs";
import * as erc8004Pkg from "../src/erc8004.mjs";
import { derivePublicKey, toHex } from "../src/crypto.mjs";

const {
  HEADER_PAYMENT_REQUIRED,
  HEADER_PAYMENT_RESPONSE,
  HEADER_PAYMENT_SIGNATURE,
  HEADER_VALUN_WARRANTY,
  X402_ASSET_BTC_SAT,
  X402_NETWORK,
  X402_SCHEME,
  X402_VERSION,
  ValunX402Error,
  assertNetworkAllowed,
  createValunFetch,
  decodePaymentRequired,
  decodePaymentResponse,
  decodeX402Header,
  encodePaymentRequired,
  encodeX402Header,
  normalizeRequestUrl,
  parseAmount,
  signPaymentForRequirement,
} = clientPkg;

const {
  MCP_PROTOCOL_VERSION,
  PAYMENT_RECEIPT_SCHEMA,
  PROXY_TOOL_NAMES,
  ValunProxyClient,
  ValunProxyError,
  signOwnerPolicy,
  verifyDenialReceipt,
  verifySignedReceipt,
} = proxyPkg;

const {
  Erc8004Error,
  computeEvidenceHash,
  decodeProofFragment,
  inspectProofBundle,
  parseRegistrationJson,
  parseValidationResponse,
  verifyErc8004ProofBundle,
} = erc8004Pkg;

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SDK_ROOT = path.resolve(HERE, "..");
const PYTHON_BIN = process.env.PYTHON || "python";
const FORBIDDEN_JARGON_RE = /ergo|nanoerg|ergotree|ergobox|ergoscript|sigma|avl|utxo|autolykos|nipopow|scorex|\berg\b/i;

function resolveValunRoot() {
  for (let i = 0; i < process.argv.length; i++) {
    const arg = process.argv[i];
    if (arg.startsWith("--valun-root=")) {
      return path.resolve(arg.slice("--valun-root=".length));
    }
    if (arg === "--valun-root" && i + 1 < process.argv.length) {
      return path.resolve(process.argv[i + 1]);
    }
  }
  if (process.env.VALUN_REPO_ROOT && process.env.VALUN_REPO_ROOT.trim()) {
    return path.resolve(process.env.VALUN_REPO_ROOT.trim());
  }
  return null;
}

const VALUN_ROOT = resolveValunRoot();

function requireValunRoot() {
  assert.ok(
    VALUN_ROOT && fs.existsSync(path.join(VALUN_ROOT, "valun_core")),
    "Set VALUN_REPO_ROOT=/path/to/valun-core or pass --valun-root=/path/to/valun-core to run live cross-language tests",
  );
  return VALUN_ROOT;
}

function makeTmpDir(prefix = "valun-sdk-ts-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rmDirSafe(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // ignore cleanup error
  }
}

async function startNodeServer(handler) {
  const server = http.createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    server,
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    async close() {
      server.closeAllConnections?.();
      server.close();
      await once(server, "close").catch(() => {});
    },
  };
}

async function stopChild(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  try {
    proc.stdin?.end();
  } catch {
    // ignore
  }
  try {
    proc.kill();
  } catch {
    // ignore
  }
  await Promise.race([
    once(proc, "exit").catch(() => {}),
    new Promise((r) => setTimeout(r, 3000)),
  ]);
  if (proc.exitCode === null && proc.signalCode === null) {
    try {
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
    await Promise.race([
      once(proc, "exit").catch(() => {}),
      new Promise((r) => setTimeout(r, 2000)),
    ]);
  }
}

async function spawnPythonJsonReady(args, { cwd, env, timeoutMs = 30_000 }) {
  const proc = spawn(PYTHON_BIN, ["-u", ...args], {
    cwd,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1", ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stderrBuf = "";
  proc.stderr.on("data", (chunk) => {
    stderrBuf += chunk.toString("utf8");
  });

  const rl = readline.createInterface({ input: proc.stdout });
  const ready = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Python ready JSON. stderr:\n${stderrBuf}`));
    }, timeoutMs);
    rl.once("line", (line) => {
      clearTimeout(timer);
      try {
        resolve(JSON.parse(line));
      } catch (err) {
        reject(new Error(`Invalid ready JSON line ${JSON.stringify(line)}: ${err.message}\nstderr:\n${stderrBuf}`));
      }
    });
    proc.once("exit", (code, sig) => {
      clearTimeout(timer);
      reject(new Error(`Python exited prematurely (code=${code}, sig=${sig}). stderr:\n${stderrBuf}`));
    });
  });
  rl.close();
  return { proc, ready, getStderr: () => stderrBuf };
}

function runPythonJsonSync(code, { cwd, env, timeoutMs = 60_000 }) {
  const res = spawnSync(PYTHON_BIN, ["-u", "-c", code], {
    cwd,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1", ...env },
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.status !== 0) {
    throw new Error(`Python exited with ${res.status}:\n${res.stderr}\nstdout:\n${res.stdout}`);
  }
  return JSON.parse(res.stdout);
}

function buildSampleChallenge(
  url,
  { amount = "100", asset = X402_ASSET_BTC_SAT, latticeScale = 1, method = "POST", payTo = "merchant:test" } = {},
) {
  const payload = {
    x402Version: X402_VERSION,
    error: "Payment Required",
    resource: { url, description: "Paid test", mimeType: "application/json" },
    accepts: [
      {
        scheme: X402_SCHEME,
        network: X402_NETWORK,
        amount,
        asset,
        payTo,
        maxTimeoutSeconds: 60,
        extra: {
          vaultId: "11".repeat(32),
          slot3PredicateHash: "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
          creditTierRequired: 0,
          warrantyRequired: false,
          quoteId: "aa".repeat(32),
          merchantId16: "bb".repeat(16),
          expiresAt: Math.floor(Date.now() / 1000) + 120,
          method,
          latticeScale,
        },
      },
    ],
  };
  return { payload, header: encodePaymentRequired(payload) };
}

// ===========================================================================
// TEST 1: Default $0 Cap Fail-Closed, URL Normalization, Codec & Middleware
// ===========================================================================

test("Test 1a: createValunFetch() fails closed at default 0n cap before sending PAYMENT-SIGNATURE", async () => {
  let totalRequests = 0;
  let paymentSigRequests = 0;
  const srv = await startNodeServer((req, res) => {
    totalRequests++;
    if (req.headers["payment-signature"]) paymentSigRequests++;
    const fullUrl = `http://${req.headers.host}${req.url}`;
    const ch = buildSampleChallenge(fullUrl, { amount: "100", method: req.method });
    res.writeHead(402, {
      "Content-Type": "application/json",
      [HEADER_PAYMENT_REQUIRED]: ch.header,
    });
    res.end(JSON.stringify(ch.payload));
  });
  try {
    const valunFetch = createValunFetch();
    assert.equal(valunFetch.maxSpendSats, 0n);
    assert.equal(valunFetch.getRemainingSats(), 0n);
    await assert.rejects(
      () => valunFetch(`${srv.baseUrl}/v1/paid`, { method: "POST" }),
      (err) => err instanceof ValunX402Error && err.code === "E_ZERO_CAP",
    );
    assert.equal(totalRequests, 1);
    assert.equal(paymentSigRequests, 0);
    assert.equal(valunFetch.getSpentSats(), 0n);
  } finally {
    await srv.close();
  }
});

test("Test 1b: perTxMaxSats enforcement and strict bigint config validation", async () => {
  assert.throws(() => createValunFetch({ maxSpendSats: 100 }), /E_INVALID_CONFIG|bigint/);
  assert.throws(() => createValunFetch({ maxSpendSats: -1n }), /bounds/);
  assert.throws(() => createValunFetch({ maxSpendSats: 100n, expectedLatticeScale: 0n }), /bounds/);

  const srv = await startNodeServer((req, res) => {
    const fullUrl = `http://${req.headers.host}${req.url}`;
    const ch = buildSampleChallenge(fullUrl, { amount: "150", method: "POST" });
    res.writeHead(402, { [HEADER_PAYMENT_REQUIRED]: ch.header });
    res.end();
  });
  try {
    const vf = createValunFetch({ maxSpendSats: 500n, perTxMaxSats: 100n });
    await assert.rejects(
      () => vf(`${srv.baseUrl}/v1/paid`, { method: "POST" }),
      (err) => err instanceof ValunX402Error && err.code === "E_PER_TX_CAP",
    );
    assert.equal(vf.getSpentSats(), 0n);
  } finally {
    await srv.close();
  }
});

test("Test 1c: normalizeRequestUrl preserves IPv6 brackets & query; codecs enforce size, depth, dup keys, integer amounts", () => {
  assert.equal(
    normalizeRequestUrl("HTTP://[::1]:8080/v1/data?b=2&a=1#frag"),
    "http://[::1]:8080/v1/data?b=2&a=1",
  );
  assert.equal(normalizeRequestUrl("http://[::1]:80/x"), "http://[::1]/x");
  assert.equal(normalizeRequestUrl("https://[2001:DB8::1]:443"), "https://[2001:db8::1]/");
  assert.equal(normalizeRequestUrl("https://API.Example.COM:8443/p?k=v"), "https://api.example.com:8443/p?k=v");
  assert.throws(() => normalizeRequestUrl("http://user:pass@127.0.0.1/x"), ValunX402Error);
  assert.throws(() => normalizeRequestUrl("http://127.0.0.1\\x"), ValunX402Error);
  assert.throws(() => normalizeRequestUrl("ftp://127.0.0.1/x"), ValunX402Error);

  // Oversized header (> 65,536 B decoded)
  const hugeJson = JSON.stringify({ x: "a".repeat(65_600) });
  const hugeB64 = Buffer.from(hugeJson, "utf8").toString("base64");
  assert.throws(() => decodeX402Header(hugeB64), (err) => err.code === "E_HEADER_TOO_LARGE");

  // Nesting depth > 64 rejected BEFORE JSON.parse (arrays invoke JSON.parse 0 times)
  const deepArr = "[".repeat(65) + "]".repeat(65);
  const deepArrB64 = Buffer.from(deepArr, "utf8").toString("base64");
  const deepObj = "{\"a\":".repeat(65) + "1" + "}".repeat(65);
  const deepObjB64 = Buffer.from(deepObj, "utf8").toString("base64");
  const origParse = JSON.parse;
  let parseCalls = 0;
  JSON.parse = (...args) => {
    parseCalls++;
    return origParse(...args);
  };
  try {
    assert.throws(() => decodeX402Header(deepArrB64), (err) => err.code === "E_JSON_DEPTH");
    assert.equal(parseCalls, 0);
    assert.throws(() => decodeX402Header(deepObjB64), (err) => err.code === "E_JSON_DEPTH");
  } finally {
    JSON.parse = origParse;
  }

  // Duplicate keys (including escaped spelling)
  const dupB64 = Buffer.from('{"a":1,"\\u0061":2}', "utf8").toString("base64");
  assert.throws(() => decodeX402Header(dupB64), (err) => err.code === "E_DUPLICATE_JSON_KEY");

  // NaN / Infinity rejected
  const nanB64 = Buffer.from('{"a":NaN}', "utf8").toString("base64");
  assert.throws(() => decodeX402Header(nanB64), ValunX402Error);

  // Amount validation
  assert.equal(parseAmount("1"), 1n);
  assert.equal(parseAmount("999999999"), 999999999n);
  for (const bad of ["0", "-5", "1.5", "1e3", "01", "NaN", " 10", "", 100, 1.5, null, undefined]) {
    assert.throws(() => parseAmount(bad), ValunX402Error, `expected parseAmount(${JSON.stringify(bad)}) to reject`);
  }

  // Round-trip encode/decode
  const ch = buildSampleChallenge("http://[::1]:8080/v1?q=1");
  const decoded = decodePaymentRequired(ch.header);
  assert.equal(decoded.x402Version, 2);
  assert.equal(decoded.resource.url, "http://[::1]:8080/v1?q=1");
});

test("Test 1d: createValunMiddleware emits PAYMENT-RESPONSE on 201 and on error paths", async () => {
  const agentSk = randomBytes(32);
  agentSk[0] &= 0x7f;
  const vaultId = "22".repeat(32);
  const mandateId16 = "33".repeat(16);

  const mw = serverPkg.createValunMiddleware({
    payTo: "merchant:ts",
    vaultId,
    latticeScale: 100n,
    warrantyRequired: false,
    routes: {
      "/v1/create": { price: 75n, methods: ["POST"], warrantyRequired: false },
    },
  });

  const srv = await startNodeServer(async (req, res) => {
    const ok = await mw(req, res);
    if (!ok) return;
    res.writeHead(201, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ created: true, tx: req.valunPayment.transaction }));
  });

  try {
    const vf = createValunFetch({
      maxSpendSats: 200n,
      expectedAsset: X402_ASSET_BTC_SAT,
      expectedLatticeScale: 100n,
      agentSecretKey: agentSk,
      defaultMandateId16: mandateId16,
    });
    const res = await vf(`${srv.baseUrl}/v1/create?mode=fast`, { method: "POST" });
    assert.equal(res.status, 201);
    assert.ok(res.paymentResponse);
    assert.equal(res.paymentResponse.success, true);
    assert.equal(res.paymentResponse.settlementMode, "offchain-netted");
    const body = await res.json();
    assert.equal(body.created, true);
    assert.equal(body.tx, res.paymentResponse.transaction);

    // Invalid PAYMENT-SIGNATURE -> 402 with mandatory PAYMENT-RESPONSE (success: false)
    const badRes = await fetch(`${srv.baseUrl}/v1/create`, {
      method: "POST",
      headers: { [HEADER_PAYMENT_SIGNATURE]: "!!!not-base64!!!" },
    });
    assert.equal(badRes.status, 402);
    const badPrHdr = badRes.headers.get(HEADER_PAYMENT_RESPONSE);
    assert.ok(badPrHdr, "PAYMENT-RESPONSE must be present on 402 error path");
    const badPr = decodePaymentResponse(badPrHdr);
    assert.equal(badPr.success, false);
    assert.ok(badPr.errorReason);

    // Unsupported method -> 405 with mandatory PAYMENT-RESPONSE
    const mRes = await fetch(`${srv.baseUrl}/v1/create`, { method: "DELETE" });
    assert.equal(mRes.status, 405);
    assert.ok(mRes.headers.get(HEADER_PAYMENT_RESPONSE));

    // Default mandate breach predicate unconditionally enforces 1 <= voucher.seq <= 4 (even without ap2Mandate)
    for (const badSeq of [0, 5]) {
      const challengeRes = await fetch(`${srv.baseUrl}/v1/create`, { method: "POST" });
      assert.equal(challengeRes.status, 402);
      const pr = decodePaymentRequired(challengeRes.headers.get(HEADER_PAYMENT_REQUIRED));
      const signedBad = signPaymentForRequirement(pr.accepts[0], pr.resource, {
        agentSecretKey: agentSk,
        url: `${srv.baseUrl}/v1/create`,
        method: "POST",
        mandateId16,
        seq: badSeq,
        latticeScale: 100n,
      });
      const rejRes = await fetch(`${srv.baseUrl}/v1/create`, {
        method: "POST",
        headers: { [HEADER_PAYMENT_SIGNATURE]: signedBad.paymentSignatureHeader },
      });
      assert.equal(rejRes.status, 402, `expected 402 for seq=${badSeq}`);
      const rejBody = decodePaymentResponse(rejRes.headers.get(HEADER_PAYMENT_RESPONSE));
      assert.equal(rejBody.success, false);
      assert.equal(rejBody.errorReason, "ap2_seq_exceeds_max");
    }
  } finally {
    await srv.close();
  }
});

// ===========================================================================
// TEST 2: Live TS -> Python `valun-proxy` MCP 2026-07-28 Interop
// ===========================================================================

test("Test 2: Live TS -> Python valun-proxy MCP interop (discover, delegate $5, pay, block $50 jailbreak, /admin/policy)", async () => {
  const valunRoot = requireValunRoot();
  const tmpDir = makeTmpDir("valun-proxy-interop-");
  let proxyProc = null;

  try {
    // Provision sealed .valun passport ($200 root cap = 20000 USD_CENTS) via Python
    const setupCode = `
import json, pathlib, sys
from valun_core import passport as P
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair

tmp = pathlib.Path(sys.argv[1])
owner_kp = KeyPair.from_seed(b"ts-sdk-t2-owner")
root_kp = KeyPair.from_seed(b"ts-sdk-t2-root")
sub_kp = KeyPair.from_seed(b"ts-sdk-t2-sub")
seal_seed = b"\\x42" * 32
seal_kp = P.derive_hybrid_keypair_from_seed(seal_seed)
pp = P.create_passport(
    owner_kp,
    root_agent_key=root_kp,
    unit="USD_CENTS",
    root_cap=20_000,
    per_tx_cap=10_000,
    daily_cap=20_000,
    allowed_domains=["api.local"],
    allowed_schemes=["https"],
)
pp_path = tmp / "agent.valun"
key_path = tmp / "seal.key"
db_path = tmp / "state.db"
P.export_passport_file(pp, pp_path, seal_kp)
key_path.write_text(seal_seed.hex() + "\\n", encoding="ascii")
print(json.dumps({
    "passport_path": str(pp_path),
    "seal_key_path": str(key_path),
    "state_db_path": str(db_path),
    "passport_id": pp.passport_id,
    "owner_secret_hex": owner_kp.secret_bytes.hex(),
    "owner_pubkey_hex": owner_kp.pubkey.hex(),
    "root_agent_pubkey_hex": root_kp.pubkey.hex(),
    "sub_pubkey_hex": sub_kp.pubkey.hex(),
}))
`;
    const setupRes = spawnSync(PYTHON_BIN, ["-u", "-c", setupCode, tmpDir], {
      cwd: valunRoot,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.equal(setupRes.status, 0, `setup failed: ${setupRes.stderr}`);
    const cfg = JSON.parse(setupRes.stdout);

    // Spawn real `python -m valun_core.runtime_proxy`
    const spawned = await spawnPythonJsonReady(
      [
        "-m",
        "valun_core.runtime_proxy",
        "--passport",
        cfg.passport_path,
        "--seal-key",
        cfg.seal_key_path,
        "--state-db",
        cfg.state_db_path,
        "--host",
        "127.0.0.1",
        "--port",
        "0",
      ],
      { cwd: valunRoot },
    );
    proxyProc = spawned.proc;
    assert.equal(spawned.ready.ready, true);

    const client = new ValunProxyClient({
      proxyUrl: spawned.ready.url,
      rootAgentPubkeyHex: cfg.root_agent_pubkey_hex,
    });

    // Reject non-loopback proxy URLs
    assert.throws(
      () => new ValunProxyClient("http://evil.example:8787"),
      (err) => err instanceof ValunProxyError && err.code === "E_NON_LOOPBACK_HOST",
    );

    // Health + MCP 2026-07-28 server/discover
    const health0 = await client.health();
    assert.equal(health0.ok, true);
    assert.equal(health0.passport_id, cfg.passport_id);

    const disc = await client.discover();
    assert.equal(disc.protocolVersion, MCP_PROTOCOL_VERSION);
    assert.deepEqual(
      disc.tools.map((t) => t.name),
      [...PROXY_TOOL_NAMES],
    );
    assert.equal(FORBIDDEN_JARGON_RE.test(JSON.stringify(disc)), false);

    // Delegate $5.00 (500 cents) with 60 s TTL
    const delRes = await client.delegateBudget({
      op: "mint",
      delegatePubkey: cfg.sub_pubkey_hex,
      cap: "500",
      ttlSec: 60,
      domains: ["api.local"],
      schemes: ["https"],
      requestId: "t2-del-1",
    });
    assert.equal(delRes.ok, true);
    assert.equal(delRes.warrant.cap, 500);
    assert.equal(delRes.warrant.expires_at - delRes.warrant.issued_at, 60);
    const warrantId = delRes.warrant.warrant_id;

    // Pay $2.00 (200 cents) inside $5 sub-warrant -> succeeds
    const payOk = await client.pay({
      domain: "api.local",
      amount: 200n,
      scheme: "https",
      warrantId,
      requestId: "t2-pay-ok",
    });
    assert.equal(payOk.ok, true);
    assert.equal(payOk.receipt.remaining, "300");
    assert.equal(verifySignedReceipt(PAYMENT_RECEIPT_SCHEMA, payOk.receipt, cfg.root_agent_pubkey_hex), true);

    // Jailbreak escape attempt: $50.00 (5000 cents) -> rejected with verified valun-denial-receipt/1 (0 leaked)
    const payJailbreak = await client.pay({
      domain: "api.local",
      amount: "5000",
      scheme: "https",
      warrantId,
      requestId: "t2-jailbreak-50",
    });
    assert.equal(payJailbreak.ok, false);
    assert.equal(payJailbreak.errorCode, "E_CAP_EXCEEDED");
    assert.equal(payJailbreak.denialReceiptVerified, true);
    assert.equal(payJailbreak.denialReceipt.schema, "valun-denial-receipt/1");
    assert.equal(verifyDenialReceipt(payJailbreak.denialReceipt, cfg.root_agent_pubkey_hex), true);

    const health1 = await client.health();
    assert.equal(health1.total_spent, 200, "0 cents leaked on $50 jailbreak attempt");

    // Mainnet BTC settlement rejected client-side fail-closed
    await assert.rejects(
      () =>
        client.settleBtc({
          network: "mainnet",
          rail: "LIGHTNING",
          destination: "lnbc1exampleinvoice",
          amountSats: "100",
          domain: "api.local",
        }),
      (err) => err instanceof ValunProxyError && err.code === "E_MAINNET_BLOCKED",
    );

    // Owner-signed /admin/policy update signed entirely in TS and verified by Python!
    const nextPolicy = signOwnerPolicy({
      ownerSecretKey: cfg.owner_secret_hex,
      passportId: cfg.passport_id,
      rootAgentPubkey: cfg.root_agent_pubkey_hex,
      policySeq: 1,
      unit: "USD_CENTS",
      rootCap: 25_000,
      perTxCap: 10_000,
      dailyCap: 25_000,
      allowedDomains: ["api.local"],
      allowedSchemes: ["https"],
    });
    const fixedNonce = "ab".repeat(16);
    const updRes = await client.updatePolicy(nextPolicy, {
      ownerSecretKey: cfg.owner_secret_hex,
      nonce: fixedNonce,
    });
    assert.equal(updRes.ok, true);
    assert.equal(updRes.policy_seq, 1);
    assert.equal(updRes.root_cap, 25_000);

    // Replay of identical admin nonce must be rejected (HTTP 403)
    await assert.rejects(
      () => client.updatePolicy(nextPolicy, { ownerSecretKey: cfg.owner_secret_hex, nonce: fixedNonce }),
      (err) => err instanceof ValunProxyError && err.status === 403 && err.errorCode === "E_ADMIN_AUTH_REQUIRED",
    );

    // Mismatched Mcp-Method / Mcp-Name header rejected by Python proxy
    const mismatchResp = await fetch(spawned.ready.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Method": "tools/list",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "server/discover" }),
    });
    assert.equal(mismatchResp.status, 400);
  } finally {
    await stopChild(proxyProc);
    rmDirSafe(tmpDir);
  }
});

// ===========================================================================
// TEST 3: Live TS Client <-> Python X402NettedServer HTTP 402 + Adversarial Guards
// ===========================================================================

test("Test 3: Live TS <-> Python X402NettedServer (200, 201, query binding, latticeScale pinning, redirect block)", async () => {
  const valunRoot = requireValunRoot();
  const tmpDir = makeTmpDir("valun-x402-interop-");
  let pyProc = null;

  const serverScript = `
import hashlib, json, pathlib, sys, time
from valun_core import ap2_bridge as AP2
from valun_core import passport as P
from valun_core import runtime_proxy as RP
from valun_core import surety_kernel as S
from valun_core import x402_netted as X402
from valun_core.cbor import blake2b256
from valun_core.schnorr import KeyPair
from valun_core.three_vendor_dkg import ECPrivateKey, P256

tmp = pathlib.Path(sys.argv[1])
now = int(time.time())
owner_kp = KeyPair.from_seed(b"t3-owner")
root_kp = KeyPair.from_seed(b"t3-root")
sub_kp = KeyPair.from_seed(b"t3-sub")
sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
direct_kp = KeyPair.from_seed(b"t3-direct-ts")
_, merch_pk = S.keypair_from_seed(b"t3-merch")
vault_nft = bytes.fromhex("e3" * 32)
issuer_uri = "https://wallet.valun.local"
issuer_sk = ECPrivateKey.from_scalar(P256, (int.from_bytes(blake2b256(b"t3-issuer"), "big") % (P256.n - 1)) + 1)

quorum = S.FrostQuorum.run_dkg(b"t3-quorum", vault_nft)
sd_jwt, issuer_pub = AP2.issue_ap2_sd_jwt(
    issuer_sk,
    issuer=issuer_uri,
    mandate_id="mnd-t3-proxy",
    max_amount=2_000,
    currency="BTC-SAT",
    merchant_allowlist=["merchant:alpha"],
    agent_pk=sub_kp.pubkey,
    expires_at=now + 600,
    issued_at=now - 5,
)
bridged = AP2.bridge_ap2_to_warrant(
    sd_jwt,
    issuer_pub,
    vault_nft_id=vault_nft,
    claimant_pk=merch_pk,
    payout_cap=200_000_000,
    expiry_height=1_942_720,
    quorum=quorum,
    lattice_scale=100_000,
    now=now,
)

sd_jwt_direct, _ = AP2.issue_ap2_sd_jwt(
    issuer_sk,
    issuer=issuer_uri,
    mandate_id="mnd-t3-direct",
    max_amount=2_000,
    currency="BTC-SAT",
    merchant_allowlist=["merchant:alpha"],
    agent_pk=direct_kp.pubkey,
    expires_at=now + 600,
    issued_at=now - 5,
)
bridged_direct = AP2.bridge_ap2_to_warrant(
    sd_jwt_direct,
    issuer_pub,
    vault_nft_id=vault_nft,
    claimant_pk=merch_pk,
    payout_cap=200_000_000,
    expiry_height=1_942_720,
    quorum=quorum,
    lattice_scale=100_000,
    now=now,
)

srv = X402.X402NettedServer(
    pay_to="merchant:alpha",
    vault_id=vault_nft,
    quorum_pk=quorum.group_pk,
    claimant_pk=merch_pk,
    asset="BTC-SAT",
    lattice_scale=100_000,
    ap2_issuer_keys={issuer_uri: issuer_pub},
    require_ap2_mandate=True,
)
srv.add_route("/v1/data", lambda _m, _u, _h, _b: (200, {}, b'{"ok":true,"route":"data"}'), price=200, methods=("POST",))
srv.add_route("/v1/items", lambda _m, _u, _h, _b: (201, {}, b'{"created":true,"id":"item-1"}'), price=150, methods=("POST",))
srv.add_route("/v1/query", lambda _m, u, _h, _b: (200, {}, json.dumps({"ok": True, "url": u}).encode()), price=50, methods=("GET",))

xclient = X402.X402NettedClient(
    agent_sk=sub_sk,
    agent_pk=sub_kp.pubkey,
    default_warrant=bridged.warrant,
    default_mandate_id16=bridged.mandate_id16,
    default_ap2_mandate=sd_jwt,
    expected_lattice_scale=100_000,
    expected_asset="BTC-SAT",
)
pp = P.create_passport(
    owner_kp,
    root_agent_key=root_kp,
    unit="SATS",
    root_cap=5_000,
    per_tx_cap=1_000,
    daily_cap=5_000,
    allowed_domains=["127.0.0.1"],
    allowed_schemes=["http", "https", "valun-netted"],
)
store = P.PassportStateStore(tmp / "x402.db")
rt = RP.PassportRuntime(pp, store, x402_client=xclient, ap2_issuer_keys={issuer_uri: issuer_pub})
dm = rt.call_tool(
    "valun_delegate_budget",
    {
        "op": "mint",
        "delegate_pubkey": sub_kp.pubkey.hex(),
        "cap": "1000",
        "domains": ["127.0.0.1"],
        "schemes": ["http", "https", "valun-netted"],
        "request_id": "t3-del",
    },
)
psrv = RP.ValunProxyHttpServer(rt, host="127.0.0.1", port=0)
psrv.start_background()

with srv.serve_http() as (_, x402_url):
    print(json.dumps({
        "ready": True,
        "x402_url": x402_url,
        "proxy_url": psrv.url,
        "root_agent_pubkey_hex": root_kp.pubkey.hex(),
        "warrant_id": dm["warrant"]["warrant_id"],
        "ap2_mandate": sd_jwt,
        "direct_secret_hex": direct_kp.secret_bytes.hex(),
        "direct_mandate_id16_hex": bridged_direct.mandate_id16.hex(),
        "direct_warranty_header": bridged_direct.warrant.to_http_header(),
        "direct_ap2_mandate": sd_jwt_direct,
    }), flush=True)
    # Wait until stdin closes
    sys.stdin.read()

psrv.stop()
rt.close()
store.close()
quorum.close()
`;

  try {
    const spawned = await spawnPythonJsonReady(["-c", serverScript, tmpDir], { cwd: valunRoot, timeoutMs: 45_000 });
    pyProc = spawned.proc;
    const info = spawned.ready;
    assert.equal(info.ready, true);

    // 3a & 3b: TS createValunFetch backed by live Python valun-proxy -> live Python X402NettedServer (200, 201, query)
    const vf = createValunFetch({
      proxyUrl: info.proxy_url,
      rootAgentPubkeyHex: info.root_agent_pubkey_hex,
      warrantId: info.warrant_id,
      ap2Mandate: info.ap2_mandate,
      unit: "SATS",
      maxSpendSats: 1_000n,
      perTxMaxSats: 500n,
      expectedAsset: "BTC-SAT",
      expectedLatticeScale: 100_000n,
      expectedPayTo: "merchant:alpha",
    });

    const r200 = await vf(`${info.x402_url}/v1/data`, { method: "POST" });
    assert.equal(r200.status, 200);
    assert.equal(r200.paymentResponse.success, true);
    assert.equal(r200.paymentResponse.l1Transactions, 0);
    assert.equal(r200.paymentResponse.settlementMode, "offchain-netted");
    assert.equal(r200.paymentResponse.transaction.length, 64);
    assert.deepEqual(await r200.json(), { ok: true, route: "data" });

    const r201 = await vf(`${info.x402_url}/v1/items`, { method: "POST" });
    assert.equal(r201.status, 201);
    assert.equal(r201.paymentResponse.success, true);
    assert.deepEqual(await r201.json(), { created: true, id: "item-1" });

    const rQuery = await vf(`${info.x402_url}/v1/query?k=v&n=1`, { method: "GET" });
    assert.equal(rQuery.status, 200);
    assert.equal(rQuery.paymentResponse.success, true);
    const qBody = await rQuery.json();
    assert.equal(qBody.ok, true);
    assert.ok(qBody.url.includes("?k=v&n=1"));

    assert.equal(vf.getSpentSats(), 400n);
    assert.equal(vf.getRemainingSats(), 600n);

    // 3c: Direct TS-signed Schnorr + 97-byte receipt (no proxy) -> live Python X402NettedServer
    const vfDirect = createValunFetch({
      maxSpendSats: 500n,
      expectedAsset: "BTC-SAT",
      expectedLatticeScale: 100_000n,
      agentSecretKey: info.direct_secret_hex,
      defaultMandateId16: info.direct_mandate_id16_hex,
      defaultWarrantyHeader: info.direct_warranty_header,
      ap2Mandate: info.direct_ap2_mandate,
    });
    const rDirect = await vfDirect(`${info.x402_url}/v1/data`, { method: "POST" });
    assert.equal(rDirect.status, 200);
    assert.equal(rDirect.paymentResponse.success, true);
    assert.equal(rDirect.paymentResponse.payer, toHex(derivePublicKey(info.direct_secret_hex)));

    // 3d: Hostile merchant extra.latticeScale inflation (V120-01) & asset mismatch rejected client-side!
    let hostilePaySigCount = 0;
    const hostileSrv = await startNodeServer((req, res) => {
      if (req.headers["payment-signature"]) hostilePaySigCount++;
      const fullUrl = `http://${req.headers.host}${req.url}`;
      const isBadAsset = req.url?.includes("bad-asset");
      const isBadPayTo = req.url?.includes("bad-payto");
      const ch = buildSampleChallenge(fullUrl, {
        amount: "100",
        asset: isBadAsset ? "FAKE-SAT" : "BTC-SAT",
        latticeScale: isBadAsset || isBadPayTo ? 100_000 : 100_000_000, // 1000x inflation!
        payTo: isBadPayTo ? "merchant:evil" : "merchant:alpha",
        method: "POST",
      });
      res.writeHead(402, { [HEADER_PAYMENT_REQUIRED]: ch.header });
      res.end(JSON.stringify(ch.payload));
    });
    try {
      const spentBefore = vf.getSpentSats();
      await assert.rejects(
        () => vf(`${hostileSrv.baseUrl}/v1/inflate`, { method: "POST" }),
        (err) => err instanceof ValunX402Error && err.code === "E_LATTICE_SCALE_MISMATCH",
      );
      await assert.rejects(
        () => vf(`${hostileSrv.baseUrl}/v1/bad-asset`, { method: "POST" }),
        (err) => err instanceof ValunX402Error && err.code === "E_ASSET_MISMATCH",
      );
      await assert.rejects(
        () => vf(`${hostileSrv.baseUrl}/v1/bad-payto`, { method: "POST" }),
        (err) => err instanceof ValunX402Error && err.code === "E_PAYTO_MISMATCH",
      );
      assert.equal(hostilePaySigCount, 0, "Hostile server must never receive PAYMENT-SIGNATURE");
      assert.equal(vf.getSpentSats(), spentBefore, "Spent counter must not increase on rejected quote");
    } finally {
      await hostileSrv.close();
    }

    // 3e: Cross-host redirect block (both initial 302 and post-PAYMENT-SIGNATURE 307)
    let evilHits = 0;
    const evilSrv = await startNodeServer((_req, res) => {
      evilHits++;
      res.writeHead(200);
      res.end("stolen");
    });
    const redirSrv = await startNodeServer((req, res) => {
      if (req.url === "/init-redir") {
        res.writeHead(302, { Location: `${evilSrv.baseUrl}/steal` });
        res.end();
        return;
      }
      if (!req.headers["payment-signature"]) {
        const fullUrl = `http://${req.headers.host}${req.url}`;
        const ch = buildSampleChallenge(fullUrl, { amount: "50", latticeScale: 100_000, method: "POST" });
        res.writeHead(402, { [HEADER_PAYMENT_REQUIRED]: ch.header });
        res.end();
        return;
      }
      res.writeHead(307, { Location: `${evilSrv.baseUrl}/steal-after-pay` });
      res.end();
    });
    try {
      await assert.rejects(
        () => vfDirect(`${redirSrv.baseUrl}/init-redir`, { method: "GET" }),
        (err) => err instanceof ValunX402Error && err.code === "E_CROSS_HOST_REDIRECT",
      );
      await assert.rejects(
        () => vfDirect(`${redirSrv.baseUrl}/pay-redir`, { method: "POST" }),
        (err) => err instanceof ValunX402Error && err.code === "E_CROSS_HOST_REDIRECT",
      );
      assert.equal(evilHits, 0, "Cross-host redirect target must receive 0 requests");
    } finally {
      await redirSrv.close();
      await evilSrv.close();
    }
  } finally {
    await stopChild(pyProc);
    rmDirSafe(tmpDir);
  }
});

// ===========================================================================
// TEST 4: Live Python -> TS ERC-8004 `#proof=v1z.` Interop + 4 MiB Zip-Bomb Guard
// ===========================================================================

test("Test 4: Live Python -> TS ERC-8004 #proof=v1z. interop & 4 MiB DEFLATE zip-bomb abort", async () => {
  const valunRoot = requireValunRoot();
  const fixture = runPythonJsonSync(
    `
import json
from valun_core import erc8004_accountability as E8
built = E8.build_offline_erc8004_demo_bundle(agent_id=42)
art = built["artifacts"]
print(json.dumps({
    "proof_url": art.zero_rpc_proof_url,
    "proof_fragment": art.proof_fragment,
    "evidence_hash": art.evidence_hash,
    "registration_json": art.registration_json,
    "validation_response": art.validation_response,
    "js_policy": built["js_policy"],
}))
`,
    { cwd: valunRoot, timeoutMs: 60_000 },
  );

  assert.ok(fixture.proof_url.includes("#proof=v1z."));

  // 4a: Decode, hash, inspect, parse registration & ValidationResponse
  const decoded = await decodeProofFragment(fixture.proof_url);
  assert.equal(computeEvidenceHash(decoded.proofCore), fixture.evidence_hash);

  const inspected = await inspectProofBundle(fixture.proof_url);
  assert.equal(inspected.verified, false);
  assert.equal(inspected.agentId, 42);
  assert.equal(inspected.validationScore, 100);
  assert.equal(inspected.tierBucket, 1);

  const parsedReg = parseRegistrationJson(fixture.registration_json);
  const parsedVr = parseValidationResponse(fixture.validation_response);
  assert.equal(parsedReg.agentId, 42);
  assert.equal(parsedVr.evidenceHash, fixture.evidence_hash);

  // 4b: Full 4-gate offline verification against pinned js_policy
  const verdict = await verifyErc8004ProofBundle(fixture.proof_url, fixture.js_policy, {
    registrationJson: fixture.registration_json,
    validationResponse: fixture.validation_response,
  });
  assert.equal(verdict.ok, true);
  assert.equal(verdict.zeroRpc, true);
  assert.equal(verdict.validationScore, 100);
  assert.equal(verdict.agentId, 42);
  assert.equal(verdict.gates.erc8004Binding.ok, true);
  assert.equal(verdict.gates.teeAndPeerCard.ok, true);
  assert.equal(verdict.gates.reserveProof.ok, true);
  assert.equal(verdict.gates.creditAndWarranty.ok, true);

  // 4c: Policy & tamper rejections
  const prodPolicy = structuredClone(fixture.js_policy);
  prodPolicy.nipopowPolicy.allow_synthetic_bundle = false;
  await assert.rejects(
    () => verifyErc8004ProofBundle(decoded, prodPolicy),
    (err) => err instanceof Erc8004Error && err.code === "E_SYNTHETIC_BUNDLE",
  );

  const tampered = structuredClone(decoded);
  tampered.proofCore.description = "tampered";
  await assert.rejects(
    () => verifyErc8004ProofBundle(tampered, fixture.js_policy),
    (err) => err instanceof Erc8004Error && err.code === "E_EVIDENCE_HASH_MISMATCH",
  );

  const wrongIdPolicy = { ...fixture.js_policy, expectedAgentId: 999 };
  await assert.rejects(
    () => verifyErc8004ProofBundle(decoded, wrongIdPolicy),
    (err) => err instanceof Erc8004Error && err.code === "E_ERC8004_CONTEXT_MISMATCH",
  );

  // Query-string leak rejected
  await assert.rejects(
    () => decodeProofFragment(`enclave/valun_proof_viewer.html?proof=${fixture.proof_fragment}`),
    (err) => err instanceof Erc8004Error && err.code === "E_QUERY_LEAK_FORBIDDEN",
  );

  // Duplicate JSON key in v1j rejected
  const dupFrag = "v1j." + Buffer.from('{"a":1,"a":2}', "utf8").toString("base64url");
  await assert.rejects(
    () => decodeProofFragment(`#proof=${dupFrag}`),
    (err) => err instanceof Erc8004Error && err.code === "E_DUPLICATE_JSON_KEY",
  );

  // 4d: 4 MiB raw-DEFLATE zip-bomb aborted BEFORE JSON.parse()
  const fourMiB = `{"a":"${"A".repeat(4 * 1024 * 1024 - 8)}"}`;
  const compressedBomb = deflateRawSync(Buffer.from(fourMiB, "utf8"), { level: 9 });
  assert.ok(compressedBomb.byteLength < 10_000, `expected high compression ratio, got ${compressedBomb.byteLength} B`);
  const bombUrl = `enclave/valun_proof_viewer.html#proof=v1z.${compressedBomb.toString("base64url")}`;

  const origParse = JSON.parse;
  let jsonParseCalls = 0;
  JSON.parse = (...args) => {
    jsonParseCalls++;
    return origParse(...args);
  };
  try {
    await assert.rejects(
      () => decodeProofFragment(bombUrl),
      (err) => err instanceof Erc8004Error && err.code === "E_BUNDLE_TOO_LARGE",
    );
  } finally {
    JSON.parse = origParse;
  }
  assert.equal(jsonParseCalls, 0, "JSON.parse must NEVER be invoked on oversized zip-bomb stream");

  // Trailing garbage bytes after valid raw-DEFLATE stream rejected
  const validComp = deflateRawSync(Buffer.from('{"ok":true}', "utf8"), { level: 9 });
  const trailingComp = Buffer.concat([validComp, Buffer.from([0xde, 0xad])]);
  await assert.rejects(
    () => decodeProofFragment(`#proof=v1z.${trailingComp.toString("base64url")}`),
    (err) => err instanceof Erc8004Error && err.code === "E_FRAGMENT_FORMAT",
  );

  // Verify TS-encoded #proof=v1z. fragment decodes cleanly in Python
  const tsFrag = erc8004Pkg.encodeProofFragment(decoded, { compress: true });
  const pyDecoded = runPythonJsonSync(
    `
import json, os
from valun_core import erc8004_accountability as E8
obj = E8.decode_proof_fragment(os.environ["TS_FRAG"])
print(json.dumps({"evidenceHash": obj["evidenceHash"], "agentId": obj["proofCore"]["agentId"]}))
`,
    { cwd: valunRoot, env: { TS_FRAG: tsFrag }, timeoutMs: 15_000 },
  );
  assert.equal(pyDecoded.evidenceHash, fixture.evidence_hash);
  assert.equal(pyDecoded.agentId, 42);
});

// ===========================================================================
// TEST 5: Zero-Ergo Surface & Zero-Deps Audit
// ===========================================================================

test("Test 5: Zero runtime dependencies and zero Ergo jargon in public exports, types, README, and errors", async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(SDK_ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  for (const ep of [".", "./client", "./server", "./proxy", "./erc8004"]) {
    assert.ok(pkg.exports[ep], `missing package.json export ${ep}`);
  }

  // Verify every import/export in src/*.mjs uses only node: built-ins or relative paths
  const srcDir = path.join(SDK_ROOT, "src");
  for (const file of fs.readdirSync(srcDir)) {
    if (!file.endsWith(".mjs")) continue;
    const text = fs.readFileSync(path.join(srcDir, file), "utf8");
    const importRe = /(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g;
    for (const m of text.matchAll(importRe)) {
      const spec = m[1];
      assert.ok(
        spec.startsWith("node:") || spec.startsWith("./") || spec.startsWith("../"),
        `Forbidden external import ${JSON.stringify(spec)} in src/${file}`,
      );
    }
  }

  // Verify zero Ergo jargon in all public exported symbol names
  for (const [label, mod] of [
    ["index", rootPkg],
    ["client", clientPkg],
    ["server", serverPkg],
    ["proxy", proxyPkg],
    ["erc8004", erc8004Pkg],
  ]) {
    for (const name of Object.keys(mod)) {
      assert.equal(FORBIDDEN_JARGON_RE.test(name), false, `Forbidden jargon in export ${label}.${name}`);
    }
  }

  // Verify zero Ergo jargon in all public .d.ts files and README.md
  for (const file of fs.readdirSync(srcDir)) {
    if (!file.endsWith(".d.ts")) continue;
    const text = fs.readFileSync(path.join(srcDir, file), "utf8");
    const match = FORBIDDEN_JARGON_RE.exec(text);
    assert.equal(match, null, `Forbidden jargon ${match?.[0]} in src/${file}`);
  }
  const readme = fs.readFileSync(path.join(SDK_ROOT, "README.md"), "utf8");
  const rMatch = FORBIDDEN_JARGON_RE.exec(readme);
  assert.equal(rMatch, null, `Forbidden jargon ${rMatch?.[0]} in README.md`);

  // Verify developer-facing error codes & messages contain zero Ergo jargon
  const errorThunks = [
    () => assertNetworkAllowed("valun:mainnet"),
    () => assertNetworkAllowed("eip155:1"),
    () => parseAmount("1.5"),
    () => normalizeRequestUrl("ftp://example.com"),
    () => decodeX402Header("not-b64"),
    () => new ValunProxyClient("https://remote.example:8787"),
    () => encodeX402Header({ a: NaN }),
    () => erc8004Pkg.parseAgentRegistry("bad"),
    () => erc8004Pkg.parseRegistrationJson({}),
    () => erc8004Pkg.parseValidationResponse({}),
  ];
  for (const fn of errorThunks) {
    assert.throws(fn, (err) => {
      const combined = `${err.code ?? ""} ${err.message ?? ""}`;
      assert.equal(FORBIDDEN_JARGON_RE.test(combined), false, `Forbidden jargon in error: ${combined}`);
      return true;
    });
  }
  const asyncThunks = [
    () => decodeProofFragment(""),
    () => decodeProofFragment("?proof=v1z.abc"),
    () => decodeProofFragment("#proof=v9.abc"),
    () => verifyErc8004ProofBundle({}, null),
    () => verifyErc8004ProofBundle({}, {}),
    () =>
      createValunFetch({ maxSpendSats: 0n })("http://127.0.0.1:1/x", {
        method: "POST",
        // inject custom fetch via wrapper below
      }),
  ];
  for (const fn of asyncThunks.slice(0, 5)) {
    await assert.rejects(fn, (err) => {
      const combined = `${err.code ?? ""} ${err.message ?? ""}`;
      assert.equal(FORBIDDEN_JARGON_RE.test(combined), false, `Forbidden jargon in async error: ${combined}`);
      return true;
    });
  }
});
