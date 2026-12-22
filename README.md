# `@valun/x402` (`1.2.2`)

Zero-dependency TypeScript/ESM SDK for **Node 20+** (`engines.node: ">=20.0.0"`; verified on Node 20+ including Node 24) implementing:

- **`x402` V2 (`"valun-netted"`)** codecs, drop-in `createValunFetch`, and Node `http` / Express-compatible `createValunMiddleware`.
- **`ValunProxyClient`** for loopback MCP `2026-07-28` (`tools/call`, `server/discover`, `Mcp-Method`/`Mcp-Name`) and owner-signed `/admin/policy` updates against `valun-proxy`.
- **`ERC-8004`** offline registration, `ValidationResponse`, and `#proof=v1z.` parser, inspector, and 4-gate verifier with a strict streaming raw-DEFLATE ceiling (`<= 131,072 B`) enforced before `JSON.parse()`.

**Version:** `1.2.2` (pending final release sign-off; until published on npm, install from a local checkout path relative to your project folder).  
**Runtime dependencies:** `0` (`"dependencies": {}`, strictly Node 20+ built-ins + `BigInt`).

## Install

```bash
npm install @valun/x402
# Local checkout alternative before npm publish (path is relative to YOUR project folder,
# e.g. file:../valun-sdk-ts or file:../../valun-sdk-ts):
# npm install file:<relative-path-to>/valun-sdk-ts
```

## Entrypoints

| Import Path | Contents |
| --- | --- |
| `@valun/x402` | Full SDK (`x402`, `proxy`, `erc8004`) |
| `@valun/x402/client` | `createValunFetch`, `x402` V2 codecs & signer (`encodePaymentRequired`, `X402_NETWORK`, `X402_SCHEME`) |
| `@valun/x402/server` | `createValunMiddleware`, `x402` V2 codecs |
| `@valun/x402/proxy` | `ValunProxyClient`, `signAdminRequest`, `signOwnerPolicy`, `verifyDenialReceipt` |
| `@valun/x402/erc8004` | `decodeProofFragment`, `inspectProofBundle`, `parseRegistrationJson`, `parseValidationResponse`, `verifyErc8004ProofBundle` |

## 30-Second Quickstart (Zero-Crypto `$0`-Default Firewall)

By default `createValunFetch()` sets:

- `maxSpendSats = 0n` (fail-closed)
- `perTxMaxSats = maxSpendSats` (`0n`)
- `expectedAsset = "BTC-SAT"`
- `expectedLatticeScale = 1n`

Only an HTTP `402` carrying an `x402` V2 **`PAYMENT-REQUIRED`** header (with `scheme: "valun-netted"`) is treated as a payable challenge. A **bare HTTP `402`** with no `PAYMENT-REQUIRED` header resolves silently with `response.status === 402` and does **not** throw `E_ZERO_CAP`.

Both quickstart client and server below match on `asset: "BTC-SAT"` and `latticeScale: 1n` so copy-pasting hits `E_ZERO_CAP` cleanly on the first run:

```js
// doctest:quickstart-loopback
import assert from "node:assert/strict";
import http from "node:http";
import { createValunFetch } from "@valun/x402/client";
import { createValunMiddleware } from "@valun/x402/server";

// vaultId: required 64-hex-char (32-byte) ID. Use any 64 hex chars for local dummy tests.
// quorumPubkey: optional for challenge-only tests; if supplied, must be a valid 66-hex-char
// compressed secp256k1 point on the curve (02/03 prefix).
const gate = createValunMiddleware({
  payTo: "merchant:alpha",
  vaultId: "11".repeat(32),
  asset: "BTC-SAT",     // matches createValunFetch() default expectedAsset
  latticeScale: 1n,     // matches createValunFetch() default expectedLatticeScale
  routes: {
    "/v1/paid": { price: 500n, methods: ["GET"], warrantyRequired: false },
    "/v1/injection": { price: 5_000n, methods: ["GET"], warrantyRequired: false },
  },
});

const server = http.createServer(async (req, res) => {
  if (req.url === "/v1/free") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
    return;
  }
  if (req.url === "/v1/bare-402") {
    res.writeHead(402, { "Content-Type": "text/plain" });
    res.end("Bare 402 without PAYMENT-REQUIRED header");
    return;
  }
  const allowed = await gate(req, res);
  if (!allowed) {
    if (!res.headersSent) res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ ok: true, tx: req.valunPayment?.transaction }));
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  // 1. Default $0 client: passes free routes and bare 402s; blocks x402 challenges with E_ZERO_CAP.
  const safeFetch = createValunFetch();
  assert.equal((await safeFetch(`${base}/v1/free`)).status, 200);
  assert.equal((await safeFetch(`${base}/v1/bare-402`)).status, 402);
  await assert.rejects(() => safeFetch(`${base}/v1/paid`), { code: "E_ZERO_CAP" });

  // 2. Local limits are immutable: construct a new client to raise the cap.
  const cappedFetch = createValunFetch({
    maxSpendSats: 500n,
    perTxMaxSats: 500n,
    expectedAsset: "BTC-SAT",
    expectedLatticeScale: 1n,
    expectedPayTo: "merchant:alpha",
  });
  await assert.rejects(() => cappedFetch(`${base}/v1/injection`), { code: "E_PER_TX_CAP" });
  // Exact-limit control with no signer configured proves cap approval without sending PAYMENT-SIGNATURE:
  await assert.rejects(() => cappedFetch(`${base}/v1/paid`), { code: "E_NO_PAYMENT_SIGNER" });
} finally {
  server.close();
}
```

### USD Cents (`USD_CENTS`) Example

The `*Sats` option names (`maxSpendSats`, `perTxMaxSats`) count **atomic integer units of `expectedAsset`**—there is no implicit exchange rate. Always use the canonical underscore identifier **`"USD_CENTS"`** (not `"USD-CENT"`), matching `valun-proxy`'s `UNIT_TO_X402_ASSET`:

```js
// doctest:usd-cents
import assert from "node:assert/strict";
import http from "node:http";
import { createValunFetch } from "@valun/x402/client";
import { createValunMiddleware } from "@valun/x402/server";

const gate = createValunMiddleware({
  payTo: "merchant:usd",
  vaultId: "22".repeat(32),
  asset: "USD_CENTS",
  latticeScale: 1n,
  routes: { "/v1/item": { price: 500n, methods: ["GET"], warrantyRequired: false } }, // $5.00
});
const server = http.createServer(async (req, res) => { if (!(await gate(req, res)) && !res.headersSent) res.writeHead(404).end(); });
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const url = `http://127.0.0.1:${server.address().port}/v1/item`;

try {
  // Omitting expectedAsset defaults to "BTC-SAT", so asset pinning fails BEFORE E_ZERO_CAP:
  await assert.rejects(() => createValunFetch()(url), { code: "E_ASSET_MISMATCH" });
  // Pinning expectedAsset: "USD_CENTS" with default $0 cap fails cleanly with E_ZERO_CAP:
  await assert.rejects(() => createValunFetch({ expectedAsset: "USD_CENTS" })(url), { code: "E_ZERO_CAP" });
} finally {
  server.close();
}
```

### Minimal Raw `PAYMENT-REQUIRED` Challenge Fixture

If you emit `x402` V2 challenges without `createValunMiddleware`, encode the JSON payload with standard Base64 in the `PAYMENT-REQUIRED` header (importing `X402_NETWORK` and `X402_SCHEME` directly from the SDK):

```js
// doctest:raw-fixture
import assert from "node:assert/strict";
import { X402_NETWORK, X402_SCHEME, createValunFetch, encodePaymentRequired } from "@valun/x402/client";

const url = "http://127.0.0.1/v1/raw";
const header = encodePaymentRequired({
  x402Version: 2,
  resource: { url },
  accepts: [{
    scheme: X402_SCHEME, network: X402_NETWORK, amount: "500", asset: "USD_CENTS",
    payTo: "merchant:raw", extra: { vaultId: "33".repeat(32), quoteId: "q-1", latticeScale: 1 },
  }],
});
const fetchStub = async () => new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": header } });
await assert.rejects(() => createValunFetch({ expectedAsset: "USD_CENTS", fetchImpl: fetchStub })(url), { code: "E_ZERO_CAP" });
```

## Unit & Canonical Asset Mapping (`BigInt` vs. Wire Strings)

| `valun-proxy` Passport `unit` | Canonical `x402` `asset` / `expectedAsset` | Meaning of `1` Atomic Unit (Example `$5` / `500`) |
| --- | --- | --- |
| `SATS` | `BTC-SAT` *(SDK default)* | `1` satoshi (`500n` in JS = `"500"` on wire) |
| `USD_CENTS` | `USD_CENTS` *(underscore; do not use `USD-CENT`)* | `1` US cent (`500n` = `$5.00`, `5_000n` = `$50.00`) |
| `ATOMIC` | `ATOMIC` | `1` application-defined atomic unit (no implicit FX) |

- **JS SDK cap & scale API (`createValunFetch`):** `maxSpendSats`, `perTxMaxSats`, and `expectedLatticeScale` **must** be `BigInt` (`n` suffix). Plain numbers or floats throw `E_INVALID_CONFIG`.
- **Server middleware (`createValunMiddleware`):** `price` accepts `bigint | number | string` (positive safe integers) and serializes `accepts[].amount` as a canonical base-10 string on the wire.
- **Wire headers & `valun-proxy` MCP JSON-RPC:** Always canonical base-10 integer strings (e.g. `"500"`). Floats are rejected (`E_FLOAT_FORBIDDEN` / `E_INVALID_AMOUNT`).

## Local Limit Semantics & Signer Precedence

- **Immutable local limits:** `maxSpendSats` and `perTxMaxSats` on a `createValunFetch` instance are read-only and cannot be raised in place. To grant a higher local cap, construct a **new** `createValunFetch` client. For dynamic owner-signed policy grants (and out-of-process keys), use `valun-proxy` (`/admin/policy`).
- **Effective per-tx cap:** `effectivePerTxMax = min(perTxMaxSats ?? maxSpendSats, maxSpendSats)`.
- **Spend reservation:** `spentSats` is incremented before calling the proxy/signer and rolled back **only** if proxy authorization or signing throws before the retry request is sent. Once a retry request carrying `PAYMENT-SIGNATURE` is sent, `spentSats` remains committed even on HTTP `5xx` or dropped connections. Inspect with `client.getSpentSats()` and `client.getRemainingSats()`.
- **SDK-owned `seq` allocation:** `createValunFetch` reserves a monotonic `seq` synchronously (`reserveSeq`) before any proxy or `signPayment` await, then passes that `seq` to `proxyClient.pay` and to custom `signPayment` hooks. A reserved `seq` is never recycled after failure; skipped values are harmless under the verifier's 64-seq `seen_mask`. Custom hooks must sign the provided `input.seq`.
- **Signer resolution order** (after all pinning and cap checks pass):
  1. `proxyClient` (or `proxyUrl`) — calls `valun-proxy` `valun_pay` with `executeHttp: false` (keys stay out of process) and the SDK-reserved `seq`.
  2. `signPayment` — optional async hook `async (input) => ({ paymentSignatureHeader, warrantyHeader? })` (used if the proxy did not already return `payment_signature_header`). The SDK supplies `input.seq`.
  3. `agentSecretKey` **plus** `defaultMandateId16` — built-in in-process Schnorr signer (`signPaymentForRequirement`). Both options must be set.
  4. Otherwise throws **`E_NO_PAYMENT_SIGNER`**. Any non-`ValunX402Error` / non-`ValunProxyError` thrown inside signing is wrapped as **`E_SIGNING_FAILED`**.
- **Unknown config keys:** `createValunFetch` fails closed and rejects unknown option keys with **`E_INVALID_CONFIG`**—a typo such as `signer` instead of `signPayment` throws immediately on construction instead of silently falling through to `E_NO_PAYMENT_SIGNER`.

## Exact Check-Order & SDK Error Table

Pinning checks always run **before** the `$0` default cap check, and per-transaction cap runs **before** aggregate cap:

```text
E_ASSET_MISMATCH / E_LATTICE_SCALE_MISMATCH / E_PAYTO_MISMATCH
  -> E_ZERO_CAP -> E_PER_TX_CAP -> E_CAP_EXCEEDED
  -> E_NO_PAYMENT_SIGNER -> E_SIGNING_FAILED
```

Exact `createValunFetch` runtime sequence (after confirming HTTP `402` **with** a `PAYMENT-REQUIRED` header):

1. **Redirects (initial request):** `redirect: "manual"`, max 5 hops -> `E_CROSS_HOST_REDIRECT` on unpinned cross-host redirect or HTTPS-to-HTTP downgrade.
2. **Decode & bind challenge:** header size/base64/strict JSON/version (`E_HEADER_TOO_LARGE`, `E_INVALID_BASE64`, `E_DUPLICATE_JSON_KEY`, `E_JSON_DEPTH`, `E_UNSUPPORTED_VERSION`, `E_INVALID_HEADER`), URL match (`E_URL_MISMATCH`), scheme `"valun-netted"` (`E_UNSUPPORTED_SCHEME`), network gate (`E_MAINNET_BLOCKED`, `E_UNSUPPORTED_NETWORK`), amount parse (`E_INVALID_AMOUNT`, `E_AMOUNT_RANGE`).
3. **Local pinning (before caps):** `expectedAsset` -> `E_ASSET_MISMATCH`; `expectedPayTo` -> `E_PAYTO_MISMATCH`; `extra.method` -> `E_METHOD_MISMATCH`; `extra.expiresAt` -> `E_QUOTE_EXPIRED`; `expectedVaultId` -> `E_VAULT_MISMATCH`; `expectedLatticeScale` -> `E_LATTICE_SCALE_MISMATCH`; `amount * expectedLatticeScale > MAX_I63` -> `E_AMOUNT_RANGE`; `allowedDomains` -> `E_DOMAIN_DENIED`.
4. **Local spend caps:** `maxSpendSats === 0n || effectivePerTxMax === 0n` -> `E_ZERO_CAP`; `amount > effectivePerTxMax` -> `E_PER_TX_CAP`; `spentSats + amount > maxSpendSats` -> `E_CAP_EXCEEDED`.
5. **Authorization & signing:** proxy denial (`proxyResult.errorCode ?? "E_PROXY_DENIED"`); no signer configured -> `E_NO_PAYMENT_SIGNER`; thrown signer error -> `E_SIGNING_FAILED`.
6. **Paid retry & response:** any redirect while carrying `PAYMENT-SIGNATURE` -> `E_CROSS_HOST_REDIRECT`; 2xx without `PAYMENT-RESPONSE` (when `requirePaymentResponse !== false`) -> `E_MISSING_PAYMENT_RESPONSE`; 2xx with `paymentResponse.success !== true` -> `E_PAYMENT_REJECTED`.

| Error Code | Layer | Trigger |
| --- | --- | --- |
| `E_INVALID_CONFIG` | SDK init | Non-`BigInt` cap/scale, empty `expectedAsset`, unknown `createValunFetch` option key, `seqStart < 1`, invalid middleware `vaultId`/`quorumPubkey`, missing `price`/`routes`, or `creditTierRequired > 0` without `verifyPayment` |
| `E_CROSS_HOST_REDIRECT` | SDK fetch | Unpinned cross-host redirect, HTTPS downgrade, >5 hops, or redirect carrying `PAYMENT-SIGNATURE` |
| `E_URL_MISMATCH` / `E_METHOD_MISMATCH` | SDK pin | `resource.url` or `extra.method` differs from the actual request |
| `E_UNSUPPORTED_SCHEME` / `E_UNSUPPORTED_VERSION` | SDK decode | Missing `"valun-netted"` in `accepts[]` or `x402Version !== 2` |
| `E_MAINNET_BLOCKED` / `E_UNSUPPORTED_NETWORK` | SDK / proxy | Mainnet identifier (e.g. `bip122:000000000019d668...`) or network outside `allowedNetworks` |
| `E_INVALID_AMOUNT` / `E_AMOUNT_RANGE` | SDK decode | Non-canonical amount string, float, zero/negative, or `> MAX_I63` (including after `latticeScale`) |
| `E_ASSET_MISMATCH` | SDK pin | Quoted `asset` differs from `expectedAsset` (default `"BTC-SAT"`). Proxy equivalent: `E_UNIT_MISMATCH`. |
| `E_PAYTO_MISMATCH` | SDK pin | Quoted `payTo` differs from `expectedPayTo` |
| `E_QUOTE_EXPIRED` / `E_VAULT_MISMATCH` | SDK pin | `now > extra.expiresAt` or `extra.vaultId` differs from `expectedVaultId` |
| `E_LATTICE_SCALE_MISMATCH` | SDK pin | Quoted `extra.latticeScale` (defaults to `1n` when omitted) differs from `expectedLatticeScale` (default `1n`) |
| `E_DOMAIN_DENIED` | SDK / proxy | Request host is not in `allowedDomains` |
| `E_ZERO_CAP` | SDK / proxy | `maxSpendSats === 0n` or `effectivePerTxMax === 0n` (fail-closed default) |
| `E_PER_TX_CAP` | SDK / proxy | `amount > effectivePerTxMax` (checked **before** `E_CAP_EXCEEDED`) |
| `E_CAP_EXCEEDED` | SDK / proxy | `spentSats + amount > maxSpendSats` |
| `E_PROXY_DENIED` / `E_NON_LOOPBACK_HOST` | SDK proxy | Proxy returned `ok: false` without `errorCode`, or `proxyUrl` is not loopback |
| `E_NO_PAYMENT_SIGNER` | SDK sign | Passed caps, but none of `proxyClient`/`proxyUrl`, `signPayment`, or (`agentSecretKey` + `defaultMandateId16`) was set |
| `E_SIGNING_FAILED` | SDK sign | Configured `signPayment` hook or signer threw a non-`ValunX402Error` / non-`ValunProxyError` |
| `E_MISSING_PAYMENT_RESPONSE` / `E_PAYMENT_REJECTED` | SDK retry | 2xx retry lacked mandatory `PAYMENT-RESPONSE` or returned `success !== true` |
| `E_HEADER_TOO_LARGE` / `E_DUPLICATE_JSON_KEY` / `E_JSON_DEPTH` | SDK codec | Header > `65,536 B` decoded (`131,072` chars), duplicate JSON key, or nesting > `64` |

```js
// doctest:check-order
import assert from "node:assert/strict";
import { X402_NETWORK, X402_SCHEME, createValunFetch, encodePaymentRequired, encodePaymentResponse } from "@valun/x402/client";

const url = "http://127.0.0.1/v1/order";
const stub = ({ amount = "500", asset = "BTC-SAT", payTo = "merchant:a", latticeScale = 1 } = {}) => {
  const hdr = encodePaymentRequired({
    x402Version: 2, resource: { url },
    accepts: [{ scheme: X402_SCHEME, network: X402_NETWORK, amount, asset, payTo, extra: { vaultId: "44".repeat(32), quoteId: "q", latticeScale } }],
  });
  const okHdr = encodePaymentResponse({ x402Version: 2, success: true, transaction: "tx-1", network: X402_NETWORK, payer: "payer-1" });
  return async (_u, init) => new Headers(init?.headers).has("PAYMENT-SIGNATURE")
    ? new Response(null, { status: 200, headers: { "PAYMENT-RESPONSE": okHdr } })
    : new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": hdr } });
};

await assert.rejects(() => createValunFetch({ fetchImpl: stub({ asset: "USD_CENTS" }) })(url), { code: "E_ASSET_MISMATCH" });
await assert.rejects(() => createValunFetch({ expectedPayTo: "merchant:b", fetchImpl: stub({ payTo: "merchant:a" }) })(url), { code: "E_PAYTO_MISMATCH" });
await assert.rejects(() => createValunFetch({ fetchImpl: stub({ latticeScale: 100_000 }) })(url), { code: "E_LATTICE_SCALE_MISMATCH" });
await assert.rejects(() => createValunFetch({ fetchImpl: stub() })(url), { code: "E_ZERO_CAP" });
await assert.rejects(() => createValunFetch({ maxSpendSats: 500n, perTxMaxSats: 500n, fetchImpl: stub({ amount: "5000" }) })(url), { code: "E_PER_TX_CAP" });
const budgetClient = createValunFetch({
  maxSpendSats: 800n, perTxMaxSats: 500n, signPayment: async () => ({ paymentSignatureHeader: "stub-sig" }), fetchImpl: stub({ amount: "500" }),
});
assert.equal((await budgetClient(url)).status, 200);
await assert.rejects(() => budgetClient(url), { code: "E_CAP_EXCEEDED" });
assert.throws(() => createValunFetch({ maxSpendSats: 500n, signer: () => {}, fetchImpl: stub() }), { code: "E_INVALID_CONFIG" }); // unknown "signer" key fails closed
await assert.rejects(() => createValunFetch({ maxSpendSats: 500n, fetchImpl: stub() })(url), { code: "E_NO_PAYMENT_SIGNER" });
await assert.rejects(() => createValunFetch({
  maxSpendSats: 500n, signPayment: async () => { throw new Error("boom"); }, fetchImpl: stub(),
})(url), { code: "E_SIGNING_FAILED" });
```

## Tier 2 — `"valun-netted"` Surety via Local `valun-proxy`

Keep signing keys and owner policies out-of-process inside loopback `valun-proxy`. Note that `expectedLatticeScale` must match the server middleware's `latticeScale` (both `1n` by default, or both `100_000n` when using scaled lattice receipts):

```ts
// doctest:syntax-only
import { createValunFetch } from "@valun/x402/client";
import { ValunProxyClient } from "@valun/x402/proxy";

const proxy = new ValunProxyClient({ proxyUrl: "http://127.0.0.1:8787" });
const discovery = await proxy.discover(); // MCP 2026-07-28 server/discover

const delegated = await proxy.delegateBudget({
  op: "mint",
  delegatePubkey: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  cap: "500", // canonical base-10 string in passport units (SATS, USD_CENTS, or ATOMIC)
  ttlSec: 60,
  domains: ["127.0.0.1"],
  schemes: ["valun-netted"],
});

const valunFetch = createValunFetch({
  proxyClient: proxy,
  warrantId: delegated.ok ? (delegated.warrant as { warrant_id: string }).warrant_id : undefined,
  maxSpendSats: 500n,
  perTxMaxSats: 200n,
  expectedAsset: "BTC-SAT",
  expectedLatticeScale: 1n, // use 100_000n only when the server sets latticeScale: 100_000n
  expectedPayTo: "merchant:alpha",
});

const res = await valunFetch("http://127.0.0.1:9000/v1/data", { method: "POST" });
console.log(discovery.serverInfo.name, res.status, res.paymentResponse);
```

### Standalone Server Middleware (Node `http` / Express)

```ts
// doctest:server-middleware
import http from "node:http";
import { createValunMiddleware, type HttpLikeRequest } from "@valun/x402/server";

const gate = createValunMiddleware({
  payTo: "merchant:alpha",
  vaultId: "11".repeat(32), // 64 hex chars (32 bytes); replace with your real vault ID
  // quorumPubkey is optional for challenge-only tests; pass a 66-hex-char on-curve
  // compressed secp256k1 pubkey when verifying live X-Valun-Warranty headers:
  quorumPubkey: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  asset: "BTC-SAT",
  latticeScale: 1n, // defaults to 1n; match client expectedLatticeScale
  routes: {
    "/v1/data": { price: 200n, methods: ["POST"], warrantyRequired: true },
  },
});

const port = Number(process.env.PORT ?? 9000);
http.createServer(async (req, res) => {
  const allowed = await gate(req, res);
  if (!allowed) {
    if (!res.headersSent) res.writeHead(404).end();
    return;
  }
  const payment = (req as HttpLikeRequest).valunPayment;
  res.writeHead(201, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ ok: true, tx: payment?.transaction }));
}).listen(port, "127.0.0.1");
```

### Offline `ERC-8004` Verification

```ts
// doctest:syntax-only
import { verifyErc8004ProofBundle } from "@valun/x402/erc8004";

const verdict = await verifyErc8004ProofBundle(proofUrl, pinnedPolicy, {
  registrationJson,
  validationResponse,
});
console.log(verdict.ok, verdict.validationScore, verdict.caip10Subject);
```

## Security Defaults

- **Fail-closed `$0` budget:** `maxSpendSats` defaults to `0n` (`E_ZERO_CAP`).
- **Local pinning before caps:** `expectedAsset` (`"BTC-SAT"`), `expectedLatticeScale` (`1n`), and optional `expectedPayTo` / `expectedVaultId` are checked before any cap check or proxy call.
- **No unpinned cross-host redirects:** Requests run with `redirect: "manual"`; unpinned cross-host redirects and redirects carrying `PAYMENT-SIGNATURE` fail with `E_CROSS_HOST_REDIRECT`.
- **Bounded parsing:** `x402` headers cap at `65,536 B` decoded (`131,072` encoded chars), JSON nesting caps at `64`, duplicate keys and non-integer amounts are rejected, and `#proof=v1z.` streams abort before `JSON.parse()` whenever inflated output exceeds `131,072 B`.
- **Fail-closed middleware attachments & credit tiers:** Without an explicit `verifyPayment` callback, `createValunMiddleware` rejects non-empty `payload.ap2Mandate` (`invalid_ap2_mandate`) and any non-null `payload.creditProof149` (`invalid_credit_proof`) with HTTP `402`, and throws `E_INVALID_CONFIG` on construction if any route sets `creditTierRequired > 0`. When verifying `X-Valun-Warranty`, it enforces subject binding via `packMandateSubject57`, closed-key `payload.voucher` validation, strict string typing, and integer-only literals.
- **Loopback-only proxy:** `ValunProxyClient` refuses non-loopback `proxyUrl` values (`E_NON_LOOPBACK_HOST`, using strict 128-bit IPv6 / `::ffff:127.0.0.0/104` parsing) and blocks mainnet Bitcoin settlement by default (`E_MAINNET_BLOCKED`).

## Running Live Cross-Language Interop Tests

```bash
npm run check:syntax
npm test
VALUN_REPO_ROOT=/path/to/valun-core node --test tests/interop.test.mjs
node --test tests/concurrency.test.mjs
```

Or on PowerShell:

```powershell
$env:VALUN_REPO_ROOT="C:\path\to\valun-core"; node --test tests/interop.test.mjs
```
