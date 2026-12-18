# `@valun/x402`

Zero-dependency TypeScript/ESM SDK for Node 20+ implementing:

- **`x402` V2 (`"valun-netted"`)** codecs, drop-in `createValunFetch`, and Node `http` / Express-compatible `createValunMiddleware`.
- **`ValunProxyClient`** for loopback MCP `2026-07-28` (`tools/call`, `server/discover`, `Mcp-Method`/`Mcp-Name`) and owner-signed `/admin/policy` updates against `valun-proxy`.
- **`ERC-8004`** offline registration, `ValidationResponse`, and `#proof=v1z.` parser, inspector, and 4-gate verifier with a strict streaming raw-DEFLATE ceiling (`<= 131,072 B`) enforced before `JSON.parse()`.

**Runtime dependencies:** `0` (`"dependencies": {}`, strictly Node 20+ built-ins + `BigInt`).

## Entrypoints

| Import Path | Contents |
| --- | --- |
| `@valun/x402` | Full SDK (`x402`, `proxy`, `erc8004`) |
| `@valun/x402/client` | `createValunFetch`, `x402` V2 codecs & signer |
| `@valun/x402/server` | `createValunMiddleware`, `x402` V2 codecs |
| `@valun/x402/proxy` | `ValunProxyClient`, `signAdminRequest`, `signOwnerPolicy`, `verifyDenialReceipt` |
| `@valun/x402/erc8004` | `decodeProofFragment`, `inspectProofBundle`, `parseRegistrationJson`, `parseValidationResponse`, `verifyErc8004ProofBundle` |

## 30-Second Quickstart

### Tier 1 — Zero-Crypto `$0`-Default Spend Firewall

By default `maxSpendSats` is `0n`. Any unexpected HTTP `402` challenge is rejected before any proxy call, signature, or `PAYMENT-SIGNATURE` header leaves the process:

```ts
import { createValunFetch } from "@valun/x402/client";

// Fails closed on any HTTP 402 (default maxSpendSats = 0n).
const safeFetch = createValunFetch();
await safeFetch("https://api.example.com/v1/free"); // passes through
// await safeFetch("https://api.example.com/v1/paid"); // throws ValunX402Error (code: "E_ZERO_CAP")

// Explicit cap + locally pinned asset and multiplier, plus optional custom signer hook.
const cappedFetch = createValunFetch({
  maxSpendSats: 1_000n,
  perTxMaxSats: 250n,
  expectedAsset: "BTC-SAT",
  expectedLatticeScale: 1n,
});
```

### Tier 2 — `"valun-netted"` Surety via Local `valun-proxy`

Keep signing keys and owner policies out-of-process inside loopback `valun-proxy`. `createValunFetch` verifies exact URL/method/query binding, locally pinned `expectedAsset` and `expectedLatticeScale`, and blocks unpinned cross-host redirects carrying `PAYMENT-SIGNATURE`:

```ts
import { createValunFetch } from "@valun/x402/client";
import { ValunProxyClient } from "@valun/x402/proxy";

const proxy = new ValunProxyClient({ proxyUrl: "http://127.0.0.1:8787" });
const discovery = await proxy.discover(); // MCP 2026-07-28 server/discover

const delegated = await proxy.delegateBudget({
  op: "mint",
  delegatePubkey: "<66-hex-compressed-pubkey>",
  cap: "500", // 500 sats or cents depending on passport unit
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
  expectedLatticeScale: 100_000n,
});

const res = await valunFetch("http://127.0.0.1:9000/v1/data", { method: "POST" });
console.log(res.status, res.paymentResponse); // 200 or 201 + decoded PAYMENT-RESPONSE
```

### Server Middleware (Node `http` / Express)

```ts
import http from "node:http";
import { createValunMiddleware } from "@valun/x402/server";

const gate = createValunMiddleware({
  payTo: "merchant:alpha",
  vaultId: "<64-hex-vault-id>",
  quorumPubkey: "<66-hex-quorum-pubkey>",
  latticeScale: 100_000n,
  routes: {
    "/v1/data": { price: 200n, methods: ["POST"], warrantyRequired: true },
  },
});

http.createServer(async (req, res) => {
  const allowed = await gate(req, res);
  if (!allowed) return;
  res.writeHead(201, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ ok: true, tx: req.valunPayment?.transaction }));
}).listen(9000, "127.0.0.1");
```

### Offline `ERC-8004` Verification

```ts
import { verifyErc8004ProofBundle } from "@valun/x402/erc8004";

const verdict = await verifyErc8004ProofBundle(proofUrl, pinnedPolicy, {
  registrationJson,
  validationResponse,
});
console.log(verdict.ok, verdict.validationScore, verdict.caip10Subject);
```

## Security Defaults

- **Fail-closed `$0` budget:** `maxSpendSats` defaults to `0n` (`E_ZERO_CAP`).
- **Local multiplier pinning:** Server `extra.latticeScale` must match `expectedLatticeScale` (`E_LATTICE_SCALE_MISMATCH`), blocking silent receipt inflation.
- **No unpinned cross-host redirects:** Requests run with `redirect: "manual"`; unpinned cross-host redirects and redirects carrying `PAYMENT-SIGNATURE` fail with `E_CROSS_HOST_REDIRECT`.
- **Bounded parsing:** `x402` headers cap at `65,536 B` decoded (`131,072` encoded chars), JSON nesting caps at `64`, duplicate keys and non-integer amounts are rejected, and `#proof=v1z.` streams abort before `JSON.parse()` whenever inflated output exceeds `131,072 B`.
- **Loopback-only proxy:** `ValunProxyClient` refuses non-loopback `proxyUrl` values (`E_NON_LOOPBACK_HOST`) and blocks mainnet Bitcoin settlement by default (`E_MAINNET_BLOCKED`).

## Running Live Cross-Language Interop Tests

```bash
VALUN_REPO_ROOT=/path/to/valun-core node --test tests/interop.test.mjs
```

Or on PowerShell:

```powershell
$env:VALUN_REPO_ROOT="C:\path\to\valun-core"; node --test tests/interop.test.mjs
```
