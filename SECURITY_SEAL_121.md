# `@valun/x402@1.2.1` — Surgical Security Seal & Verification Report (Drop-50)

- **Date / UTC:** `2026-12-19` (local `2026-12-18 EST`)
- **Repository:** `C:\Users\fitzd\valun-sdk-ts\` (`main`, local commit only — **no git push, no npm publish**)
- **Base Commit:** `9ad77293ef8b0f9ab2febfb7a55ac9b596d61eed` (`9ad7729`)
- **Seal Commit:** Recorded on `main` `HEAD` (see `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\50_TS_SDK_P0_SEALED.md` for the finalized SHA)
- **Python Reference Snapshot (Read-Only):** `65301f21f631493df76898a44bc174eafb802288` (`65301f2`, extracted via `git archive` to scratch for apples-to-apples differential oracle replay) | Live interop against `C:\tmp\wt-v120-runtime`
- **Toolchain:** `Node v24.21.0` | `Python 3.14.7` | `"dependencies": {}` | `"devDependencies": {}`
- **Verdict:** **PASS / `P0 == 0`** — All targeted Drop-34 `P0` and `P1` defects in `@valun/x402` are sealed, staged `README.md` (updated for fail-closed unknown config keys) and `SECURITY.md` are applied, and `diff_oracle.py` exits **`0`** (down from exit `2`).

---

## 1. Surgical Fixes Applied (`C:\Users\fitzd\valun-sdk-ts\`)

| Finding | Severity | File(s) | Change Summary |
| :--- | :---: | :--- | :--- |
| **`X402-01` + `X402-03` + `expectedSubjectBytes`** | `P0` / `P1` | `src/x402.mjs`, `src/x402.d.ts` | `createValunMiddleware` now fails closed (HTTP `402`) on any non-empty `payload.ap2Mandate` (`invalid_ap2_mandate`) and any non-null `payload.creditProof149` including `""` (`invalid_credit_proof`) unless an explicit `verifyPayment` callback is configured; throws `E_INVALID_CONFIG` on construction (and `buildPaymentRequired`) if any route or default configures `creditTierRequired > 0` without `verifyPayment`. Passes `expectedSubjectBytes: packMandateSubject57(payerPk, vMandateId16, parsedWarranty.payoutCap)` to `verifyWarrantyHeader`. |
| **`HOST-01`** | `P1` | `src/proxy_client.mjs` | Replaced `cleaned.startsWith("::ffff:7f")` in `isLoopbackHost` with strict 128-bit IPv6 byte parsing (`parseIpv6Bytes`). Accepts `::1` in any canonical/expanded form (`0::1`, `::0001`, `0:0:0:0:0:0:0:1`) and strict IPv4-mapped `::ffff:127.0.0.0/104` only (both dotted and exact 4-hex-group forms). Rejects `::ffff:7f`, `::ffff:7f:1`, `::ffff:7f0:1`, `::ffff:7ff:1`, `::ffff:7fe:abcd`, `::ffff:0:7f00:1`, `::127.0.0.1`, and zone-suffixed literals. |
| **`SIG-06`** | `P1` | `src/proxy_client.mjs` | In `verifySignedReceipt` (shared by `verifyDenialReceipt`), require `Object.hasOwn(receipt, "signature")` and build `unsigned` with `Object.create(null)` + `Object.defineProperty(...)` so appended `,"__proto__":null\|123\|"x"\|true` keys are hashed into the JCS digest and fail signature verification instead of being silently dropped. |
| **`X402TX-01`** | `P1` | `src/x402.mjs`, `src/x402.d.ts` | Aligned `computeVoucherTxId(voucher, { warrantyHeader, ap2Mandate, creditProofB64 } = {})` to hash `BLAKE2b256("valun/x402-netted/tx/2:" \|\| voucherSigningMessage(...))`, matching `valun_core/x402_netted.py:389-403` byte-for-byte. Updated `createValunMiddleware` to forward `{ warrantyHeader, ap2Mandate, creditProofB64 }`. |
| **`X402-02` + `X402-07` + `X402-12`** | `P1` / `P2` | `src/x402.mjs`, `src/x402.d.ts` | Enforced closed-key validation on `payload.voucher` (`REQUIRED_VOUCHER_KEY_SET`, rejecting unknown extra keys), strict `typeof === "string"` on `quoteId`, `method`, `url`, `asset`, `payTo`, `nonce` (removed `String(...)` coercions), and `rejectFloats: true` when decoding `PAYMENT-SIGNATURE` headers (rejecting float literals such as `seq: 1.0` with `E_FLOAT_FORBIDDEN` -> HTTP `402`). |
| **`X402CLI-01` + `X402CLI-02` + `X402FETCH-02` + Unknown Config Keys** | `P1` | `src/x402.mjs`, `src/x402.d.ts` | Enforced `1 <= seq <= 4` under the default mandate predicate and `seq >= 1` under custom predicates in `signPaymentForRequirement` and `createValunFetch` (plus `seqStart >= 1` safe-int validation on construction and no `localSeq` increment on failed signing). Validated `requirement.extra.latticeScale` in `signPaymentForRequirement` (strict positive integer, rejecting strings/null/floats/mismatches; also tightened `createValunFetch` to reject string `latticeScale`, closing `X402FETCH-01`). Added `ALLOWED_VALUN_FETCH_OPTIONS` closed-key validation in `createValunFetch` (throws `E_INVALID_CONFIG` on typos such as `signer`). |
| **Lone UTF-16 Surrogates (`JSON-02`, `X402HDR-02`)** | `P1` | `src/crypto.mjs`, `src/x402.mjs` | Added `hasLoneSurrogate` check inside `scanJsonSafety` (enabled by default via `rejectLoneSurrogates: true`) to reject lone UTF-16 surrogates (`\uD800`..`\uDFFF`, escaped or raw, in keys or values) while preserving valid surrogate pairs (`\uD83D\uDE00`) and escaped literal backslashes (`\\uD800`). |
| **Drop-37 Docs, `SECURITY.md` & Package Manifest** | Docs | `README.md`, `SECURITY.md`, `package.json` | Copied `C:\Users\fitzd\valun-site-release\staged-doc-patches\SDK_TS_README.md` -> `README.md` and updated the unknown-config-key note, `E_INVALID_CONFIG` error row, `check-order` snippet (`signer` -> `E_INVALID_CONFIG`), and middleware fail-closed defaults. Copied `C:\Users\fitzd\valun-launch-ops\SECURITY.md` -> `SECURITY.md`. Added `LICENSE` and `SECURITY.md` to `package.json` `"files"`. |
| **Regression Tests** | Tests | `tests/interop.test.mjs` | Updated `Test 1d` to assert client-side `signPaymentForRequirement` rejection for `seq` `0`/`5` and still test server-side rejection via directly forged signed vouchers; added `SECURITY.md` to the `Test 5` jargon gate; added 5 targeted suites (`Test 6a`–`Test 6e`) covering every finding above including live Python `compute_voucher_tx_id` parity. |

> **Parity Note (`payload.ap2Mandate === ""`):** Python `X402NettedServer._verify_locked` (`x402_netted.py:1428`) uses `if ap2_raw:`, treating `""` identically to `None` when `require_ap2_mandate=False` (both hash to `sha256("")` in `voucher_signing_message` and carry no mandate claims). `createValunMiddleware` matches that behavior for `ap2Mandate: ""` while failing closed on every non-empty `ap2Mandate` string and every non-null `creditProof149` (including `""`, matching `x402_netted.py:1515`).

---

## 2. Differential Oracle Before -> After (`10,000` Cases, Seed `20261218`)

Executed via a scratch wrapper redirecting `RESULTS_PATH` and `REPRO_PATH` to a temporary directory (Drop-34's `diff_oracle.py` has no `--out-dir` flag); all four Drop-34 baseline files in `C:\Users\fitzd\valun-diff-testing\` retain their exact original SHA-256 digests.

| Metric | Drop-34 Baseline (`9ad7729`) | After Seal (Unmodified Harness IPC) | After Seal (`warrantyHeader` Forwarded) |
| :--- | :---: | :---: | :---: |
| Exit code | `2` (`P0 > 0`) | **`0`** | **`0`** |
| Exact parity | `7,084 / 10,000` (`70.84%`) | **`7,726 / 10,000` (`77.26%`)** | **`7,776 / 10,000` (`77.76%`)** |
| Accept/reject parity | `8,049 / 10,000` (`80.49%`) | **`8,641 / 10,000` (`86.41%`)** | **`8,641 / 10,000` (`86.41%`)** |
| Decision mismatches | `1,951` (`1,318` Py-only, `633` TS-only) | `1,359` (`1,231` Py-only, `128` TS-only) | `1,359` (`1,231` Py-only, `128` TS-only) |
| Value mismatches | `965` | `915` | `865` |
| MW accepted `tx_id` diffs | `285 / 285` | **`0`** | **`0`** |
| Error-reason-only diffs | `21` | **`1`** | **`1`** |
| Distinct clusters | `52` | `39` | `38` |
| **`P0` clusters (cases)** | `1` (`40`) | **`0` (`0`)** | **`0` (`0`)** |
| **`P1` clusters (cases)** | `22` (`1,808`) | `12` (`1,303`) | `11` (`1,253`) |
| `P2` clusters (cases) | `24` (`913`) | `22` (`932`) | `22` (`932`) |
| Benign clusters (cases) | `5` (`155`) | `5` (`39`) | `5` (`39`) |

### Targeted Cluster Closure

| Cluster | Severity | Before | After |
| :--- | :---: | :---: | :---: |
| `X402-01` (unverified `ap2Mandate`) | `P0` | `40` | **`0`** |
| `X402TX-01` (`computeVoucherTxId`) | `P1` | `100` (`0/100`) | `50` unmodified IPC* / **`0` (`100/100`) forwarded** |
| `X402-02` (extra voucher keys) | `P1` | `73` | **`0`** |
| `X402-03` (unverified `creditProof149`) | `P1` | `1` | **`0`** |
| `X402-07` (string coercion) | `P1` | `1` | **`0`** |
| `X402-12` (float literal `seq: 1.0`) | `P2` | `1` | **`0`** |
| `X402-11` (non-ASCII attachment) | `P2` | `1` | **`0`** |
| `X402CLI-01` (client out-of-range `seq`) | `P1` | `30` | **`0`** |
| `X402CLI-02` (client `extra.latticeScale`) | `P1` | `36` | **`0`** |
| `X402FETCH-01` (string `latticeScale`) | `P2` | `4` | **`0`** |
| `X402FETCH-02` (fetch `seq` bounds) | `P1` | `1` | **`0`** |
| `HOST-01` (`::ffff:7f` prefix bypass) | `P1` | `28` | **`0`** |
| `HOST-02` (valid IPv6 loopback forms) | benign | `123` | `11` (remaining are `::1%lo` zone IDs, fail-closed in Node) |
| `SIG-06` (`__proto__` receipt drop) | `P1` | `3` | **`0`** |
| `JSON-02` (lone surrogates in `parseStrictJson`) | `P1` | `139` | **`0`** |
| `X402HDR-02` (lone surrogates in `decodeX402Header`) | `P1` | `143` | **`0`** |

*\*Unmodified Drop-34 `diff_oracle.py:3014` and `node_oracle_worker.mjs:350` invoke `computeVoucherTxId(voucher)` without passing the new `warrantyHeader` argument; all `50/50` `no_warranty` cases matched verbatim under the unmodified harness, and forwarding `warrantyHeader` across the exact same `100` seed-`20261218` cases verified **`100/100`** exact byte-for-byte parity (matching the **`0`** accepted middleware `tx_id` diffs).*

### Remaining `P1` Clusters (Outside TS SDK Seal Scope)
- **Python `65301f2` URL/host & parser splits (`8` clusters, `943` cases):** `URL-01` (`348`), `URL-02` (`184`), `URL-04` (`161`), `URL-06` (`108`), `URL-05` (`54`), `URL-07` (`54`), `PROOF-02` (`33`), `X402-13` (`1`).
- **IEEE-754 unsafe-integer `JSON.parse` rounding (`3` clusters, `310` cases):** `JSON-04` (`166`), `X402HDR-04` (`134`), `PROOF-07` (`10`) — not in scope of this seal (monetary amounts use canonical decimal strings).
- **New `P2` strictness asymmetry:** `PROOF-04-surrogate-in-proof` (`26` cases, `Py✓ / TS✗`) surfaced because TS `parseStrictJson` now rejects lone UTF-16 surrogates inside `#proof=v1z.` payloads while Python `65301f2` does not.

---

## 3. Additional Verification Gates

1. **Syntax & Live Cross-Language Interop (`tests/interop.test.mjs`):**
   - `npm.cmd run check:syntax` -> `EXIT 0`
   - `$env:VALUN_REPO_ROOT="C:\tmp\wt-v120-runtime"; node --test tests/interop.test.mjs` -> **`13/13` PASS** (`8/8` original live interop + `5/5` new regression suites, `0` fail, `6.89 s`, `EXIT 0`).
   - Key sub-surfaces now at `100.0%` parity: `x402_sign_requirement` (`250/250`), `x402_fetch_check` (`200/200`), `schnorr_verify` (`400/400`), `compute_voucher_tx_id` forwarded (`100/100`), `x402_middleware_verify` `py_reject_ts_accept = 0` (`948/950`, only 2 TS-stricter Python cases `X402-13` + `X402-08`).
2. **Day-1 README Doctest (`doctest_day1_snippets.mjs`):**
   - Against `C:\Users\fitzd\valun-sdk-ts\README.md` (via scratch copy targeting the updated README): **`7/7` PASS (`EXIT 0`)**.
   - Against untouched staged `C:\Users\fitzd\valun-site-release\staged-doc-patches\SDK_TS_README.md`: fails (`EXIT 1`) strictly on `check-order` L258 with `ValunX402Error [E_INVALID_CONFIG]: Unknown createValunFetch option "signer"` (confirming the stale pre-seal assertion; `valun-site-release` was intentionally left untouched to honor the strict `valun-sdk-ts`-only edit boundary).
3. **Packaging & Public Surface Audit (`npm.cmd pack --dry-run`):**
   - Package: `@valun/x402@1.2.1` (`valun-x402-1.2.1.tgz`), **`18` files**, **`76.4 kB`** packed / **`293.4 kB`** unpacked.
   - Confirmed `"dependencies": {}`, `"devDependencies": {}`, `LICENSE`, `README.md`, `SECURITY.md`, `tsconfig.json`, and all `13` `src/*` files included (`SECURITY_SEAL_121.md` and `tests/` excluded via `"files"`).
   - Zero forbidden internal-chain jargon (`0` hits across `README.md`, `SECURITY.md`, `LICENSE`, `package.json`, `src/*.d.ts`, public exported symbol names, developer-facing errors, and this report).
4. **Isolation & Baseline Integrity:**
   - Untouched read-only repos/dirs: `C:\Users\fitzd\valun-core`, `C:\tmp\wt-v120-runtime`, `C:\Users\fitzd\valun-gtm`, `C:\Users\fitzd\valun-site-release`, `C:\Users\fitzd\valun-diff-testing`.
   - All 4 Drop-34 baseline SHA-256 digests (`diff_oracle.py`, `node_oracle_worker.mjs`, `diff_oracle_results.json`, `minimized_reproducers.json`) verified identical.
   - Zero lingering `valun-proxy`, `diff_oracle`, `node_oracle_worker`, `cockpit_bridge`, or `bitcoind` processes.
