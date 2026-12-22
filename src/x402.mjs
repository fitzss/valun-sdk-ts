// Zero-dependency x402 V2 "valun-netted" codecs, client fetch wrapper, and server middleware.
// Security defaults:
// - maxSpendSats defaults strictly to 0n ($0 fail-closed).
// - expectedAsset and expectedLatticeScale are locally pinned (untrusted server latticeScale is rejected).
// - Unpinned cross-host redirects carrying PAYMENT-SIGNATURE are never followed.

import {
  DEFAULT_MAX_JSON_DEPTH,
  MAX_I63,
  assertSecp256k1Compressed,
  base64DecodeStrict,
  base64Encode,
  base64UrlDecodeStrict,
  blake2b256,
  bytesEqualConstTime,
  bytesToBigIntBe,
  canonicalJsonStringify,
  concatBytes,
  derivePublicKey,
  encodeUtf8,
  fromHex,
  hmacSha256,
  isPlainObject,
  lenFrame,
  parseStrictJson,
  randomBytes,
  schnorrSign,
  schnorrVerify,
  sha256,
  toHex,
  uint64Be,
} from "./crypto.mjs";
import { ValunProxyClient, ValunProxyError } from "./proxy_client.mjs";

export const X402_VERSION = 2;
export const X402_SCHEME = "valun-netted";
export const X402_NETWORK = "valun:btc-spv-ergo-v20";
export const X402_ASSET_BTC_SAT = "BTC-SAT";
export const ALLOWED_X402_NETWORKS = Object.freeze([
  X402_NETWORK,
  "valun:btc-spv-ergo-v20-regtest",
  "valun:btc-spv-ergo-v20-testnet",
  "valun:btc-spv-ergo-v20-signet",
  "valun:btc-spv-ergo-v20-offline",
]);

export const HEADER_PAYMENT_REQUIRED = "PAYMENT-REQUIRED";
export const HEADER_PAYMENT_SIGNATURE = "PAYMENT-SIGNATURE";
export const HEADER_PAYMENT_RESPONSE = "PAYMENT-RESPONSE";
export const HEADER_VALUN_WARRANTY = "X-Valun-Warranty";

export const MAX_HEADER_BYTES = 65_536;
export const MAX_HEADER_ENCODED_CHARS = 131_072;
export const MAX_JSON_DEPTH = DEFAULT_MAX_JSON_DEPTH;
export const WARRANT_BYTES = 210;
export const WARRANT_HEADER_CHARS = 280;
export const DEFAULT_PREDICATE_HASH_HEX =
  "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4";
const DEFAULT_MANDATE_MAX_SEQ = 4;
const SEQ_REPLAY_WINDOW = 64n;
const SEQ_MASK64 = 0xffffffffffffffffn;

const UNIT_LATTICE = 100_000n;
const GRACE_BLOCKS = 2_160n;
const MAX_RECEIPT_AMOUNT = 9_900_000_000_000_000n;
const VOUCHER_DOMAIN = encodeUtf8("valun/x402-netted/voucher/2:");
const VOUCHER_TX_DOMAIN = encodeUtf8("valun/x402-netted/tx/2:");
const MERCHANT_ID16_DOMAIN = encodeUtf8("valun/x402/merchant/1:");
const WARRANT_DOMAIN = encodeUtf8("valun-warrant/1");
const NONCE_DOMAIN = encodeUtf8("valun/x402/nonce/2:");
const BITCOIN_MAINNET_PREFIX = "bip122:000000000019d6689c085ae165831e93";
const UINT_POS_RE = /^[1-9][0-9]*$/;
const UINT_NONNEG_RE = /^(0|[1-9][0-9]*)$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECT_HOPS = 5;
const REQUIRED_VOUCHER_KEYS = Object.freeze([
  "version",
  "quoteId",
  "method",
  "url",
  "amount",
  "asset",
  "payTo",
  "payer",
  "nonce",
  "seq",
  "issuedAt",
  "expiresAt",
  "vaultId",
  "mandateId",
  "merchantId16",
  "receipt97Hex",
  "signatureHex",
]);
const REQUIRED_VOUCHER_KEY_SET = new Set(REQUIRED_VOUCHER_KEYS);
const VOUCHER_STRING_KEYS = Object.freeze(["quoteId", "method", "url", "asset", "payTo", "nonce"]);
const ALLOWED_VALUN_FETCH_OPTIONS = new Set([
  "proxyUrl",
  "proxyClient",
  "rootAgentPubkeyHex",
  "maxSpendSats",
  "perTxMaxSats",
  "expectedAsset",
  "expectedLatticeScale",
  "expectedPayTo",
  "expectedVaultId",
  "allowedNetworks",
  "allowedDomains",
  "allowedRedirectHosts",
  "warrantId",
  "ap2Mandate",
  "creditProof149",
  "unit",
  "scheme",
  "agentSecretKey",
  "defaultWarrantyHeader",
  "defaultMandateId16",
  "seqStart",
  "requirePaymentResponse",
  "fetchImpl",
  "clock",
  "signPayment",
  "onPayment",
]);

export class ValunX402Error extends Error {
  constructor(
    message,
    { code = "E_X402_ERROR", errorReason = "invalid_payment_signature", status = null, details = null } = {},
  ) {
    super(message);
    this.name = "ValunX402Error";
    this.code = code;
    this.errorReason = errorReason;
    this.status = status;
    this.details = details;
  }
}

function makeError(code, message, errorReason = "invalid_payment_signature", extra = {}) {
  return new ValunX402Error(message, { code, errorReason, ...extra });
}

function hasControlChars(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Strict Validators, Amount Parsing, Network Gate & URL Normalization
// ---------------------------------------------------------------------------

export function parseAmount(value, fieldName = "amount", { allowZero = false } = {}) {
  if (typeof value !== "string") {
    throw makeError(
      "E_INVALID_AMOUNT",
      `${fieldName} must be a canonical base-10 integer string`,
      "quote_amount_mismatch",
    );
  }
  const re = allowZero ? UINT_NONNEG_RE : UINT_POS_RE;
  if (!re.test(value) || value.length > 20) {
    throw makeError(
      "E_INVALID_AMOUNT",
      `${fieldName} must be a canonical ${allowZero ? "non-negative" : "positive"} base-10 integer string`,
      "quote_amount_mismatch",
    );
  }
  const parsed = BigInt(value);
  const min = allowZero ? 0n : 1n;
  if (parsed < min || parsed > MAX_I63) {
    throw makeError("E_AMOUNT_RANGE", `${fieldName} exceeds supported integer bounds`, "quote_amount_mismatch");
  }
  return parsed;
}

function parseCapBigInt(value, fieldName, { min = 0n } = {}) {
  if (typeof value !== "bigint") {
    throw makeError(
      "E_INVALID_CONFIG",
      `${fieldName} must be a bigint (e.g. 0n or 1000n); floats and numbers are rejected`,
      "quote_amount_mismatch",
    );
  }
  if (value < min || value > MAX_I63) {
    throw makeError("E_INVALID_CONFIG", `${fieldName} is outside allowed bounds`, "quote_amount_mismatch");
  }
  return value;
}

function parseQuotedLatticeScale(rawScale, { allowString = false } = {}) {
  if (rawScale === undefined) return 1n;
  if (typeof rawScale === "bigint") {
    if (rawScale < 1n || rawScale > MAX_I63) {
      throw makeError("E_LATTICE_SCALE_MISMATCH", "Quoted latticeScale is out of bounds", "lattice_scale_mismatch");
    }
    return rawScale;
  }
  if (typeof rawScale === "number") {
    if (!Number.isSafeInteger(rawScale) || rawScale < 1) {
      throw makeError(
        "E_LATTICE_SCALE_MISMATCH",
        "Quoted latticeScale must be a positive integer",
        "lattice_scale_mismatch",
      );
    }
    return BigInt(rawScale);
  }
  if (allowString && typeof rawScale === "string") {
    if (!UINT_POS_RE.test(rawScale) || rawScale.length > 20) {
      throw makeError(
        "E_LATTICE_SCALE_MISMATCH",
        "Quoted latticeScale string must be a canonical positive integer",
        "lattice_scale_mismatch",
      );
    }
    const v = BigInt(rawScale);
    if (v < 1n || v > MAX_I63) {
      throw makeError("E_LATTICE_SCALE_MISMATCH", "Quoted latticeScale is out of bounds", "lattice_scale_mismatch");
    }
    return v;
  }
  throw makeError("E_LATTICE_SCALE_MISMATCH", "Invalid latticeScale type in payment quote", "lattice_scale_mismatch");
}

export function normalizeRequestUrl(url) {
  if (typeof url !== "string" || !url.trim()) {
    throw makeError("E_INVALID_URL", "Request URL must be a non-empty string", "quote_url_mismatch");
  }
  const trimmed = url.trim();
  if (hasControlChars(trimmed) || trimmed.includes("\\")) {
    throw makeError("E_INVALID_URL", "Request URL contains forbidden control characters or backslashes", "quote_url_mismatch");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw makeError("E_INVALID_URL", "Malformed HTTP(S) request URL", "quote_url_mismatch");
  }
  const scheme = parsed.protocol.slice(0, -1).toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    throw makeError("E_INVALID_URL", `Unsupported URL scheme ${JSON.stringify(scheme)}`, "quote_url_mismatch");
  }
  const schemeSep = trimmed.indexOf("://");
  if (schemeSep === -1 || trimmed.slice(schemeSep + 3).startsWith("/")) {
    throw makeError("E_INVALID_URL", "Request URL must use canonical scheme://host authority", "quote_url_mismatch");
  }
  const restAfterScheme = trimmed.slice(schemeSep + 3);
  const authEnd = restAfterScheme.search(/[/?#]/);
  const rawAuthority = authEnd === -1 ? restAfterScheme : restAfterScheme.slice(0, authEnd);
  if (rawAuthority.includes("@") || parsed.username || parsed.password) {
    throw makeError("E_INVALID_URL", "Request URL must not include embedded credentials", "quote_url_mismatch");
  }
  let host = parsed.hostname.toLowerCase();
  if (!host) {
    throw makeError("E_INVALID_URL", "Request URL is missing a host", "quote_url_mismatch");
  }
  // Preserve brackets around IPv6 literals strictly.
  if (host.includes(":") && !host.startsWith("[")) {
    host = `[${host}]`;
  }
  const defaultPort = scheme === "http" ? "80" : "443";
  const netloc = parsed.port && parsed.port !== defaultPort ? `${host}:${parsed.port}` : host;
  const path = parsed.pathname || "/";
  return `${scheme}://${netloc}${path}${parsed.search}`;
}

export function assertNetworkAllowed(network, { allowedNetworks } = {}) {
  if (typeof network !== "string" || !network.trim()) {
    throw makeError("E_MAINNET_BLOCKED", "Missing or invalid settlement network identifier", "unsupported_network");
  }
  const low = network.trim().toLowerCase();
  if (low.includes("mainnet") || low.startsWith(BITCOIN_MAINNET_PREFIX)) {
    throw makeError("E_MAINNET_BLOCKED", "Mainnet settlement network is blocked by default", "unsupported_network");
  }
  const allowSet =
    allowedNetworks instanceof Set
      ? allowedNetworks
      : Array.isArray(allowedNetworks)
        ? new Set(allowedNetworks)
        : new Set(ALLOWED_X402_NETWORKS);
  if (!allowSet.has(network)) {
    throw makeError("E_UNSUPPORTED_NETWORK", "Unsupported or gated settlement network", "unsupported_network");
  }
}

// ---------------------------------------------------------------------------
// x402 V2 Wire Codecs (Standard Base64 + Canonical JSON, Strict Caps)
// ---------------------------------------------------------------------------

export function encodeX402Header(payload) {
  if (!isPlainObject(payload)) {
    throw makeError("E_INVALID_HEADER", "x402 header payload must be a plain object");
  }
  const jsonText = canonicalJsonStringify(payload, {
    allowFloats: true,
    maxDepth: MAX_JSON_DEPTH,
    errFactory: (code, msg) => makeError(code, msg),
  });
  const raw = encodeUtf8(jsonText);
  if (raw.byteLength > MAX_HEADER_BYTES) {
    throw makeError("E_HEADER_TOO_LARGE", `x402 header exceeds maximum ${MAX_HEADER_BYTES} byte size`);
  }
  const encoded = base64Encode(raw);
  if (encoded.length > MAX_HEADER_ENCODED_CHARS) {
    throw makeError("E_HEADER_TOO_LARGE", `Encoded x402 header exceeds maximum ${MAX_HEADER_ENCODED_CHARS} chars`);
  }
  return encoded;
}

export function decodeX402Header(headerValue, { rejectFloats = false } = {}) {
  if (typeof headerValue !== "string") {
    throw makeError("E_INVALID_HEADER", "x402 header must be a string");
  }
  const stripped = headerValue.trim();
  if (!stripped || stripped.length > MAX_HEADER_ENCODED_CHARS) {
    throw makeError("E_HEADER_TOO_LARGE", "x402 header is empty or exceeds maximum encoded size");
  }
  const rawBytes = base64DecodeStrict(stripped, (code, msg) => makeError(code, msg));
  if (rawBytes.byteLength > MAX_HEADER_BYTES) {
    throw makeError("E_HEADER_TOO_LARGE", `Decoded x402 header exceeds maximum ${MAX_HEADER_BYTES} bytes`);
  }
  return parseStrictJson(rawBytes, {
    maxBytes: MAX_HEADER_BYTES,
    maxDepth: MAX_JSON_DEPTH,
    rejectFloats,
    rejectLoneSurrogates: true,
    requireObject: true,
    errFactory: (code, msg) => makeError(code, msg),
  });
}

export function encodePaymentRequired(payload) {
  return encodeX402Header(payload);
}

export function decodePaymentRequired(headerValue) {
  const obj = decodeX402Header(headerValue);
  if (obj.x402Version !== X402_VERSION) {
    throw makeError("E_UNSUPPORTED_VERSION", "Unsupported x402Version; expected 2", "unsupported_x402_version");
  }
  if (!isPlainObject(obj.resource) || typeof obj.resource.url !== "string") {
    throw makeError("E_INVALID_HEADER", "PAYMENT-REQUIRED is missing resource.url");
  }
  normalizeRequestUrl(obj.resource.url);
  if (!Array.isArray(obj.accepts)) {
    throw makeError("E_INVALID_HEADER", "PAYMENT-REQUIRED is missing accepts array");
  }
  for (const item of obj.accepts) {
    if (!isPlainObject(item)) {
      throw makeError("E_INVALID_HEADER", "PAYMENT-REQUIRED accepts entry must be an object");
    }
    if (item.amount !== undefined) {
      parseAmount(item.amount, "accepts[].amount");
    }
  }
  return obj;
}

export function encodePaymentSignature(payload) {
  return encodeX402Header(payload);
}

export function decodePaymentSignature(headerValue) {
  const obj = decodeX402Header(headerValue, { rejectFloats: true });
  if (obj.x402Version !== X402_VERSION) {
    throw makeError("E_UNSUPPORTED_VERSION", "Unsupported x402Version; expected 2", "unsupported_x402_version");
  }
  if (!isPlainObject(obj.payload) || !isPlainObject(obj.payload.voucher)) {
    throw makeError("E_INVALID_HEADER", "PAYMENT-SIGNATURE is missing payload.voucher");
  }
  return obj;
}

export function encodePaymentResponse(payload) {
  return encodeX402Header(payload);
}

export function decodePaymentResponse(headerValue) {
  const obj = decodeX402Header(headerValue);
  if (obj.x402Version !== X402_VERSION) {
    throw makeError("E_UNSUPPORTED_VERSION", "Unsupported x402Version in PAYMENT-RESPONSE", "unsupported_x402_version");
  }
  if (typeof obj.success !== "boolean") {
    throw makeError("E_INVALID_HEADER", "PAYMENT-RESPONSE is missing boolean success flag");
  }
  return obj;
}

export function decodeWarrantyHeader(headerValue) {
  if (typeof headerValue !== "string" || headerValue.length !== WARRANT_HEADER_CHARS) {
    throw makeError(
      "E_INVALID_WARRANTY",
      `X-Valun-Warranty must be ${WARRANT_HEADER_CHARS} canonical base64url characters`,
      "invalid_warranty",
    );
  }
  const raw = base64UrlDecodeStrict(
    headerValue,
    (code, msg) => makeError(code, msg, "invalid_warranty"),
    "E_INVALID_WARRANTY",
  );
  if (raw.byteLength !== WARRANT_BYTES) {
    throw makeError("E_INVALID_WARRANTY", `Decoded X-Valun-Warranty must be ${WARRANT_BYTES} bytes`, "invalid_warranty");
  }
  const vaultId = raw.subarray(0, 32);
  const body113 = raw.subarray(32, 145);
  const warrantId = raw.subarray(32, 64);
  const claimantPubkey = raw.subarray(64, 97);
  const payoutCap = bytesToBigIntBe(raw.subarray(97, 105));
  const expiryHeight = bytesToBigIntBe(raw.subarray(105, 113));
  const predicateHash = raw.subarray(113, 145);
  const signature = raw.subarray(145, 210);
  assertSecp256k1Compressed(claimantPubkey, "E_INVALID_WARRANTY", (c, m) => makeError(c, m, "invalid_warranty"));
  return {
    vaultId,
    vaultIdHex: toHex(vaultId),
    body113,
    warrantId,
    warrantIdHex: toHex(warrantId),
    claimantPubkey,
    claimantPubkeyHex: toHex(claimantPubkey),
    payoutCap,
    expiryHeight,
    predicateHash,
    predicateHashHex: toHex(predicateHash),
    signature,
    signatureHex: toHex(signature),
    raw,
  };
}

export function verifyWarrantyHeader(
  headerValue,
  quorumPubkeyHex,
  currentHeight,
  {
    expectedVaultIdHex = null,
    expectedClaimantPubkeyHex = null,
    expectedPredicateHashHex = null,
    expectedSubjectBytes = null,
    vaultMaturity = null,
  } = {},
) {
  let warrant;
  try {
    warrant = decodeWarrantyHeader(headerValue);
  } catch {
    return false;
  }
  if (warrant.warrantId.every((b) => b === 0) || warrant.warrantId.every((b) => b === 0xff)) {
    return false;
  }
  if (warrant.payoutCap < UNIT_LATTICE || warrant.payoutCap % UNIT_LATTICE !== 0n) {
    return false;
  }
  const curH = typeof currentHeight === "bigint" ? currentHeight : BigInt(currentHeight);
  if (curH > warrant.expiryHeight) return false;
  if (vaultMaturity !== null) {
    const matH = typeof vaultMaturity === "bigint" ? vaultMaturity : BigInt(vaultMaturity);
    if (warrant.expiryHeight >= matH + GRACE_BLOCKS) return false;
  }
  if (expectedVaultIdHex !== null && warrant.vaultIdHex !== expectedVaultIdHex.toLowerCase()) return false;
  if (expectedClaimantPubkeyHex !== null && warrant.claimantPubkeyHex !== expectedClaimantPubkeyHex.toLowerCase()) {
    return false;
  }
  if (expectedPredicateHashHex !== null && warrant.predicateHashHex !== expectedPredicateHashHex.toLowerCase()) {
    return false;
  }
  if (expectedSubjectBytes !== null) {
    const expectedWid = computeWarrantId(warrant.vaultId, warrant.claimantPubkey, expectedSubjectBytes);
    if (!bytesEqualConstTime(warrant.warrantId, expectedWid)) return false;
  }
  try {
    const qPk = fromHex(quorumPubkeyHex, 33, { errFactory: (c, m) => makeError(c, m, "invalid_warranty") });
    const msg = blake2b256(concatBytes(WARRANT_DOMAIN, warrant.vaultId, warrant.body113));
    return schnorrVerify(warrant.signature, msg, qPk);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Voucher & 97-Byte Mandate Receipt Signing / Verification
// ---------------------------------------------------------------------------

export function computeMerchantId16(payTo) {
  if (typeof payTo !== "string" || !payTo.trim()) {
    throw makeError("E_INVALID_INPUT", "payTo must be a non-empty string");
  }
  return blake2b256(concatBytes(MERCHANT_ID16_DOMAIN, encodeUtf8(payTo))).subarray(0, 16);
}

export function computeWarrantId(vaultId, claimantPubkey, subjectBytes) {
  const v = vaultId instanceof Uint8Array ? vaultId : fromHex(vaultId, 32, { errFactory: makeError });
  const c = claimantPubkey instanceof Uint8Array ? claimantPubkey : fromHex(claimantPubkey, 33, { errFactory: makeError });
  assertSecp256k1Compressed(c, "E_INVALID_INPUT", makeError);
  return blake2b256(concatBytes(v, c, subjectBytes));
}

export function packMandateSubject57(agentPubkey, mandateId16, spendCap) {
  const pk = agentPubkey instanceof Uint8Array ? agentPubkey : fromHex(agentPubkey, 33, { errFactory: makeError });
  assertSecp256k1Compressed(pk, "E_INVALID_INPUT", makeError);
  const mid = mandateId16 instanceof Uint8Array ? mandateId16 : fromHex(mandateId16, 16, { errFactory: makeError });
  const cap = typeof spendCap === "bigint" ? spendCap : BigInt(spendCap);
  return concatBytes(pk, mid, uint64Be(cap));
}

export function receiptSigningMessage({ vaultId, agentPubkey, mandateId16, seq, amount, merchantId16 }) {
  const v = vaultId instanceof Uint8Array ? vaultId : fromHex(vaultId, 32, { errFactory: makeError });
  const pk = agentPubkey instanceof Uint8Array ? agentPubkey : fromHex(agentPubkey, 33, { errFactory: makeError });
  const mid = mandateId16 instanceof Uint8Array ? mandateId16 : fromHex(mandateId16, 16, { errFactory: makeError });
  const mch = merchantId16 instanceof Uint8Array ? merchantId16 : fromHex(merchantId16, 16, { errFactory: makeError });
  return blake2b256(concatBytes(Uint8Array.of(0x01), v, pk, mid, uint64Be(seq), uint64Be(amount), mch));
}

export function signMandateReceipt({
  agentSecretKey,
  vaultId,
  mandateId16,
  seq,
  amount,
  merchantId16,
  auxSeed = new Uint8Array(0),
}) {
  const pk = derivePublicKey(agentSecretKey, makeError);
  const seqBig = typeof seq === "bigint" ? seq : BigInt(seq);
  const amtBig = typeof amount === "bigint" ? amount : BigInt(amount);
  if (seqBig < 0n || seqBig > MAX_I63) {
    throw makeError("E_INVALID_INPUT", "seq must be a non-negative 63-bit integer");
  }
  if (amtBig < 1n || amtBig > MAX_RECEIPT_AMOUNT) {
    throw makeError("E_INVALID_INPUT", "receipt amount is outside permitted bounds");
  }
  const mch = merchantId16 instanceof Uint8Array ? merchantId16 : fromHex(merchantId16, 16, { errFactory: makeError });
  const msg = receiptSigningMessage({ vaultId, agentPubkey: pk, mandateId16, seq: seqBig, amount: amtBig, merchantId16: mch });
  const sig65 = schnorrSign(agentSecretKey, msg, auxSeed);
  return concatBytes(uint64Be(seqBig), uint64Be(amtBig), mch, sig65);
}

export function verifyMandateReceipt(receipt97, { vaultId, agentPubkey, mandateId16, expectedMerchantId16 = null }) {
  const raw = receipt97 instanceof Uint8Array ? receipt97 : fromHex(receipt97, 97, { errFactory: makeError });
  if (raw.byteLength !== 97) {
    throw makeError("E_INVALID_RECEIPT", "Expected 97-byte mandate spend receipt", "invalid_receipt_signature");
  }
  const seq = bytesToBigIntBe(raw.subarray(0, 8));
  const amount = bytesToBigIntBe(raw.subarray(8, 16));
  const merchantId16 = raw.subarray(16, 32);
  const sig65 = raw.subarray(32, 97);
  if (seq > MAX_I63) {
    throw makeError("E_INVALID_RECEIPT", "Receipt sequence number exceeds 63-bit integer bound", "invalid_receipt_signature");
  }
  if (amount < 1n || amount > MAX_RECEIPT_AMOUNT) {
    throw makeError("E_INVALID_RECEIPT", "Receipt amount outside permitted bounds", "invalid_receipt_signature");
  }
  if (expectedMerchantId16 !== null) {
    const exp =
      expectedMerchantId16 instanceof Uint8Array
        ? expectedMerchantId16
        : fromHex(expectedMerchantId16, 16, { errFactory: makeError });
    if (!bytesEqualConstTime(merchantId16, exp)) {
      throw makeError("E_INVALID_RECEIPT", "Receipt merchant identifier mismatch", "invalid_receipt_signature");
    }
  }
  const pk = agentPubkey instanceof Uint8Array ? agentPubkey : fromHex(agentPubkey, 33, { errFactory: makeError });
  const msg = receiptSigningMessage({ vaultId, agentPubkey: pk, mandateId16, seq, amount, merchantId16 });
  if (!schnorrVerify(sig65, msg, pk)) {
    throw makeError("E_INVALID_RECEIPT", "Invalid Schnorr signature on mandate spend receipt", "invalid_receipt_signature");
  }
  return { seq, amount, merchantId16Hex: toHex(merchantId16), signatureHex: toHex(sig65), raw };
}

export function voucherSigningMessage(voucher, { warrantyHeader = null, ap2Mandate = null, creditProofB64 = null } = {}) {
  const wHash = sha256(encodeUtf8(warrantyHeader ?? ""));
  const aHash = sha256(encodeUtf8(ap2Mandate ?? ""));
  const cHash = sha256(encodeUtf8(creditProofB64 ?? ""));
  const fields = [
    String(voucher.version),
    String(voucher.quoteId),
    String(voucher.method).toUpperCase(),
    normalizeRequestUrl(String(voucher.url)),
    String(voucher.amount),
    String(voucher.asset),
    String(voucher.payTo),
    String(voucher.payer).toLowerCase(),
    String(voucher.nonce),
    String(BigInt(voucher.seq)),
    String(BigInt(voucher.issuedAt)),
    String(BigInt(voucher.expiresAt)),
    String(voucher.vaultId).toLowerCase(),
    String(voucher.mandateId).toLowerCase(),
    String(voucher.merchantId16).toLowerCase(),
    String(voucher.receipt97Hex).toLowerCase(),
  ];
  const parts = [VOUCHER_DOMAIN];
  for (const item of fields) {
    parts.push(lenFrame(encodeUtf8(item)));
  }
  parts.push(wHash, aHash, cHash);
  return blake2b256(concatBytes(...parts));
}

export function computeVoucherTxId(
  voucher,
  { warrantyHeader = null, ap2Mandate = null, creditProofB64 = null } = {},
) {
  const canonicalMsg = voucherSigningMessage(voucher, {
    warrantyHeader,
    ap2Mandate,
    creditProofB64,
  });
  return toHex(blake2b256(concatBytes(VOUCHER_TX_DOMAIN, canonicalMsg)));
}

export function signPaymentForRequirement(
  requirement,
  resource,
  {
    agentSecretKey,
    url,
    method = "POST",
    mandateId16,
    warrantyHeader = null,
    ap2Mandate = null,
    creditProof149 = null,
    seq = 1,
    latticeScale = 1n,
    allowedNetworks,
    now = Math.floor(Date.now() / 1000),
    nonce = null,
  },
) {
  const network = String(requirement.network ?? "");
  assertNetworkAllowed(network, { allowedNetworks });
  if (requirement.scheme !== X402_SCHEME) {
    throw makeError("E_UNSUPPORTED_SCHEME", "Unsupported x402 payment scheme", "unsupported_scheme");
  }
  const scale = parseCapBigInt(
    typeof latticeScale === "bigint" ? latticeScale : BigInt(latticeScale),
    "latticeScale",
    { min: 1n },
  );
  const amount = parseAmount(requirement.amount, "requirement.amount");
  const scaledAmount = amount * scale;
  if (scaledAmount > MAX_RECEIPT_AMOUNT) {
    throw makeError("E_AMOUNT_RANGE", "Scaled payment amount exceeds receipt bounds", "quote_amount_mismatch");
  }
  const payTo = String(requirement.payTo ?? "");
  const asset = String(requirement.asset ?? "");
  const extra = isPlainObject(requirement.extra) ? requirement.extra : {};
  if (Object.hasOwn(extra, "latticeScale") && extra.latticeScale !== undefined) {
    const quotedScale = parseQuotedLatticeScale(extra.latticeScale, { allowString: false });
    if (quotedScale !== scale) {
      throw makeError(
        "E_LATTICE_SCALE_MISMATCH",
        `Quoted latticeScale ${quotedScale} does not match pinned latticeScale ${scale}`,
        "lattice_scale_mismatch",
      );
    }
  }
  let seqBig;
  if (typeof seq === "number") {
    if (!Number.isSafeInteger(seq)) {
      throw makeError("E_SEQ_OUT_OF_RANGE", "voucher seq must be a safe integer", "ap2_seq_exceeds_max");
    }
    seqBig = BigInt(seq);
  } else if (typeof seq === "bigint") {
    if (seq > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw makeError("E_SEQ_OUT_OF_RANGE", "voucher seq exceeds safe integer range", "ap2_seq_exceeds_max");
    }
    seqBig = seq;
  } else {
    throw makeError("E_SEQ_OUT_OF_RANGE", "voucher seq must be an integer", "ap2_seq_exceeds_max");
  }
  if (seqBig < 1n || seqBig > MAX_I63) {
    throw makeError("E_SEQ_OUT_OF_RANGE", `voucher seq ${seqBig} must be in [1, ${MAX_I63}]`, "ap2_seq_exceeds_max");
  }
  let isDefaultPred =
    typeof extra.slot3PredicateHash === "string" &&
    extra.slot3PredicateHash.toLowerCase() === DEFAULT_PREDICATE_HASH_HEX;
  if (!isDefaultPred && typeof warrantyHeader === "string" && warrantyHeader.length > 0) {
    try {
      isDefaultPred = decodeWarrantyHeader(warrantyHeader).predicateHashHex === DEFAULT_PREDICATE_HASH_HEX;
    } catch {
      // Malformed warranty headers are rejected downstream during verification.
    }
  }
  if (isDefaultPred && seqBig > BigInt(DEFAULT_MANDATE_MAX_SEQ)) {
    throw makeError(
      "E_SEQ_OUT_OF_RANGE",
      `voucher seq ${seqBig} exceeds mandate max_seq ${DEFAULT_MANDATE_MAX_SEQ}`,
      "ap2_seq_exceeds_max",
    );
  }
  const vaultId = fromHex(extra.vaultId, 32, { label: "extra.vaultId", errFactory: makeError });
  const merchantId16 =
    typeof extra.merchantId16 === "string"
      ? fromHex(extra.merchantId16, 16, { label: "extra.merchantId16", errFactory: makeError })
      : computeMerchantId16(payTo);
  const quoteId = String(extra.quoteId ?? "");
  if (!quoteId) {
    throw makeError("E_INVALID_HEADER", "Payment requirement is missing extra.quoteId");
  }
  const expiresAt =
    typeof extra.expiresAt === "number" && Number.isSafeInteger(extra.expiresAt)
      ? extra.expiresAt
      : now + (Number.isSafeInteger(requirement.maxTimeoutSeconds) ? requirement.maxTimeoutSeconds : 60);
  const mid16 = mandateId16 instanceof Uint8Array ? mandateId16 : fromHex(mandateId16, 16, { label: "mandateId16", errFactory: makeError });
  const payerPk = derivePublicKey(agentSecretKey, makeError);
  const receipt97 = signMandateReceipt({
    agentSecretKey,
    vaultId,
    mandateId16: mid16,
    seq,
    amount: scaledAmount,
    merchantId16,
    auxSeed: encodeUtf8(quoteId),
  });
  const nonceHex =
    nonce ??
    toHex(blake2b256(concatBytes(NONCE_DOMAIN, encodeUtf8(quoteId), uint64Be(seq), randomBytes(16))).subarray(0, 16));
  const normUrl = normalizeRequestUrl(url);
  const effMethod = String(method).toUpperCase();
  const voucher = {
    version: X402_VERSION,
    quoteId,
    method: effMethod,
    url: normUrl,
    amount: amount.toString(10),
    asset,
    payTo,
    payer: toHex(payerPk),
    nonce: nonceHex,
    seq: Number(seq),
    issuedAt: now,
    expiresAt,
    vaultId: toHex(vaultId),
    mandateId: toHex(mid16),
    merchantId16: toHex(merchantId16),
    receipt97Hex: toHex(receipt97),
  };
  const vMsg = voucherSigningMessage(voucher, {
    warrantyHeader,
    ap2Mandate,
    creditProofB64: creditProof149,
  });
  voucher.signatureHex = toHex(schnorrSign(agentSecretKey, vMsg, encodeUtf8(quoteId)));
  const innerPayload = { voucher };
  if (warrantyHeader !== null) innerPayload.warranty = warrantyHeader;
  if (ap2Mandate !== null) innerPayload.ap2Mandate = ap2Mandate;
  if (creditProof149 !== null) innerPayload.creditProof149 = creditProof149;

  const envelope = {
    x402Version: X402_VERSION,
    scheme: X402_SCHEME,
    network,
    resource: { ...resource },
    accepted: { ...requirement },
    payload: innerPayload,
  };
  return {
    envelope,
    paymentSignatureHeader: encodePaymentSignature(envelope),
    warrantyHeader,
    receipt97,
  };
}

// ---------------------------------------------------------------------------
// Drop-In `createValunFetch` Client (Fail-Closed $0 Default + Scale Pinning)
// ---------------------------------------------------------------------------

function normalizeHostSet(items) {
  if (!items) return null;
  const set = new Set();
  for (const item of items) {
    set.add(String(item).trim().toLowerCase());
  }
  return set;
}

function resolveAndCheckRedirect(currentNormUrl, locationHeader, { allowedRedirectHosts, carryingPayment }) {
  if (typeof locationHeader !== "string" || !locationHeader.trim()) {
    throw makeError("E_CROSS_HOST_REDIRECT", "Redirect response missing Location header", "quote_url_mismatch");
  }
  let currentUrl;
  let targetUrl;
  try {
    currentUrl = new URL(currentNormUrl);
    targetUrl = new URL(locationHeader.trim(), currentUrl);
  } catch {
    throw makeError("E_CROSS_HOST_REDIRECT", "Invalid redirect Location URL", "quote_url_mismatch");
  }
  const targetNorm = normalizeRequestUrl(targetUrl.toString());
  const targetParsed = new URL(targetNorm);
  if (currentUrl.protocol === "https:" && targetParsed.protocol === "http:") {
    throw makeError("E_CROSS_HOST_REDIRECT", "Blocked insecure HTTPS-to-HTTP redirect", "quote_url_mismatch");
  }
  const sameOrigin = currentUrl.origin.toLowerCase() === targetParsed.origin.toLowerCase();
  if (!sameOrigin) {
    const pinned =
      allowedRedirectHosts !== null &&
      (allowedRedirectHosts.has(targetParsed.host.toLowerCase()) ||
        allowedRedirectHosts.has(targetParsed.origin.toLowerCase()));
    if (!pinned || carryingPayment) {
      throw makeError(
        "E_CROSS_HOST_REDIRECT",
        carryingPayment
          ? "Blocked unpinned cross-host redirect carrying PAYMENT-SIGNATURE"
          : "Blocked unpinned cross-host redirect",
        "quote_url_mismatch",
      );
    }
  }
  return { targetNorm, sameOrigin };
}

function stripPaymentHeaders(headers) {
  headers.delete(HEADER_PAYMENT_SIGNATURE);
  headers.delete(HEADER_VALUN_WARRANTY);
}

export function createValunFetch(options = {}) {
  if (!isPlainObject(options)) {
    throw makeError("E_INVALID_CONFIG", "createValunFetch expects an options object");
  }
  for (const key of Object.keys(options)) {
    if (!ALLOWED_VALUN_FETCH_OPTIONS.has(key)) {
      throw makeError("E_INVALID_CONFIG", `Unknown createValunFetch option ${JSON.stringify(key)}`);
    }
  }
  if (
    options.seqStart !== undefined &&
    (typeof options.seqStart !== "number" || !Number.isSafeInteger(options.seqStart) || options.seqStart < 1)
  ) {
    throw makeError("E_INVALID_CONFIG", "seqStart must be a positive safe integer (>= 1)");
  }
  const maxSpendSats =
    options.maxSpendSats === undefined ? 0n : parseCapBigInt(options.maxSpendSats, "maxSpendSats", { min: 0n });
  const perTxMaxSats =
    options.perTxMaxSats === undefined
      ? maxSpendSats
      : parseCapBigInt(options.perTxMaxSats, "perTxMaxSats", { min: 0n });
  const effectivePerTxMax = perTxMaxSats < maxSpendSats ? perTxMaxSats : maxSpendSats;
  const expectedAsset = options.expectedAsset ?? X402_ASSET_BTC_SAT;
  if (typeof expectedAsset !== "string" || !expectedAsset.trim()) {
    throw makeError("E_INVALID_CONFIG", "expectedAsset must be a non-empty string");
  }
  const expectedLatticeScale =
    options.expectedLatticeScale === undefined
      ? 1n
      : parseCapBigInt(options.expectedLatticeScale, "expectedLatticeScale", { min: 1n });
  const expectedPayTo = options.expectedPayTo ?? null;
  const expectedVaultId = options.expectedVaultId ? String(options.expectedVaultId).toLowerCase() : null;
  const allowedNetworks = options.allowedNetworks ?? null;
  const allowedDomains = normalizeHostSet(options.allowedDomains);
  const allowedRedirectHosts = normalizeHostSet(options.allowedRedirectHosts);
  const rawFetch = options.fetchImpl ?? globalThis.fetch;
  const fetchImpl =
    typeof rawFetch === "function" && rawFetch === globalThis.fetch
      ? rawFetch.bind(globalThis)
      : rawFetch;
  if (typeof fetchImpl !== "function") {
    throw makeError("E_NO_FETCH", "Global fetch API is unavailable");
  }
  const proxyClient =
    options.proxyClient ??
    (options.proxyUrl ? new ValunProxyClient({ proxyUrl: options.proxyUrl, fetchImpl, rootAgentPubkeyHex: options.rootAgentPubkeyHex }) : null);
  const clock = options.clock ?? (() => Math.floor(Date.now() / 1000));
  const warrantId = options.warrantId ?? null;
  const ap2Mandate = options.ap2Mandate ?? null;
  const creditProof149 = options.creditProof149 ?? null;
  const proxyUnit = options.unit ?? undefined;
  const proxyScheme = options.scheme ?? X402_SCHEME;
  const agentSecretKey = options.agentSecretKey ?? null;
  const defaultWarrantyHeader = options.defaultWarrantyHeader ?? null;
  const defaultMandateId16 = options.defaultMandateId16 ?? null;
  const signPayment = options.signPayment ?? null;
  const requirePaymentResponse = options.requirePaymentResponse !== false;
  const onPayment = options.onPayment ?? null;

  let spentSats = 0n;
  let localSeq = typeof options.seqStart === "number" ? options.seqStart : 1;
  // SDK-owned seq allocator: read + increment with no await in between.
  // A reserved seq is never recycled, including on signing/proxy failure.
  const reserveSeq = () => {
    const reserved = localSeq;
    localSeq = reserved + 1;
    return reserved;
  };

  async function valunFetch(input, init = {}) {
    const reqUrlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input?.url;
    let currentUrl = normalizeRequestUrl(reqUrlStr);
    const method = String(init.method ?? (typeof input === "object" && input !== null && !(input instanceof URL) ? input.method : null) ?? "GET").toUpperCase();
    const baseHeaders = new Headers(
      init.headers ?? (typeof input === "object" && input !== null && !(input instanceof URL) ? input.headers : undefined),
    );
    const baseBody = init.body;

    // Buffer reusable body if a non-null body is provided (so 402 retry can re-send safely).
    let replayBody = baseBody;
    if (baseBody instanceof Uint8Array || baseBody instanceof ArrayBuffer || typeof baseBody === "string" || baseBody === undefined || baseBody === null) {
      replayBody = baseBody;
    } else if (typeof ReadableStream !== "undefined" && baseBody instanceof ReadableStream) {
      const ab = await new Response(baseBody).arrayBuffer();
      replayBody = new Uint8Array(ab);
    }

    const hadPaymentOnInit = baseHeaders.has(HEADER_PAYMENT_SIGNATURE);

    // Execute initial request with manual redirect handling so unpinned cross-host redirects never run.
    let response;
    let currentMethod = method;
    let currentBody = replayBody;
    const reqHeaders = new Headers(baseHeaders);
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
      response = await fetchImpl(currentUrl, {
        ...init,
        method: currentMethod,
        headers: reqHeaders,
        body: currentMethod === "GET" || currentMethod === "HEAD" ? undefined : currentBody,
        redirect: "manual",
      });
      if (!REDIRECT_STATUSES.has(response.status)) break;
      if (hop === MAX_REDIRECT_HOPS) {
        throw makeError("E_CROSS_HOST_REDIRECT", "Maximum redirect hop count exceeded", "quote_url_mismatch");
      }
      const { targetNorm, sameOrigin } = resolveAndCheckRedirect(
        currentUrl,
        response.headers.get("location"),
        { allowedRedirectHosts, carryingPayment: hadPaymentOnInit || reqHeaders.has(HEADER_PAYMENT_SIGNATURE) },
      );
      if (!sameOrigin || targetNorm !== currentUrl) {
        stripPaymentHeaders(reqHeaders);
      }
      currentUrl = targetNorm;
      if (response.status === 303 && currentMethod !== "GET" && currentMethod !== "HEAD") {
        currentMethod = "GET";
        currentBody = undefined;
      }
    }

    if (response.status !== 402) {
      const prRespHdr = response.headers.get(HEADER_PAYMENT_RESPONSE);
      if (prRespHdr) {
        Object.defineProperty(response, "paymentResponse", {
          value: decodePaymentResponse(prRespHdr),
          enumerable: true,
        });
      }
      return response;
    }

    const prHeader = response.headers.get(HEADER_PAYMENT_REQUIRED);
    if (!prHeader) {
      return response;
    }

    const paymentRequired = decodePaymentRequired(prHeader);
    const quotedResourceUrl = normalizeRequestUrl(paymentRequired.resource.url);
    if (quotedResourceUrl !== currentUrl) {
      throw makeError(
        "E_URL_MISMATCH",
        "PAYMENT-REQUIRED resource.url does not match the requested URL",
        "quote_url_mismatch",
      );
    }

    const chosen = paymentRequired.accepts.find((item) => isPlainObject(item) && item.scheme === X402_SCHEME);
    if (!chosen) {
      throw makeError("E_UNSUPPORTED_SCHEME", "Server does not accept the valun-netted payment scheme", "unsupported_scheme");
    }

    assertNetworkAllowed(chosen.network, { allowedNetworks });
    const amount = parseAmount(chosen.amount, "accepts[].amount");

    if (chosen.asset !== expectedAsset) {
      throw makeError(
        "E_ASSET_MISMATCH",
        `Quoted asset ${JSON.stringify(chosen.asset)} does not match pinned expectedAsset ${JSON.stringify(expectedAsset)}`,
        "quote_asset_mismatch",
      );
    }
    if (expectedPayTo !== null && chosen.payTo !== expectedPayTo) {
      throw makeError("E_PAYTO_MISMATCH", "Quoted payTo does not match pinned expectedPayTo", "quote_payto_mismatch");
    }

    const extra = isPlainObject(chosen.extra) ? chosen.extra : {};
    if (extra.method !== undefined && String(extra.method).toUpperCase() !== currentMethod) {
      throw makeError("E_METHOD_MISMATCH", "Quoted HTTP method does not match request method", "quote_method_mismatch");
    }
    const now = clock();
    if (extra.expiresAt !== undefined) {
      if (typeof extra.expiresAt !== "number" || !Number.isSafeInteger(extra.expiresAt) || now > extra.expiresAt) {
        throw makeError("E_QUOTE_EXPIRED", "Payment quote has expired", "quote_expired");
      }
    }
    if (expectedVaultId !== null && String(extra.vaultId ?? "").toLowerCase() !== expectedVaultId) {
      throw makeError("E_VAULT_MISMATCH", "Quoted vaultId does not match pinned expectedVaultId", "invalid_payment_signature");
    }

    // Pin extra.latticeScale strictly to prevent hostile multiplier inflation (V120-01).
    const quotedScale = parseQuotedLatticeScale(extra.latticeScale, { allowString: false });
    if (quotedScale !== expectedLatticeScale) {
      throw makeError(
        "E_LATTICE_SCALE_MISMATCH",
        `Quoted latticeScale ${quotedScale} does not match pinned expectedLatticeScale ${expectedLatticeScale}`,
        "lattice_scale_mismatch",
      );
    }
    if (amount * expectedLatticeScale > MAX_I63) {
      throw makeError("E_AMOUNT_RANGE", "Scaled payment amount exceeds integer bounds", "quote_amount_mismatch");
    }

    const parsedTarget = new URL(currentUrl);
    const hostname = parsedTarget.hostname.toLowerCase();
    if (allowedDomains !== null && !allowedDomains.has(hostname)) {
      throw makeError("E_DOMAIN_DENIED", "Target host is not in allowedDomains", "quote_url_mismatch");
    }

    // Fail-closed $0 default spend cap checks BEFORE any signing, proxy call, or retry.
    if (maxSpendSats === 0n || effectivePerTxMax === 0n) {
      throw makeError(
        "E_ZERO_CAP",
        "Payment blocked by default 0-sat spend limit; configure maxSpendSats explicitly to authorize payments",
        "quote_amount_mismatch",
      );
    }
    if (amount > effectivePerTxMax) {
      throw makeError(
        "E_PER_TX_CAP",
        `Quoted amount ${amount} exceeds per-transaction cap ${effectivePerTxMax}`,
        "quote_amount_mismatch",
      );
    }
    if (spentSats + amount > maxSpendSats) {
      throw makeError(
        "E_CAP_EXCEEDED",
        `Quoted amount ${amount} exceeds remaining spend budget ${maxSpendSats - spentSats}`,
        "quote_amount_mismatch",
      );
    }

    // Reserve budget before awaiting async proxy/signing to close concurrent races.
    spentSats += amount;
    // Reserve seq synchronously before any signing/proxy await so parallel callers cannot collide.
    const reservedSeq = reserveSeq();
    let paymentSignatureHeader = null;
    let warrantyHeader = null;
    let proxyResult = null;

    try {
      if (proxyClient !== null) {
        const payArgs = {
          domain: hostname,
          amount: amount.toString(10),
          scheme: proxyScheme,
          url: currentUrl,
          method: currentMethod,
          paymentRequired: prHeader,
          executeHttp: false,
          seq: reservedSeq,
        };
        if (proxyUnit !== undefined) payArgs.unit = proxyUnit;
        if (warrantId !== null) payArgs.warrantId = warrantId;
        if (ap2Mandate !== null) payArgs.ap2Mandate = ap2Mandate;
        if (creditProof149 !== null) payArgs.creditProofB64 = creditProof149;

        proxyResult = await proxyClient.pay(payArgs);
        if (!proxyResult.ok) {
          throw makeError(
            proxyResult.errorCode ?? "E_PROXY_DENIED",
            proxyResult.message ?? "Local policy proxy denied payment",
            "invalid_payment_signature",
            { details: { denialReceipt: proxyResult.denialReceipt ?? null } },
          );
        }
        paymentSignatureHeader = proxyResult.x402?.payment_signature_header ?? null;
        warrantyHeader = proxyResult.x402?.warranty_header ?? proxyResult.warranty_header ?? defaultWarrantyHeader;
      }

      if (paymentSignatureHeader === null) {
        if (typeof signPayment === "function") {
          const signed = await signPayment({
            requirement: chosen,
            resource: paymentRequired.resource,
            paymentRequired,
            paymentRequiredHeader: prHeader,
            url: currentUrl,
            method: currentMethod,
            amount,
            latticeScale: expectedLatticeScale,
            seq: reservedSeq,
          });
          paymentSignatureHeader = signed.paymentSignatureHeader;
          warrantyHeader = signed.warrantyHeader ?? warrantyHeader ?? defaultWarrantyHeader;
        } else if (agentSecretKey !== null && defaultMandateId16 !== null) {
          const signed = signPaymentForRequirement(chosen, paymentRequired.resource, {
            agentSecretKey,
            url: currentUrl,
            method: currentMethod,
            mandateId16: defaultMandateId16,
            warrantyHeader: warrantyHeader ?? defaultWarrantyHeader,
            ap2Mandate,
            creditProof149,
            seq: reservedSeq,
            latticeScale: expectedLatticeScale,
            allowedNetworks,
            now,
          });
          paymentSignatureHeader = signed.paymentSignatureHeader;
          warrantyHeader = signed.warrantyHeader;
        } else {
          throw makeError(
            "E_NO_PAYMENT_SIGNER",
            "Payment authorized by cap policy, but no proxy signer, signPayment hook, or agentSecretKey is configured",
            "invalid_payment_signature",
          );
        }
      }
    } catch (err) {
      spentSats -= amount;
      if (err instanceof ValunX402Error || err instanceof ValunProxyError) throw err;
      throw makeError("E_SIGNING_FAILED", err?.message || "Failed to sign x402 payment", "invalid_payment_signature");
    }

    const retryHeaders = new Headers(reqHeaders);
    retryHeaders.set(HEADER_PAYMENT_SIGNATURE, paymentSignatureHeader);
    if (warrantyHeader !== null && warrantyHeader !== undefined) {
      retryHeaders.set(HEADER_VALUN_WARRANTY, warrantyHeader);
    }

    const retryResponse = await fetchImpl(currentUrl, {
      ...init,
      method: currentMethod,
      headers: retryHeaders,
      body: currentMethod === "GET" || currentMethod === "HEAD" ? undefined : currentBody,
      redirect: "manual",
    });

    if (REDIRECT_STATUSES.has(retryResponse.status)) {
      const { targetNorm, sameOrigin } = resolveAndCheckRedirect(
        currentUrl,
        retryResponse.headers.get("location"),
        { allowedRedirectHosts, carryingPayment: true },
      );
      if (!sameOrigin || targetNorm !== currentUrl) {
        throw makeError(
          "E_CROSS_HOST_REDIRECT",
          "Blocked redirect while carrying PAYMENT-SIGNATURE",
          "quote_url_mismatch",
        );
      }
    }

    const prRespHdr = retryResponse.headers.get(HEADER_PAYMENT_RESPONSE);
    let paymentResponse = null;
    if (prRespHdr) {
      paymentResponse = decodePaymentResponse(prRespHdr);
    } else if (retryResponse.status >= 200 && retryResponse.status < 300 && requirePaymentResponse) {
      throw makeError(
        "E_MISSING_PAYMENT_RESPONSE",
        "Server returned 2xx without mandatory PAYMENT-RESPONSE header",
        "invalid_payment_signature",
        { status: retryResponse.status },
      );
    }

    Object.defineProperty(retryResponse, "paymentRequired", { value: paymentRequired, enumerable: true });
    Object.defineProperty(retryResponse, "paymentResponse", { value: paymentResponse, enumerable: true });
    if (proxyResult !== null) {
      Object.defineProperty(retryResponse, "proxyResult", { value: proxyResult, enumerable: true });
    }

    if (retryResponse.status >= 200 && retryResponse.status < 300 && paymentResponse && paymentResponse.success !== true) {
      throw makeError(
        "E_PAYMENT_REJECTED",
        paymentResponse.errorMessage || "Server reported payment failure inside 2xx PAYMENT-RESPONSE",
        paymentResponse.errorReason || "invalid_payment_signature",
        { status: retryResponse.status, details: { paymentResponse } },
      );
    }

    if (typeof onPayment === "function") {
      await onPayment({
        url: currentUrl,
        method: currentMethod,
        amount,
        asset: expectedAsset,
        latticeScale: expectedLatticeScale,
        status: retryResponse.status,
        paymentResponse,
        spentSats,
        remainingSats: maxSpendSats - spentSats,
      });
    }

    return retryResponse;
  }

  Object.defineProperties(valunFetch, {
    maxSpendSats: { value: maxSpendSats, enumerable: true },
    perTxMaxSats: { value: effectivePerTxMax, enumerable: true },
    expectedAsset: { value: expectedAsset, enumerable: true },
    expectedLatticeScale: { value: expectedLatticeScale, enumerable: true },
    getSpentSats: { value: () => spentSats, enumerable: true },
    getRemainingSats: { value: () => maxSpendSats - spentSats, enumerable: true },
  });

  return valunFetch;
}

// ---------------------------------------------------------------------------
// Drop-In Node `http` / Express-Compatible Server Middleware
// ---------------------------------------------------------------------------

function getHeaderSingle(headers, name) {
  if (!headers) return null;
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return val[0] ?? null;
  return typeof val === "string" ? val : null;
}

function normalizePrice(price) {
  if (typeof price === "bigint") {
    if (price < 1n || price > MAX_I63) throw makeError("E_INVALID_CONFIG", "Route price out of bounds");
    return price;
  }
  if (typeof price === "number") {
    if (!Number.isSafeInteger(price) || price < 1) throw makeError("E_INVALID_CONFIG", "Route price must be positive integer");
    return BigInt(price);
  }
  return parseAmount(price, "price");
}

function normalizeCreditTier(rawTier, label, hasCustomVerify) {
  if (typeof rawTier !== "number" || !Number.isSafeInteger(rawTier) || rawTier < 0) {
    throw makeError("E_INVALID_CONFIG", `${label} must be a non-negative safe integer`);
  }
  if (rawTier > 0 && !hasCustomVerify) {
    throw makeError(
      "E_INVALID_CONFIG",
      `${label} > 0 requires an explicit verifyPayment callback to verify creditProof149`,
    );
  }
  return rawTier;
}

function buildRouteEntry(raw, defaults, hasCustomVerify, label = "route.creditTierRequired") {
  const rawTier = raw.creditTierRequired ?? defaults.creditTierRequired;
  return {
    price: normalizePrice(raw.price),
    asset: raw.asset ?? defaults.asset,
    description: raw.description ?? defaults.description,
    mimeType: raw.mimeType ?? defaults.mimeType,
    maxTimeoutSeconds: raw.maxTimeoutSeconds ?? defaults.maxTimeoutSeconds,
    creditTierRequired: normalizeCreditTier(rawTier, label, hasCustomVerify),
    warrantyRequired: raw.warrantyRequired ?? defaults.warrantyRequired,
    methods: new Set((raw.methods ?? ["GET", "POST"]).map((m) => String(m).toUpperCase())),
  };
}

export function createValunMiddleware(config) {
  if (!isPlainObject(config)) {
    throw makeError("E_INVALID_CONFIG", "createValunMiddleware requires a configuration object");
  }
  if (typeof config.payTo !== "string" || !config.payTo.trim()) {
    throw makeError("E_INVALID_CONFIG", "payTo must be a non-empty string");
  }
  const payTo = config.payTo;
  const vaultId = fromHex(config.vaultId, 32, { label: "vaultId", errFactory: makeError });
  const vaultIdHex = toHex(vaultId);
  const quorumPubkeyHex = config.quorumPubkey
    ? toHex(fromHex(config.quorumPubkey, 33, { label: "quorumPubkey", errFactory: makeError }))
    : null;
  if (quorumPubkeyHex) {
    assertSecp256k1Compressed(fromHex(quorumPubkeyHex, 33, { errFactory: makeError }), "E_INVALID_CONFIG", makeError);
  }
  const claimantPubkeyHex = config.claimantPubkey
    ? toHex(fromHex(config.claimantPubkey, 33, { label: "claimantPubkey", errFactory: makeError }))
    : null;
  const predicateHashHex = config.predicateHash
    ? toHex(fromHex(config.predicateHash, 32, { label: "predicateHash", errFactory: makeError }))
    : DEFAULT_PREDICATE_HASH_HEX;
  const merchantId16 = config.merchantId16
    ? fromHex(config.merchantId16, 16, { label: "merchantId16", errFactory: makeError })
    : computeMerchantId16(payTo);
  const merchantId16Hex = toHex(merchantId16);
  const network = config.network ?? X402_NETWORK;
  assertNetworkAllowed(network, { allowedNetworks: config.allowedNetworks });
  const latticeScale =
    config.latticeScale === undefined
      ? 1n
      : parseCapBigInt(
          typeof config.latticeScale === "bigint" ? config.latticeScale : BigInt(config.latticeScale),
          "latticeScale",
          { min: 1n },
        );
  const customVerify = config.verifyPayment ?? null;
  if (customVerify !== null && typeof customVerify !== "function") {
    throw makeError("E_INVALID_CONFIG", "verifyPayment must be a function when provided");
  }
  const hasCustomVerify = typeof customVerify === "function";
  const defaults = {
    asset: config.asset ?? X402_ASSET_BTC_SAT,
    description: config.description ?? "Valun x402 V2 protected resource",
    mimeType: config.mimeType ?? "application/json",
    maxTimeoutSeconds: config.maxTimeoutSeconds ?? 60,
    creditTierRequired: normalizeCreditTier(config.creditTierRequired ?? 0, "creditTierRequired", hasCustomVerify),
    warrantyRequired: config.warrantyRequired !== false,
  };

  let defaultRoute = null;
  const routeMap = new Map();
  if (isPlainObject(config.routes)) {
    for (const [routePath, routeCfg] of Object.entries(config.routes)) {
      if (!routePath.startsWith("/")) {
        throw makeError("E_INVALID_CONFIG", "Route paths must start with '/'");
      }
      routeMap.set(routePath, buildRouteEntry(routeCfg, defaults, hasCustomVerify, `routes[${routePath}].creditTierRequired`));
    }
  } else if (config.price !== undefined) {
    defaultRoute = buildRouteEntry(config, defaults, hasCustomVerify, "creditTierRequired");
  } else {
    throw makeError("E_INVALID_CONFIG", "Provide either price or routes in middleware config");
  }

  const scheme = (config.scheme ?? "http").toLowerCase();
  const publicHost = config.publicHost ?? null;
  const quoteSecret = config.quoteSecret ?? randomBytes(32);
  const clock = config.clock ?? (() => Math.floor(Date.now() / 1000));
  const getCurrentHeight =
    config.getCurrentHeight ?? (() => (config.currentHeight !== undefined ? config.currentHeight : 0));
  const onSettled = config.onSettled ?? null;

  let quoteCounter = 1n;
  const quotes = new Map();
  // Per (payer, mandateId): O(1) 64-seq sliding window { maxSeq, mask, receipts }.
  const seqWindows = new Map();

  function buildChallenge(normUrl, method, routeCfg, errorText = "Payment Required") {
    const now = clock();
    const expiresAt = now + routeCfg.maxTimeoutSeconds;
    const seq = quoteCounter++;
    const msg = concatBytes(
      lenFrame(encodeUtf8(method)),
      lenFrame(encodeUtf8(normUrl)),
      uint64Be(routeCfg.price),
      uint64Be(now),
      uint64Be(expiresAt),
      uint64Be(seq),
      lenFrame(encodeUtf8(routeCfg.asset)),
      lenFrame(encodeUtf8(payTo)),
    );
    const quoteId = toHex(hmacSha256(quoteSecret, msg));
    quotes.set(quoteId, {
      quoteId,
      method,
      url: normUrl,
      amount: routeCfg.price,
      asset: routeCfg.asset,
      payTo,
      issuedAt: now,
      expiresAt,
      creditTierRequired: routeCfg.creditTierRequired,
      warrantyRequired: routeCfg.warrantyRequired,
      used: false,
    });
    const payload = {
      x402Version: X402_VERSION,
      error: errorText,
      resource: {
        url: normUrl,
        description: routeCfg.description,
        mimeType: routeCfg.mimeType,
      },
      accepts: [
        {
          scheme: X402_SCHEME,
          network,
          amount: routeCfg.price.toString(10),
          asset: routeCfg.asset,
          payTo,
          maxTimeoutSeconds: routeCfg.maxTimeoutSeconds,
          extra: {
            vaultId: vaultIdHex,
            slot3PredicateHash: predicateHashHex,
            creditTierRequired: routeCfg.creditTierRequired,
            warrantyRequired: routeCfg.warrantyRequired,
            quoteId,
            merchantId16: merchantId16Hex,
            expiresAt,
            method,
            latticeScale: Number(latticeScale),
          },
        },
      ],
    };
    return { payload, header: encodePaymentRequired(payload) };
  }

  function buildErrorPayload(errorReason, errorMessage, payer = "") {
    const payload = {
      x402Version: X402_VERSION,
      success: false,
      errorReason,
      errorMessage: errorMessage || errorReason,
      network,
      transaction: "",
      payer,
      slashTriggered: false,
    };
    return { payload, header: encodePaymentResponse(payload) };
  }

  function sendJson(res, status, headers, payload) {
    const raw = Buffer.from(canonicalJsonStringify(payload, { allowFloats: true, errFactory: makeError }), "utf8");
    for (const [k, v] of Object.entries(headers)) {
      res.setHeader(k, v);
    }
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Length", String(raw.byteLength));
    res.statusCode = status;
    res.end(raw);
  }

  function attachMandatoryResponseHeader(res, headerVal) {
    res.setHeader(HEADER_PAYMENT_RESPONSE, headerVal);
    if (typeof res.writeHead === "function" && !res._valunWriteHeadWrapped) {
      const origWriteHead = res.writeHead.bind(res);
      res._valunWriteHeadWrapped = true;
      res.writeHead = function wrappedWriteHead(statusCode, reasonOrHeaders, maybeHeaders) {
        if (!res.headersSent) {
          res.setHeader(HEADER_PAYMENT_RESPONSE, headerVal);
        }
        if (maybeHeaders !== undefined) {
          const merged = isPlainObject(maybeHeaders)
            ? { ...maybeHeaders, [HEADER_PAYMENT_RESPONSE]: headerVal }
            : maybeHeaders;
          return origWriteHead(statusCode, reasonOrHeaders, merged);
        }
        if (reasonOrHeaders !== undefined) {
          const merged = isPlainObject(reasonOrHeaders)
            ? { ...reasonOrHeaders, [HEADER_PAYMENT_RESPONSE]: headerVal }
            : reasonOrHeaders;
          return origWriteHead(statusCode, merged);
        }
        return origWriteHead(statusCode);
      };
    }
  }

  async function middleware(req, res, next) {
    const method = String(req.method ?? "GET").toUpperCase();
    const rawReqUrl = req.originalUrl ?? req.url ?? "/";
    const host = publicHost ?? getHeaderSingle(req.headers, "host") ?? "127.0.0.1";
    let normUrl;
    let pathname;
    try {
      normUrl = normalizeRequestUrl(`${scheme}://${host}${rawReqUrl}`);
      pathname = new URL(normUrl).pathname || "/";
    } catch {
      const err = buildErrorPayload("quote_url_mismatch", "Malformed request URL");
      sendJson(res, 400, { [HEADER_PAYMENT_RESPONSE]: err.header }, err.payload);
      return false;
    }

    const routeCfg = defaultRoute ?? routeMap.get(pathname);
    if (!routeCfg) {
      if (typeof next === "function") {
        next();
        return undefined;
      }
      return false;
    }
    if (!routeCfg.methods.has(method)) {
      const err = buildErrorPayload("quote_method_mismatch", `Method ${method} not allowed`);
      sendJson(res, 405, { [HEADER_PAYMENT_RESPONSE]: err.header }, err.payload);
      return false;
    }

    const paySigHeader = getHeaderSingle(req.headers, HEADER_PAYMENT_SIGNATURE);
    const warrantyHeader = getHeaderSingle(req.headers, HEADER_VALUN_WARRANTY);

    if (paySigHeader === null) {
      const ch = buildChallenge(normUrl, method, routeCfg);
      sendJson(res, 402, { [HEADER_PAYMENT_REQUIRED]: ch.header }, ch.payload);
      return false;
    }

    function rejectPayment(status, reason, message, payer = "") {
      const err = buildErrorPayload(reason, message, payer);
      const hdrs = { [HEADER_PAYMENT_RESPONSE]: err.header };
      if (status === 402) {
        hdrs[HEADER_PAYMENT_REQUIRED] = buildChallenge(normUrl, method, routeCfg, reason).header;
      }
      sendJson(res, status, hdrs, err.payload);
      return false;
    }

    let envelope;
    try {
      envelope = decodeX402Header(paySigHeader, { rejectFloats: true });
    } catch (err) {
      return rejectPayment(402, err.errorReason ?? "invalid_payment_signature", err.message);
    }

    if (envelope.x402Version !== X402_VERSION) {
      return rejectPayment(402, "unsupported_x402_version", "Expected x402Version 2");
    }
    const accepted = isPlainObject(envelope.accepted) ? envelope.accepted : null;
    const envScheme = envelope.scheme ?? accepted?.scheme;
    const envNetwork = envelope.network ?? accepted?.network;
    if (envScheme !== X402_SCHEME) {
      return rejectPayment(402, "unsupported_scheme", "Expected scheme valun-netted");
    }
    if (envNetwork !== network) {
      return rejectPayment(402, "unsupported_network", "Settlement network mismatch");
    }
    if (!isPlainObject(envelope.payload) || !isPlainObject(envelope.payload.voucher)) {
      return rejectPayment(402, "invalid_payment_signature", "Missing payload.voucher object");
    }

    const inner = envelope.payload;
    const voucher = inner.voucher;
    for (const rk of REQUIRED_VOUCHER_KEYS) {
      if (!Object.hasOwn(voucher, rk)) {
        return rejectPayment(402, "invalid_payment_signature", `Missing voucher field ${rk}`);
      }
    }
    for (const k of Object.keys(voucher)) {
      if (!REQUIRED_VOUCHER_KEY_SET.has(k)) {
        return rejectPayment(402, "invalid_payment_signature", `Unexpected voucher field ${JSON.stringify(k)}`);
      }
    }
    if (voucher.version !== X402_VERSION) {
      return rejectPayment(402, "unsupported_x402_version", "Voucher version must be 2");
    }
    for (const skey of VOUCHER_STRING_KEYS) {
      if (typeof voucher[skey] !== "string") {
        return rejectPayment(402, "invalid_payment_signature", `voucher.${skey} must be a string`);
      }
    }

    let payerPk;
    let payerHex;
    let vUrl;
    let vAmount;
    let vVaultId;
    let vMandateId16;
    let vMerch16;
    let vReceipt97;
    let vSig65;
    try {
      payerPk = fromHex(voucher.payer, 33, { label: "voucher.payer", errFactory: makeError });
      assertSecp256k1Compressed(payerPk, "E_INVALID_HEADER", makeError);
      payerHex = toHex(payerPk);
      vUrl = normalizeRequestUrl(voucher.url);
      vAmount = parseAmount(voucher.amount, "voucher.amount");
      if (!voucher.nonce) {
        throw makeError("E_INVALID_HEADER", "voucher.nonce must be non-empty");
      }
      if (typeof voucher.seq !== "number" || !Number.isSafeInteger(voucher.seq) || voucher.seq < 0) {
        throw makeError("E_INVALID_HEADER", "voucher.seq must be a non-negative integer");
      }
      if (typeof voucher.issuedAt !== "number" || !Number.isSafeInteger(voucher.issuedAt) || typeof voucher.expiresAt !== "number" || !Number.isSafeInteger(voucher.expiresAt)) {
        throw makeError("E_INVALID_HEADER", "voucher timestamps must be safe integers");
      }
      vVaultId = fromHex(voucher.vaultId, 32, { label: "voucher.vaultId", errFactory: makeError });
      vMandateId16 = fromHex(voucher.mandateId, 16, { label: "voucher.mandateId", errFactory: makeError });
      vMerch16 = fromHex(voucher.merchantId16, 16, { label: "voucher.merchantId16", errFactory: makeError });
      vReceipt97 = fromHex(voucher.receipt97Hex, 97, { label: "voucher.receipt97Hex", errFactory: makeError });
      vSig65 = fromHex(voucher.signatureHex, 65, { label: "voucher.signatureHex", errFactory: makeError });
    } catch (err) {
      return rejectPayment(402, err.errorReason ?? "invalid_payment_signature", err.message);
    }

    const vMethod = voucher.method.toUpperCase();
    if (vUrl !== normUrl) {
      return rejectPayment(402, "quote_url_mismatch", "Voucher URL does not match request URL", payerHex);
    }
    if (vMethod !== method) {
      return rejectPayment(402, "quote_method_mismatch", "Voucher HTTP method does not match request", payerHex);
    }

    const now = clock();
    const quoteId = voucher.quoteId;
    const quote = quotes.get(quoteId);
    if (!quote) {
      if (now > voucher.expiresAt) return rejectPayment(402, "quote_expired", "Voucher has expired", payerHex);
      if (vAmount !== routeCfg.price) return rejectPayment(402, "quote_amount_mismatch", "Voucher amount mismatch", payerHex);
      return rejectPayment(402, "quote_not_found", "Unknown or expired quoteId", payerHex);
    }
    if (quote.url !== normUrl) return rejectPayment(402, "quote_url_mismatch", "Quote URL mismatch", payerHex);
    if (quote.method !== method) return rejectPayment(402, "quote_method_mismatch", "Quote method mismatch", payerHex);
    if (quote.used) return rejectPayment(402, "quote_already_used", "Quote has already been redeemed", payerHex);
    if (now > quote.expiresAt || now > voucher.expiresAt) {
      return rejectPayment(402, "quote_expired", "Payment quote has expired", payerHex);
    }
    if (vAmount !== quote.amount || vAmount !== routeCfg.price) {
      return rejectPayment(402, "quote_amount_mismatch", "Voucher amount mismatch", payerHex);
    }
    if (voucher.asset !== quote.asset || voucher.asset !== routeCfg.asset) {
      return rejectPayment(402, "quote_asset_mismatch", "Voucher asset mismatch", payerHex);
    }
    if (voucher.payTo !== quote.payTo || voucher.payTo !== payTo) {
      return rejectPayment(402, "quote_payto_mismatch", "Voucher payTo mismatch", payerHex);
    }
    if (!bytesEqualConstTime(vVaultId, vaultId)) {
      return rejectPayment(402, "invalid_payment_signature", "Voucher vaultId mismatch", payerHex);
    }
    if (!bytesEqualConstTime(vMerch16, merchantId16)) {
      return rejectPayment(402, "quote_payto_mismatch", "Voucher merchantId16 mismatch", payerHex);
    }
    if (payerHex === payTo.toLowerCase()) {
      return rejectPayment(402, "self_payment_forbidden", "Payer cannot pay itself", payerHex);
    }

    // Verify X-Valun-Warranty
    const payloadWarranty = inner.warranty ?? null;
    if (payloadWarranty !== null && typeof payloadWarranty !== "string") {
      return rejectPayment(402, "invalid_warranty", "payload.warranty must be a string", payerHex);
    }
    if (warrantyHeader !== null && payloadWarranty !== null && warrantyHeader !== payloadWarranty) {
      return rejectPayment(402, "warranty_header_mismatch", "X-Valun-Warranty differs from payload.warranty", payerHex);
    }
    const effWarranty = warrantyHeader ?? payloadWarranty;
    let parsedWarranty = null;
    if (quote.warrantyRequired && !effWarranty) {
      return rejectPayment(402, "missing_warranty", "X-Valun-Warranty header is required", payerHex);
    }
    if (effWarranty) {
      try {
        parsedWarranty = decodeWarrantyHeader(effWarranty);
      } catch (err) {
        return rejectPayment(402, "invalid_warranty", err.message, payerHex);
      }
      if (parsedWarranty.vaultIdHex !== vaultIdHex) {
        return rejectPayment(402, "invalid_warranty", "Warranty vaultId mismatch", payerHex);
      }
      if (claimantPubkeyHex && parsedWarranty.claimantPubkeyHex !== claimantPubkeyHex) {
        return rejectPayment(402, "invalid_warranty", "Warranty claimant mismatch", payerHex);
      }
      if (parsedWarranty.predicateHashHex !== predicateHashHex) {
        return rejectPayment(402, "invalid_warranty", "Warranty predicateHash mismatch", payerHex);
      }
      if (quorumPubkeyHex) {
        const curH = getCurrentHeight();
        const expectedSubjectBytes = packMandateSubject57(payerPk, vMandateId16, parsedWarranty.payoutCap);
        const okW = verifyWarrantyHeader(effWarranty, quorumPubkeyHex, curH, {
          expectedVaultIdHex: vaultIdHex,
          expectedClaimantPubkeyHex: claimantPubkeyHex,
          expectedPredicateHashHex: predicateHashHex,
          expectedSubjectBytes,
        });
        if (!okW) {
          return rejectPayment(402, "invalid_warranty", "Warranty signature, expiry, or subject check failed", payerHex);
        }
      }
    }

    if (
      predicateHashHex === DEFAULT_PREDICATE_HASH_HEX &&
      (voucher.seq < 1 || voucher.seq > DEFAULT_MANDATE_MAX_SEQ)
    ) {
      return rejectPayment(
        402,
        "ap2_seq_exceeds_max",
        `Voucher seq ${voucher.seq} outside default mandate breach predicate max_seq [1, ${DEFAULT_MANDATE_MAX_SEQ}]`,
        payerHex,
      );
    }

    const ap2Raw = inner.ap2Mandate ?? null;
    const creditB64 = inner.creditProof149 ?? null;
    if (ap2Raw !== null && typeof ap2Raw !== "string") {
      return rejectPayment(402, "invalid_ap2_mandate", "payload.ap2Mandate must be a string", payerHex);
    }
    if (ap2Raw !== null && ap2Raw !== "" && !hasCustomVerify) {
      // Fail closed on any non-empty AP2 mandate without an explicit verifyPayment hook.
      // Empty string ("") is treated as absent to match Python X402NettedServer (`if ap2_raw:`)
      // and hashes identically to null (sha256("")) inside voucherSigningMessage.
      return rejectPayment(
        402,
        "invalid_ap2_mandate",
        "payload.ap2Mandate verification requires an explicit verifyPayment callback",
        payerHex,
      );
    }
    if (creditB64 !== null && typeof creditB64 !== "string") {
      return rejectPayment(402, "invalid_credit_proof", "payload.creditProof149 must be a string", payerHex);
    }
    if (creditB64 !== null && !hasCustomVerify) {
      return rejectPayment(
        402,
        "invalid_credit_proof",
        "payload.creditProof149 verification requires an explicit verifyPayment callback",
        payerHex,
      );
    }

    const vMsg = voucherSigningMessage(voucher, {
      warrantyHeader: effWarranty,
      ap2Mandate: ap2Raw,
      creditProofB64: creditB64,
    });
    if (!schnorrVerify(vSig65, vMsg, payerPk)) {
      return rejectPayment(402, "invalid_voucher_signature", "Voucher Schnorr signature verification failed", payerHex);
    }

    let receipt;
    try {
      receipt = verifyMandateReceipt(vReceipt97, {
        vaultId,
        agentPubkey: payerPk,
        mandateId16: vMandateId16,
        expectedMerchantId16: merchantId16,
      });
    } catch (err) {
      return rejectPayment(402, "invalid_receipt_signature", err.message, payerHex);
    }
    if (receipt.seq !== BigInt(voucher.seq)) {
      return rejectPayment(402, "invalid_receipt_signature", "Receipt seq does not match voucher seq", payerHex);
    }
    if (receipt.amount !== vAmount * latticeScale) {
      return rejectPayment(402, "quote_amount_mismatch", "Receipt amount does not match scaled voucher amount", payerHex);
    }

    if (typeof customVerify === "function") {
      const customRes = await customVerify({ envelope, voucher, receipt, warrant: parsedWarranty, quote, req });
      if (customRes && customRes.isValid === false) {
        return rejectPayment(
          customRes.status ?? 402,
          customRes.errorReason ?? "invalid_payment_signature",
          customRes.errorMessage ?? "Custom payment verification failed",
          payerHex,
        );
      }
    }

    const windowKey = `${payerHex}:${toHex(vMandateId16)}`;
    const seq = BigInt(voucher.seq);
    const fingerprint = { amount: receipt.amount, merchantId16Hex: receipt.merchantId16Hex };
    let win = seqWindows.get(windowKey);
    if (!win) {
      win = { maxSeq: seq, mask: 1n, receipts: new Map([[seq, fingerprint]]) };
      seqWindows.set(windowKey, win);
    } else if (seq > win.maxSeq) {
      const shift = seq - win.maxSeq;
      if (shift >= SEQ_REPLAY_WINDOW) {
        win.mask = 1n;
        win.receipts.clear();
      } else {
        win.mask = ((win.mask << shift) & SEQ_MASK64) | 1n;
        const minKeep = seq - (SEQ_REPLAY_WINDOW - 1n);
        for (const oldSeq of win.receipts.keys()) {
          if (oldSeq < minKeep) win.receipts.delete(oldSeq);
        }
      }
      win.maxSeq = seq;
      win.receipts.set(seq, fingerprint);
    } else {
      const age = win.maxSeq - seq;
      if (age >= SEQ_REPLAY_WINDOW) {
        return rejectPayment(402, "nonce_replay", "Sequence number is older than the 64-seq replay window", payerHex);
      }
      const bit = 1n << age;
      if ((win.mask & bit) !== 0n) {
        const prev = win.receipts.get(seq);
        if (prev && (prev.amount !== receipt.amount || prev.merchantId16Hex !== receipt.merchantId16Hex)) {
          return rejectPayment(409, "mandate_nonce_equivocation", "Conflicting receipt for already-used sequence number", payerHex);
        }
        return rejectPayment(402, "nonce_replay", "Duplicate receipt replay for sequence number", payerHex);
      }
      win.mask |= bit;
      win.receipts.set(seq, fingerprint);
    }

    quote.used = true;
    const txId = computeVoucherTxId(voucher, {
      warrantyHeader: effWarranty,
      ap2Mandate: ap2Raw,
      creditProofB64: creditB64,
    });
    const warrantIdHex = parsedWarranty?.warrantIdHex ?? "";
    const respPayload = {
      x402Version: X402_VERSION,
      success: true,
      transaction: txId,
      network,
      payer: payerHex,
      nettingBatchId: "pending-epoch-1",
      warrantyId: warrantIdHex,
      l1Transactions: 0,
      settlementMode: "offchain-netted",
    };
    const respHeader = encodePaymentResponse(respPayload);
    attachMandatoryResponseHeader(res, respHeader);

    const paymentContext = {
      transaction: txId,
      payer: payerHex,
      amount: vAmount,
      asset: quote.asset,
      network,
      warrantyId: warrantIdHex,
      quoteId,
      voucher,
      receipt,
      paymentResponse: respPayload,
      paymentResponseHeader: respHeader,
    };
    req.valunPayment = paymentContext;

    if (typeof onSettled === "function") {
      await onSettled(paymentContext);
    }

    if (typeof next === "function") {
      next();
      return undefined;
    }
    return true;
  }

  middleware.buildPaymentRequired = (url, opts = {}) => {
    const normUrl = normalizeRequestUrl(url);
    const meth = String(opts.method ?? "POST").toUpperCase();
    const entry = buildRouteEntry(
      { price: opts.price ?? defaultRoute?.price, ...opts },
      defaults,
      hasCustomVerify,
      "creditTierRequired",
    );
    return buildChallenge(normUrl, meth, entry, opts.error ?? "Payment Required");
  };

  return middleware;
}
