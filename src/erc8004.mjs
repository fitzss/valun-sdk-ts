// Zero-dependency ERC-8004 registration, ValidationResponse, and #proof=v1z. fragment
// parser, inspector, and 4-gate offline verifier.
// Interoperable with `valun_core/erc8004_accountability.py` and `enclave/valun_proof_viewer.html`.
// Enforces streaming raw-DEFLATE decompression ceiling (<= 131,072 B) before JSON.parse().

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_MAX_JSON_DEPTH,
  G_BYTES,
  SECP_G,
  SECP_N,
  assertSecp256k1Compressed,
  base64UrlDecodeStrict,
  base64UrlEncode,
  bigIntToBytes32Be,
  blake2b256,
  bytesEqualConstTime,
  bytesToBigIntBe,
  compareBytesLex,
  concatBytes,
  decodePoint,
  decodeUtf8Strict,
  deflateRawStrict,
  deriveNumsGenerator,
  encodePoint,
  encodeUtf8,
  fromHex,
  hashScalarCredit,
  inflateRawBounded,
  isPlainObject,
  jcsEncode,
  jcsStringify,
  parseStrictJson,
  pointAdd,
  pointEq,
  pointMul,
  pointNeg,
  pointSub,
  readUint32Be,
  schnorrVerify,
  sha256,
  toHex,
  uint32Be,
  uint64Be,
  verifyThresholdSchnorr,
} from "./crypto.mjs";

export const ERC8004_REGISTRATION_TYPE = "https://eips.ethereum.org/EIPS/eip-8004#registration-v1";
export const SUPPORTED_TRUST_MODELS = Object.freeze([
  "valun-zk-credit-slot4",
  "valun-tee-surety-slot3",
  "tee-attestation",
]);
export const ACCOUNTABILITY_SCHEMA = "valun-erc8004-accountability/1";
export const PROOF_BUNDLE_SCHEMA = "valun-erc8004-proof-bundle/1";
export const VALIDATION_RESPONSE_SCHEMA = "valun-erc8004-validation-response/1";
export const SLOT4_PRESENTATION_SCHEMA = "valun-slot4-zk-presentation/1";
export const WARRANTY_DESCRIPTOR_SCHEMA = "valun-slot3-warranty-descriptor/1";
export const EVIDENCE_BUNDLE_TAG = "valun/erc8004/evidence-bundle/1";
export const PROOF_VIEWER_RELATIVE_PATH = "enclave/valun_proof_viewer.html";

export const TEE_EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com";
export const TEE_DEFAULT_AUDIENCE = "https://enclave.valun.tech";
export const TEE_DEFAULT_HWMODEL = "GCP_INTEL_TDX";
export const TEE_EXPECTED_SWNAME = "CONFIDENTIAL_SPACE";
export const TEE_EXPECTED_DBGSTAT = "disabled-since-boot";
export const TEE_ATTESTATION_SCHEMA_V3 = "valun-tee-attestation/3";
export const STATE_RECEIPT_SCHEMA_V2 = "valun-tee-state-receipt/2";
export const PQ_HYBRID_PUBKEY_BYTES = 1216;
export const BLIND_CREDENTIAL_BYTES = 149;
export const MAX_PROOF_FRAGMENT_CHARS = 98_304;
export const MAX_PROOF_BUNDLE_BYTES = 131_072;
export const DEFAULT_MAX_TARGET_NBITS_HEX = "20200000";

export const SLOT3_PREDICATE_HASHES = Object.freeze({
  "pred_agent_mandate_breach.es": "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
  "pred_btc_l2_equivocation.es": "6294945c293244ec36312bdb3f6eb35ceaee4fddf1f3e9879386aa2f7a0ca179",
  "pred_btc_non_delivery.es": "b89b162b57e9380c78d6e03b8c9501bf5272f491b138d8325f5d94db3ad333dc",
  "pred_l2_equivocation.es": "0eb9509ea440217f5c84521a3b889bec43b5adbfa36224f290885bcb955d66c8",
  "pred_unpaid_bill.es": "924c7c20d5812b7f19cc4c1a797333ffc50f83aa91c3882847de978788045fee",
  "pred_zktls_attested_breach.es": "6d15b0ba6b7bf6616ffc15877dad2a86273162c1413ca7a214dbf8f299708a8f",
});

const EMPTY_STATE_DIGEST32_HEX = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e1609";
const EMPTY_STATE_DIGEST33_HEX = EMPTY_STATE_DIGEST32_HEX + "00";
const UINT256_ONE = 1n << 256n;
const POW_K = 32;
const EPOCH_LENGTH = 1024;
const POW_M_PAD = (() => {
  const buf = new Uint8Array(1024 * 8);
  for (let i = 0; i < 1024; i++) {
    buf[i * 8 + 6] = (i >>> 8) & 0xff;
    buf[i * 8 + 7] = i & 0xff;
  }
  return buf;
})();

const AGENT_REGISTRY_RE = /^([a-z0-9-]{3,8}):([1-9][0-9]{0,15}):(0x[0-9a-fA-F]{40})$/;
const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX32_0X_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX32_0X_LOWER_RE = /^0x[0-9a-f]{64}$/;
const IMAGE_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const ZERO_EVM_ADDR = "0x" + "0".repeat(40);

export class Erc8004Error extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "Erc8004Error";
    this.code = code;
  }
}

function makeErr(code, message) {
  return new Erc8004Error(code, message);
}

function fail(code, message) {
  throw makeErr(code, message);
}

function reqHex(value, expectedBytes, code, label) {
  return fromHex(value, expectedBytes, { code, label, errFactory: makeErr });
}

function reqSafeInt(val, lo, hi, code, label) {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < lo || val > hi) {
    fail(code, `${label} must be a safe integer in [${lo}, ${hi}]`);
  }
  return val;
}

function parseBigIntStrict(value, min, max, code, label) {
  let out;
  if (typeof value === "bigint") {
    out = value;
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) fail(code, `${label} must be a safe integer or decimal string`);
    out = BigInt(value);
  } else if (typeof value === "string") {
    if (!/^\d+$/.test(value)) fail(code, `${label} must be a non-negative base-10 integer string`);
    out = BigInt(value);
  } else {
    fail(code, `${label} must be a bigint, safe integer, or decimal string`);
  }
  if (min !== null && out < min) fail(code, `${label} is below minimum ${min}`);
  if (max !== null && out > max) fail(code, `${label} exceeds maximum ${max}`);
  return out;
}

let _creditGens = null;
function getCreditGenerators() {
  if (_creditGens !== null) return _creditGens;
  const H_REV = deriveNumsGenerator("H_REV_SK_REP");
  const H_TIER = deriveNumsGenerator("H_TIER_BUCKET");
  const H_COUNT = deriveNumsGenerator("H_CLEAN_COUNT");
  const H_EXP = deriveNumsGenerator("H_EXPIRY_HEIGHT");
  _creditGens = { H_REV, H_REV_BYTES: encodePoint(H_REV), H_TIER, H_COUNT, H_EXP };
  return _creditGens;
}

// ---------------------------------------------------------------------------
// 1. CAIP-2 / CAIP-10 Helpers & Evidence Hashing
// ---------------------------------------------------------------------------

export function parseAgentRegistry(agentRegistry) {
  if (typeof agentRegistry !== "string") {
    fail("E_AGENT_REGISTRY", "agentRegistry must be a string");
  }
  const m = AGENT_REGISTRY_RE.exec(agentRegistry.trim());
  if (!m) {
    fail("E_AGENT_REGISTRY", "agentRegistry must match '{namespace}:{chainId}:{0x40HexAddress}'");
  }
  const [, namespace, chainId, addr] = m;
  if (namespace !== "eip155") {
    fail("E_AGENT_REGISTRY", `Unsupported registry namespace ${JSON.stringify(namespace)}`);
  }
  const address = addr.toLowerCase();
  if (address === ZERO_EVM_ADDR) {
    fail("E_AGENT_REGISTRY", "Registry address cannot be the zero address");
  }
  return { namespace, chainId, address, canonical: `${namespace}:${chainId}:${address}` };
}

export function canonicalCaip10Subject(agentRegistry, agentId) {
  const { canonical } = parseAgentRegistry(agentRegistry);
  const aid = reqSafeInt(agentId, 0, Number.MAX_SAFE_INTEGER, "E_AGENT_ID", "agentId");
  return `${canonical}:${aid}`;
}

export function normalizeEvmAddress(address, label = "validatorAddress") {
  if (typeof address !== "string" || !EVM_ADDR_RE.test(address) || address.toLowerCase() === ZERO_EVM_ADDR) {
    fail("E_EVM_ADDRESS", `${label} must be a non-zero 20-byte 0x-prefixed hex address`);
  }
  return address;
}

export function normalizeBytes32Hex(value, label = "requestHash") {
  if (typeof value !== "string" || !HEX32_0X_RE.test(value)) {
    fail("E_BYTES32", `${label} must be a 32-byte 0x-prefixed hex digest`);
  }
  return value.toLowerCase();
}

export function computeEvidenceHash(proofCore) {
  const jcsBytes = encodeUtf8(jcsStringify(proofCore, makeErr));
  const tagBytes = encodeUtf8(EVIDENCE_BUNDLE_TAG + "\x00");
  return "0x" + toHex(sha256(concatBytes(tagBytes, jcsBytes)));
}

export function computeVerifierContext({
  agentRegistry,
  agentId,
  requestHash,
  vaultNftIdHex,
  warrantIdHex,
  peerPubkeyHex,
}) {
  const subject = canonicalCaip10Subject(agentRegistry, agentId);
  const reqH = normalizeBytes32Hex(requestHash, "requestHash");
  const vnft = toHex(reqHex(vaultNftIdHex, 32, "E_WARRANTY", "vaultNftIdHex"));
  const wid = toHex(reqHex(warrantIdHex, 32, "E_WARRANTY", "warrantIdHex"));
  const pk = reqHex(peerPubkeyHex, 33, "E_PUBKEY", "peerPubkeyHex");
  assertSecp256k1Compressed(pk, "E_PUBKEY", makeErr);
  const preimage = encodeUtf8(`valun/erc8004/slot4-bind/1:${subject}:${reqH}:${vnft}:${wid}:${toHex(pk)}`);
  return encodeUtf8("valun/erc8004/vc/1:" + toHex(blake2b256(preimage)));
}

function accountabilitySigningDigest(evidenceHash) {
  const raw32 = reqHex(evidenceHash.slice(2), 32, "E_BYTES32", "evidenceHash");
  return blake2b256(concatBytes(encodeUtf8("valun/erc8004/accountability-sig/1\x00"), raw32));
}

function tierToValidationScore(tier) {
  return tier === 1 ? 100 : tier === 2 ? 80 : tier === 3 ? 50 : 0;
}

// ---------------------------------------------------------------------------
// 2. `#proof=v1z.` / `#proof=v1j.` Fragment Codec (Streaming Anti-Zip-Bomb)
// ---------------------------------------------------------------------------

export function encodeProofFragment(proofBundle, { compress = true } = {}) {
  if (!isPlainObject(proofBundle)) {
    fail("E_BUNDLE_FORMAT", "proofBundle must be a plain JSON object");
  }
  const jcsBytes = jcsEncode(proofBundle, makeErr);
  if (jcsBytes.byteLength > MAX_PROOF_BUNDLE_BYTES) {
    fail(
      "E_BUNDLE_TOO_LARGE",
      `Canonical proof bundle (${jcsBytes.byteLength} B) exceeds ${MAX_PROOF_BUNDLE_BYTES} B limit`,
    );
  }
  const fragment = compress
    ? "v1z." + base64UrlEncode(deflateRawStrict(jcsBytes))
    : "v1j." + base64UrlEncode(jcsBytes);
  if (fragment.length > MAX_PROOF_FRAGMENT_CHARS) {
    fail(
      "E_FRAGMENT_TOO_LARGE",
      `Encoded proof fragment (${fragment.length} chars) exceeds ${MAX_PROOF_FRAGMENT_CHARS} ceiling`,
    );
  }
  return fragment;
}

export function buildProofUrl(proofBundle, { viewerBaseUrl = PROOF_VIEWER_RELATIVE_PATH, compress = true } = {}) {
  if (typeof viewerBaseUrl !== "string" || viewerBaseUrl.includes("?") || viewerBaseUrl.includes("#")) {
    fail("E_URL", "viewerBaseUrl must not contain query '?' or fragment '#'");
  }
  return `${viewerBaseUrl}#proof=${encodeProofFragment(proofBundle, { compress })}`;
}

export async function decodeProofFragment(
  fragmentOrUrl,
  { maxBytes = MAX_PROOF_BUNDLE_BYTES, maxFragmentChars = MAX_PROOF_FRAGMENT_CHARS } = {},
) {
  if (typeof fragmentOrUrl !== "string" || !fragmentOrUrl.trim()) {
    fail("E_FRAGMENT_FORMAT", "Empty proof fragment or URL");
  }
  const byteCeiling = Math.min(maxBytes, MAX_PROOF_BUNDLE_BYTES);
  const charCeiling = Math.min(maxFragmentChars, MAX_PROOF_FRAGMENT_CHARS);
  let raw = fragmentOrUrl.trim();

  if (raw.startsWith("{")) {
    return parseStrictJson(raw, {
      maxBytes: byteCeiling,
      maxDepth: DEFAULT_MAX_JSON_DEPTH,
      requireObject: true,
      errFactory: makeErr,
    });
  }

  // Reject query-string leakage (`?proof=`) fail-closed.
  if (raw.includes("://") || raw.includes(".html") || raw.startsWith("/")) {
    const qIdx = raw.indexOf("?");
    const hIdx = raw.indexOf("#");
    const queryPart =
      qIdx >= 0 && (hIdx < 0 || qIdx < hIdx) ? raw.slice(qIdx + 1, hIdx >= 0 ? hIdx : undefined) : "";
    if (queryPart.includes("proof=")) {
      fail("E_QUERY_LEAK_FORBIDDEN", "Proof found in URL query string ('?proof='); use '#proof=' fragment instead");
    }
    raw = hIdx >= 0 ? raw.slice(hIdx + 1) : "";
  } else if (raw.startsWith("?")) {
    fail("E_QUERY_LEAK_FORBIDDEN", "Query string '?proof=' is forbidden; use '#proof=' fragment");
  }

  if (raw.startsWith("#")) raw = raw.slice(1);
  if (raw.startsWith("proof=")) raw = raw.slice("proof=".length);

  if (raw.length > charCeiling) {
    fail("E_FRAGMENT_TOO_LARGE", `Proof fragment length ${raw.length} exceeds ${charCeiling} ceiling`);
  }

  let jsonBytes;
  if (raw.startsWith("v1z.")) {
    const compressed = base64UrlDecodeStrict(raw.slice(4), makeErr, "E_FRAGMENT_FORMAT");
    // Enforce strict streaming raw-DEFLATE ceiling BEFORE UTF-8 decode or JSON.parse().
    jsonBytes = await inflateRawBounded(compressed, byteCeiling, makeErr);
  } else if (raw.startsWith("v1j.")) {
    jsonBytes = base64UrlDecodeStrict(raw.slice(4), makeErr, "E_FRAGMENT_FORMAT");
    if (jsonBytes.byteLength > byteCeiling) {
      fail("E_BUNDLE_TOO_LARGE", `Decoded proof bundle exceeds ${byteCeiling} B ceiling`);
    }
  } else {
    fail("E_FRAGMENT_FORMAT", "Proof fragment must start with 'v1z.' or 'v1j.'");
  }

  const text = decodeUtf8Strict(jsonBytes, makeErr);
  return parseStrictJson(text, {
    maxBytes: byteCeiling,
    maxDepth: DEFAULT_MAX_JSON_DEPTH,
    requireObject: true,
    errFactory: makeErr,
  });
}

// ---------------------------------------------------------------------------
// 3. Parse & Inspect Registration JSON, ValidationResponse, and Proof Bundles
// ---------------------------------------------------------------------------

export function parseRegistrationJson(input) {
  const obj =
    typeof input === "string" || input instanceof Uint8Array
      ? parseStrictJson(input, { maxBytes: MAX_PROOF_BUNDLE_BYTES, maxDepth: DEFAULT_MAX_JSON_DEPTH, errFactory: makeErr })
      : input;
  if (!isPlainObject(obj)) fail("E_REGISTRATION_MISMATCH", "Registration JSON must be an object");
  if (obj.type !== ERC8004_REGISTRATION_TYPE) {
    fail("E_REGISTRATION_MISMATCH", `Unexpected registration type; expected ${ERC8004_REGISTRATION_TYPE}`);
  }
  const { canonical } = parseAgentRegistry(obj.agentRegistry);
  const agentId = reqSafeInt(obj.agentId, 0, Number.MAX_SAFE_INTEGER, "E_AGENT_ID", "agentId");
  const va = obj.valunAccountability;
  if (!isPlainObject(va) || va.schema !== ACCOUNTABILITY_SCHEMA) {
    fail("E_REGISTRATION_MISMATCH", "Registration JSON missing valid valunAccountability block");
  }
  const caip10 = `${canonical}:${agentId}`;
  if (va.caip10Subject !== caip10) {
    fail("E_REGISTRATION_MISMATCH", "Registration caip10Subject does not match agentRegistry:agentId");
  }
  normalizeBytes32Hex(va.evidenceHash, "evidenceHash");
  reqHex(va.accountabilitySigHex, 65, "E_ACCOUNTABILITY_SIGNATURE", "accountabilitySigHex");
  if (typeof va.zeroRpcProofUrl === "string" && va.zeroRpcProofUrl.includes("?proof=")) {
    fail("E_QUERY_LEAK_FORBIDDEN", "Registration proof URL must not carry '?proof=' in query string");
  }
  return obj;
}

export function parseValidationResponse(input) {
  const obj =
    typeof input === "string" || input instanceof Uint8Array
      ? parseStrictJson(input, { maxBytes: MAX_PROOF_BUNDLE_BYTES, maxDepth: DEFAULT_MAX_JSON_DEPTH, errFactory: makeErr })
      : input;
  if (!isPlainObject(obj)) fail("E_VALIDATION_RESPONSE", "ValidationResponse must be an object");
  if (obj.schema !== undefined && obj.schema !== VALIDATION_RESPONSE_SCHEMA) {
    fail("E_VALIDATION_RESPONSE", "Unexpected ValidationResponse schema");
  }
  normalizeBytes32Hex(obj.requestHash, "requestHash");
  normalizeEvmAddress(obj.validatorAddress, "validatorAddress");
  parseAgentRegistry(obj.agentRegistry);
  reqSafeInt(obj.agentId, 0, Number.MAX_SAFE_INTEGER, "E_AGENT_ID", "agentId");
  reqSafeInt(obj.response, 0, 100, "E_VALIDATION_RESPONSE", "response");
  normalizeBytes32Hex(obj.evidenceHash, "evidenceHash");
  if (typeof obj.evidenceURI !== "string" || !obj.evidenceURI.includes("#proof=")) {
    fail("E_VALIDATION_RESPONSE", "ValidationResponse evidenceURI must contain a '#proof=' fragment");
  }
  if (obj.evidenceURI.includes("?proof=")) {
    fail("E_QUERY_LEAK_FORBIDDEN", "ValidationResponse evidenceURI must not carry '?proof=' in query string");
  }
  return obj;
}

export async function inspectProofBundle(bundleOrUrl) {
  const bundle = typeof bundleOrUrl === "string" ? await decodeProofFragment(bundleOrUrl) : bundleOrUrl;
  if (!isPlainObject(bundle) || !isPlainObject(bundle.proofCore)) {
    fail("E_BUNDLE_FORMAT", "Proof bundle must contain a proofCore object");
  }
  const core = bundle.proofCore;
  const slot4 = isPlainObject(core.slot4BlindCredit) ? core.slot4BlindCredit : null;
  const warranty = isPlainObject(core.warrantyDescriptor) ? core.warrantyDescriptor : null;
  const reserve = isPlainObject(core["nipopowBundle"]) ? core["nipopowBundle"] : null;
  const valSum = isPlainObject(bundle.validationSummary) ? bundle.validationSummary : null;
  return {
    verified: false,
    schema: core.schema ?? null,
    agentRegistry: core.agentRegistry ?? null,
    agentId: core.agentId ?? null,
    caip10Subject: core.caip10Subject ?? null,
    name: core.name ?? null,
    description: core.description ?? null,
    requestHash: core.requestHash ?? null,
    validatorAddress: core.validatorAddress ?? null,
    evidenceHash: bundle.evidenceHash ?? null,
    validationScore: valSum?.response ?? null,
    tierBucket: slot4?.claimedTierBucket ?? null,
    provenMinCleanCycles: slot4?.provenMinCleanCycles ?? null,
    credentialExpiryHeight: slot4?.expiryHeight ?? null,
    warrantIdHex: warranty?.warrantIdHex ?? null,
    vaultIdHex: warranty?.vaultNftIdHex ?? null,
    activePredicate: warranty?.activePredicate ?? null,
    liveChainBacked: Boolean(reserve?.live_l1_chain_backed === true),
    supportedTrust: Array.isArray(core.supportedTrust) ? [...core.supportedTrust] : [],
    endpoints: Array.isArray(core.endpoints) ? core.endpoints : [],
    bundle,
  };
}

// ---------------------------------------------------------------------------
// 4. Gate 2: PeerCard (CBOR + PQ Hybrid Key) & Hardware TEE Attestation
// ---------------------------------------------------------------------------

function assertPqHybridPubkey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== PQ_HYBRID_PUBKEY_BYTES) {
    fail("E_BINDING_INPUT", "Composite PQ hybrid public key must be 1,216 bytes");
  }
  // FIPS 203 Section 7.2 coefficient modulus check (< 3329) on ML-KEM-768 encapsulation key.
  for (let off = 0; off < 1152; off += 3) {
    const b0 = bytes[32 + off];
    const b1 = bytes[32 + off + 1];
    const b2 = bytes[32 + off + 2];
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >>> 4) | (b2 << 4);
    if (c0 >= 3329 || c1 >= 3329) {
      fail("E_BINDING_INPUT", "Non-canonical ML-KEM-768 encapsulation key coefficient");
    }
  }
}

function cborEncodeUint(major, num) {
  const prefix = major << 5;
  const v = BigInt(num);
  if (v < 24n) return Uint8Array.of(prefix | Number(v));
  if (v <= 0xffn) return Uint8Array.of(prefix | 24, Number(v));
  if (v <= 0xffffn) return Uint8Array.of(prefix | 25, Number((v >> 8n) & 0xffn), Number(v & 0xffn));
  if (v <= 0xffffffffn) {
    return Uint8Array.of(
      prefix | 26,
      Number((v >> 24n) & 0xffn),
      Number((v >> 16n) & 0xffn),
      Number((v >> 8n) & 0xffn),
      Number(v & 0xffn),
    );
  }
  return concatBytes(Uint8Array.of(prefix | 27), uint64Be(v));
}

function cborEncodeBytes(bytes) {
  return concatBytes(cborEncodeUint(2, bytes.byteLength), bytes);
}

function cborEncodeText(text) {
  const raw = encodeUtf8(text);
  return concatBytes(cborEncodeUint(3, raw.byteLength), raw);
}

function buildPeerCardSigningDigest(card) {
  if (!isPlainObject(card)) fail("E_CARD_SIGNATURE", "PeerCard must be an object");
  if (typeof card.peer_id !== "string" || card.peer_id.length < 1 || card.peer_id.length > 128) {
    fail("E_CARD_SIGNATURE", "PeerCard peer_id missing or invalid");
  }
  const bankPubkey = reqHex(card.bank_pubkey, 33, "E_CARD_SIGNATURE", "PeerCard.bank_pubkey");
  assertSecp256k1Compressed(bankPubkey, "E_CARD_SIGNATURE", makeErr);
  if (typeof card.endpoint_url !== "string" || !card.endpoint_url) {
    fail("E_CARD_SIGNATURE", "PeerCard endpoint_url missing or invalid");
  }
  if (!Array.isArray(card.capabilities) || !card.capabilities.every((c) => typeof c === "string" && c.length >= 1 && c.length <= 64)) {
    fail("E_CARD_SIGNATURE", "PeerCard capabilities missing or invalid");
  }
  for (let i = 1; i < card.capabilities.length; i++) {
    if (card.capabilities[i - 1] >= card.capabilities[i]) {
      fail("E_CARD_SIGNATURE", "PeerCard capabilities must be strictly sorted and unique");
    }
  }
  const createdAt = reqSafeInt(card.created_at, 0, Number.MAX_SAFE_INTEGER, "E_CARD_SIGNATURE", "PeerCard.created_at");
  const pqBytes = reqHex(card.pq_hybrid_pubkey, PQ_HYBRID_PUBKEY_BYTES, "E_PQ_DOWNGRADE", "PeerCard.pq_hybrid_pubkey");
  assertPqHybridPubkey(pqBytes);

  const capsCbor = concatBytes(cborEncodeUint(4, card.capabilities.length), ...card.capabilities.map(cborEncodeText));
  const headPairs = [
    Uint8Array.of(0x00, 0x01),
    Uint8Array.of(0x01), cborEncodeText(card.peer_id),
    Uint8Array.of(0x02), cborEncodeBytes(bankPubkey),
    Uint8Array.of(0x03), cborEncodeText(card.endpoint_url),
    Uint8Array.of(0x04), capsCbor,
    Uint8Array.of(0x05), cborEncodeUint(0, createdAt),
  ];
  const unsignedCbor = concatBytes(cborEncodeUint(5, 7), ...headPairs, Uint8Array.of(0x07), cborEncodeBytes(pqBytes));
  const digest = blake2b256(concatBytes(encodeUtf8("valun/p2p/peer-card/1\x00"), unsignedCbor));
  return { digest, headPairs, bankPubkey, pqBytes };
}

function buildStateReceiptV2Message(sr) {
  if (!isPlainObject(sr) || sr.schema !== STATE_RECEIPT_SCHEMA_V2) {
    fail("E_STATE_RECEIPT", "Expected valun-tee-state-receipt/2 object");
  }
  const nonce = reqHex(sr.caller_nonce_hex, null, "E_STATE_RECEIPT", "caller_nonce_hex");
  if (nonce.byteLength < 8 || nonce.byteLength > 64) fail("E_STATE_RECEIPT", "Invalid caller_nonce_hex length");
  const peer = reqHex(sr.peer_pubkey_hex, 33, "E_STATE_RECEIPT", "peer_pubkey_hex");
  const eph = reqHex(sr.ephemeral_pubkey_hex, 33, "E_STATE_RECEIPT", "ephemeral_pubkey_hex");
  assertSecp256k1Compressed(peer, "E_STATE_RECEIPT", makeErr);
  assertSecp256k1Compressed(eph, "E_STATE_RECEIPT", makeErr);
  const root = reqHex(sr.state_root_hex, null, "E_STATE_RECEIPT", "state_root_hex");
  if (root.byteLength !== 32 && root.byteLength !== 33) fail("E_STATE_RECEIPT", "state_root_hex must be 32 or 33 bytes");
  if (typeof sr.audience !== "string" || !sr.audience) fail("E_STATE_RECEIPT", "Missing state receipt audience");
  const issuedAt = reqSafeInt(sr.issued_at, 0, Number.MAX_SAFE_INTEGER, "E_STATE_RECEIPT", "issued_at");
  if (typeof sr.l1_anchor_verified !== "boolean") fail("E_STATE_RECEIPT", "l1_anchor_verified must be boolean");
  const l1Bh = toHex(reqHex(sr.l1_anchor_block_hash, 32, "E_STATE_RECEIPT", "l1_anchor_block_hash"));
  const l1Nft = toHex(reqHex(sr.l1_vault_nft_id, 32, "E_STATE_RECEIPT", "l1_vault_nft_id"));
  const l1R8 = toHex(reqHex(sr.l1_vault_r8_hex, 32, "E_STATE_RECEIPT", "l1_vault_r8_hex"));
  const l1H = reqSafeInt(sr.l1_anchor_height, 0, 0xffffffff, "E_STATE_RECEIPT", "l1_anchor_height");
  const canonical = {
    audience: sr.audience,
    caller_nonce_hex: toHex(nonce),
    ephemeral_pubkey_hex: toHex(eph),
    issued_at: issuedAt,
    l1_anchor_block_hash: l1Bh,
    l1_anchor_height: l1H,
    l1_anchor_verified: sr.l1_anchor_verified,
    l1_vault_nft_id: l1Nft,
    l1_vault_r8_hex: l1R8,
    peer_pubkey_hex: toHex(peer),
    schema: STATE_RECEIPT_SCHEMA_V2,
    state_root_hex: toHex(root),
  };
  return concatBytes(encodeUtf8("valun-tee-state-receipt/2:"), jcsEncode(canonical, makeErr));
}

function verifyRs256Jwt(token, jwks) {
  if (typeof token !== "string") fail("E_JWT", "Compact RS256 attestation JWT required");
  const parts = token.split(".");
  if (parts.length !== 3) fail("E_JWT", "Compact RS256 attestation JWT required");
  const hdr = parseStrictJson(decodeUtf8Strict(base64UrlDecodeStrict(parts[0], makeErr, "E_JWT"), makeErr), {
    maxDepth: DEFAULT_MAX_JSON_DEPTH,
    errFactory: makeErr,
  });
  const claims = parseStrictJson(decodeUtf8Strict(base64UrlDecodeStrict(parts[1], makeErr, "E_JWT"), makeErr), {
    maxDepth: DEFAULT_MAX_JSON_DEPTH,
    errFactory: makeErr,
  });
  if (hdr.alg !== "RS256" || Object.hasOwn(hdr, "crit") || Object.hasOwn(hdr, "b64")) {
    fail("E_ALG", "Ordinary RS256 JWT header required");
  }
  const sigBytes = base64UrlDecodeStrict(parts[2], makeErr, "E_JWT");
  const kid = hdr.kid;
  if (Object.hasOwn(hdr, "kid") && (typeof kid !== "string" || !kid)) {
    fail("E_KID", "Invalid JWT kid");
  }
  if (!isPlainObject(jwks) || !Array.isArray(jwks.keys) || jwks.keys.length === 0) {
    fail("E_JWKS", "Pinned trusted JWKS required for offline TEE verification");
  }
  const matches = jwks.keys.filter(
    (k) =>
      isPlainObject(k) &&
      k.kty === "RSA" &&
      (k.alg == null || k.alg === "RS256") &&
      (k.use == null || k.use === "sig") &&
      (kid === undefined || k.kid === kid),
  );
  if (matches.length !== 1) fail("E_KID", "No unique matching RSA signing key in pinned JWKS");
  const { n, e } = matches[0];
  let modulus;
  let exponent;
  try {
    modulus = base64UrlDecodeStrict(String(n ?? ""), makeErr, "E_JWKS");
    exponent = base64UrlDecodeStrict(String(e ?? ""), makeErr, "E_JWKS");
  } catch {
    fail("E_JWKS", "Invalid RSA JWK modulus or exponent");
  }
  const start = modulus.findIndex((x) => x !== 0);
  const modLen = start < 0 ? 0 : modulus.byteLength - start;
  const bits = modLen === 0 ? 0 : modLen * 8 - (Math.clz32(modulus[start]) - 24);
  if (bits < 2048 || sigBytes.byteLength !== modLen || (exponent.at(-1) & 1) === 0) {
    fail("E_SIGNATURE", "RSA key strength or signature length invalid");
  }
  if (!exponent.slice(0, -1).some(Boolean) && exponent.at(-1) < 3) {
    fail("E_SIGNATURE", "RSA exponent too small");
  }
  let ok = false;
  try {
    const pubKey = createPublicKey({ key: { kty: "RSA", n, e }, format: "jwk" });
    ok = cryptoVerify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`, "ascii"), pubKey, sigBytes);
  } catch {
    ok = false;
  }
  if (!ok) fail("E_SIGNATURE", "Invalid RS256 hardware attestation JWT signature");
  return claims;
}

function verifyPeerCardAndTee(card, att, opts) {
  if (!isPlainObject(card) || !isPlainObject(att)) {
    fail("E_CARD", "peerCard and teeAttestation must be JSON objects");
  }
  if (typeof opts.expectedImageDigest !== "string" || !IMAGE_DIGEST_RE.test(opts.expectedImageDigest)) {
    fail("E_EXPECTED_DIGEST", "expectedImageDigest must match sha256:<64-lowercase-hex>");
  }
  if (typeof card.pq_hybrid_pubkey !== "string" || card.pq_hybrid_pubkey.length !== PQ_HYBRID_PUBKEY_BYTES * 2) {
    fail("E_PQ_DOWNGRADE", "PeerCard missing 1,216 B PQ hybrid public key");
  }
  if (typeof card.signature_hex !== "string" || card.signature_hex.length !== 130 || typeof card.card_cbor_hex !== "string") {
    fail("E_CARD_SIGNATURE", "PeerCard missing signature_hex or card_cbor_hex");
  }
  if (att.schema !== TEE_ATTESTATION_SCHEMA_V3 || att.enclave_mode !== true || typeof att.pq_hybrid_pubkey_hex !== "string") {
    fail("E_PQ_DOWNGRADE", "Enclave attestation must be live valun-tee-attestation/3");
  }

  const info = buildPeerCardSigningDigest(card);
  const cardSig = reqHex(card.signature_hex, 65, "E_CARD_SIGNATURE", "PeerCard.signature_hex");
  const expectedCbor = concatBytes(
    cborEncodeUint(5, 8),
    ...info.headPairs,
    Uint8Array.of(0x06),
    cborEncodeBytes(cardSig),
    Uint8Array.of(0x07),
    cborEncodeBytes(info.pqBytes),
  );
  if (card.card_cbor_hex.toLowerCase() !== toHex(expectedCbor)) {
    fail("E_CARD_SIGNATURE", "PeerCard canonical CBOR does not match signed JSON fields");
  }
  if (!schnorrVerify(cardSig, info.digest, info.bankPubkey)) {
    fail("E_CARD_SIGNATURE", "Invalid PeerCard Schnorr signature");
  }

  const bankPkHex = toHex(info.bankPubkey);
  const pqHex = toHex(info.pqBytes);
  if (opts.expectedBankPubkeyHex != null && bankPkHex !== String(opts.expectedBankPubkeyHex).toLowerCase()) {
    fail("E_PUBKEY", "PeerCard bank_pubkey diverges from pinned policy key");
  }
  if (String(att.peer_pubkey_hex ?? "").toLowerCase() !== bankPkHex) {
    fail("E_CARD", "PeerCard bank_pubkey diverges from attested peer_pubkey_hex");
  }
  if (att.pq_hybrid_pubkey_hex.toLowerCase() !== pqHex) {
    fail("E_CARD", "PeerCard PQ hybrid key diverges from attested pq_hybrid_pubkey_hex");
  }

  const nonceBytes = reqHex(att.caller_nonce_hex, null, "E_BINDING_INPUT", "caller_nonce_hex");
  if (nonceBytes.byteLength < 8 || nonceBytes.byteLength > 64) {
    fail("E_BINDING_INPUT", "caller_nonce_hex must be 8..64 bytes");
  }
  const ephBytes = reqHex(att.ephemeral_pubkey_hex, 33, "E_BINDING_INPUT", "ephemeral_pubkey_hex");
  assertSecp256k1Compressed(ephBytes, "E_BINDING_INPUT", makeErr);
  if (bytesEqualConstTime(ephBytes, info.bankPubkey)) {
    fail("E_BINDING_INPUT", "Ephemeral pubkey must differ from persistent peer pubkey");
  }
  const bindingHash = toHex(
    sha256(concatBytes(encodeUtf8("valun-tee-bind/3:"), nonceBytes, info.bankPubkey, sha256(ephBytes), sha256(info.pqBytes))),
  );

  const claims = verifyRs256Jwt(att.token, opts.jwks);
  if (claims.iss !== TEE_EXPECTED_ISSUER) fail("E_ISSUER", "Unexpected attestation JWT issuer");
  const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audList.includes(opts.expectedAudience)) fail("E_AUDIENCE", "Unexpected attestation JWT audience");
  const iat = reqSafeInt(claims.iat, 0, Number.MAX_SAFE_INTEGER, "E_TIME", "JWT.iat");
  const exp = reqSafeInt(claims.exp, 0, Number.MAX_SAFE_INTEGER, "E_TIME", "JWT.exp");
  if (exp <= iat) fail("E_TIME", "JWT exp must follow iat");
  if (exp <= opts.nowTs - opts.clockSkewSec) fail("E_EXPIRED", "Hardware attestation JWT expired");
  if (iat > opts.nowTs + opts.clockSkewSec) fail("E_NOT_YET_VALID", "Hardware attestation JWT is not yet valid");
  if (claims.hwmodel !== opts.expectedHwmodel) fail("E_HWMODEL", "Unexpected hardware model in attestation JWT");
  if (claims.swname !== TEE_EXPECTED_SWNAME) fail("E_SWNAME", "CONFIDENTIAL_SPACE swname required");
  if (claims.secboot !== true) fail("E_SECBOOT", "Hardware secboot must be true");
  if (claims.dbgstat !== TEE_EXPECTED_DBGSTAT) fail("E_DBGSTAT", "Debug state must be disabled-since-boot");
  if (claims.submods?.container?.image_digest !== opts.expectedImageDigest) {
    fail("E_DIGEST", "Attested container image_digest mismatch against pinned digest");
  }
  const eatNonces = Array.isArray(claims.eat_nonce) ? claims.eat_nonce : [claims.eat_nonce];
  if (!eatNonces.includes(bindingHash)) {
    fail("E_BINDING", "valun-tee-bind/3 hash missing from attestation JWT eat_nonce");
  }

  const sr = att.state_receipt;
  if (!isPlainObject(sr) || sr.schema !== STATE_RECEIPT_SCHEMA_V2 || sr.l1_anchor_verified !== true) {
    fail("E_STATE_RECEIPT", "Signed valun-tee-state-receipt/2 required");
  }
  const srMsg = buildStateReceiptV2Message(sr);
  const srSig = reqHex(sr.signature_hex, 65, "E_STATE_RECEIPT", "state_receipt.signature_hex");
  const ephHex = toHex(ephBytes);
  const nonceHex = toHex(nonceBytes);
  if (
    sr.caller_nonce_hex.toLowerCase() !== nonceHex ||
    sr.peer_pubkey_hex.toLowerCase() !== bankPkHex ||
    sr.ephemeral_pubkey_hex.toLowerCase() !== ephHex ||
    sr.audience !== opts.expectedAudience ||
    sr.issued_at > opts.nowTs + opts.clockSkewSec ||
    sr.issued_at < opts.nowTs - 300 - opts.clockSkewSec ||
    !schnorrVerify(srSig, srMsg, ephBytes)
  ) {
    fail("E_STATE_RECEIPT", "Invalid or stale ephemeral Schnorr signature on state receipt");
  }

  return {
    ok: true,
    hwmodel: opts.expectedHwmodel,
    imageDigest: opts.expectedImageDigest,
    bindingFormula: "valun-tee-bind/3",
    bindingHash,
    peerPubkeyHex: bankPkHex,
    peerPubkeyBytes: info.bankPubkey,
    ephemeralPubkeyHex: ephHex,
    pqHybridPubkeySha256: toHex(sha256(info.pqBytes)),
    stateReceipt: sr,
  };
}

// ---------------------------------------------------------------------------
// 5. Gate 3: Zero-RPC Header-Chain Reserve Proof Verifier
// ---------------------------------------------------------------------------

function vlqEncode(num) {
  let v = BigInt(reqSafeInt(num, 0, Number.MAX_SAFE_INTEGER, "E_HEADER_FORMAT", "VLQ integer"));
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Uint8Array.from(out);
}

function decodeCompactNBits(nbits4) {
  const size = nbits4[0];
  const signBit = nbits4[1] & 0x80;
  const word = ((nbits4[1] & 0x7f) << 16) | (nbits4[2] << 8) | nbits4[3];
  if (signBit !== 0 || word === 0 || size === 0 || size > 32) {
    fail("E_NBITS_INVALID", "Malformed compact difficulty target");
  }
  const wBig = BigInt(word);
  const target = size >= 3 ? wBig << BigInt(8 * (size - 3)) : wBig >> BigInt(8 * (3 - size));
  if (target <= 0n || target >= UINT256_ONE) fail("E_NBITS_INVALID", "Compact target outside uint256 range");
  return target;
}

function verifyPowHeader(header, powN, maxTarget) {
  if (!isPlainObject(header)) fail("E_HEADER_FORMAT", "Header must be an object");
  const version = reqSafeInt(header.version, 2, 3, "E_HEADER_VERSION", "header.version");
  const parentId = reqHex(header.parent_id_hex, 32, "E_HEADER_FORMAT", "parent_id_hex");
  const adRoot = reqHex(header.ad_proofs_root_hex, 32, "E_HEADER_FORMAT", "ad_proofs_root_hex");
  const txRoot = reqHex(header.transactions_root_hex, 32, "E_HEADER_FORMAT", "transactions_root_hex");
  const stateRoot = reqHex(header.state_root_hex, 33, "E_HEADER_FORMAT", "state_root_hex");
  const extHash = reqHex(header.extension_hash_hex, 32, "E_HEADER_FORMAT", "extension_hash_hex");
  const nbits4 = reqHex(header.nbits_hex, 4, "E_NBITS_INVALID", "nbits_hex");
  const votes = reqHex(header.votes_hex, 3, "E_HEADER_FORMAT", "votes_hex");
  const timestamp = reqSafeInt(header.timestamp, 0, Number.MAX_SAFE_INTEGER, "E_HEADER_FORMAT", "header.timestamp");
  const height = reqSafeInt(header.height, 0, 0xffffffff, "E_HEADER_FORMAT", "header.height");
  const minerPk = reqHex(header.miner_pk_hex, 33, "E_MINER_PUBKEY", "miner_pk_hex");
  assertSecp256k1Compressed(minerPk, "E_MINER_PUBKEY", makeErr);
  const nonce8 = reqHex(header.nonce_hex, 8, "E_HEADER_FORMAT", "nonce_hex");

  const target = decodeCompactNBits(nbits4);
  if (target > maxTarget) {
    fail("E_DIFFICULTY_TOO_LOW", `Header target exceeds pinned max target at height ${height}`);
  }

  const withoutPow = concatBytes(
    Uint8Array.of(version),
    parentId,
    adRoot,
    txRoot,
    stateRoot,
    vlqEncode(timestamp),
    extHash,
    nbits4,
    vlqEncode(height),
    votes,
    Uint8Array.of(0),
  );
  const computedIdHex = toHex(blake2b256(concatBytes(withoutPow, minerPk, nonce8)));
  if (toHex(reqHex(header.id_hex, 32, "E_HEADER_ID_MISMATCH", "id_hex")) !== computedIdHex) {
    fail("E_HEADER_ID_MISMATCH", `Header ID mismatch at height ${height}`);
  }

  const msg32 = blake2b256(withoutPow);
  const nBig = BigInt(powN);
  const tableInput = new Uint8Array(8 + POW_M_PAD.byteLength);
  tableInput.set(uint32Be(height >>> 0), 4);
  tableInput.set(POW_M_PAD, 8);

  const e = blake2b256(concatBytes(msg32, nonce8));
  const iBase = Number(bytesToBigIntBe(e.subarray(24, 32)) % nBig);
  tableInput.set(uint32Be(iBase), 0);
  const fBase = blake2b256(tableInput).subarray(1, 32);

  const seedHash = blake2b256(concatBytes(fBase, msg32, nonce8));
  const ext64 = concatBytes(seedHash, seedHash);
  let sum = 0n;
  for (let r = 0; r < POW_K; r++) {
    const j = Number(BigInt(readUint32Be(ext64, r)) % nBig);
    tableInput.set(uint32Be(j), 0);
    sum += bytesToBigIntBe(blake2b256(tableInput).subarray(1, 32));
  }
  if (sum >= UINT256_ONE) fail("E_POW_OVERFLOW", "PoW accumulator overflowed uint256");
  const hit = bytesToBigIntBe(blake2b256(bigIntToBytes32Be(sum)));
  if (hit >= target) fail("E_POW_INVALID", `Header PoW verification failed at height ${height}`);

  let level = 0;
  if (hit === 0n) {
    level = 255;
  } else {
    while (hit << BigInt(level + 1) < target && level < 255) level++;
  }
  return {
    idHex: computedIdHex,
    parentIdHex: toHex(parentId),
    height,
    timestamp,
    extensionHashHex: toHex(extHash),
    stateRootHex: toHex(stateRoot),
    target,
    difficulty: UINT256_ONE / target,
    level,
  };
}

function checkRetargetBounds(prev, cur) {
  const epPrev = Math.floor(prev.height / EPOCH_LENGTH);
  const epCur = Math.floor(cur.height / EPOCH_LENGTH);
  if (epPrev === epCur) {
    if (prev.target !== cur.target) fail("E_DIFFICULTY_RETARGET_INVALID", "Intra-epoch target mutation forbidden");
  } else {
    const shift = BigInt(Math.min(epCur - epPrev, 128));
    if (cur.target > prev.target << shift || prev.target > cur.target << shift) {
      fail("E_DIFFICULTY_RETARGET_INVALID", "Cross-epoch difficulty retarget out of bounds");
    }
  }
}

function verifyReserveProof(reserveBundle, pinnedPolicy, stateReceipt, expectedBankPubkeyHex) {
  if (!isPlainObject(reserveBundle) || !isPlainObject(reserveBundle.proof)) {
    fail("E_BUNDLE_FORMAT", "Malformed reserve proof bundle");
  }
  if (!isPlainObject(pinnedPolicy)) {
    fail("E_POLICY_REQUIRED", "Pinned reservePolicy object is required");
  }
  const allowSynthetic = pinnedPolicy.allow_synthetic_bundle === true;
  if (
    !allowSynthetic &&
    (reserveBundle.live_l1_chain_backed !== true || reserveBundle.mode === "synthetic_self_contained")
  ) {
    fail("E_SYNTHETIC_BUNDLE", "Synthetic or non-live reserve proof rejected under production policy");
  }

  const proof = reserveBundle.proof;
  const prefix = proof.prefix;
  const suffix = proof.suffix;
  const interlinks = proof.interlink_proofs ?? [];
  if (!Array.isArray(prefix) || prefix.length === 0 || !Array.isArray(suffix) || suffix.length === 0 || !Array.isArray(interlinks)) {
    fail("E_PROOF_EMPTY", "Reserve proof prefix and suffix must be non-empty arrays");
  }

  const genesisId = toHex(reqHex(pinnedPolicy.genesis_id, 32, "E_GENESIS_POLICY", "genesis_id"));
  const powN = reqSafeInt(pinnedPolicy.pow_n ?? pinnedPolicy["autolykos_n"], 1024, Number.MAX_SAFE_INTEGER, "E_POLICY_INVALID", "pow_n");
  const expectedScriptHash = toHex(
    reqHex(pinnedPolicy.expected_script_hash ?? pinnedPolicy["expected_ergo_tree_hash"], 32, "E_POLICY_INVALID", "expected_script_hash"),
  );
  const mParam = reqSafeInt(pinnedPolicy.m ?? 6, 1, 1024, "E_POLICY_INVALID", "m");
  const kParam = reqSafeInt(pinnedPolicy.k ?? 1, 1, 1024, "E_POLICY_INVALID", "k");
  const minConfs = reqSafeInt(pinnedPolicy.min_confirmations ?? 2, 0, 100_000, "E_POLICY_INVALID", "min_confirmations");
  const maxAge = reqSafeInt(pinnedPolicy.max_anchor_age_blocks ?? 30, -1, 1_000_000, "E_POLICY_INVALID", "max_anchor_age_blocks");
  const minWork = parseBigIntStrict(pinnedPolicy.min_cumulative_work ?? "1", 0n, null, "E_POLICY_INVALID", "min_cumulative_work");
  if (suffix.length < kParam) fail("E_SUFFIX_TOO_SHORT", `Suffix length ${suffix.length} < k=${kParam}`);

  const maxTargetNbits = String(pinnedPolicy.max_target_nbits_hex ?? DEFAULT_MAX_TARGET_NBITS_HEX);
  const maxTarget = decodeCompactNBits(reqHex(maxTargetNbits, 4, "E_POLICY_INVALID", "max_target_nbits_hex"));
  const minHdrDiff = UINT256_ONE / maxTarget;
  const minScore = parseBigIntStrict(
    pinnedPolicy.min_superchain_score ?? pinnedPolicy["min_nipopow_score"] ?? BigInt(mParam) * minHdrDiff,
    0n,
    null,
    "E_POLICY_INVALID",
    "min_superchain_score",
  );

  const prefixMeta = [];
  let cumulativeWork = 0n;
  for (let i = 0; i < prefix.length; i++) {
    const meta = verifyPowHeader(prefix[i], powN, maxTarget);
    if (i === 0) {
      if (meta.height !== 0 || meta.idHex !== genesisId) {
        fail("E_GENESIS_MISMATCH", "Reserve proof prefix[0] diverges from pinned genesis_id");
      }
    } else {
      const prev = prefixMeta.at(-1);
      if (meta.height <= prev.height || meta.timestamp <= prev.timestamp) {
        fail("E_PREFIX_ORDER", "Reserve proof prefix heights and timestamps must strictly ascend");
      }
      checkRetargetBounds(prev, meta);
    }
    prefixMeta.push(meta);
    cumulativeWork += meta.difficulty;
  }

  const suffixMeta = [];
  for (let j = 0; j < suffix.length; j++) {
    const meta = verifyPowHeader(suffix[j], powN, maxTarget);
    if (j === 0) {
      const prev = prefixMeta.at(-1);
      if (meta.height <= prev.height || meta.timestamp <= prev.timestamp) {
        fail("E_SUFFIX_ORDER", "Reserve proof suffix[0] must strictly follow prefix[-1]");
      }
      checkRetargetBounds(prev, meta);
    } else {
      const prev = suffixMeta.at(-1);
      if (meta.height !== prev.height + 1) fail("E_SUFFIX_HEIGHT_GAP", "Non-contiguous suffix header height");
      if (meta.parentIdHex !== prev.idHex) fail("E_SUFFIX_LINK_BROKEN", "Broken suffix parent header link");
      if (meta.timestamp <= prev.timestamp) fail("E_SUFFIX_TIMESTAMP", "Non-monotonic suffix timestamp");
      checkRetargetBounds(prev, meta);
    }
    suffixMeta.push(meta);
    cumulativeWork += meta.difficulty;
  }

  const interlinkMap = new Map();
  for (const ip of interlinks) {
    if (isPlainObject(ip) && Number.isSafeInteger(ip.from_height) && typeof ip.from_header_id_hex === "string") {
      interlinkMap.set(`${ip.from_height}:${ip.from_header_id_hex.toLowerCase()}`, ip);
    }
  }
  const spine = [...prefixMeta, suffixMeta[0]];
  for (let pos = 1; pos < spine.length; pos++) {
    const prev = spine[pos - 1];
    const cur = spine[pos];
    if (cur.parentIdHex === prev.idHex) continue;
    const ip = interlinkMap.get(`${cur.height}:${cur.idHex}`);
    if (!ip || String(ip.to_header_id_hex ?? "").toLowerCase() !== prev.idHex) {
      fail("E_INTERLINK_MISSING", `Missing interlink Merkle branch from height ${cur.height}`);
    }
    const lvl = reqSafeInt(ip.level, 0, 255, "E_INTERLINK_LEVEL_INVALID", "interlink.level");
    if (prev.height > 0) {
      if (lvl < 1 || prev.level < lvl) fail("E_INTERLINK_LEVEL_INVALID", "Target block does not meet claimed level");
    } else if (lvl !== 0) {
      fail("E_INTERLINK_LEVEL_INVALID", "Genesis pointer must use level 0");
    }
    const lkey = reqHex(ip.leaf_key_hex, 2, "E_INTERLINK_MERKLE_INVALID", "leaf_key_hex");
    const lval = reqHex(ip.leaf_value_hex, 32, "E_INTERLINK_MERKLE_INVALID", "leaf_value_hex");
    if (lkey[0] !== 0x01 || lkey[1] !== lvl || toHex(lval) !== prev.idHex) {
      fail("E_INTERLINK_MERKLE_INVALID", "Interlink extension leaf mismatch");
    }
    let curHash = blake2b256(concatBytes(Uint8Array.of(0x00, lkey.byteLength), lkey, Uint8Array.of(lval.byteLength), lval));
    if (!Array.isArray(ip.siblings)) fail("E_INTERLINK_MERKLE_INVALID", "Interlink siblings must be an array");
    for (const step of ip.siblings) {
      if (!isPlainObject(step) || (step.side !== "L" && step.side !== "R")) {
        fail("E_INTERLINK_MERKLE_INVALID", "Invalid interlink Merkle step");
      }
      const sh = reqHex(step.hash_hex, 32, "E_INTERLINK_MERKLE_INVALID", "sibling");
      curHash =
        step.side === "R"
          ? blake2b256(concatBytes(Uint8Array.of(0x01), curHash, sh))
          : blake2b256(concatBytes(Uint8Array.of(0x01), sh, curHash));
    }
    if (toHex(curHash) !== cur.extensionHashHex) {
      fail("E_INTERLINK_MERKLE_INVALID", "Interlink Merkle branch does not match header extension hash");
    }
  }

  let maxLvl = 0;
  for (let i = 1; i < prefixMeta.length; i++) if (prefixMeta[i].level > maxLvl) maxLvl = prefixMeta[i].level;
  let bestScore = 0n;
  for (let mu = 0; mu <= maxLvl; mu++) {
    const matching = prefixMeta.slice(1).filter((h) => h.level >= mu);
    if (matching.length >= mParam) {
      let minD = matching[0].difficulty;
      for (const h of matching) if (h.difficulty < minD) minD = h.difficulty;
      const sc = BigInt(matching.length) * (1n << BigInt(mu)) * minD;
      if (sc > bestScore) bestScore = sc;
    }
  }
  if (cumulativeWork < minWork || bestScore < minScore) {
    fail("E_INSUFFICIENT_WORK", "Reserve proof cumulative work or superchain score below pinned floor");
  }

  const anchor = proof.anchor_proof;
  if (!isPlainObject(anchor)) fail("E_ANCHOR_MISSING", "Missing anchor_proof in reserve bundle");
  const anchorH = reqSafeInt(anchor.anchor_height, 0, 0xffffffff, "E_ANCHOR_MISSING", "anchor_height");
  const anchorBh = toHex(reqHex(anchor.anchor_block_hash, 32, "E_ANCHOR_MISSING", "anchor_block_hash"));
  const matchedSuffix = suffixMeta.find((s) => s.height === anchorH);
  if (!matchedSuffix || matchedSuffix.idHex !== anchorBh) {
    fail("E_ANCHOR_NOT_IN_SUFFIX", "Anchor block not found inside verified suffix");
  }
  const tipMeta = suffixMeta.at(-1);
  const confs = tipMeta.height - anchorH;
  if (confs < minConfs) fail("E_INSUFFICIENT_CONFIRMATIONS", `Anchor confirmations ${confs} < required ${minConfs}`);
  if (maxAge >= 0 && confs > maxAge) fail("E_ANCHOR_STALE", "Anchor age exceeds max_anchor_age_blocks");

  const recordIdBytes = reqHex(anchor.vault_box_id_hex, 32, "E_VAULT_BOX_MISMATCH", "vault record id");
  const recordBytes = reqHex(anchor.vault_box_bytes_hex, 185, "E_VAULT_BOX_MISMATCH", "vault record bytes");
  if (recordBytes[0] !== 0xe6 || !bytesEqualConstTime(blake2b256(recordBytes), recordIdBytes)) {
    fail("E_VAULT_BOX_MISMATCH", "Vault record bytes do not hash to declared record id");
  }
  if (toHex(recordBytes.subarray(9, 41)) !== expectedScriptHash) {
    fail("E_VAULT_TREE_MISMATCH", "Vault script hash diverges from pinned policy hash");
  }
  if (recordBytes[45] < 1 || bytesToBigIntBe(recordBytes.subarray(78, 86)) !== 1n) {
    fail("E_VAULT_BOX_MISMATCH", "Vault record missing singleton NFT amount of 1");
  }
  const vaultNftHex = toHex(recordBytes.subarray(46, 78));
  const bankHotBytes = recordBytes.subarray(86, 119);
  assertSecp256k1Compressed(bankHotBytes, "E_HOTKEY_MISMATCH", makeErr);
  const bankHotHex = toHex(bankHotBytes);
  const vaultR8Hex = toHex(recordBytes.subarray(119, 151));

  const dictProof = anchor["avl_proof"];
  if (!isPlainObject(dictProof) || dictProof.found !== true || !Array.isArray(dictProof.path)) {
    fail("E_STATEROOT_PROOF_INVALID", "Malformed authenticated dictionary state root proof");
  }
  const lkey32 = reqHex(dictProof.leaf_key_hex, 32, "E_STATEROOT_PROOF_INVALID", "leaf_key_hex");
  const lnext32 = reqHex(dictProof.leaf_next_key_hex, 32, "E_STATEROOT_PROOF_INVALID", "leaf_next_key_hex");
  const lvalB = reqHex(dictProof.leaf_value_hex, 185, "E_STATEROOT_PROOF_INVALID", "leaf_value_hex");
  const treeH = reqSafeInt(dictProof.tree_height, 0, 255, "E_STATEROOT_PROOF_INVALID", "tree_height");
  if (!bytesEqualConstTime(lkey32, recordIdBytes) || compareBytesLex(lkey32, lnext32) >= 0 || !bytesEqualConstTime(lvalB, recordBytes)) {
    fail("E_STATEROOT_PROOF_INVALID", "State proof leaf does not bind exact vault record");
  }
  let curLbl = blake2b256(concatBytes(Uint8Array.of(0x00), lkey32, lvalB, lnext32));
  for (const step of dictProof.path) {
    if (!isPlainObject(step) || (step.side !== "L" && step.side !== "R") || ![-1, 0, 1].includes(step.balance)) {
      fail("E_STATEROOT_PROOF_INVALID", "Invalid authenticated dictionary internal step");
    }
    const sib32 = reqHex(step.sibling_hex, 32, "E_STATEROOT_PROOF_INVALID", "sibling_hex");
    const balB = step.balance & 0xff;
    curLbl =
      step.side === "L"
        ? blake2b256(concatBytes(Uint8Array.of(0x01, balB), curLbl, sib32))
        : blake2b256(concatBytes(Uint8Array.of(0x01, balB), sib32, curLbl));
  }
  if (toHex(concatBytes(curLbl, Uint8Array.of(treeH))) !== matchedSuffix.stateRootHex) {
    fail("E_STATEROOT_PROOF_INVALID", "Reconstructed state digest does not match verified header state root");
  }

  if (bankHotHex !== expectedBankPubkeyHex.toLowerCase()) {
    fail("E_HOTKEY_ROTATED_OR_MISMATCH", "Vault signing key diverges from attested enclave PeerCard key");
  }
  if (vaultNftHex !== String(stateReceipt.l1_vault_nft_id ?? "").toLowerCase()) {
    fail("E_L1_VAULT_MISMATCH", "Vault NFT identifier diverges from state receipt");
  }
  if (vaultR8Hex !== String(stateReceipt.l1_vault_r8_hex ?? "").toLowerCase()) {
    fail("E_L1_STATE_ROLLBACK", "Vault state commitment diverges from state receipt");
  }
  const srRoot = String(stateReceipt.state_root_hex ?? "").toLowerCase();
  if (vaultR8Hex === "00".repeat(32)) {
    if (srRoot.slice(0, 64) !== EMPTY_STATE_DIGEST32_HEX) {
      fail("E_L1_STATE_ROLLBACK", "Zero genesis commitment requires empty initial state root");
    }
  } else if (srRoot.slice(0, 64) !== vaultR8Hex) {
    fail("E_L1_STATE_ROLLBACK", "State receipt root diverges from verified vault commitment");
  }
  if (Number(stateReceipt.l1_anchor_height) !== anchorH || String(stateReceipt.l1_anchor_block_hash ?? "").toLowerCase() !== anchorBh) {
    fail("E_L1_BLOCK_HASH_MISMATCH", "State receipt anchor block diverges from reserve proof anchor");
  }

  return {
    ok: true,
    zeroRpc: true,
    tipHeight: tipMeta.height,
    anchorHeight: anchorH,
    anchorBlockHash: anchorBh,
    confirmations: confs,
    prefixHeaders: prefixMeta.length,
    suffixHeaders: suffixMeta.length,
    cumulativeWork: cumulativeWork.toString(10),
    superchainScore: bestScore.toString(10),
    vaultNftIdHex: vaultNftHex,
    bankHotPubkeyHex: bankHotHex,
    vaultCommitmentHex: vaultR8Hex,
  };
}

// ---------------------------------------------------------------------------
// 6. Gate 4: Binary Authenticated Dictionary Lookup, Warranty & Slot 4 ZK
// ---------------------------------------------------------------------------

function verifyBinaryDictLookup(rootDigest33, queryKey32, proofBytes) {
  if (!(rootDigest33 instanceof Uint8Array) || rootDigest33.byteLength !== 33) {
    fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Revocation root digest must be 33 bytes");
  }
  if (!(proofBytes instanceof Uint8Array) || proofBytes.byteLength < 2) {
    fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated binary revocation lookup proof");
  }
  const expectedRoot32 = rootDigest33.subarray(0, 32);
  const expectedHeight = rootDigest33[32];
  let pos = 0;
  const n = proofBytes.byteLength;
  const stack = [];
  let prevLeafAvail = false;
  let prevNextKey = null;
  let hitEnd = false;

  while (pos < n) {
    const tag = proofBytes[pos++];
    if (tag === 4) {
      hitEnd = true;
      break;
    }
    if (tag === 3) {
      if (pos + 32 > n) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated label stub in lookup proof");
      stack.push({ kind: "label", label: proofBytes.subarray(pos, pos + 32) });
      pos += 32;
      prevLeafAvail = false;
    } else if (tag === 2) {
      let key;
      if (!prevLeafAvail) {
        if (pos + 32 > n) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated leaf key in lookup proof");
        key = proofBytes.subarray(pos, pos + 32);
        pos += 32;
      } else {
        key = prevNextKey;
      }
      if (pos + 32 > n) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated leaf next key in lookup proof");
      const nextKey = proofBytes.subarray(pos, pos + 32);
      pos += 32;
      if (compareBytesLex(key, nextKey) >= 0) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Leaf violates key < nextKey invariant");
      if (pos + 4 > n) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated leaf value length");
      const vlen = readUint32Be(proofBytes, pos);
      pos += 4;
      if (vlen > n - pos) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated leaf value in lookup proof");
      const val = proofBytes.subarray(pos, pos + vlen);
      pos += vlen;
      const lbl = blake2b256(concatBytes(Uint8Array.of(0x00), key, val, nextKey));
      stack.push({ kind: "leaf", key, nextKey, value: val, label: lbl });
      prevNextKey = nextKey;
      prevLeafAvail = true;
    } else if (tag === 0 || tag === 1 || tag === 0xff) {
      if (stack.length < 2) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Internal node underflowed proof stack");
      const right = stack.pop();
      const left = stack.pop();
      const lbl = blake2b256(concatBytes(Uint8Array.of(0x01, tag), left.label, right.label));
      stack.push({ kind: "internal", left, right, label: lbl });
    } else {
      fail("E_SLOT4_REVOCATION_PROOF_INVALID", `Illegal lookup proof tag 0x${tag.toString(16)}`);
    }
  }
  if (!hitEnd || stack.length !== 1) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Malformed revocation lookup proof structure");
  const rootNode = stack[0];
  if (!bytesEqualConstTime(rootNode.label, expectedRoot32)) {
    fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Reconstructed revocation root digest mismatch");
  }
  const directions = proofBytes.subarray(pos);
  let cur = rootNode;
  let bitIdx = 0;
  const maxDepth = expectedHeight * 2 + 2;
  while (cur.kind === "internal") {
    if (bitIdx > maxDepth) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Lookup path exceeded balanced height");
    const byteIdx = bitIdx >> 3;
    if (byteIdx >= directions.byteLength) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Truncated direction bits in lookup proof");
    const wentLeft = ((directions[byteIdx] >> (bitIdx & 7)) & 1) === 1;
    bitIdx++;
    cur = wentLeft ? cur.left : cur.right;
  }
  if (expectedHeight === 0 && bitIdx !== 0) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Height-0 tree cannot consume direction bits");
  if (directions.byteLength !== (bitIdx + 7) >> 3) fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Trailing bytes after direction stream");
  if (cur.kind !== "leaf") fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Lookup walk ended at pruned label stub");
  if (compareBytesLex(cur.key, queryKey32) === 0) return { found: true, value: cur.value };
  if (compareBytesLex(cur.key, queryKey32) < 0 && compareBytesLex(queryKey32, cur.nextKey) < 0) {
    return { found: false, value: null };
  }
  fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Reached leaf interval does not cover query key");
}

function parseScalarHex(hexStr, label) {
  const raw = reqHex(hexStr, 32, "E_SLOT4_PROOF_INVALID", label);
  const v = bytesToBigIntBe(raw);
  if (v < 0n || v >= SECP_N) fail("E_SLOT4_PROOF_INVALID", `${label} exceeds curve order`);
  return v;
}

function verifyDlog(proofObj, targetBytes, contextBytes) {
  if (!isPlainObject(proofObj)) return false;
  const e = parseScalarHex(proofObj.eHex, "dlog.e");
  const z = parseScalarHex(proofObj.zHex, "dlog.z");
  if (e < 1n) return false;
  const targetPt = decodePoint(targetBytes, "E_SLOT4_PROOF_INVALID", makeErr);
  const lhs = pointSub(pointMul(z, SECP_G), pointMul(e, targetPt));
  if (lhs === null) return false;
  return (
    hashScalarCredit("valun/v20/zk-credit/dlog-chal/1", G_BYTES, targetBytes, encodePoint(lhs), contextBytes) === e
  );
}

function verifyDhtTuple(proofObj, gPt, gBytes, hPt, hBytes, uBytes, vBytes, contextBytes) {
  if (!isPlainObject(proofObj)) return false;
  const e = parseScalarHex(proofObj.eHex, "dht.e");
  const z = parseScalarHex(proofObj.zHex, "dht.z");
  if (e < 1n) return false;
  const uPt = decodePoint(uBytes, "E_SLOT4_PROOF_INVALID", makeErr);
  const vPt = decodePoint(vBytes, "E_SLOT4_PROOF_INVALID", makeErr);
  const t1 = pointSub(pointMul(z, gPt), pointMul(e, uPt));
  const t2 = pointSub(pointMul(z, hPt), pointMul(e, vPt));
  if (t1 === null || t2 === null) return false;
  return (
    hashScalarCredit(
      "valun/v20/zk-credit/dht-chal/1",
      gBytes,
      hBytes,
      uBytes,
      vBytes,
      encodePoint(t1),
      encodePoint(t2),
      contextBytes,
    ) === e
  );
}

function verifyCds94Or(proofObj, targetBytesList, contextBytes) {
  if (!isPlainObject(proofObj)) return false;
  const chals = proofObj.challengesHex;
  const resps = proofObj.responsesHex;
  const rLen = targetBytesList.length;
  if (!Array.isArray(chals) || !Array.isArray(resps) || rLen === 0 || chals.length !== rLen || resps.length !== rLen) {
    return false;
  }
  const commits = [];
  let sumE = 0n;
  for (let j = 0; j < rLen; j++) {
    const ej = parseScalarHex(chals[j], "cds94.e");
    const zj = parseScalarHex(resps[j], "cds94.z");
    const tj = decodePoint(targetBytesList[j], "E_SLOT4_PROOF_INVALID", makeErr);
    const aj = pointSub(pointMul(zj, SECP_G), pointMul(ej, tj));
    if (aj === null) return false;
    commits.push(encodePoint(aj));
    sumE = (sumE + ej) % SECP_N;
  }
  const eMaster = hashScalarCredit(
    "valun/v20/cds94/master/1",
    concatBytes(...targetBytesList),
    concatBytes(...commits),
    contextBytes,
  );
  return sumE === eMaster;
}

function verifyExcessRange8(rangeObj, cExcessBytes, contextBytes) {
  if (!isPlainObject(rangeObj)) return false;
  const { H_COUNT } = getCreditGenerators();
  const bitCommits = rangeObj.bitCommitmentsHex;
  const bitProofs = rangeObj.bitOrProofs;
  if (!Array.isArray(bitCommits) || !Array.isArray(bitProofs) || bitCommits.length !== 8 || bitProofs.length !== 8) {
    return false;
  }
  let acc = null;
  for (let idx = 0; idx < 8; idx++) {
    const shift = 7 - idx;
    const bkBytes = reqHex(bitCommits[idx], 33, "E_SLOT4_PROOF_INVALID", "bitCommitment");
    const bkPt = decodePoint(bkBytes, "E_SLOT4_PROOF_INVALID", makeErr);
    const bkMinusH = pointSub(bkPt, H_COUNT);
    if (bkMinusH === null) return false;
    if (!verifyCds94Or(bitProofs[idx], [bkBytes, encodePoint(bkMinusH)], concatBytes(contextBytes, Uint8Array.of(shift)))) {
      return false;
    }
    acc = acc === null ? bkPt : pointAdd(pointAdd(acc, acc), bkPt);
  }
  return acc !== null && bytesEqualConstTime(encodePoint(acc), cExcessBytes);
}

function verifyWarrantyDescriptor(warrantyObj, { expectedQuorumPubkeyHex, expectedVaultNftIdHex, currentHeight }) {
  if (!isPlainObject(warrantyObj) || warrantyObj.schema !== WARRANTY_DESCRIPTOR_SCHEMA) {
    fail("E_WARRANTY", "Invalid warrantyDescriptor schema");
  }
  if (warrantyObj.httpHeaderName !== "X-Valun-Warranty") {
    fail("E_WARRANTY", "httpHeaderName must equal 'X-Valun-Warranty'");
  }
  if (typeof warrantyObj.httpHeaderValue !== "string" || warrantyObj.httpHeaderValue.length !== 280) {
    fail("E_WARRANTY", "X-Valun-Warranty must be 280 canonical base64url characters");
  }
  const raw210 = base64UrlDecodeStrict(warrantyObj.httpHeaderValue, makeErr, "E_WARRANTY");
  if (raw210.byteLength !== 210) fail("E_WARRANTY", "Decoded X-Valun-Warranty must be 210 bytes");

  const vaultNft = raw210.subarray(0, 32);
  const body113 = raw210.subarray(32, 145);
  const warrantId = raw210.subarray(32, 64);
  const claimantPk = raw210.subarray(64, 97);
  const payoutCap = bytesToBigIntBe(raw210.subarray(97, 105));
  const expiryH = bytesToBigIntBe(raw210.subarray(105, 113));
  const predHash = raw210.subarray(113, 145);
  const sig65 = raw210.subarray(145, 210);

  assertSecp256k1Compressed(claimantPk, "E_WARRANTY", makeErr);
  const pinnedQuorum = reqHex(expectedQuorumPubkeyHex, 33, "E_POLICY_INVALID", "expectedQuorumPubkeyHex");
  assertSecp256k1Compressed(pinnedQuorum, "E_POLICY_INVALID", makeErr);
  if (String(warrantyObj.frostQuorumPubkeyHex ?? "").toLowerCase() !== toHex(pinnedQuorum)) {
    fail("E_WARRANTY", "Warranty quorum pubkey diverges from pinned policy key");
  }
  if (toHex(vaultNft) !== expectedVaultNftIdHex.toLowerCase()) {
    fail("E_WARRANTY", "Warranty vault ID diverges from verified reserve proof");
  }
  if (warrantId.every((b) => b === 0) || warrantId.every((b) => b === 0xff)) {
    fail("E_WARRANTY", "Warrant identifier cannot equal sentinel value");
  }
  const wireCap = warrantyObj["payoutCapNanoerg"] ?? warrantyObj.payoutCap;
  const wireExpiry = warrantyObj.expiryHeight;
  const wireCapBig =
    typeof wireCap === "number" && Number.isSafeInteger(wireCap) && wireCap >= 0
      ? BigInt(wireCap)
      : typeof wireCap === "string" && /^\d+$/.test(wireCap)
        ? BigInt(wireCap)
        : -1n;
  const wireExpiryBig =
    typeof wireExpiry === "number" && Number.isSafeInteger(wireExpiry) && wireExpiry >= 0
      ? BigInt(wireExpiry)
      : typeof wireExpiry === "string" && /^\d+$/.test(wireExpiry)
        ? BigInt(wireExpiry)
        : -1n;
  if (
    String(warrantyObj.vaultNftIdHex ?? "").toLowerCase() !== toHex(vaultNft) ||
    String(warrantyObj.warrantIdHex ?? "").toLowerCase() !== toHex(warrantId) ||
    String(warrantyObj.claimantPubkeyHex ?? "").toLowerCase() !== toHex(claimantPk) ||
    wireCapBig !== payoutCap ||
    wireExpiryBig !== expiryH ||
    String(warrantyObj.activePredicateHashHex ?? "").toLowerCase() !== toHex(predHash)
  ) {
    fail("E_WARRANTY", "Warranty descriptor metadata diverges from signed 210 B payload");
  }
  const activePred = warrantyObj.activePredicate;
  if (typeof activePred !== "string" || !Object.hasOwn(SLOT3_PREDICATE_HASHES, activePred)) {
    fail("E_WARRANTY", "Unrecognized active warranty predicate");
  }
  if (toHex(predHash) !== SLOT3_PREDICATE_HASHES[activePred]) {
    fail("E_WARRANTY", "Warranty predicate hash diverges from pinned manifest");
  }
  const predMap = warrantyObj.slot3Predicates;
  const entries = Object.entries(SLOT3_PREDICATE_HASHES);
  if (
    !isPlainObject(predMap) ||
    Object.keys(predMap).length !== entries.length ||
    entries.some(([k, v]) => String(predMap[k] ?? "").toLowerCase() !== v)
  ) {
    fail("E_WARRANTY", "Warranty predicate table diverges from canonical manifest");
  }
  const blast = warrantyObj.blastRadius;
  if (
    !isPlainObject(blast) ||
    blast.disputeEpochBlocks !== 720 ||
    blast.graceBlocks !== 2160 ||
    blast.optionDeferBlocks !== 5040
  ) {
    fail("E_WARRANTY", "Invalid warranty blast-radius epoch constants");
  }
  const maxEpCap = BigInt(
    reqSafeInt(blast["maxEpochCapNanoerg"] ?? blast.maxEpochCap, 100_000, Number.MAX_SAFE_INTEGER, "E_WARRANTY", "maxEpochCap"),
  );
  const epPaid = BigInt(
    reqSafeInt(blast["epochPaidNanoerg"] ?? blast.epochPaid, 0, Number(maxEpCap), "E_WARRANTY", "epochPaid"),
  );
  if (payoutCap < 100_000n || payoutCap % 100_000n !== 0n || payoutCap > maxEpCap) {
    fail("E_WARRANTY", "Warranty payout cap is out of bounds or exceeds rolling epoch cap");
  }
  if (BigInt(currentHeight) > expiryH) {
    fail("E_WARRANTY_SIGNATURE", "Warranty has expired at current height");
  }
  const warrantMsg = blake2b256(concatBytes(encodeUtf8("valun-warrant/1"), vaultNft, body113));
  if (!schnorrVerify(sig65, warrantMsg, pinnedQuorum)) {
    fail("E_WARRANTY_SIGNATURE", "Invalid threshold Schnorr signature on X-Valun-Warranty");
  }
  return {
    ok: true,
    warrantIdHex: toHex(warrantId),
    vaultNftIdHex: toHex(vaultNft),
    payoutCap: Number(payoutCap),
    expiryHeight: Number(expiryH),
    activePredicate: activePred,
    remainingEpochHeadroom: Number(maxEpCap - epPaid),
  };
}

function verifySlot4Presentation(slot4Obj, opts) {
  if (!isPlainObject(slot4Obj) || slot4Obj.schema !== SLOT4_PRESENTATION_SCHEMA) {
    fail("E_SLOT4_SCHEMA", "Invalid slot4BlindCredit schema");
  }
  if (slot4Obj.sourceCredentialBytes !== BLIND_CREDENTIAL_BYTES) {
    fail("E_SLOT4_SCHEMA", `sourceCredentialBytes must equal ${BLIND_CREDENTIAL_BYTES}`);
  }
  const { H_REV, H_REV_BYTES, H_TIER, H_COUNT, H_EXP } = getCreditGenerators();
  const bureauPk = reqHex(slot4Obj.bureauPubkeyHex, 33, "E_SLOT4_SCHEMA", "bureauPubkeyHex");
  const pinnedBureau = reqHex(opts.expectedBureauPubkeyHex, 33, "E_POLICY_INVALID", "expectedBureauPubkeyHex");
  if (!bytesEqualConstTime(bureauPk, pinnedBureau)) {
    fail("E_SLOT4_BUREAU_MISMATCH", "Credit bureau public key diverges from pinned policy key");
  }
  const vcBytes = reqHex(slot4Obj.verifierContextHex, null, "E_SLOT4_SCHEMA", "verifierContextHex");
  if (!bytesEqualConstTime(vcBytes, opts.expectedVerifierContext)) {
    fail("E_ERC8004_CONTEXT_MISMATCH", "Credit proof verifier context does not match canonical CAIP-10 subject");
  }
  const tier = reqSafeInt(slot4Obj.claimedTierBucket, 1, 3, "E_SLOT4_POLICY", "claimedTierBucket");
  const provenCycles = reqSafeInt(slot4Obj.provenMinCleanCycles, 0, 1_000_000, "E_SLOT4_POLICY", "provenMinCleanCycles");
  const expiryH = reqSafeInt(slot4Obj.expiryHeight, 1, 0x7fffffff, "E_SLOT4_POLICY", "expiryHeight");

  const coh = slot4Obj.cohortRing;
  if (!isPlainObject(coh) || !Array.isArray(coh.leafCommitmentsHex) || !Array.isArray(coh.negLeafCommitmentsHex)) {
    fail("E_SLOT4_COHORT_SIG", "Malformed cohortRing");
  }
  const rLen = coh.leafCommitmentsHex.length;
  if (rLen === 0 || rLen > 256 || coh.negLeafCommitmentsHex.length !== rLen) {
    fail("E_SLOT4_COHORT_SIG", "Invalid cohortRing commitment count");
  }
  const cohTier = reqSafeInt(coh.tierBucket, 1, 3, "E_SLOT4_POLICY", "cohort.tierBucket");
  const cohCycles = reqSafeInt(coh.minCleanCycles, 0, 1_000_000, "E_SLOT4_POLICY", "cohort.minCleanCycles");
  const cohExpiry = reqSafeInt(coh.expiryHeight, 1, 0x7fffffff, "E_SLOT4_POLICY", "cohort.expiryHeight");

  const leafBytes = [];
  const negLeafPts = [];
  for (let i = 0; i < rLen; i++) {
    const lb = reqHex(coh.leafCommitmentsHex[i], 33, "E_SLOT4_COHORT_SIG", "leafCommitment");
    const nlb = reqHex(coh.negLeafCommitmentsHex[i], 33, "E_SLOT4_COHORT_SIG", "negLeafCommitment");
    const lPt = decodePoint(lb, "E_SLOT4_COHORT_SIG", makeErr);
    const nlPt = decodePoint(nlb, "E_SLOT4_COHORT_SIG", makeErr);
    if (!pointEq(pointNeg(lPt), nlPt)) fail("E_SLOT4_COHORT_SIG", "Negated cohort leaf commitment mismatch");
    leafBytes.push(lb);
    negLeafPts.push(nlPt);
  }
  const cohHdr = new Uint8Array(11);
  cohHdr[0] = cohTier & 0xff;
  cohHdr.set(uint32Be(cohCycles), 1);
  cohHdr.set(uint32Be(cohExpiry), 5);
  cohHdr[9] = (rLen >>> 8) & 0xff;
  cohHdr[10] = rLen & 0xff;
  const cohMsg = concatBytes(encodeUtf8("valun/v20/zk-credit/cohort/1"), cohHdr, ...leafBytes);
  const cohSig = reqHex(coh.frostCohortSig65Hex, 65, "E_SLOT4_COHORT_SIG", "frostCohortSig65Hex");
  if (!verifyThresholdSchnorr(pinnedBureau, cohMsg, cohSig)) {
    fail("E_SLOT4_COHORT_SIG", "Invalid threshold signature on cohort ring");
  }
  if (tier !== cohTier || expiryH !== cohExpiry) fail("E_SLOT4_POLICY", "Presentation diverges from cohort ring");
  if (tier > opts.requiredMaxTier) fail("E_SLOT4_POLICY", `Claimed tier ${tier} exceeds requiredMaxTier=${opts.requiredMaxTier}`);
  if (opts.currentHeight > expiryH) fail("E_SLOT4_EXPIRED", `Credit credential expired at height ${expiryH}`);
  if (cohCycles < opts.requiredMinCleanCycles || provenCycles < opts.requiredMinCleanCycles) {
    fail("E_SLOT4_POLICY", `Proven clean cycles below required ${opts.requiredMinCleanCycles}`);
  }

  const rev = slot4Obj.slashRevocation;
  if (!isPlainObject(rev) || !Array.isArray(rev.slashExclusions)) {
    fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Malformed slashRevocation block");
  }
  const root33 = reqHex(rev["avlRootDigest33Hex"], 33, "E_SLOT4_REVOCATION_PROOF_INVALID", "revocation root digest");
  const activeSlashes = reqSafeInt(rev.activeSlashCount, 0, 4096, "E_SLOT4_REVOCATION_PROOF_INVALID", "activeSlashCount");
  if (rev.slashExclusions.length !== activeSlashes) {
    fail("E_SLOT4_REVOCATION_PROOF_INVALID", "slashExclusions length mismatch");
  }
  if (opts.expectedRevocationRootHex != null) {
    const pinnedRoot = reqHex(opts.expectedRevocationRootHex, 33, "E_POLICY_INVALID", "expectedRevocationRootHex");
    if (!bytesEqualConstTime(root33, pinnedRoot)) {
      fail("E_SLOT4_REVOKED_STALE_ROOT", "Revocation root digest is stale or forged");
    }
  }
  if (opts.expectedActiveSlashCount != null && activeSlashes !== opts.expectedActiveSlashCount) {
    fail("E_SLOT4_REVOKED_STALE_ROOT", "Presentation omitted active slash exclusion witnesses");
  }
  if (activeSlashes === 0 && toHex(root33) !== EMPTY_STATE_DIGEST33_HEX) {
    fail("E_SLOT4_REVOCATION_PROOF_INVALID", "Zero active slashes requires canonical empty revocation root");
  }

  const pts = slot4Obj.points;
  const prfs = slot4Obj.proofs;
  if (!isPlainObject(pts) || !isPlainObject(prfs)) fail("E_SLOT4_SCHEMA", "Missing points or proofs");
  const cCredB = reqHex(pts.cCredHex, 33, "E_SLOT4_PROOF_INVALID", "cCredHex");
  const cCountB = reqHex(pts.cCountHex, 33, "E_SLOT4_PROOF_INVALID", "cCountHex");
  const cBmpB = reqHex(pts.cBmpHex, 33, "E_SLOT4_PROOF_INVALID", "cBmpHex");
  const dPrimeB = reqHex(pts.dPrimeHex, 33, "E_SLOT4_PROOF_INVALID", "dPrimeHex");
  const uB = reqHex(pts.uHex, 33, "E_SLOT4_PROOF_INVALID", "uHex");
  const vB = reqHex(pts.vHex, 33, "E_SLOT4_PROOF_INVALID", "vHex");
  const eB = reqHex(pts.eHex, 33, "E_SLOT4_PROOF_INVALID", "eHex");
  const deltaB = reqHex(pts.deltaHex, 33, "E_SLOT4_PROOF_INVALID", "deltaHex");
  const jCtxB = reqHex(pts.jCtxHex, 33, "E_SLOT4_PROOF_INVALID", "jCtxHex");
  const wCtxB = reqHex(pts.wCtxHex, 33, "E_SLOT4_PROOF_INVALID", "wCtxHex");

  const cCredPt = decodePoint(cCredB, "E_SLOT4_PROOF_INVALID", makeErr);
  const cCountPt = decodePoint(cCountB, "E_SLOT4_PROOF_INVALID", makeErr);
  decodePoint(cBmpB, "E_SLOT4_PROOF_INVALID", makeErr);
  const dPrimePt = decodePoint(dPrimeB, "E_SLOT4_PROOF_INVALID", makeErr);
  const uPt = decodePoint(uB, "E_SLOT4_PROOF_INVALID", makeErr);
  const vPt = decodePoint(vB, "E_SLOT4_PROOF_INVALID", makeErr);
  const ePt = decodePoint(eB, "E_SLOT4_PROOF_INVALID", makeErr);
  const deltaPt = decodePoint(deltaB, "E_SLOT4_PROOF_INVALID", makeErr);
  const jCtxPt = decodePoint(jCtxB, "E_SLOT4_PROOF_INVALID", makeErr);
  decodePoint(wCtxB, "E_SLOT4_PROOF_INVALID", makeErr);
  if (bytesEqualConstTime(uB, jCtxB)) fail("E_SLOT4_PROOF_INVALID", "Degenerate dynamic DHT base rejected");

  const emptyProbe = reqHex(rev["emptySentinelAvlProofHex"], null, "E_SLOT4_REVOCATION_PROOF_INVALID", "empty sentinel lookup proof");
  verifyBinaryDictLookup(root33, blake2b256(uB), emptyProbe);

  const pubAttrPt = pointAdd(
    pointAdd(pointMul(BigInt(cohTier), H_TIER), pointMul(BigInt(cohCycles), H_COUNT)),
    pointMul(BigInt(cohExpiry), H_EXP),
  );
  if (!pointEq(pointAdd(dPrimePt, pubAttrPt), cCredPt)) {
    fail("E_SLOT4_PROOF_INVALID", "Cohort-folded attribute strip equation failed");
  }
  if (!pointEq(pointAdd(vPt, deltaPt), ePt)) {
    fail("E_SLOT4_PROOF_INVALID", "Homomorphic revocation binding equation failed");
  }

  const presHdr = new Uint8Array(9);
  presHdr[0] = tier & 0xff;
  presHdr.set(uint32Be(provenCycles), 1);
  presHdr.set(uint32Be(expiryH), 5);
  const fsCtx = concatBytes(
    encodeUtf8("valun/v20/zk-credit/pres/1"),
    presHdr,
    opts.expectedVerifierContext,
    cCredB,
    cCountB,
    cBmpB,
    uB,
    vB,
    eB,
  );
  const ringTargets = negLeafPts.map((nlPt) => {
    const diff = pointAdd(cCredPt, nlPt);
    if (diff === null) fail("E_SLOT4_PROOF_INVALID", "Zero ring difference in cohort proof");
    return encodePoint(diff);
  });
  if (!verifyCds94Or(prfs.cohortRingProof, ringTargets, concatBytes(fsCtx, encodeUtf8("/ring")))) {
    fail("E_SLOT4_PROOF_INVALID", "1-of-R cohort ring proof failed");
  }
  const cExcessPt = provenCycles === 0 ? cCountPt : pointSub(cCountPt, pointMul(BigInt(provenCycles), H_COUNT));
  if (cExcessPt === null || !verifyExcessRange8(prfs.countRangeProof, encodePoint(cExcessPt), concatBytes(fsCtx, encodeUtf8("/range8")))) {
    fail("E_SLOT4_PROOF_INVALID", "8-bit clean-settlement excess range proof failed");
  }
  if (!verifyDlog(prfs.zeroBitmapProof, cBmpB, concatBytes(fsCtx, encodeUtf8("/bmp0")))) {
    fail("E_SLOT4_PROOF_INVALID", "Zero-slash trailing bitmap proof failed");
  }
  if (!verifyDhtTuple(prfs.skOwnershipDht, uPt, uB, jCtxPt, jCtxB, vB, wCtxB, concatBytes(fsCtx, encodeUtf8("/sk_dht")))) {
    fail("E_SLOT4_PROOF_INVALID", "Key ownership DHTuple proof failed");
  }
  if (!verifyDhtTuple(prfs.linkageDht, H_REV, H_REV_BYTES, dPrimePt, dPrimeB, uB, eB, concatBytes(fsCtx, encodeUtf8("/link_dht")))) {
    fail("E_SLOT4_PROOF_INVALID", "Homomorphic linkage DHTuple proof failed");
  }
  if (!verifyDlog(prfs.bindingDeltaDlog, deltaB, concatBytes(fsCtx, encodeUtf8("/bind_delta")))) {
    fail("E_SLOT4_PROOF_INVALID", "Delta binding Dlog proof failed");
  }

  for (let dIdx = 0; dIdx < activeSlashes; dIdx++) {
    const ex = rev.slashExclusions[dIdx];
    if (!isPlainObject(ex) || ex.slashIndex !== dIdx) {
      fail("E_SLOT4_REVOCATION_PROOF_INVALID", `Malformed slashExclusion at index ${dIdx}`);
    }
    const qSlashB = reqHex(ex.qSlashHex, 33, "E_SLOT4_REVOCATION_PROOF_INVALID", "qSlashHex");
    const wSlashB = reqHex(ex.wSlashHex, 33, "E_SLOT4_REVOCATION_PROOF_INVALID", "wSlashHex");
    const lookupPrf = reqHex(ex["avlLookupProofHex"], null, "E_SLOT4_REVOCATION_PROOF_INVALID", "slash lookup proof");
    const lookup = verifyBinaryDictLookup(root33, blake2b256(uint64Be(dIdx)), lookupPrf);
    if (!lookup.found || !bytesEqualConstTime(lookup.value, qSlashB)) {
      fail("E_SLOT4_REVOCATION_PROOF_INVALID", `Revocation lookup mismatch at index ${dIdx}`);
    }
    if (bytesEqualConstTime(wSlashB, vB)) {
      fail("E_SLOT4_CREDENTIAL_SLASHED", `Revoked credential detected at slash index ${dIdx}`);
    }
    const qSlashPt = decodePoint(qSlashB, "E_SLOT4_REVOCATION_PROOF_INVALID", makeErr);
    if (
      !verifyDhtTuple(
        ex.dhtProof,
        H_REV,
        H_REV_BYTES,
        qSlashPt,
        qSlashB,
        uB,
        wSlashB,
        concatBytes(fsCtx, encodeUtf8("/slash/"), uint32Be(dIdx)),
      )
    ) {
      fail("E_SLOT4_PROOF_INVALID", `Forged slash exclusion DHTuple at index ${dIdx}`);
    }
  }

  if (opts.ySlashPubkeyHex != null) {
    const ySlashB = reqHex(opts.ySlashPubkeyHex, 33, "E_POLICY_INVALID", "ySlashPubkeyHex");
    const ySlashPt = decodePoint(ySlashB, "E_POLICY_INVALID", makeErr);
    const esc = rev.slashEscrow;
    if (!isPlainObject(esc)) fail("E_SLOT4_ESCROW_INVALID", "Required verifiable slash escrow missing");
    const c1B = reqHex(esc.c1Hex, 33, "E_SLOT4_ESCROW_INVALID", "escrow.c1");
    const c2B = reqHex(esc.c2Hex, 33, "E_SLOT4_ESCROW_INVALID", "escrow.c2");
    const f1B = reqHex(esc.f1Hex, 33, "E_SLOT4_ESCROW_INVALID", "escrow.f1");
    const f2B = reqHex(esc.f2Hex, 33, "E_SLOT4_ESCROW_INVALID", "escrow.f2");
    const c1Pt = decodePoint(c1B, "E_SLOT4_ESCROW_INVALID", makeErr);
    const c2Pt = decodePoint(c2B, "E_SLOT4_ESCROW_INVALID", makeErr);
    const f2MinusV = pointSub(decodePoint(f2B, "E_SLOT4_ESCROW_INVALID", makeErr), vPt);
    const escCtx = concatBytes(fsCtx, encodeUtf8("/escrow"));
    if (
      f2MinusV === null ||
      !verifyDhtTuple(esc.dhtC1, H_REV, H_REV_BYTES, c1Pt, c1B, uB, f1B, concatBytes(escCtx, encodeUtf8("/esc1"))) ||
      !verifyDhtTuple(esc.dhtC2, H_REV, H_REV_BYTES, c2Pt, c2B, uB, f2B, concatBytes(escCtx, encodeUtf8("/esc2"))) ||
      !verifyDhtTuple(esc.dhtElgamal, SECP_G, G_BYTES, ySlashPt, ySlashB, f1B, encodePoint(f2MinusV), concatBytes(escCtx, encodeUtf8("/esc3")))
    ) {
      fail("E_SLOT4_ESCROW_INVALID", "Verifiable slash escrow failed verification");
    }
  }

  return {
    ok: true,
    tierBucket: tier,
    feeBps: tier === 1 ? 20 : tier === 2 ? 85 : 220,
    provenMinCleanCycles: provenCycles,
    expiryHeight: expiryH,
    cohortAnonymitySet: rLen,
    revocationRootHex: toHex(root33),
    activeSlashExclusionsVerified: activeSlashes,
  };
}

// ---------------------------------------------------------------------------
// 7. End-to-End 4-Gate Offline Verifier
// ---------------------------------------------------------------------------

export async function verifyErc8004ProofBundle(bundleOrUrl, policy, extras = {}) {
  const t0 = performance.now();
  if (!isPlainObject(policy)) fail("E_POLICY_REQUIRED", "Client-pinned verification policy object required");

  const bundle = typeof bundleOrUrl === "string" ? await decodeProofFragment(bundleOrUrl) : bundleOrUrl;
  if (!isPlainObject(bundle)) fail("E_BUNDLE_FORMAT", "Decoded proof bundle must be a JSON object");
  const core = bundle.proofCore;
  if (!isPlainObject(core) || core.schema !== PROOF_BUNDLE_SCHEMA) {
    fail("E_BUNDLE_FORMAT", "Missing or invalid proofCore schema");
  }

  // Gate 1: ERC-8004 CAIP-2/CAIP-10 binding & SHA-256 JCS evidenceHash
  const parsedReg = parseAgentRegistry(core.agentRegistry);
  if (core.agentRegistry !== parsedReg.canonical) {
    fail("E_AGENT_REGISTRY", "proofCore.agentRegistry must be canonical lowercase CAIP-2");
  }
  const agentId = reqSafeInt(core.agentId, 0, Number.MAX_SAFE_INTEGER, "E_AGENT_ID", "agentId");
  const expectedCaip10 = `${parsedReg.canonical}:${agentId}`;
  if (core.caip10Subject !== expectedCaip10) {
    fail("E_ERC8004_CONTEXT_MISMATCH", "caip10Subject does not match agentRegistry:agentId");
  }
  if (policy.expectedAgentRegistry != null && parsedReg.canonical !== parseAgentRegistry(policy.expectedAgentRegistry).canonical) {
    fail("E_ERC8004_CONTEXT_MISMATCH", "agentRegistry mismatch against pinned policy");
  }
  if (policy.expectedAgentId != null && agentId !== policy.expectedAgentId) {
    fail("E_ERC8004_CONTEXT_MISMATCH", "agentId mismatch against pinned policy");
  }
  if (typeof core.requestHash !== "string" || !HEX32_0X_LOWER_RE.test(core.requestHash)) {
    fail("E_BYTES32", "requestHash must be canonical lowercase 0x + 64 hex");
  }
  if (policy.expectedRequestHash != null && core.requestHash !== normalizeBytes32Hex(policy.expectedRequestHash)) {
    fail("E_ERC8004_CONTEXT_MISMATCH", "requestHash mismatch against pinned policy");
  }
  normalizeEvmAddress(core.validatorAddress, "validatorAddress");
  if (!Array.isArray(core.supportedTrust) || !SUPPORTED_TRUST_MODELS.every((t) => core.supportedTrust.includes(t))) {
    fail("E_TRUST_MODELS", "supportedTrust missing required Valun trust models");
  }
  const epNames = new Set(Array.isArray(core.endpoints) ? core.endpoints.filter(isPlainObject).map((e) => e.name) : []);
  if (!epNames.has("MCP") || !epNames.has("A2A") || !epNames.has("valun-warranty")) {
    fail("E_ENDPOINTS", "endpoints must include MCP, A2A, and valun-warranty");
  }
  if (typeof bundle.evidenceHash !== "string" || !HEX32_0X_LOWER_RE.test(bundle.evidenceHash)) {
    fail("E_EVIDENCE_HASH_MISMATCH", "evidenceHash must be lowercase 0x + 64 hex");
  }
  const recomputedEvHash = computeEvidenceHash(core);
  if (recomputedEvHash !== bundle.evidenceHash) {
    fail("E_EVIDENCE_HASH_MISMATCH", "Recomputed SHA-256 JCS evidenceHash does not match claimed evidenceHash");
  }
  const valSum = bundle.validationSummary;
  if (
    !isPlainObject(valSum) ||
    valSum.requestHash !== core.requestHash ||
    valSum.agentRegistry !== parsedReg.canonical ||
    valSum.agentId !== agentId ||
    valSum.validatorAddress !== core.validatorAddress
  ) {
    fail("E_VALIDATION_RESPONSE", "validationSummary diverges from signed proofCore");
  }
  const respScore = reqSafeInt(valSum.response, 0, 100, "E_VALIDATION_RESPONSE", "validationSummary.response");

  if (extras.registrationJson != null) {
    const regJ = parseRegistrationJson(extras.registrationJson);
    const va = regJ.valunAccountability;
    const regs = Array.isArray(regJ.registrations) ? regJ.registrations : [];
    const hasReg = regs.some((r) => isPlainObject(r) && r.agentId === agentId && r.agentRegistry === parsedReg.canonical);
    if (
      regJ.agentRegistry !== parsedReg.canonical ||
      regJ.agentId !== agentId ||
      !hasReg ||
      va.caip10Subject !== expectedCaip10 ||
      va.evidenceHash !== bundle.evidenceHash ||
      va.accountabilitySigHex !== bundle.accountabilitySigHex
    ) {
      fail("E_REGISTRATION_MISMATCH", "ERC-8004 registration JSON diverges from verified proof bundle");
    }
  }
  if (extras.validationResponse != null) {
    const vr = parseValidationResponse(extras.validationResponse);
    if (
      vr.requestHash !== core.requestHash ||
      vr.agentRegistry !== parsedReg.canonical ||
      vr.agentId !== agentId ||
      vr.validatorAddress !== core.validatorAddress ||
      vr.response !== respScore ||
      vr.evidenceHash !== bundle.evidenceHash
    ) {
      fail("E_VALIDATION_RESPONSE", "ERC-8004 ValidationResponse diverges from verified proof bundle");
    }
  }

  // Gate 2: Hardware TEE attestation + PeerCard Schnorr + outer accountability signature
  const nowTs = reqSafeInt(policy.nowTs, 0, Number.MAX_SAFE_INTEGER, "E_POLICY_INVALID", "policy.nowTs");
  const clockSkewSec = policy.clockSkewSec ?? 60;
  const teeReceipt = verifyPeerCardAndTee(core.peerCard, core.teeAttestation, {
    jwks: policy.jwks,
    expectedImageDigest: policy.expectedImageDigest,
    expectedAudience: policy.expectedAudience ?? TEE_DEFAULT_AUDIENCE,
    expectedHwmodel: policy.expectedHwmodel ?? TEE_DEFAULT_HWMODEL,
    expectedBankPubkeyHex: policy.expectedBankPubkeyHex ?? null,
    nowTs,
    clockSkewSec,
  });
  const accSig = reqHex(bundle.accountabilitySigHex, 65, "E_ACCOUNTABILITY_SIGNATURE", "accountabilitySigHex");
  if (!schnorrVerify(accSig, accountabilitySigningDigest(bundle.evidenceHash), teeReceipt.peerPubkeyBytes)) {
    fail("E_ACCOUNTABILITY_SIGNATURE", "Invalid PeerCard Schnorr signature on evidenceHash");
  }

  // Gate 3: Zero-RPC reserve proof
  const reservePolicy = policy.reservePolicy ?? policy["nipopowPolicy"];
  const reserveReceipt = verifyReserveProof(
    core["nipopowBundle"],
    reservePolicy,
    teeReceipt.stateReceipt,
    teeReceipt.peerPubkeyHex,
  );

  // Gate 4: Warranty descriptor & Slot 4 ZK credit presentation
  const policyHeight = reqSafeInt(policy.currentHeight, 0, 0x7fffffff, "E_POLICY_INVALID", "policy.currentHeight");
  const bundleHeight = reqSafeInt(core.currentHeight, 0, 0x7fffffff, "E_BUNDLE_FORMAT", "proofCore.currentHeight");
  const evalHeight = Math.max(policyHeight, bundleHeight);
  const warrantyReceipt = verifyWarrantyDescriptor(core.warrantyDescriptor, {
    expectedQuorumPubkeyHex: policy.expectedQuorumPubkeyHex ?? policy.expectedFrostQuorumPubkeyHex,
    expectedVaultNftIdHex: reserveReceipt.vaultNftIdHex,
    currentHeight: evalHeight,
  });
  const expectedVc = computeVerifierContext({
    agentRegistry: parsedReg.canonical,
    agentId,
    requestHash: core.requestHash,
    vaultNftIdHex: warrantyReceipt.vaultNftIdHex,
    warrantIdHex: warrantyReceipt.warrantIdHex,
    peerPubkeyHex: teeReceipt.peerPubkeyHex,
  });
  const slot4Receipt = verifySlot4Presentation(core.slot4BlindCredit, {
    expectedVerifierContext: expectedVc,
    expectedBureauPubkeyHex: policy.expectedBureauPubkeyHex,
    currentHeight: evalHeight,
    requiredMaxTier: policy.requiredMaxTier ?? 1,
    requiredMinCleanCycles: policy.requiredMinCleanCycles ?? 12,
    expectedRevocationRootHex: policy.expectedRevocationRootHex ?? policy["expectedAvlRootDigest33Hex"] ?? null,
    expectedActiveSlashCount: policy.expectedActiveSlashCount ?? null,
    ySlashPubkeyHex: policy.ySlashPubkeyHex ?? null,
  });
  if (respScore !== tierToValidationScore(slot4Receipt.tierBucket)) {
    fail("E_VALIDATION_RESPONSE", "ValidationResponse score does not match verified credit tier");
  }

  return {
    ok: true,
    zeroRpc: true,
    caip10Subject: expectedCaip10,
    agentRegistry: parsedReg.canonical,
    agentId,
    requestHash: core.requestHash,
    evidenceHash: bundle.evidenceHash,
    validationScore: respScore,
    elapsedMs: Math.round((performance.now() - t0) * 1000) / 1000,
    gates: {
      erc8004Binding: {
        ok: true,
        caip10Subject: expectedCaip10,
        evidenceHash: bundle.evidenceHash,
        validationScore: respScore,
      },
      teeAndPeerCard: {
        ok: true,
        hwmodel: teeReceipt.hwmodel,
        imageDigest: teeReceipt.imageDigest,
        bindingFormula: teeReceipt.bindingFormula,
        bindingHash: teeReceipt.bindingHash,
        peerPubkeyHex: teeReceipt.peerPubkeyHex,
        pqHybridPubkeySha256: teeReceipt.pqHybridPubkeySha256,
      },
      reserveProof: reserveReceipt,
      creditAndWarranty: {
        ok: true,
        credit: slot4Receipt,
        warranty: warrantyReceipt,
      },
    },
  };
}
