// Loopback HTTP MCP 2026-07-28 client for `valun-proxy` (zero runtime dependencies).

import { isIP } from "node:net";
import {
  DEFAULT_MAX_JSON_DEPTH,
  MAX_I63,
  assertSecp256k1Compressed,
  derivePublicKey,
  domainDigest,
  encodeUtf8,
  fromHex,
  isPlainObject,
  jcsEncode,
  parseStrictJson,
  randomBytes,
  schnorrSign,
  schnorrVerify,
  sha256,
  toHex,
} from "./crypto.mjs";

export const MCP_PROTOCOL_VERSION = "2026-07-28";
export const PROXY_TOOL_NAMES = Object.freeze([
  "valun_pay",
  "valun_issue_note",
  "valun_delegate_budget",
  "valun_prove_credit",
  "valun_settle_btc",
]);
export const DENIAL_RECEIPT_SCHEMA = "valun-denial-receipt/1";
export const PAYMENT_RECEIPT_SCHEMA = "valun-payment-receipt/1";
export const NOTE_RECEIPT_SCHEMA = "valun-note-receipt/1";
export const DELEGATION_RECEIPT_SCHEMA = "valun-delegation-receipt/1";
export const CREDIT_PROOF_SCHEMA = "valun-credit-proof/1";
export const BTC_SETTLE_RECEIPT_SCHEMA = "valun-btc-settle-receipt/1";
export const ADMIN_REQUEST_TAG = "valun-admin-request/1";
export const OWNER_POLICY_SCHEMA = "valun-passport-policy/1";
export const MAX_RPC_FRAME_BYTES = 65_536;
export const ALLOWED_PROXY_UNITS = Object.freeze(["USD_CENTS", "SATS", "ATOMIC"]);
export const ALLOWED_BTC_NETWORKS = Object.freeze(["offline", "regtest", "signet"]);

const ATOMIC_POS_RE = /^[1-9][0-9]*$/;
const ATOMIC_NONNEG_RE = /^(0|[1-9][0-9]*)$/;
const LOWER_HEX_RE = /^[0-9a-f]+$/;
const DOMAIN_RE = /^[A-Za-z0-9.-]{1,253}$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]{0,15}$/;

export class ValunProxyError extends Error {
  constructor(
    message,
    {
      code = "E_PROXY_ERROR",
      errorCode = code,
      rpcCode = null,
      status = null,
      denialReceipt = null,
      escalationRequired = false,
    } = {},
  ) {
    super(message);
    this.name = "ValunProxyError";
    this.code = code;
    this.errorCode = errorCode;
    this.rpcCode = rpcCode;
    this.status = status;
    this.denialReceipt = denialReceipt;
    this.escalationRequired = Boolean(escalationRequired);
  }
}

function fail(code, message, extra = {}) {
  return new ValunProxyError(message, { code, errorCode: code, ...extra });
}

const IPV6_GROUP_RE = /^[0-9a-f]{1,4}$/;

function parseIpv6Bytes(addr) {
  if (addr.includes("%")) return null;
  let normalized = addr;
  if (normalized.includes(".")) {
    const lastColon = normalized.lastIndexOf(":");
    if (lastColon < 0) return null;
    const ipv4 = normalized.slice(lastColon + 1);
    if (isIP(ipv4) !== 4) return null;
    const octets = ipv4.split(".").map((part) => Number(part));
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  let groups;
  if (halves.length === 2) {
    const left = halves[0] === "" ? [] : halves[0].split(":");
    const right = halves[1] === "" ? [] : halves[1].split(":");
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill("0"), ...right];
  } else {
    groups = normalized.split(":");
    if (groups.length !== 8) return null;
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const g = groups[i];
    if (!IPV6_GROUP_RE.test(g)) return null;
    const val = parseInt(g, 16);
    out[i * 2] = (val >>> 8) & 0xff;
    out[i * 2 + 1] = val & 0xff;
  }
  return out;
}

export function isLoopbackHost(hostname) {
  if (typeof hostname !== "string") return false;
  let cleaned = hostname.trim().toLowerCase();
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  if (cleaned === "localhost") return true;
  const ipVer = isIP(cleaned);
  if (ipVer === 4) {
    return cleaned.startsWith("127.");
  }
  if (ipVer === 6) {
    const bytes = parseIpv6Bytes(cleaned);
    if (bytes === null) return false;
    for (let i = 0; i < 10; i++) {
      if (bytes[i] !== 0) return false;
    }
    // 128-bit IPv6 loopback (::1 in any canonical or expanded representation).
    if (
      bytes[10] === 0 &&
      bytes[11] === 0 &&
      bytes[12] === 0 &&
      bytes[13] === 0 &&
      bytes[14] === 0 &&
      bytes[15] === 1
    ) {
      return true;
    }
    // Strict IPv4-mapped IPv6 loopback (::ffff:127.0.0.0/104 only).
    if (bytes[10] === 0xff && bytes[11] === 0xff && bytes[12] === 0x7f) {
      return true;
    }
  }
  return false;
}

export function assertLoopbackUrl(proxyUrl) {
  if (typeof proxyUrl !== "string" || !proxyUrl.trim()) {
    throw fail("E_INVALID_PROXY_URL", "proxyUrl must be a non-empty loopback HTTP(S) URL");
  }
  let parsed;
  try {
    parsed = new URL(proxyUrl.trim());
  } catch {
    throw fail("E_INVALID_PROXY_URL", "proxyUrl is not a valid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw fail("E_INVALID_PROXY_URL", "proxyUrl must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw fail("E_INVALID_PROXY_URL", "proxyUrl must not contain embedded credentials");
  }
  if (!isLoopbackHost(parsed.hostname)) {
    throw fail("E_NON_LOOPBACK_HOST", "proxyUrl must target a loopback host (127.0.0.1, ::1, or localhost)");
  }
  return parsed;
}

function formatAtomicString(value, fieldName, { allowZero = false } = {}) {
  let str;
  if (typeof value === "bigint") {
    if (value < (allowZero ? 0n : 1n) || value > MAX_I63) {
      throw fail("E_ATOMIC_RANGE", `${fieldName} is outside the allowed integer range`);
    }
    return value.toString(10);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < (allowZero ? 0 : 1)) {
      throw fail("E_INVALID_ATOMIC_STR", `${fieldName} must be a non-negative integer string or bigint`);
    }
    return String(value);
  }
  if (typeof value === "string") {
    str = value;
  } else {
    throw fail("E_INVALID_ATOMIC_STR", `${fieldName} must be a base-10 integer string or bigint`);
  }
  const re = allowZero ? ATOMIC_NONNEG_RE : ATOMIC_POS_RE;
  if (!re.test(str) || str.length > 20) {
    throw fail("E_INVALID_ATOMIC_STR", `${fieldName} must be a canonical base-10 integer string`);
  }
  const big = BigInt(str);
  if (big < (allowZero ? 0n : 1n) || big > MAX_I63) {
    throw fail("E_ATOMIC_RANGE", `${fieldName} is outside the allowed integer range`);
  }
  return str;
}

function validateSafeU63Number(value, fieldName, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw fail("E_INVALID_PARAMS", `${fieldName} must be a safe integer in [${min}, ${max}]`);
  }
  return value;
}

function normalizeDomain(domain) {
  if (typeof domain !== "string" || !DOMAIN_RE.test(domain) || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) {
    throw fail("E_INVALID_DOMAIN", "Invalid domain name");
  }
  const lower = domain.toLowerCase();
  for (const label of lower.split(".")) {
    if (!DOMAIN_LABEL_RE.test(label)) {
      throw fail("E_INVALID_DOMAIN", "Invalid domain label");
    }
  }
  return lower;
}

function normalizeScheme(scheme) {
  if (typeof scheme !== "string" || !SCHEME_RE.test(scheme)) {
    throw fail("E_INVALID_SCHEME", "Invalid payment or URL scheme");
  }
  return scheme.toLowerCase();
}

function validateLowerHex(value, nBytes, label) {
  if (typeof value !== "string" || value.length !== nBytes * 2 || !LOWER_HEX_RE.test(value)) {
    throw fail("E_INVALID_PARAMS", `${label} must be ${nBytes * 2} lowercase hex characters`);
  }
  return value;
}

function makeRequestId(prefix = "sdk") {
  return `${prefix}-${toHex(randomBytes(12))}`;
}

export function verifySignedReceipt(domainTag, receipt, signerPubkeyHex) {
  if (typeof domainTag !== "string" || !domainTag || !isPlainObject(receipt) || !Object.hasOwn(receipt, "signature")) {
    return false;
  }
  const sigHex = receipt.signature;
  if (typeof sigHex !== "string" || sigHex.length !== 130 || !LOWER_HEX_RE.test(sigHex)) {
    return false;
  }
  if (typeof signerPubkeyHex !== "string" || signerPubkeyHex.length !== 66 || !/^[0-9a-fA-F]{66}$/.test(signerPubkeyHex)) {
    return false;
  }
  try {
    const sig = fromHex(sigHex, 65, { errFactory: fail });
    const pk = fromHex(signerPubkeyHex, 33, { errFactory: fail });
    const unsigned = Object.create(null);
    for (const key of Object.keys(receipt)) {
      if (key === "signature") continue;
      Object.defineProperty(unsigned, key, {
        value: receipt[key],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    const digest = domainDigest(domainTag, unsigned, fail);
    return schnorrVerify(sig, digest, pk);
  } catch {
    return false;
  }
}

export function verifyDenialReceipt(receipt, rootAgentPubkeyHex) {
  return (
    isPlainObject(receipt) &&
    receipt.schema === DENIAL_RECEIPT_SCHEMA &&
    verifySignedReceipt(DENIAL_RECEIPT_SCHEMA, receipt, rootAgentPubkeyHex)
  );
}

export function signAdminRequest({
  ownerSecretKey,
  method = "POST",
  path,
  passportId,
  body,
  timestamp,
  nonce,
}) {
  if (typeof path !== "string" || !path.startsWith("/")) {
    throw fail("E_INVALID_PARAMS", "path must start with '/'");
  }
  const pid = validateLowerHex(passportId, 32, "passportId");
  const bodyBytes =
    body instanceof Uint8Array
      ? body
      : typeof body === "string"
        ? encodeUtf8(body)
        : jcsEncode(body, fail);
  const ts =
    timestamp === undefined
      ? Math.floor(Date.now() / 1000)
      : validateSafeU63Number(timestamp, "timestamp");
  const nonceHex =
    nonce === undefined ? toHex(randomBytes(16)) : validateLowerHex(nonce, 16, "nonce");
  const payload = {
    method: String(method).toUpperCase(),
    path,
    passport_id: pid,
    timestamp: ts,
    nonce: nonceHex,
    body_sha256: toHex(sha256(bodyBytes)),
  };
  const digest = domainDigest(ADMIN_REQUEST_TAG, payload, fail);
  const sigHex = toHex(schnorrSign(ownerSecretKey, digest, encodeUtf8(ADMIN_REQUEST_TAG)));
  return {
    "X-Valun-Owner-Timestamp": String(ts),
    "X-Valun-Owner-Nonce": nonceHex,
    "X-Valun-Owner-Signature": sigHex,
  };
}

export function signOwnerPolicy({
  ownerSecretKey,
  passportId,
  rootAgentPubkey,
  policySeq = 0,
  unit = "USD_CENTS",
  rootCap = 0,
  perTxCap = 0,
  dailyCap = 0,
  dailyWindowSec = 86_400,
  allowedDomains = [],
  allowedSchemes = ["https"],
  killSwitch = false,
  maxDelegationDepth = 3,
  issuedAt = Math.floor(Date.now() / 1000),
  expiresAt = null,
  allowBatchTtlOverride = false,
}) {
  const ownerPubkey = toHex(derivePublicKey(ownerSecretKey, fail));
  const pid = validateLowerHex(passportId, 32, "passportId");
  const rpk = validateLowerHex(rootAgentPubkey, 33, "rootAgentPubkey");
  assertSecp256k1Compressed(fromHex(rpk, 33, { errFactory: fail }), "E_INVALID_PARAMS", fail);
  const pseq = validateSafeU63Number(policySeq, "policySeq");
  if (!ALLOWED_PROXY_UNITS.includes(unit)) {
    throw fail("E_INVALID_PARAMS", `Unsupported policy unit ${JSON.stringify(unit)}`);
  }
  const rcap = validateSafeU63Number(typeof rootCap === "bigint" ? Number(rootCap) : rootCap, "rootCap");
  const ptx = validateSafeU63Number(typeof perTxCap === "bigint" ? Number(perTxCap) : perTxCap, "perTxCap", { max: rcap });
  const dcap = validateSafeU63Number(typeof dailyCap === "bigint" ? Number(dailyCap) : dailyCap, "dailyCap", { max: rcap });
  const dwin = validateSafeU63Number(dailyWindowSec, "dailyWindowSec", { min: 60, max: 31_536_000 });
  const mdepth = validateSafeU63Number(maxDelegationDepth, "maxDelegationDepth", { min: 0, max: 3 });
  const iat = validateSafeU63Number(issuedAt, "issuedAt");
  const exp = expiresAt === null ? null : validateSafeU63Number(expiresAt, "expiresAt", { min: iat + 1 });
  const doms = Array.from(new Set(allowedDomains.map(normalizeDomain))).sort();
  const schs = Array.from(new Set(allowedSchemes.map(normalizeScheme))).sort();

  const unsigned = {
    schema: OWNER_POLICY_SCHEMA,
    passport_id: pid,
    owner_pubkey: ownerPubkey,
    root_agent_pubkey: rpk,
    policy_seq: pseq,
    unit,
    root_cap: rcap,
    per_tx_cap: ptx,
    daily_cap: dcap,
    daily_window_sec: dwin,
    allowed_domains: doms,
    allowed_schemes: schs,
    kill_switch: Boolean(killSwitch),
    max_delegation_depth: mdepth,
    issued_at: iat,
    expires_at: exp,
  };
  if (allowBatchTtlOverride) {
    unsigned.allow_batch_ttl_override = true;
  }
  const digest = domainDigest(OWNER_POLICY_SCHEMA, unsigned, fail);
  const sigHex = toHex(schnorrSign(ownerSecretKey, digest, encodeUtf8(OWNER_POLICY_SCHEMA)));
  return { ...unsigned, owner_signature: sigHex };
}

function assertBtcNetworkAllowed(network) {
  if (typeof network !== "string" || !ALLOWED_BTC_NETWORKS.includes(network)) {
    throw fail(
      "E_MAINNET_BLOCKED",
      "Bitcoin settlement network is blocked; only offline, regtest, and signet are enabled",
    );
  }
}

export class ValunProxyClient {
  constructor(options) {
    const opts = typeof options === "string" ? { proxyUrl: options } : options;
    if (!isPlainObject(opts) || !opts.proxyUrl) {
      throw fail("E_INVALID_PROXY_URL", "ValunProxyClient requires a loopback proxyUrl");
    }
    const parsed = assertLoopbackUrl(opts.proxyUrl);
    const cleanedPath = parsed.pathname.replace(/\/(?:mcp|rpc)?\/?$/, "");
    this.baseUrl = `${parsed.origin}${cleanedPath}`;
    this.mcpUrl = `${this.baseUrl}/mcp`;
    const rawFetch = opts.fetchImpl ?? globalThis.fetch;
    this.fetchImpl =
      typeof rawFetch === "function" && rawFetch === globalThis.fetch
        ? rawFetch.bind(globalThis)
        : rawFetch;
    if (typeof this.fetchImpl !== "function") {
      throw fail("E_NO_FETCH", "Global fetch API is unavailable");
    }
    this.rootAgentPubkeyHex = opts.rootAgentPubkeyHex
      ? validateLowerHex(opts.rootAgentPubkeyHex.toLowerCase(), 33, "rootAgentPubkeyHex")
      : null;
    this.adminToken = opts.adminToken ?? null;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this._rpcSeq = 1;
  }

  _nextId() {
    return this._rpcSeq++;
  }

  async _postJson(url, bodyBytes, extraHeaders = {}) {
    if (bodyBytes.byteLength > MAX_RPC_FRAME_BYTES) {
      throw fail("E_REQUEST_TOO_LARGE", `Request frame exceeds ${MAX_RPC_FRAME_BYTES} byte limit`);
    }
    const headers = {
      "Content-Type": "application/json",
      "Content-Length": String(bodyBytes.byteLength),
      Accept: "application/json",
      "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
      ...extraHeaders,
    };
    const doFetch = this.fetchImpl;
    const resp = await doFetch(url, {
      method: "POST",
      headers,
      body: Buffer.from(bodyBytes.buffer, bodyBytes.byteOffset, bodyBytes.byteLength),
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const raw = new Uint8Array(await resp.arrayBuffer());
    const parsed =
      raw.byteLength > 0
        ? parseStrictJson(raw, {
            maxBytes: 1_048_576,
            maxDepth: DEFAULT_MAX_JSON_DEPTH,
            rejectFloats: false,
            requireObject: true,
            errFactory: fail,
          })
        : {};
    return { status: resp.status, body: parsed, headers: resp.headers };
  }

  async health() {
    const doHealthFetch = this.fetchImpl;
    const resp = await doHealthFetch(`${this.baseUrl}/health`, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const raw = new Uint8Array(await resp.arrayBuffer());
    const parsed = parseStrictJson(raw, {
      maxBytes: MAX_RPC_FRAME_BYTES,
      maxDepth: DEFAULT_MAX_JSON_DEPTH,
      errFactory: fail,
    });
    if (resp.status !== 200 || parsed.ok !== true) {
      throw fail("E_PROXY_UNHEALTHY", "Proxy health check failed", {
        status: resp.status,
        denialReceipt: parsed.denial_receipt ?? null,
      });
    }
    if (this.rootAgentPubkeyHex === null && typeof parsed.root_agent_pubkey === "string" && parsed.root_agent_pubkey.length === 66) {
      this.rootAgentPubkeyHex = parsed.root_agent_pubkey.toLowerCase();
    }
    return parsed;
  }

  async rpc(method, params, { mcpName = null } = {}) {
    if (typeof method !== "string" || !method) {
      throw fail("E_INVALID_PARAMS", "JSON-RPC method must be a non-empty string");
    }
    const frame = {
      jsonrpc: "2.0",
      id: this._nextId(),
      method,
    };
    if (params !== undefined) {
      frame.params = params;
    }
    const bodyBytes = encodeUtf8(JSON.stringify(frame));
    const hdrs = { "Mcp-Method": method };
    if (mcpName !== null) {
      hdrs["Mcp-Name"] = mcpName;
    }
    const { status, body } = await this._postJson(this.mcpUrl, bodyBytes, hdrs);
    if (isPlainObject(body.error)) {
      const errData = isPlainObject(body.error.data) ? body.error.data : {};
      const receipt = isPlainObject(errData.denial_receipt) ? errData.denial_receipt : null;
      throw fail(
        typeof errData.error_code === "string" ? errData.error_code : "E_RPC_ERROR",
        typeof body.error.message === "string" ? body.error.message : "Proxy JSON-RPC request rejected",
        {
          status,
          rpcCode: typeof body.error.code === "number" ? body.error.code : null,
          denialReceipt: receipt,
          escalationRequired: Boolean(receipt?.escalation_required),
        },
      );
    }
    if (status !== 200 || !isPlainObject(body.result)) {
      throw fail("E_PROXY_ERROR", `Unexpected proxy response status ${status}`, { status });
    }
    return body.result;
  }

  async initialize({ clientInfo } = {}) {
    const params = { protocolVersion: MCP_PROTOCOL_VERSION };
    if (clientInfo !== undefined) params.clientInfo = clientInfo;
    return this.rpc("initialize", params);
  }

  async discover() {
    return this.rpc("server/discover");
  }

  async listTools({ cursor } = {}) {
    const params = cursor === undefined ? {} : { cursor };
    return this.rpc("tools/list", params);
  }

  async callTool(name, toolArguments, { throwOnDenial = false, rootAgentPubkeyHex } = {}) {
    if (!PROXY_TOOL_NAMES.includes(name)) {
      throw fail("E_UNKNOWN_TOOL", `Unsupported proxy tool ${JSON.stringify(name)}`);
    }
    if (!isPlainObject(toolArguments)) {
      throw fail("E_INVALID_PARAMS", "Tool arguments must be a plain object");
    }
    const result = await this.rpc("tools/call", { name, arguments: toolArguments }, { mcpName: name });
    let structured = result.structuredContent;
    if (!isPlainObject(structured) && Array.isArray(result.content) && result.content[0]?.type === "text") {
      structured = parseStrictJson(result.content[0].text, {
        maxBytes: 1_048_576,
        maxDepth: DEFAULT_MAX_JSON_DEPTH,
        errFactory: fail,
      });
    }
    if (!isPlainObject(structured)) {
      throw fail("E_PROXY_ERROR", "Proxy tool call did not return structured JSON content");
    }

    const isDenied = result.isError === true || structured.ok === false;
    if (isDenied) {
      const receipt = isPlainObject(structured.denial_receipt) ? structured.denial_receipt : null;
      const verifyKey = rootAgentPubkeyHex ?? this.rootAgentPubkeyHex;
      let denialReceiptVerified = null;
      if (verifyKey && receipt !== null) {
        denialReceiptVerified = verifyDenialReceipt(receipt, verifyKey);
        if (!denialReceiptVerified) {
          throw fail("E_INVALID_DENIAL_RECEIPT", "Proxy denial receipt signature failed verification", {
            denialReceipt: receipt,
          });
        }
      }
      const normalized = {
        ...structured,
        ok: false,
        errorCode: structured.error_code ?? "E_DENIED",
        denialReceipt: receipt,
        denialReceiptVerified,
      };
      if (throwOnDenial) {
        throw fail(
          normalized.errorCode,
          typeof structured.message === "string" ? structured.message : "Proxy denied tool request",
          {
            denialReceipt: receipt,
            escalationRequired: Boolean(receipt?.escalation_required),
          },
        );
      }
      return normalized;
    }

    return { ...structured, ok: true };
  }

  async pay(opts, callOpts) {
    if (!isPlainObject(opts)) throw fail("E_INVALID_PARAMS", "pay requires an options object");
    const args = {
      domain: normalizeDomain(opts.domain),
      amount: formatAtomicString(opts.amount, "amount", { allowZero: false }),
      request_id: opts.requestId ?? opts.request_id ?? makeRequestId("pay"),
    };
    if (opts.scheme !== undefined) args.scheme = normalizeScheme(opts.scheme);
    if (opts.url !== undefined) args.url = String(opts.url);
    if (opts.unit !== undefined) args.unit = String(opts.unit);
    const warrantId = opts.warrantId ?? opts.warrant_id;
    if (warrantId !== undefined) args.warrant_id = validateLowerHex(warrantId, 32, "warrantId");
    if (opts.memo !== undefined) args.memo = String(opts.memo);
    const paymentRequired = opts.paymentRequired ?? opts.payment_required;
    if (paymentRequired !== undefined) args.payment_required = paymentRequired;
    if (opts.method !== undefined) args.method = String(opts.method).toUpperCase();
    const ap2Mandate = opts.ap2Mandate ?? opts.ap2_mandate;
    if (ap2Mandate !== undefined) args.ap2_mandate = String(ap2Mandate);
    const creditProofB64 = opts.creditProofB64 ?? opts.credit_proof_b64;
    if (creditProofB64 !== undefined) args.credit_proof_b64 = String(creditProofB64);
    if (opts.seq !== undefined) args.seq = validateSafeU63Number(opts.seq, "seq");
    const payTo = opts.payTo ?? opts.pay_to;
    if (payTo !== undefined) args.pay_to = String(payTo);
    const executeHttp = opts.executeHttp ?? opts.execute_http;
    if (executeHttp !== undefined) args.execute_http = Boolean(executeHttp);
    return this.callTool("valun_pay", args, callOpts);
  }

  async issueNote(opts, callOpts) {
    if (!isPlainObject(opts)) throw fail("E_INVALID_PARAMS", "issueNote requires an options object");
    const args = {
      recipient: validateLowerHex(opts.recipient, 33, "recipient"),
      domain: normalizeDomain(opts.domain),
      amount: formatAtomicString(opts.amount, "amount", { allowZero: false }),
      maturity_sec: validateSafeU63Number(opts.maturitySec ?? opts.maturity_sec, "maturitySec", {
        min: 60,
        max: 31_536_000,
      }),
      request_id: opts.requestId ?? opts.request_id ?? makeRequestId("note"),
    };
    if (opts.scheme !== undefined) args.scheme = normalizeScheme(opts.scheme);
    if (opts.memo !== undefined) args.memo = String(opts.memo);
    return this.callTool("valun_issue_note", args, callOpts);
  }

  async delegateBudget(opts, callOpts) {
    if (!isPlainObject(opts)) throw fail("E_INVALID_PARAMS", "delegateBudget requires an options object");
    const op = opts.op ?? "mint";
    const args = {
      op,
      request_id: opts.requestId ?? opts.request_id ?? makeRequestId("del"),
    };
    const delegatePubkey = opts.delegatePubkey ?? opts.delegate_pubkey;
    if (delegatePubkey !== undefined) args.delegate_pubkey = validateLowerHex(delegatePubkey, 33, "delegatePubkey");
    if (opts.cap !== undefined) args.cap = formatAtomicString(opts.cap, "cap", { allowZero: true });
    const ttlSec = opts.ttlSec ?? opts.ttl_sec;
    if (ttlSec !== undefined) args.ttl_sec = validateSafeU63Number(ttlSec, "ttlSec", { min: 1, max: 31_536_000 });
    const hb = opts.heartbeatLeaseSec ?? opts.heartbeat_lease_sec;
    if (hb !== undefined) args.heartbeat_lease_sec = validateSafeU63Number(hb, "heartbeatLeaseSec", { min: 1, max: 300 });
    if (opts.domains !== undefined) args.domains = opts.domains.map(normalizeDomain);
    if (opts.schemes !== undefined) args.schemes = opts.schemes.map(normalizeScheme);
    const parentWarrantId = opts.parentWarrantId ?? opts.parent_warrant_id;
    if (parentWarrantId !== undefined) args.parent_warrant_id = validateLowerHex(parentWarrantId, 32, "parentWarrantId");
    const signedWarrant = opts.signedWarrant ?? opts.signed_warrant;
    if (signedWarrant !== undefined) args.signed_warrant = signedWarrant;
    const maxDepth = opts.maxDepth ?? opts.max_depth;
    if (maxDepth !== undefined) args.max_depth = validateSafeU63Number(maxDepth, "maxDepth", { min: 1, max: 3 });
    const domainId = opts.domainId ?? opts.domain_id;
    if (domainId !== undefined) args.domain_id = validateSafeU63Number(domainId, "domainId", { min: 1, max: 3 });
    const warrantId = opts.warrantId ?? opts.warrant_id;
    if (warrantId !== undefined) args.warrant_id = validateLowerHex(warrantId, 32, "warrantId");
    if (opts.reason !== undefined) args.reason = String(opts.reason);
    return this.callTool("valun_delegate_budget", args, callOpts);
  }

  async proveCredit(opts, callOpts) {
    if (!isPlainObject(opts)) throw fail("E_INVALID_PARAMS", "proveCredit requires an options object");
    const args = {
      verifier_context: String(opts.verifierContext ?? opts.verifier_context ?? ""),
      required_max_tier: validateSafeU63Number(opts.requiredMaxTier ?? opts.required_max_tier, "requiredMaxTier", {
        min: 0,
        max: 7,
      }),
      request_id: opts.requestId ?? opts.request_id ?? makeRequestId("cred"),
    };
    const minCycles = opts.minCleanCycles ?? opts.min_clean_cycles;
    if (minCycles !== undefined) {
      args.min_clean_cycles = validateSafeU63Number(minCycles, "minCleanCycles", { min: 0, max: 1_000_000 });
    }
    if (opts.format !== undefined) args.format = String(opts.format);
    const agentRegistry = opts.agentRegistry ?? opts.agent_registry;
    if (agentRegistry !== undefined) args.agent_registry = String(agentRegistry);
    const agentId = opts.agentId ?? opts.agent_id;
    if (agentId !== undefined) args.agent_id = validateSafeU63Number(agentId, "agentId");
    const requestHash = opts.requestHash ?? opts.request_hash;
    if (requestHash !== undefined) args.request_hash = String(requestHash);
    const validatorAddress = opts.validatorAddress ?? opts.validator_address;
    if (validatorAddress !== undefined) args.validator_address = String(validatorAddress);
    const viewerBaseUrl = opts.viewerBaseUrl ?? opts.viewer_base_url;
    if (viewerBaseUrl !== undefined) args.viewer_base_url = String(viewerBaseUrl);
    return this.callTool("valun_prove_credit", args, callOpts);
  }

  async settleBtc(opts, callOpts) {
    if (!isPlainObject(opts)) throw fail("E_INVALID_PARAMS", "settleBtc requires an options object");
    assertBtcNetworkAllowed(opts.network);
    const args = {
      network: opts.network,
      rail: String(opts.rail),
      destination: String(opts.destination),
      amount_sats: formatAtomicString(opts.amountSats ?? opts.amount_sats, "amountSats", { allowZero: false }),
      domain: normalizeDomain(opts.domain),
      request_id: opts.requestId ?? opts.request_id ?? makeRequestId("btc"),
    };
    if (opts.scheme !== undefined) args.scheme = normalizeScheme(opts.scheme);
    const warrantId = opts.warrantId ?? opts.warrant_id;
    if (warrantId !== undefined) args.warrant_id = validateLowerHex(warrantId, 32, "warrantId");
    const maxFeeSats = opts.maxFeeSats ?? opts.max_fee_sats;
    if (maxFeeSats !== undefined) args.max_fee_sats = formatAtomicString(maxFeeSats, "maxFeeSats", { allowZero: true });
    return this.callTool("valun_settle_btc", args, callOpts);
  }

  async updatePolicy(policy, auth = {}) {
    if (!isPlainObject(policy)) {
      throw fail("E_INVALID_PARAMS", "policy must be a signed owner policy object");
    }
    const bodyBytes = jcsEncode(policy, fail);
    let authHeaders = {};
    if (auth.ownerSecretKey !== undefined) {
      authHeaders = signAdminRequest({
        ownerSecretKey: auth.ownerSecretKey,
        method: "POST",
        path: "/admin/policy",
        passportId: auth.passportId ?? policy.passport_id,
        body: bodyBytes,
        timestamp: auth.timestamp,
        nonce: auth.nonce,
      });
    } else if (isPlainObject(auth.authHeaders)) {
      authHeaders = { ...auth.authHeaders };
    } else {
      const token = auth.adminToken ?? this.adminToken;
      if (!token) {
        throw fail("E_ADMIN_AUTH_REQUIRED", "updatePolicy requires ownerSecretKey, authHeaders, or adminToken");
      }
      authHeaders = { "X-Valun-Admin-Token": token };
    }

    const { status, body } = await this._postJson(`${this.baseUrl}/admin/policy`, bodyBytes, authHeaders);
    if (status !== 200 || body.ok !== true) {
      const receipt = isPlainObject(body.denial_receipt) ? body.denial_receipt : null;
      throw fail(
        typeof body.error_code === "string" ? body.error_code : "E_POLICY_UPDATE_FAILED",
        typeof body.message === "string" ? body.message : `Policy update rejected (HTTP ${status})`,
        {
          status,
          denialReceipt: receipt,
          escalationRequired: Boolean(receipt?.escalation_required),
        },
      );
    }
    return body;
  }
}
