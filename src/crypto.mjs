// Internal zero-dependency cryptographic, encoding, JSON-safety, and bounded-DEFLATE utilities.
// Uses strictly Node 20+ built-ins (`node:crypto`, `node:zlib`) and BigInt arithmetic.

import {
  createHash,
  createHmac,
  randomBytes as nodeRandomBytes,
  timingSafeEqual,
} from "node:crypto";
import { createInflateRaw, deflateRawSync } from "node:zlib";

export const encoder = new TextEncoder();
export const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const MAX_I63 = (1n << 63n) - 1n;
export const DEFAULT_MAX_JSON_DEPTH = 64;
export const DEFAULT_MAX_JSON_INT_DIGITS = 308;
const INFLATE_INPUT_CHUNK_BYTES = 1024;

function defaultError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

export function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function randomBytes(length) {
  return new Uint8Array(nodeRandomBytes(length));
}

export function encodeUtf8(text) {
  return encoder.encode(text);
}

export function decodeUtf8Strict(bytes, errFactory = defaultError) {
  try {
    return decoder.decode(bytes);
  } catch {
    throw errFactory("E_INVALID_UTF8", "Payload is not valid UTF-8");
  }
}

export function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

export function compareBytesLex(a, b) {
  const n = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.byteLength - b.byteLength;
}

export function bytesEqualConstTime(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.byteLength !== b.byteLength) return false;
  if (a.byteLength === 0) return true;
  return timingSafeEqual(a, b);
}

export function uint32Be(n) {
  const out = new Uint8Array(4);
  out[0] = (n >>> 24) & 0xff;
  out[1] = (n >>> 16) & 0xff;
  out[2] = (n >>> 8) & 0xff;
  out[3] = n & 0xff;
  return out;
}

export function readUint32Be(bytes, offset = 0) {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>>
    0
  );
}

export function uint64Be(value) {
  let v = typeof value === "bigint" ? value : BigInt(value);
  if (v < 0n || v > 0xffffffffffffffffn) {
    throw defaultError("E_RANGE", "Value out of uint64 range");
  }
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function bytesToBigIntBe(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.byteLength; i++) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function bigIntToBytes32Be(value) {
  if (value < 0n || value >= 1n << 256n) {
    throw defaultError("E_RANGE", "Value out of uint256 range");
  }
  const out = new Uint8Array(32);
  let cur = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

export function lenFrame(bytes) {
  return concatBytes(uint32Be(bytes.byteLength), bytes);
}

export function toHex(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

export function fromHex(
  hexStr,
  expectedBytes = null,
  { code = "E_HEX_FORMAT", label = "hex", lowercaseOnly = false, errFactory = defaultError } = {},
) {
  if (typeof hexStr !== "string" || hexStr.length % 2 !== 0) {
    throw errFactory(code, `Invalid hexadecimal string for ${label}`);
  }
  const re = lowercaseOnly ? /^[0-9a-f]*$/ : /^[0-9a-fA-F]*$/;
  if (!re.test(hexStr)) {
    throw errFactory(
      code,
      lowercaseOnly ? `${label} must be lowercase hexadecimal` : `Invalid hexadecimal string for ${label}`,
    );
  }
  if (expectedBytes !== null && hexStr.length !== expectedBytes * 2) {
    throw errFactory(code, `${label} must be exactly ${expectedBytes} bytes`);
  }
  return new Uint8Array(Buffer.from(hexStr, "hex"));
}

// ---------------------------------------------------------------------------
// Strict Base64 (RFC 4648 padded) & Base64URL (RFC 4648 Section 5 unpadded)
// ---------------------------------------------------------------------------

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export function base64Encode(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
}

export function base64DecodeStrict(text, errFactory = defaultError, code = "E_INVALID_BASE64") {
  if (typeof text !== "string" || text.length === 0 || text.length % 4 !== 0 || !B64_RE.test(text)) {
    throw errFactory(code, "Malformed base64 encoding");
  }
  const buf = Buffer.from(text, "base64");
  if (buf.toString("base64") !== text) {
    throw errFactory(code, "Non-canonical base64 trailing bits");
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function base64UrlEncode(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

export function base64UrlDecodeStrict(text, errFactory = defaultError, code = "E_INVALID_BASE64URL") {
  if (typeof text !== "string" || text.length === 0 || text.length % 4 === 1 || !B64URL_RE.test(text)) {
    throw errFactory(code, "Malformed or padded base64url string");
  }
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const buf = Buffer.from(padded, "base64");
  const out = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  if (base64UrlEncode(out) !== text) {
    throw errFactory(code, "Non-canonical base64url trailing bits");
  }
  return out;
}

// ---------------------------------------------------------------------------
// Strict JSON Safety Scanner (runs BEFORE JSON.parse) & Canonical JCS JSON
// ---------------------------------------------------------------------------

export function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function scanJsonSafety(
  text,
  {
    maxDepth = DEFAULT_MAX_JSON_DEPTH,
    maxIntDigits = DEFAULT_MAX_JSON_INT_DIGITS,
    rejectFloats = false,
    rejectLoneSurrogates = true,
    errFactory = defaultError,
  } = {},
) {
  const n = text.length;
  const stack = [];
  let i = 0;

  while (i < n) {
    const ch = text.charCodeAt(i);

    // Skip JSON whitespace (space, tab, LF, CR)
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i++;
      continue;
    }

    if (ch === 0x7b /* { */) {
      if (stack.length >= maxDepth) {
        throw errFactory("E_JSON_DEPTH", `JSON nesting depth exceeds maximum of ${maxDepth}`);
      }
      stack.push({ isObj: true, keys: new Set(), expectKey: true });
      i++;
      continue;
    }

    if (ch === 0x5b /* [ */) {
      if (stack.length >= maxDepth) {
        throw errFactory("E_JSON_DEPTH", `JSON nesting depth exceeds maximum of ${maxDepth}`);
      }
      stack.push({ isObj: false, keys: null, expectKey: false });
      i++;
      continue;
    }

    if (ch === 0x7d /* } */ || ch === 0x5d /* ] */) {
      if (stack.length === 0) {
        throw errFactory("E_JSON_FORMAT", "Malformed JSON: unmatched closing bracket");
      }
      const top = stack.pop();
      if ((ch === 0x7d) !== top.isObj) {
        throw errFactory("E_JSON_FORMAT", "Malformed JSON: mismatched closing bracket");
      }
      i++;
      continue;
    }

    if (ch === 0x2c /* , */) {
      const top = stack.at(-1);
      if (top && top.isObj) top.expectKey = true;
      i++;
      continue;
    }

    if (ch === 0x3a /* : */) {
      const top = stack.at(-1);
      if (top && top.isObj) top.expectKey = false;
      i++;
      continue;
    }

    if (ch === 0x22 /* " */) {
      const start = i;
      i++;
      let hasUnicodeEscape = false;
      let hasRawSurrogate = false;
      while (i < n) {
        const sc = text.charCodeAt(i);
        if (sc === 0x5c /* \ */) {
          if (i + 1 < n && text.charCodeAt(i + 1) === 0x75 /* u */) {
            hasUnicodeEscape = true;
          }
          i += 2;
          continue;
        }
        if (sc === 0x22 /* " */) {
          i++;
          break;
        }
        if (sc < 0x20) {
          throw errFactory("E_JSON_FORMAT", "Malformed JSON: unescaped control character in string");
        }
        if (sc >= 0xd800 && sc <= 0xdfff) {
          hasRawSurrogate = true;
        }
        i++;
      }
      if (i > n || text.charCodeAt(i - 1) !== 0x22) {
        throw errFactory("E_JSON_FORMAT", "Malformed JSON: unterminated string literal");
      }
      const top = stack.at(-1);
      const isKey = Boolean(top && top.isObj && top.expectKey);
      if (isKey || (rejectLoneSurrogates && (hasUnicodeEscape || hasRawSurrogate))) {
        let decodedStr;
        try {
          decodedStr = JSON.parse(text.slice(start, i));
        } catch {
          throw errFactory(
            "E_JSON_FORMAT",
            isKey ? "Malformed JSON: invalid object key escape" : "Malformed JSON: invalid string escape",
          );
        }
        if (rejectLoneSurrogates && hasLoneSurrogate(decodedStr)) {
          throw errFactory("E_JSON_FORMAT", "Malformed JSON: lone UTF-16 surrogate not allowed");
        }
        if (isKey) {
          if (top.keys.has(decodedStr)) {
            throw errFactory("E_DUPLICATE_JSON_KEY", `Duplicate JSON object key: ${JSON.stringify(decodedStr)}`);
          }
          top.keys.add(decodedStr);
          top.expectKey = false;
        }
      }
      continue;
    }

    if ((ch >= 0x30 && ch <= 0x39) || ch === 0x2d /* - */) {
      const start = i;
      let intDigits = ch === 0x2d ? 0 : 1;
      i++;
      let hasFloat = false;
      while (i < n) {
        const nc = text.charCodeAt(i);
        if (nc >= 0x30 && nc <= 0x39) {
          if (!hasFloat) intDigits++;
          i++;
        } else if (nc === 0x2b || nc === 0x2d) {
          i++;
        } else if (nc === 0x2e || nc === 0x65 || nc === 0x45) {
          hasFloat = true;
          i++;
        } else {
          break;
        }
      }
      if (hasFloat && rejectFloats) {
        throw errFactory(
          "E_FLOAT_FORBIDDEN",
          `Floating-point JSON literal ${JSON.stringify(text.slice(start, i))} is forbidden`,
        );
      }
      if (!hasFloat && maxIntDigits > 0 && intDigits > maxIntDigits) {
        throw errFactory(
          "E_JSON_FORMAT",
          `JSON integer literal exceeds maximum of ${maxIntDigits} digits`,
        );
      }
      continue;
    }

    i++;
  }
}

export function parseStrictJson(
  input,
  {
    maxBytes = null,
    maxDepth = DEFAULT_MAX_JSON_DEPTH,
    maxIntDigits = DEFAULT_MAX_JSON_INT_DIGITS,
    rejectFloats = false,
    rejectLoneSurrogates = true,
    requireObject = true,
    errFactory = defaultError,
  } = {},
) {
  let text;
  if (input instanceof Uint8Array) {
    if (maxBytes !== null && input.byteLength > maxBytes) {
      throw errFactory("E_PAYLOAD_TOO_LARGE", `Payload exceeds maximum ${maxBytes} byte limit`);
    }
    text = decodeUtf8Strict(input, errFactory);
  } else if (typeof input === "string") {
    if (maxBytes !== null && Buffer.byteLength(input, "utf8") > maxBytes) {
      throw errFactory("E_PAYLOAD_TOO_LARGE", `Payload exceeds maximum ${maxBytes} byte limit`);
    }
    text = input;
  } else {
    throw errFactory("E_JSON_FORMAT", "JSON input must be a string or Uint8Array");
  }

  scanJsonSafety(text, { maxDepth, maxIntDigits, rejectFloats, rejectLoneSurrogates, errFactory });

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw errFactory("E_JSON_FORMAT", `Malformed JSON syntax: ${err?.message || "parse error"}`);
  }

  if (requireObject && !isPlainObject(parsed)) {
    throw errFactory("E_JSON_FORMAT", "Top-level JSON value must be an object");
  }
  return parsed;
}

export function compareCodePoints(a, b) {
  const ca = Array.from(a);
  const cb = Array.from(b);
  const n = Math.min(ca.length, cb.length);
  for (let i = 0; i < n; i++) {
    const pa = ca[i].codePointAt(0);
    const pb = cb[i].codePointAt(0);
    if (pa !== pb) return pa - pb;
  }
  return ca.length - cb.length;
}

export function canonicalJsonStringify(
  value,
  { allowFloats = false, maxDepth = DEFAULT_MAX_JSON_DEPTH, errFactory = defaultError } = {},
  depth = 0,
) {
  if (depth > maxDepth) {
    throw errFactory("E_JSON_DEPTH", `JSON nesting depth exceeds maximum of ${maxDepth}`);
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw errFactory("E_FLOAT_FORBIDDEN", "NaN and Infinity are forbidden in canonical JSON");
    }
    if (!allowFloats && !Number.isSafeInteger(value)) {
      throw errFactory("E_FLOAT_FORBIDDEN", "Non-integer numbers are forbidden; use integer strings");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    if (depth >= maxDepth) {
      throw errFactory("E_JSON_DEPTH", `JSON nesting depth exceeds maximum of ${maxDepth}`);
    }
    const items = new Array(value.length);
    for (let i = 0; i < value.length; i++) {
      items[i] = canonicalJsonStringify(value[i], { allowFloats, maxDepth, errFactory }, depth + 1);
    }
    return "[" + items.join(",") + "]";
  }
  if (isPlainObject(value)) {
    if (depth >= maxDepth) {
      throw errFactory("E_JSON_DEPTH", `JSON nesting depth exceeds maximum of ${maxDepth}`);
    }
    const keys = Object.keys(value).sort(compareCodePoints);
    const pairs = new Array(keys.length);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      pairs[i] =
        JSON.stringify(k) +
        ":" +
        canonicalJsonStringify(value[k], { allowFloats, maxDepth, errFactory }, depth + 1);
    }
    return "{" + pairs.join(",") + "}";
  }
  throw errFactory("E_JSON_FORMAT", `Unsupported canonical JSON value type: ${t}`);
}

export function jcsStringify(value, errFactory = defaultError) {
  return canonicalJsonStringify(value, { allowFloats: false, errFactory });
}

export function jcsEncode(value, errFactory = defaultError) {
  return encodeUtf8(jcsStringify(value, errFactory));
}

// ---------------------------------------------------------------------------
// SHA-256, HMAC-SHA256 & Pure-JS RFC 7693 BLAKE2b-256
// ---------------------------------------------------------------------------

export function sha256(input) {
  const buf = createHash("sha256").update(input).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function hmacSha256(key, data) {
  const buf = createHmac("sha256", key).update(data).digest();
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

const BLAKE2B_IV_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
  0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179,
]);
const BLAKE2B_IV_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const BLAKE2B_SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
]);

const _vLo = new Uint32Array(16);
const _vHi = new Uint32Array(16);
const _mLo = new Uint32Array(16);
const _mHi = new Uint32Array(16);

function _blake2bG(a, b, c, d, ix, iy) {
  let alo = _vLo[a] >>> 0, ahi = _vHi[a] >>> 0;
  let blo = _vLo[b] >>> 0, bhi = _vHi[b] >>> 0;
  let clo = _vLo[c] >>> 0, chi = _vHi[c] >>> 0;
  let dlo = _vLo[d] >>> 0, dhi = _vHi[d] >>> 0;

  let t = (alo + blo) >>> 0;
  let c1 = t < alo ? 1 : 0;
  let mlo = _mLo[ix] >>> 0;
  alo = (t + mlo) >>> 0;
  ahi = (ahi + bhi + (_mHi[ix] >>> 0) + c1 + (alo < t ? 1 : 0)) >>> 0;

  let xlo = (dlo ^ alo) >>> 0, xhi = (dhi ^ ahi) >>> 0;
  dlo = xhi;
  dhi = xlo;

  t = (clo + dlo) >>> 0;
  chi = (chi + dhi + (t < clo ? 1 : 0)) >>> 0;
  clo = t;

  xlo = blo ^ clo;
  xhi = bhi ^ chi;
  blo = ((xlo >>> 24) | (xhi << 8)) >>> 0;
  bhi = ((xhi >>> 24) | (xlo << 8)) >>> 0;

  t = (alo + blo) >>> 0;
  c1 = t < alo ? 1 : 0;
  mlo = _mLo[iy] >>> 0;
  alo = (t + mlo) >>> 0;
  ahi = (ahi + bhi + (_mHi[iy] >>> 0) + c1 + (alo < t ? 1 : 0)) >>> 0;

  xlo = dlo ^ alo;
  xhi = dhi ^ ahi;
  dlo = ((xlo >>> 16) | (xhi << 16)) >>> 0;
  dhi = ((xhi >>> 16) | (xlo << 16)) >>> 0;

  t = (clo + dlo) >>> 0;
  chi = (chi + dhi + (t < clo ? 1 : 0)) >>> 0;
  clo = t;

  xlo = blo ^ clo;
  xhi = bhi ^ chi;
  blo = ((xlo << 1) | (xhi >>> 31)) >>> 0;
  bhi = ((xhi << 1) | (xlo >>> 31)) >>> 0;

  _vLo[a] = alo; _vHi[a] = ahi;
  _vLo[b] = blo; _vHi[b] = bhi;
  _vLo[c] = clo; _vHi[c] = chi;
  _vLo[d] = dlo; _vHi[d] = dhi;
}

function _blake2bCompress(hLo, hHi, block, offset, tLo, tHi, last) {
  for (let i = 0; i < 8; i++) {
    _vLo[i] = hLo[i];
    _vHi[i] = hHi[i];
    _vLo[i + 8] = BLAKE2B_IV_LO[i];
    _vHi[i + 8] = BLAKE2B_IV_HI[i];
  }
  _vLo[12] ^= tLo;
  _vHi[12] ^= tHi;
  if (last) {
    _vLo[14] = ~_vLo[14] >>> 0;
    _vHi[14] = ~_vHi[14] >>> 0;
  }
  for (let i = 0; i < 16; i++) {
    const p = offset + i * 8;
    _mLo[i] = (block[p] | (block[p + 1] << 8) | (block[p + 2] << 16) | (block[p + 3] << 24)) >>> 0;
    _mHi[i] = (block[p + 4] | (block[p + 5] << 8) | (block[p + 6] << 16) | (block[p + 7] << 24)) >>> 0;
  }
  for (let r = 0; r < 12; r++) {
    const s = r * 16;
    _blake2bG(0, 4, 8, 12, BLAKE2B_SIGMA[s + 0], BLAKE2B_SIGMA[s + 1]);
    _blake2bG(1, 5, 9, 13, BLAKE2B_SIGMA[s + 2], BLAKE2B_SIGMA[s + 3]);
    _blake2bG(2, 6, 10, 14, BLAKE2B_SIGMA[s + 4], BLAKE2B_SIGMA[s + 5]);
    _blake2bG(3, 7, 11, 15, BLAKE2B_SIGMA[s + 6], BLAKE2B_SIGMA[s + 7]);
    _blake2bG(0, 5, 10, 15, BLAKE2B_SIGMA[s + 8], BLAKE2B_SIGMA[s + 9]);
    _blake2bG(1, 6, 11, 12, BLAKE2B_SIGMA[s + 10], BLAKE2B_SIGMA[s + 11]);
    _blake2bG(2, 7, 8, 13, BLAKE2B_SIGMA[s + 12], BLAKE2B_SIGMA[s + 13]);
    _blake2bG(3, 4, 9, 14, BLAKE2B_SIGMA[s + 14], BLAKE2B_SIGMA[s + 15]);
  }
  for (let i = 0; i < 8; i++) {
    hLo[i] = (hLo[i] ^ _vLo[i] ^ _vLo[i + 8]) >>> 0;
    hHi[i] = (hHi[i] ^ _vHi[i] ^ _vHi[i + 8]) >>> 0;
  }
}

export function blake2b256(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const hLo = new Uint32Array(BLAKE2B_IV_LO);
  const hHi = new Uint32Array(BLAKE2B_IV_HI);
  hLo[0] = (hLo[0] ^ 0x01010020) >>> 0;

  const len = bytes.byteLength;
  let offset = 0;
  let tLo = 0;
  let tHi = 0;

  while (len - offset > 128) {
    const nextLo = (tLo + 128) >>> 0;
    if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
    tLo = nextLo;
    _blake2bCompress(hLo, hHi, bytes, offset, tLo, tHi, false);
    offset += 128;
  }

  const tail = new Uint8Array(128);
  const rem = len - offset;
  if (rem > 0) tail.set(bytes.subarray(offset, offset + rem), 0);
  const nextLo = (tLo + rem) >>> 0;
  if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
  tLo = nextLo;
  _blake2bCompress(hLo, hHi, tail, 0, tLo, tHi, true);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const lo = hLo[i], hi = hHi[i];
    const p = i * 8;
    out[p] = lo & 0xff;
    out[p + 1] = (lo >>> 8) & 0xff;
    out[p + 2] = (lo >>> 16) & 0xff;
    out[p + 3] = (lo >>> 24) & 0xff;
    out[p + 4] = hi & 0xff;
    out[p + 5] = (hi >>> 8) & 0xff;
    out[p + 6] = (hi >>> 16) & 0xff;
    out[p + 7] = (hi >>> 24) & 0xff;
  }
  return out;
}

export function domainDigest(tag, obj, errFactory = defaultError) {
  const tagBytes = encodeUtf8(tag);
  if (tagBytes.includes(0x00)) {
    throw errFactory("E_INVALID_INPUT", "Domain tag must not contain NUL byte");
  }
  return blake2b256(concatBytes(tagBytes, Uint8Array.of(0x00), jcsEncode(obj, errFactory)));
}

// ---------------------------------------------------------------------------
// secp256k1 Jacobian Arithmetic & Strong Fiat-Shamir Schnorr (65 B A33 || z32)
// ---------------------------------------------------------------------------

export const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
export const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
export const SECP_G = Object.freeze([SECP_GX, SECP_GY]);
const SECP_SQRT_EXP = (SECP_P + 1n) >> 2n;
const SECP_LEGENDRE_EXP = (SECP_P - 1n) >> 1n;
const LIMIT_255 = 1n << 255n;
const JAC_INF = Object.freeze([0n, 1n, 0n]);

export function modP(x) {
  const r = x % SECP_P;
  return r >= 0n ? r : r + SECP_P;
}

export function modN(x) {
  const r = x % SECP_N;
  return r >= 0n ? r : r + SECP_N;
}

export function modPow(base, exp, mod) {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

function modInvP(a) {
  return modPow(a, SECP_P - 2n, SECP_P);
}

function jacDouble(pt) {
  const [x1, y1, z1] = pt;
  if (z1 === 0n || y1 === 0n) return JAC_INF;
  const y1Sq = modP(y1 * y1);
  const s = modP(4n * x1 * y1Sq);
  const m = modP(3n * x1 * x1);
  const x3 = modP(m * m - 2n * s);
  const y1_4 = modP(y1Sq * y1Sq);
  const y3 = modP(m * (s - x3) - 8n * y1_4);
  const z3 = modP(2n * y1 * z1);
  return [x3, y3, z3];
}

function jacAdd(p1, p2) {
  const [x1, y1, z1] = p1;
  const [x2, y2, z2] = p2;
  if (z1 === 0n) return p2;
  if (z2 === 0n) return p1;
  const z1Sq = modP(z1 * z1);
  const z2Sq = modP(z2 * z2);
  const u1 = modP(x1 * z2Sq);
  const u2 = modP(x2 * z1Sq);
  const s1 = modP(y1 * z2 * z2Sq);
  const s2 = modP(y2 * z1 * z1Sq);
  if (u1 === u2) {
    return s1 !== s2 ? JAC_INF : jacDouble(p1);
  }
  const h = modP(u2 - u1);
  const r = modP(s2 - s1);
  const hSq = modP(h * h);
  const hCu = modP(h * hSq);
  const u1h2 = modP(u1 * hSq);
  const x3 = modP(r * r - hCu - 2n * u1h2);
  const y3 = modP(r * (u1h2 - x3) - s1 * hCu);
  const z3 = modP(h * z1 * z2);
  return [x3, y3, z3];
}

function jacAddMixed(p1, p2Aff) {
  const [x1, y1, z1] = p1;
  const [x2, y2] = p2Aff;
  if (z1 === 0n) return [x2, y2, 1n];
  const z1Sq = modP(z1 * z1);
  const u2 = modP(x2 * z1Sq);
  const s2 = modP(y2 * z1 * z1Sq);
  if (x1 === u2) {
    return y1 !== s2 ? JAC_INF : jacDouble(p1);
  }
  const h = modP(u2 - x1);
  const r = modP(s2 - y1);
  const hSq = modP(h * h);
  const hCu = modP(h * hSq);
  const x1h2 = modP(x1 * hSq);
  const x3 = modP(r * r - hCu - 2n * x1h2);
  const y3 = modP(r * (x1h2 - x3) - y1 * hCu);
  const z3 = modP(h * z1);
  return [x3, y3, z3];
}

function fromJac(pt) {
  const [x, y, z] = pt;
  if (z === 0n) return null;
  if (z === 1n) return [x, y];
  const zInv = modInvP(z);
  const z2 = modP(zInv * zInv);
  const z3 = modP(z2 * zInv);
  return [modP(x * z2), modP(y * z3)];
}

export function encodePoint(pt) {
  if (pt === null) throw defaultError("E_CRYPTO_POINT", "Point at infinity cannot be serialized");
  const [x, y] = pt;
  const out = new Uint8Array(33);
  out[0] = (y & 1n) === 1n ? 0x03 : 0x02;
  out.set(bigIntToBytes32Be(x), 1);
  return out;
}

export function assertSecp256k1Compressed(bytes, errCode = "E_CRYPTO_POINT", errFactory = defaultError) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
    throw errFactory(errCode, "Compressed secp256k1 public key must be 33 bytes with 0x02/0x03 prefix");
  }
  const x = bytesToBigIntBe(bytes.subarray(1, 33));
  if (x <= 0n || x >= SECP_P) {
    throw errFactory(errCode, "secp256k1 x-coordinate out of field range");
  }
  const rhs = modP(modPow(x, 3n, SECP_P) + 7n);
  if (modPow(rhs, SECP_LEGENDRE_EXP, SECP_P) !== 1n) {
    throw errFactory(errCode, "Point does not lie on secp256k1 curve");
  }
}

export function decodePoint(bytes, errCode = "E_CRYPTO_POINT", errFactory = defaultError) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
    throw errFactory(errCode, "Compressed secp256k1 point must be 33 bytes with 0x02/0x03 prefix");
  }
  const x = bytesToBigIntBe(bytes.subarray(1, 33));
  if (x <= 0n || x >= SECP_P) {
    throw errFactory(errCode, "secp256k1 x-coordinate out of field range");
  }
  const ySq = modP(modPow(x, 3n, SECP_P) + 7n);
  let y = modPow(ySq, SECP_SQRT_EXP, SECP_P);
  if (modP(y * y) !== ySq) {
    throw errFactory(errCode, "Point does not lie on secp256k1 curve");
  }
  if (Number(y & 1n) !== (bytes[0] & 1)) y = SECP_P - y;
  return [x, y];
}

export function pointNeg(pt) {
  return pt === null ? null : [pt[0], modP(-pt[1])];
}

export function pointAdd(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  return fromJac(jacAdd([p1[0], p1[1], 1n], [p2[0], p2[1], 1n]));
}

export function pointSub(p1, p2) {
  return pointAdd(p1, pointNeg(p2));
}

export function pointEq(p1, p2) {
  if (p1 === null || p2 === null) return p1 === p2;
  return p1[0] === p2[0] && p1[1] === p2[1];
}

const SECP_B3 = 21n;
const SECP_TWO_N = 2n * SECP_N;
const SECP_TWO_P = 2n * SECP_P;
const SECP_THREE_P = 3n * SECP_P;
const SECP_P_SQ = SECP_P * SECP_P;
const SECP_P_MINUS_2 = SECP_P - 2n;

// Complete projective addition on secp256k1 (a=0, b=7; Renes-Costello-Batina Alg. 7).
// Strictly branchless with positive modular offsets so remainders stay in [0, SECP_P - 1].
function rcbAdd(x1, y1, z1, x2, y2, z2) {
  let t0 = (x1 * x2) % SECP_P;
  let t1 = (y1 * y2) % SECP_P;
  let t2 = (z1 * z2) % SECP_P;
  const t3 = ((x1 + y1) * (x2 + y2) + SECP_TWO_P - t0 - t1) % SECP_P;
  const t4 = ((y1 + z1) * (y2 + z2) + SECP_TWO_P - t1 - t2) % SECP_P;
  let y3 = ((x1 + z1) * (x2 + z2) + SECP_TWO_P - t0 - t2) % SECP_P;
  t0 = (t0 + t0 + t0) % SECP_P;
  t2 = (SECP_B3 * t2) % SECP_P;
  let z3 = (t1 + t2) % SECP_P;
  t1 = (t1 + SECP_P - t2) % SECP_P;
  y3 = (SECP_B3 * y3) % SECP_P;
  const x3 = (t3 * t1 + SECP_P_SQ - t4 * y3) % SECP_P;
  y3 = (t1 * z3 + y3 * t0) % SECP_P;
  z3 = (z3 * t4 + t0 * t3) % SECP_P;
  return [x3, y3, z3];
}

// Exception-free projective doubling on secp256k1 (a=0, b=7; Renes-Costello-Batina Alg. 9).
function rcbDbl(x1, y1, z1) {
  let t0 = (y1 * y1) % SECP_P;
  let z3 = (t0 << 3n) % SECP_P;
  const t1 = (y1 * z1) % SECP_P;
  const t2 = (SECP_B3 * ((z1 * z1) % SECP_P)) % SECP_P;
  let x3 = (t2 * z3) % SECP_P;
  let y3 = (t0 + t2) % SECP_P;
  z3 = (t1 * z3) % SECP_P;
  t0 = (t0 + SECP_THREE_P - 3n * t2) % SECP_P;
  y3 = (t0 * y3 + x3) % SECP_P;
  x3 = (((t0 * ((x1 * y1) % SECP_P)) % SECP_P) << 1n) % SECP_P;
  return [x3, y3, z3];
}

// Fixed-256-bit Montgomery ladder scalar multiplication with complete RCB projective
// formulas, Joye-Tunstall fixed 257-bit scalar normalization (k+N / k+2N in [2^256, 2^257)),
// symmetric bitwise conditional swaps, and public-exponent Fermat inversion.
export function pointMul(scalar, pt = SECP_G) {
  if (pt === null) return null;
  const k = modN(scalar);
  const k1 = k + SECP_N;
  const k2 = k + SECP_TWO_N;
  const hi = (k1 >> 256n) & 1n;
  const m1 = -hi;
  const m0 = ~m1;
  const kEff = (k1 & m1) | (k2 & m0);
  let r0x = modP(pt[0]);
  let r0y = modP(pt[1]);
  let r0z = 1n;
  let [r1x, r1y, r1z] = rcbDbl(r0x, r0y, r0z);
  let swap = 0n;
  for (let i = 255n; i >= 0n; i--) {
    const bit = (kEff >> i) & 1n;
    const sw = bit ^ swap;
    const s1 = -sw;
    const s0 = ~s1;
    const nx0 = (r0x & s0) | (r1x & s1);
    const nx1 = (r1x & s0) | (r0x & s1);
    const ny0 = (r0y & s0) | (r1y & s1);
    const ny1 = (r1y & s0) | (r0y & s1);
    const nz0 = (r0z & s0) | (r1z & s1);
    const nz1 = (r1z & s0) | (r0z & s1);
    r0x = nx0;
    r1x = nx1;
    r0y = ny0;
    r1y = ny1;
    r0z = nz0;
    r1z = nz1;
    swap = bit;
    [r1x, r1y, r1z] = rcbAdd(r0x, r0y, r0z, r1x, r1y, r1z);
    [r0x, r0y, r0z] = rcbDbl(r0x, r0y, r0z);
  }
  const s1 = -swap;
  const s0 = ~s1;
  r0x = (r0x & s0) | (r1x & s1);
  r0y = (r0y & s0) | (r1y & s1);
  r0z = (r0z & s0) | (r1z & s1);
  if (r0z === 0n) return null;
  const invZ = modPow(r0z, SECP_P_MINUS_2, SECP_P);
  return [(r0x * invZ) % SECP_P, (r0y * invZ) % SECP_P];
}

export const G_BYTES = encodePoint(SECP_G);

export function normalizeSecretKey(secretKey, errFactory = defaultError) {
  let skBytes;
  if (typeof secretKey === "bigint") {
    if (secretKey < 1n || secretKey >= SECP_N) {
      throw errFactory("E_INVALID_KEY", "Secret scalar must be in [1, N-1]");
    }
    skBytes = bigIntToBytes32Be(secretKey);
  } else if (typeof secretKey === "string") {
    skBytes = fromHex(secretKey, 32, { code: "E_INVALID_KEY", label: "secretKey", errFactory });
  } else if (secretKey instanceof Uint8Array && secretKey.byteLength === 32) {
    skBytes = new Uint8Array(secretKey);
  } else {
    throw errFactory("E_INVALID_KEY", "Secret key must be a 32-byte Uint8Array, 64-hex string, or bigint");
  }
  const scalar = bytesToBigIntBe(skBytes);
  if (scalar < 1n || scalar >= SECP_N) {
    throw errFactory("E_INVALID_KEY", "Secret scalar must be in [1, N-1]");
  }
  return { scalar, bytes: skBytes };
}

export function derivePublicKey(secretKey, errFactory = defaultError) {
  const { scalar } = normalizeSecretKey(secretKey, errFactory);
  return encodePoint(pointMul(scalar, SECP_G));
}

let _nonceCounter = 0n;

function hedgedNonceScalar(skBytes, pkBytes, framedMsg, auxRand, salt) {
  const domain = encodeUtf8("valun/sdk-ts/schnorr/1");
  const auxMask = blake2b256(concatBytes(encodeUtf8("valun/hedged-nonce/aux/1:"), domain, auxRand));
  const masked = new Uint8Array(32);
  for (let i = 0; i < 32; i++) masked[i] = skBytes[i] ^ auxMask[i];
  const prefix = concatBytes(
    encodeUtf8("valun/hedged-nonce/k/1:"),
    domain,
    masked,
    pkBytes,
    salt,
    blake2b256(framedMsg),
  );
  for (let ctr = 0; ctr < 10_000; ctr++) {
    const k = bytesToBigIntBe(blake2b256(concatBytes(prefix, uint32Be(ctr)))) % SECP_N;
    if (k !== 0n) return k;
  }
  throw defaultError("E_CRYPTO", "Failed to derive non-zero hedged nonce");
}

export function schnorrSign(secretKey, message, auxSeed = new Uint8Array(0)) {
  const { scalar: sk, bytes: skBytes } = normalizeSecretKey(secretKey);
  const pkBytes = encodePoint(pointMul(sk, SECP_G));
  const msgBytes = message instanceof Uint8Array ? message : encodeUtf8(String(message));
  const auxBytes = auxSeed instanceof Uint8Array ? auxSeed : encodeUtf8(String(auxSeed));
  const seq = _nonceCounter++;
  const tsNs = typeof process !== "undefined" && process.hrtime?.bigint ? process.hrtime.bigint() : BigInt(Date.now()) * 1_000_000n;
  const freshRand = randomBytes(32);
  const framedMsg = concatBytes(lenFrame(msgBytes), lenFrame(auxBytes));
  const framedAux = lenFrame(auxBytes);

  for (let attempt = 0; attempt < 10_000; attempt++) {
    const salt = concatBytes(uint64Be(tsNs & 0xffffffffffffffffn), uint64Be(seq), uint32Be(attempt), framedAux);
    const k = hedgedNonceScalar(skBytes, pkBytes, framedMsg, freshRand, salt);
    const aBytes = encodePoint(pointMul(k, SECP_G));
    const eBytes = blake2b256(concatBytes(aBytes, msgBytes, pkBytes));
    if ((eBytes[0] & 0x80) !== 0) continue;
    const e = bytesToBigIntBe(eBytes);
    if (e <= 0n || e >= LIMIT_255) continue;
    const z = modN(k + e * sk);
    if (z <= 0n || z >= LIMIT_255) continue;
    return concatBytes(aBytes, bigIntToBytes32Be(z));
  }
  throw defaultError("E_CRYPTO", "Failed to derive canonical Schnorr nonce");
}

export function schnorrVerify(sig65, message, pubkey33) {
  if (!(sig65 instanceof Uint8Array) || sig65.byteLength !== 65) return false;
  if (!(pubkey33 instanceof Uint8Array) || pubkey33.byteLength !== 33) return false;
  if ((sig65[33] & 0x80) !== 0) return false;
  const z = bytesToBigIntBe(sig65.subarray(33, 65));
  if (z <= 0n || z >= SECP_N) return false;
  let aPt;
  let xPt;
  try {
    aPt = decodePoint(sig65.subarray(0, 33));
    xPt = decodePoint(pubkey33);
  } catch {
    return false;
  }
  const eBytes = blake2b256(concatBytes(sig65.subarray(0, 33), message, pubkey33));
  if ((eBytes[0] & 0x80) !== 0) return false;
  const e = bytesToBigIntBe(eBytes);
  if (e <= 0n || e >= SECP_N) return false;
  const lhs = pointMul(z, SECP_G);
  const rhs = pointAdd(aPt, pointMul(e, xPt));
  return lhs !== null && pointEq(lhs, rhs);
}

export function hashScalarCredit(domainAscii, ...parts) {
  const framed = [encodeUtf8(domainAscii)];
  for (const p of parts) {
    framed.push(uint32Be(p.byteLength), p);
  }
  const raw = blake2b256(concatBytes(...framed));
  raw[0] &= 0x7f;
  const val = bytesToBigIntBe(raw) % SECP_N;
  return val !== 0n ? val : 1n;
}

export function verifyThresholdSchnorr(pubkey33, message, sig65) {
  if (!(sig65 instanceof Uint8Array) || sig65.byteLength !== 65) return false;
  const rBytes = sig65.subarray(0, 33);
  const z = bytesToBigIntBe(sig65.subarray(33, 65));
  if (z < 0n || z >= SECP_N) return false;
  let rPt;
  let pkPt;
  try {
    rPt = decodePoint(rBytes);
    pkPt = decodePoint(pubkey33);
  } catch {
    return false;
  }
  const chal = hashScalarCredit("valun/v20/frost/chal/1", rBytes, message, pubkey33);
  const lhs = pointMul(z, SECP_G);
  const rhs = pointAdd(rPt, pointMul(chal, pkPt));
  return lhs !== null && pointEq(lhs, rhs);
}

export function deriveNumsGenerator(labelAscii) {
  const prefix = encodeUtf8("valun/v20/zk-credit-bureau/nums/1\x00" + labelAscii);
  for (let ctr = 0; ctr < 10_000; ctr++) {
    const digest = blake2b256(concatBytes(prefix, uint32Be(ctr)));
    const x = bytesToBigIntBe(digest);
    if (x > 0n && x < SECP_P) {
      const ySq = modP(modPow(x, 3n, SECP_P) + 7n);
      let y = modPow(ySq, SECP_SQRT_EXP, SECP_P);
      if (modP(y * y) === ySq) {
        if ((y & 1n) === 1n) y = SECP_P - y;
        if (x !== SECP_GX || y !== SECP_GY) return Object.freeze([x, y]);
      }
    }
  }
  throw defaultError("E_CRYPTO", "Generator derivation exhausted");
}

// ---------------------------------------------------------------------------
// Streaming Raw-DEFLATE with Hard Byte Ceiling (Anti-Zip-Bomb Guard)
// ---------------------------------------------------------------------------

export function deflateRawStrict(rawBytes) {
  const buf = deflateRawSync(rawBytes, { level: 9, memLevel: 9 });
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function inflateRawBounded(compressedBytes, maxBytes, errFactory = defaultError) {
  return new Promise((resolve, reject) => {
    const inflate = createInflateRaw({
      chunkSize: Math.min(16_384, Math.max(1024, maxBytes)),
      maxOutputLength: maxBytes,
    });
    const chunks = [];
    let total = 0;
    let settled = false;
    let offset = 0;

    function finishErr(err) {
      if (settled) return;
      settled = true;
      inflate.destroy();
      reject(err);
    }

    function finishOk(result) {
      if (settled) return;
      settled = true;
      resolve(result);
    }

    inflate.on("data", (chunk) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        finishErr(
          errFactory("E_BUNDLE_TOO_LARGE", `Decompressed proof bundle exceeds ${maxBytes} B ceiling`),
        );
        return;
      }
      chunks.push(chunk);
    });

    inflate.on("error", (err) => {
      if (settled) return;
      if (err?.code === "ERR_BUFFER_TOO_LARGE" || err?.code === "E_BUNDLE_TOO_LARGE") {
        finishErr(
          errFactory("E_BUNDLE_TOO_LARGE", `Decompressed proof bundle exceeds ${maxBytes} B ceiling`),
        );
        return;
      }
      finishErr(errFactory("E_FRAGMENT_FORMAT", "Corrupt or incomplete raw-DEFLATE proof stream"));
    });

    inflate.on("end", () => {
      if (settled) return;
      if (inflate.bytesWritten !== compressedBytes.byteLength) {
        finishErr(errFactory("E_FRAGMENT_FORMAT", "Trailing bytes after raw-DEFLATE proof stream"));
        return;
      }
      finishOk(concatBytes(...chunks));
    });

    function pump() {
      while (!settled && offset < compressedBytes.byteLength) {
        const end = Math.min(offset + INFLATE_INPUT_CHUNK_BYTES, compressedBytes.byteLength);
        const slice = compressedBytes.subarray(offset, end);
        offset = end;
        if (!inflate.write(slice)) {
          inflate.once("drain", pump);
          return;
        }
      }
      if (!settled) {
        inflate.end();
      }
    }

    pump();
  });
}
