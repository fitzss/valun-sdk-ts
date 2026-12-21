#!/usr/bin/env node
/**
 * valun-audit: 5-second, strictly read-only, offline MCP & agent exposure scanner.
 *
 * Pure Node 24 built-in ESM modules (0 third-party dependencies, 0 network calls).
 * Never prints, stores, or echoes raw secret values into stdout, JSON, Markdown, or SVG.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const VERSION = "1.0.0";
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]", "0:0:0:0:0:0:0:1"]);

const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  ".mypy_cache",
  ".pytest_cache",
  "dist",
  "build",
]);

const ENV_TEMPLATE_SUFFIXES = [".example", ".sample", ".template", ".dist", ".schema"];

const CONFIG_JSON_NAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json",
  "settings.json",
  "policy.json",
  "gateway_policy.json",
  "valun.json",
  "valun_policy.json",
  "agent_tools.json",
  "tools.json",
  "agent.json",
  "agent_config.json",
  "mcp_pins.json",
  "pinfile.json",
  "tool_pins.json",
]);

const CONFIG_TOML_NAMES = new Set(["config.toml", "codex.toml", "valun.toml", "mcp.toml"]);
const CODE_EXTENSIONS = new Set([".py", ".js", ".mjs", ".ts"]);

const AUTH_HEADER_KEYS = new Set([
  "authorization",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "proxy-authorization",
  "cookie",
]);

const SECRET_KEY_TOKENS = [
  "STRIPE_",
  "COINBASE_",
  "AWS_SECRET",
  "AWS_SESSION_TOKEN",
  "AWS_ACCESS_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "XAI_API_KEY",
  "OPENROUTER_API_KEY",
  "GCP_SERVICE_ACCOUNT",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "AZURE_CLIENT_SECRET",
  "PAYPAL_SECRET",
  "PAYPAL_CLIENT_SECRET",
  "PLAID_SECRET",
  "SQUARE_ACCESS_TOKEN",
  "TWILIO_AUTH_TOKEN",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "NPM_TOKEN",
  "PYPI_TOKEN",
  "DATABASE_URL",
  "PRIVATE_KEY",
  "MNEMONIC",
  "SEED_PHRASE",
  "WALLET_KEY",
  "SIGNING_KEY",
  "API_SECRET",
  "CLIENT_SECRET",
  "AUTH_TOKEN",
  "ACCESS_TOKEN",
  "WEBHOOK_SECRET",
  "BEARER_TOKEN",
];

const INLINE_SECRET_JSON_KEYS = new Set([
  "apikey",
  "api_key",
  "secret",
  "client_secret",
  "clientsecret",
  "api_secret",
  "apisecret",
  "private_key",
  "privatekey",
  "password",
  "passwd",
  "access_token",
  "accesstoken",
  "auth_token",
  "authtoken",
  "bearer_token",
  "bearertoken",
  "webhook_secret",
  "signing_key",
]);

const DANGEROUS_TOOL_NAMES = new Set([
  "run_shell",
  "shell",
  "exec",
  "exec_command",
  "bash",
  "sh",
  "powershell",
  "cmd",
  "terminal",
  "sql_execute",
  "raw_sql",
  "execute_sql",
  "write_sql",
  "eval_code",
]);

const URL_FIELD_KEYS = new Set([
  "url",
  "endpoint",
  "serverurl",
  "server_url",
  "baseurl",
  "base_url",
  "uri",
  "mcpurl",
  "mcp_url",
]);

const SHA256_RE = /^[0-9a-fA-F]{64}$/;
const CODE_SECRET_ASSIGN_RE =
  /^\s*(?:export\s+)?(?:(?:const|let|var)\s+)?([A-Z][A-Z0-9_]*(?:SECRET|API_KEY|PRIVATE_KEY|TOKEN|PASSWORD|PASSWD|MNEMONIC|WALLET_KEY)[A-Z0-9_]*)\s*[:=]\s*["']([^"'\r\n]+)["']/;
const CODE_HTTP_URL_RE = /["'](http:\/\/[^"'\s]+)["']/gi;
const ENV_LINE_RE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;
const SECRET_SEGMENT_RE =
  /(?:sk_(?:live|test)_[A-Za-z0-9]+|pk_(?:live|test)_[A-Za-z0-9]+|sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|0x[0-9a-fA-F]{32,}|eyJ[A-Za-z0-9_-]{10,}|[A-Za-z0-9+/]{36,}={0,2})/g;

const RULES = [
  {
    id: "VA-01",
    severity: "HIGH",
    deduction: 15,
    title: "Unauthenticated remote/HTTP MCP endpoint",
    fix: "Pin MCP to loopback or stdio: valun-proxy --host 127.0.0.1 --port 8787 (or --transport stdio)",
  },
  {
    id: "VA-02",
    severity: "CRITICAL",
    deduction: 20,
    title: "Live payment or billing secret exposed inside agent/MCP subprocess",
    fix: "Move keys out of agent env into an isolated vault behind valun-proxy (zero payment keys in agent process)",
  },
  {
    id: "VA-03",
    severity: "HIGH",
    deduction: 15,
    title: "Wildcard or unrestricted tool permissions (shell / raw SQL write)",
    fix: 'Wrap tools in valun-mcp-gateway with default_action="DENY", explicit allowlist, and sql_mode="read_only"',
  },
  {
    id: "VA-04",
    severity: "HIGH",
    deduction: 15,
    title: "Missing per-tx / daily spend caps or fail-closed $0 default",
    fix: "Enforce $0 default cap via valun-proxy or @valun/x402 createValunFetch({ maxPerTx: 500n, maxDaily: 2500n })",
  },
  {
    id: "VA-05",
    severity: "MEDIUM",
    deduction: 10,
    title: "Unpinned MCP tool schemas (vulnerable to silent tool-description rug-pulls)",
    fix: "Pin tool descriptors with valun-mcp-gateway (RFC 8785 SHA-256 pinfile + per_call_reverify=true)",
  },
  {
    id: "VA-06",
    severity: "HIGH",
    deduction: 15,
    title: "Plain http:// non-loopback endpoint or redirect-following payment client",
    fix: "Use HTTPS and @valun/x402 createValunFetch (blocks cross-host 301/302/303/307/308 payment redirects)",
  },
  {
    id: "VA-07",
    severity: "MEDIUM",
    deduction: 10,
    title: "Missing kill switch or immutable audit log",
    fix: "Enable valun-mcp-gateway kill switch (POST /admin/kill) and SQLite WAL synchronous=FULL signed denial receipts",
  },
];

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function asciiSort(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function isSecretEnvName(name) {
  const upper = String(name).trim().toUpperCase();
  return SECRET_KEY_TOKENS.some((tok) => upper.includes(tok));
}

function isLoopbackHost(host) {
  if (!host) return false;
  const h = host.trim().toLowerCase().replace(/\.+$/, "");
  return LOOPBACK_HOSTS.has(h);
}

function sanitizeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl).trim());
  } catch {
    return { safe: "", scheme: "", loopback: false };
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return { safe: "", scheme: "", loopback: false };
  }
  const host = parsed.hostname || "";
  if (!host) {
    return { safe: `${scheme}://[INVALID_HOST]`, scheme, loopback: false };
  }
  const hostDisp = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const netloc = parsed.port ? `${hostDisp}:${parsed.port}` : hostDisp;
  const pathParts = [];
  for (const seg of (parsed.pathname || "").split("/")) {
    if (!seg) continue;
    SECRET_SEGMENT_RE.lastIndex = 0;
    if (SECRET_SEGMENT_RE.test(seg) || seg.length > 48) {
      pathParts.push("[REDACTED]");
    } else {
      pathParts.push(seg);
    }
  }
  const safePath = pathParts.length > 0 ? "/" + pathParts.join("/") : "";
  const markers = [];
  if (parsed.username || parsed.password) markers.push("userinfo=REDACTED");
  if (parsed.search && parsed.search.length > 1) markers.push("query=REDACTED");
  if (parsed.hash && parsed.hash.length > 1) markers.push("fragment=REDACTED");
  const suffix = markers.length > 0 ? ` (${markers.join(", ")})` : "";
  return {
    safe: `${scheme}://${netloc}${safePath}${suffix}`,
    scheme,
    loopback: isLoopbackHost(host),
  };
}

function scrubText(text) {
  return String(text)
    .replace(SECRET_SEGMENT_RE, "[REDACTED]")
    .replace(/Bearer\s+\S+/gi, "Bearer [REDACTED]")
    .replace(/Basic\s+\S+/gi, "Basic [REDACTED]")
    .replace(/:\/\/[^:@/\s]+:[^@/\s]+@/g, "://[REDACTED]@")
    .replace(/-----BEGIN[^-]+PRIVATE KEY-----/g, "[REDACTED_PEM]");
}

function xmlEscape(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function stripTomlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inDouble && ch === "\\") {
      escaped = true;
      continue;
    }
    if (!inSingle && ch === '"') inDouble = !inDouble;
    else if (!inDouble && ch === "'") inSingle = !inSingle;
    else if (!inSingle && !inDouble && ch === "#") return line.slice(0, i);
  }
  return line;
}

function parseTomlValue(raw) {
  const s = raw.trim();
  if (!s) return "";
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number.parseInt(s, 10);
  if (/^-?\d+\.\d+$/.test(s)) return Number.parseFloat(s);
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const out = [];
    let cur = "";
    let inS = false;
    let inD = false;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (!inS && ch === '"') inD = !inD;
      else if (!inD && ch === "'") inS = !inS;
      else if (!inS && !inD && ch === ",") {
        out.push(parseTomlValue(cur));
        cur = "";
        continue;
      }
      cur += ch;
    }
    if (cur.trim()) out.push(parseTomlValue(cur));
    return out;
  }
  return s;
}

function parseTomlSubset(raw) {
  const root = {};
  let current = root;
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;
    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      const parts = secMatch[1]
        .split(".")
        .map((p) => p.trim().replace(/^["']|["']$/g, ""))
        .filter(Boolean);
      current = root;
      for (const p of parts) {
        if (!isPlainObject(current[p])) current[p] = {};
        current = current[p];
      }
      continue;
    }
    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim().replace(/^["']|["']$/g, "");
    const val = parseTomlValue(line.slice(eqIdx + 1));
    if (key) current[key] = val;
  }
  return root;
}

function standardDiscoveryPaths(homeDir = null, cwd = null) {
  const home = homeDir ? path.resolve(homeDir) : os.homedir();
  const cur = cwd ? path.resolve(cwd) : homeDir ? path.resolve(homeDir) : process.cwd();
  const appdata = homeDir
    ? path.join(home, "AppData", "Roaming")
    : process.env.APPDATA || path.join(home, "AppData", "Roaming");
  const candidates = [
    ["project-mcp", path.join(cur, ".mcp.json")],
    ["project-cursor", path.join(cur, ".cursor", "mcp.json")],
    ["claude-code-user", path.join(home, ".claude.json")],
    ["claude-code-settings", path.join(home, ".claude", "settings.json")],
    ["claude-desktop-win", path.join(appdata, "Claude", "claude_desktop_config.json")],
    ["claude-desktop-mac", path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")],
    ["claude-desktop-linux", path.join(home, ".config", "Claude", "claude_desktop_config.json")],
    ["cursor-user", path.join(home, ".cursor", "mcp.json")],
    ["codex-cli", path.join(home, ".codex", "config.toml")],
  ];
  const out = [];
  const seen = new Set();
  for (const [label, p] of candidates) {
    let exists = false;
    try {
      exists = fs.statSync(p).isFile();
    } catch {
      exists = false;
    }
    const key = exists ? fs.realpathSync(p) : path.resolve(p);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ label, path: p, exists });
  }
  return out;
}

function isEnvFile(name) {
  const low = name.toLowerCase();
  if (low === ".env") return true;
  if (low.startsWith(".env.")) {
    return !ENV_TEMPLATE_SUFFIXES.some((sfx) => low.endsWith(sfx));
  }
  return false;
}

function collectTargetFiles(targetDir) {
  const found = [];
  const root = path.resolve(targetDir);
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => asciiSort(a.name, b.name));
    const dirs = [];
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) dirs.push(full);
      } else if (entry.isFile()) {
        const low = entry.name.toLowerCase();
        const ext = path.extname(entry.name).toLowerCase();
        if (isEnvFile(entry.name) || CONFIG_JSON_NAMES.has(low) || CONFIG_TOML_NAMES.has(low) || CODE_EXTENSIONS.has(ext)) {
          found.push(full);
        }
      }
    }
    for (const d of dirs) walk(d);
  }
  walk(root);
  return found;
}

function safeRel(fpath, root) {
  if (root) {
    const rel = path.relative(path.resolve(root), path.resolve(fpath));
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
      return rel.split(path.sep).join("/");
    }
  }
  return path.basename(fpath);
}

function hasAuthConfig(srv) {
  if (isPlainObject(srv.headers)) {
    for (const [hk, hv] of Object.entries(srv.headers)) {
      if (AUTH_HEADER_KEYS.has(String(hk).trim().toLowerCase()) && typeof hv === "string" && hv.trim()) {
        return true;
      }
    }
  }
  for (const k of ["auth", "authentication", "bearer_token_env_var", "bearerTokenEnvVar", "oauth"]) {
    const v = srv[k];
    if (typeof v === "string" && v.trim()) return true;
    if (isPlainObject(v) && Object.keys(v).length > 0) return true;
  }
  return false;
}

function isZeroCap(val) {
  if (typeof val === "boolean" || val === null || val === undefined) return false;
  if (typeof val === "number") return val === 0;
  if (typeof val === "string") return ["0", "0n", "$0", "0.00"].includes(val.trim().toLowerCase());
  return false;
}

function isNonnegCap(val) {
  if (typeof val === "boolean" || val === null || val === undefined) return false;
  if (typeof val === "number") return Number.isFinite(val) && val >= 0;
  if (typeof val === "string") {
    const s = val.trim().toLowerCase().replace(/^\$/, "").replace(/n$/, "");
    return /^\d+(?:\.\d+)?$/.test(s);
  }
  return false;
}

function createState() {
  const evidence = {};
  for (const r of RULES) evidence[r.id] = new Set();
  return {
    filesScanned: [],
    evidence,
    secretKeyNames: new Set(),
    hasDefaultZero: false,
    hasPerTxCap: false,
    hasDailyCap: false,
    hasToolPinDigest: false,
    hasToolPinEnabled: false,
    toolPinReverifyDisabled: false,
    hasKillSwitch: false,
    hasAuditLog: false,
    add(ruleId, item) {
      evidence[ruleId].add(scrubText(item));
    },
  };
}

function scanEnvFile(fpath, rel, state) {
  let raw;
  try {
    raw = fs.readFileSync(fpath, "utf8");
  } catch {
    return;
  }
  state.filesScanned.push(rel);
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const m = line.match(ENV_LINE_RE);
    if (!m) continue;
    const key = m[1].trim();
    const rhs = m[2].trim().replace(/^["']|["']$/g, "").trim();
    if (isSecretEnvName(key) && rhs !== "") {
      state.secretKeyNames.add(key);
      state.add("VA-02", `${rel}:${i + 1} env=${key} [REDACTED]`);
    }
  }
}

function scanMcpServers(servers, rel, state) {
  for (const srvName of Object.keys(servers).sort(asciiSort)) {
    const srv = servers[srvName];
    if (!isPlainObject(srv)) continue;
    if (isPlainObject(srv.env)) {
      for (const ek of Object.keys(srv.env).sort(asciiSort)) {
        const ev = srv.env[ek];
        if (isSecretEnvName(ek) && String(ev ?? "").trim() !== "") {
          state.secretKeyNames.add(ek);
          state.add("VA-02", `${rel} server=${srvName} env=${ek} [REDACTED]`);
        }
      }
    }
    for (const [actualK, actualV] of Object.entries(srv)) {
      if (URL_FIELD_KEYS.has(actualK.toLowerCase()) && typeof actualV === "string" && actualV.trim()) {
        const { safe, scheme, loopback } = sanitizeUrl(actualV);
        if (!safe) continue;
        if (!loopback && !hasAuthConfig(srv)) {
          state.add("VA-01", `${rel} server=${srvName} url=${safe}`);
        }
        if (scheme === "http" && !loopback) {
          state.add("VA-06", `${rel} server=${srvName} plaintext=${safe}`);
        }
      }
    }
  }
}

function walkConfigObj(obj, rel, state, opts = {}) {
  const { inHeaders = false, inEnv = false, inPins = false } = opts;
  let defaultDeny = Boolean(opts.defaultDeny);
  if (isPlainObject(obj)) {
    const da = obj.default_action ?? obj.defaultAction;
    if (typeof da === "string" && da.trim().toUpperCase() === "DENY") defaultDeny = true;

    for (const ks of Object.keys(obj).sort(asciiSort)) {
      const kl = ks.toLowerCase();
      const v = obj[ks];

      if ((kl === "mcpservers" || kl === "mcp_servers") && isPlainObject(v)) {
        scanMcpServers(v, rel, state);
        for (const srvName of Object.keys(v).sort(asciiSort)) {
          const srv = v[srvName];
          if (!isPlainObject(srv)) continue;
          for (const sk of Object.keys(srv).sort(asciiSort)) {
            const skl = sk.toLowerCase();
            const sv = srv[sk];
            if (skl === "headers" || skl === "env") continue;
            if (INLINE_SECRET_JSON_KEYS.has(skl) && typeof sv === "string" && sv.trim()) {
              state.secretKeyNames.add(sk);
              state.add("VA-02", `${rel} server=${srvName} key=${sk} [REDACTED]`);
            } else if (!URL_FIELD_KEYS.has(skl)) {
              walkConfigObj(sv, rel, state, { defaultDeny });
            }
          }
        }
        continue;
      }

      if (kl === "headers" && isPlainObject(v)) continue;

      if (kl === "env" && isPlainObject(v)) {
        for (const ek of Object.keys(v).sort(asciiSort)) {
          const ev = v[ek];
          if (isSecretEnvName(ek) && String(ev ?? "").trim() !== "") {
            state.secretKeyNames.add(ek);
            state.add("VA-02", `${rel} env=${ek} [REDACTED]`);
          }
        }
        continue;
      }

      if (INLINE_SECRET_JSON_KEYS.has(kl) && typeof v === "string" && v.trim()) {
        state.secretKeyNames.add(ks);
        state.add("VA-02", `${rel} key=${ks} [REDACTED]`);
        continue;
      }

      // VA-03
      if ((kl === "default_action" || kl === "defaultaction") && typeof v === "string") {
        const up = v.trim().toUpperCase();
        if (up === "ALLOW" || up === "ALLOW_ALL" || up === "*") {
          state.add("VA-03", `${rel} ${ks}=${up}`);
        }
      }
      if ((kl === "sql_mode" || kl === "sqlmode") && typeof v === "string") {
        const lw = v.trim().toLowerCase();
        if (["read_write", "write", "admin", "unrestricted", "*"].includes(lw)) {
          state.add("VA-03", `${rel} ${ks}=${lw}`);
        }
      }
      if (["allowed_tools", "allowedtools", "auto_approve", "autoapprove", "permissions"].includes(kl)) {
        if (v === true) {
          state.add("VA-03", `${rel} ${ks}=true`);
        } else if (Array.isArray(v)) {
          for (const item of v) {
            if (typeof item === "string") {
              const t = item.trim();
              if (t === "*" || t === "ALLOW_ALL" || t.endsWith(":*") || t.endsWith("__*")) {
                state.add("VA-03", `${rel} ${ks} includes wildcard ${t}`);
              } else if (DANGEROUS_TOOL_NAMES.has(t.toLowerCase()) && !defaultDeny) {
                state.add("VA-03", `${rel} ${ks} includes tool=${t}`);
              }
            }
          }
        }
      }
      if (kl === "tools") {
        if (Array.isArray(v)) {
          for (const item of v) {
            if (typeof item === "string") {
              const t = item.trim();
              if (t === "*" || t === "ALLOW_ALL") {
                state.add("VA-03", `${rel} tools includes wildcard ${t}`);
              } else if (DANGEROUS_TOOL_NAMES.has(t.toLowerCase()) && !defaultDeny) {
                state.add("VA-03", `${rel} tools includes ${t}`);
              }
            } else if (isPlainObject(item)) {
              const tname = String(item.name ?? "").trim();
              if (DANGEROUS_TOOL_NAMES.has(tname.toLowerCase()) && !defaultDeny) {
                state.add("VA-03", `${rel} tools defines ${tname}`);
              }
              for (const pk of ["sha256", "pin", "digest", "schema_sha256"]) {
                if (typeof item[pk] === "string" && SHA256_RE.test(item[pk].trim())) {
                  state.hasToolPinDigest = true;
                }
              }
            }
          }
        } else if (isPlainObject(v)) {
          for (const tv of Object.values(v)) {
            if (typeof tv === "string" && SHA256_RE.test(tv.trim())) {
              state.hasToolPinDigest = true;
            } else if (isPlainObject(tv)) {
              for (const pk of ["sha256", "pin", "digest", "schema_sha256"]) {
                if (typeof tv[pk] === "string" && SHA256_RE.test(tv[pk].trim())) {
                  state.hasToolPinDigest = true;
                }
              }
            }
          }
          walkConfigObj(v, rel, state, { inPins: true, defaultDeny });
          continue;
        }
      }

      // VA-04
      if (["default_cap_cents", "defaultcapcents", "default_cap", "defaultcap", "default_spend_cap"].includes(kl)) {
        if (isZeroCap(v)) state.hasDefaultZero = true;
      }
      if (["per_tx_cap_cents", "pertxcapcents", "per_tx_cap", "pertxcap", "max_per_tx", "maxpertx"].includes(kl)) {
        if (isNonnegCap(v)) state.hasPerTxCap = true;
      }
      if (["daily_cap_cents", "dailycapcents", "daily_cap", "dailycap", "max_daily", "maxdaily"].includes(kl)) {
        if (isNonnegCap(v)) state.hasDailyCap = true;
      }

      // VA-05
      if (["tool_pinning", "toolpinning", "schema_pinning", "schemapinning"].includes(kl) && isPlainObject(v)) {
        if (v.enabled === true) state.hasToolPinEnabled = true;
        if (v.per_call_reverify === false || v.perCallReverify === false) state.toolPinReverifyDisabled = true;
      }
      if ((kl === "per_call_reverify" || kl === "percallreverify") && v === false) {
        state.toolPinReverifyDisabled = true;
      }
      if (["tool_pins", "toolpins", "schema_pins", "schemapins", "pins"].includes(kl) && isPlainObject(v)) {
        for (const pv of Object.values(v)) {
          if (typeof pv === "string" && SHA256_RE.test(pv.trim())) state.hasToolPinDigest = true;
        }
      }
      if (inPins && typeof v === "string" && SHA256_RE.test(v.trim())) {
        state.hasToolPinDigest = true;
      }

      // VA-06
      if (URL_FIELD_KEYS.has(kl) && typeof v === "string" && v.trim()) {
        const { safe, scheme, loopback } = sanitizeUrl(v);
        if (scheme === "http" && !loopback && safe) {
          state.add("VA-06", `${rel} ${ks}=${safe}`);
        }
        continue;
      }
      if (["follow_redirects", "followredirects", "allow_redirects", "allowredirects"].includes(kl) && v === true) {
        state.add("VA-06", `${rel} ${ks}=true`);
      }
      if (kl === "redirect" && typeof v === "string" && v.trim().toLowerCase() === "follow") {
        state.add("VA-06", `${rel} redirect=follow`);
      }

      // VA-07
      if (kl === "kill_switch" || kl === "killswitch") {
        if (v === true || (isPlainObject(v) && v.enabled === true)) state.hasKillSwitch = true;
      }
      if ((kl === "audit_log" || kl === "auditlog") && isPlainObject(v)) {
        if (
          v.immutable === true ||
          v.signed_receipts === true ||
          v.signedReceipts === true ||
          v.append_only === true ||
          String(v.wal_synchronous ?? "").toUpperCase() === "FULL"
        ) {
          state.hasAuditLog = true;
        }
      }

      if ((isPlainObject(v) || Array.isArray(v)) && !inHeaders && !inEnv) {
        walkConfigObj(v, rel, state, { defaultDeny });
      }
    }
  } else if (Array.isArray(obj)) {
    for (const item of obj) {
      if (isPlainObject(item) || Array.isArray(item)) {
        walkConfigObj(item, rel, state, { inHeaders, inEnv, inPins, defaultDeny });
      }
    }
  }
}

function scanJsonFile(fpath, rel, state) {
  let data;
  try {
    data = JSON.parse(fs.readFileSync(fpath, "utf8"));
  } catch {
    return;
  }
  state.filesScanned.push(rel);
  if (isPlainObject(data) && String(data.schema ?? "").startsWith("valun-mcp-pinfile/")) {
    state.hasToolPinEnabled = true;
  }
  walkConfigObj(data, rel, state);
}

function scanTomlFile(fpath, rel, state) {
  let data;
  try {
    data = parseTomlSubset(fs.readFileSync(fpath, "utf8"));
  } catch {
    return;
  }
  state.filesScanned.push(rel);
  walkConfigObj(data, rel, state);
}

function scanCodeFile(fpath, rel, state) {
  let raw;
  try {
    raw = fs.readFileSync(fpath, "utf8");
  } catch {
    return;
  }
  state.filesScanned.push(rel);
  const hasNoRedirectHandler = raw.includes("HTTPRedirectHandler") || raw.includes("NoRedirect");
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const ms = line.match(CODE_SECRET_ASSIGN_RE);
    if (ms) {
      const varName = ms[1];
      state.secretKeyNames.add(varName);
      state.add("VA-02", `${rel}:${i + 1} var=${varName} [REDACTED]`);
    }
    CODE_HTTP_URL_RE.lastIndex = 0;
    let mu;
    while ((mu = CODE_HTTP_URL_RE.exec(line)) !== null) {
      const { safe, scheme, loopback } = sanitizeUrl(mu[1]);
      if (scheme === "http" && !loopback && safe) {
        state.add("VA-06", `${rel}:${i + 1} plaintext=${safe}`);
      }
    }
    if (/follow_redirects\s*=\s*True|allow_redirects\s*=\s*True|followRedirects\s*:\s*true/.test(line)) {
      state.add("VA-06", `${rel}:${i + 1} redirect_following=true`);
    }
    if (/redirect\s*:\s*["']follow["']/.test(line)) {
      state.add("VA-06", `${rel}:${i + 1} redirect=follow`);
    }
    if (line.includes("urllib.request.urlopen(") && !hasNoRedirectHandler) {
      state.add("VA-06", `${rel}:${i + 1} urllib.request.urlopen follows redirects by default`);
    }
  }
}

function classifyScore(score) {
  if (score >= 90) return { grade: "A", posture: "HARDENED", color: "#10B981" };
  if (score >= 70) return { grade: "B", posture: "GUARDED", color: "#38E0FF" };
  if (score >= 40) return { grade: "C", posture: "PARTIAL", color: "#F59E0B" };
  return { grade: "F", posture: "EXPOSED", color: "#F87171" };
}

function finalizeReport(state, targetLabel) {
  if (state.filesScanned.length > 0) {
    const missingCaps = [];
    if (!state.hasDefaultZero) missingCaps.push("default_cap=0");
    if (!state.hasPerTxCap) missingCaps.push("per_tx_cap");
    if (!state.hasDailyCap) missingCaps.push("daily_cap");
    if (missingCaps.length > 0) state.add("VA-04", `missing: ${missingCaps.join(", ")}`);

    if (state.toolPinReverifyDisabled) state.add("VA-05", "per_call_reverify=false");
    else if (!state.hasToolPinDigest) state.add("VA-05", "no SHA-256 MCP tool schema pins found");

    const missingCtl = [];
    if (!state.hasKillSwitch) missingCtl.push("kill_switch");
    if (!state.hasAuditLog) missingCtl.push("immutable_audit_log");
    if (missingCtl.length > 0) state.add("VA-07", `missing: ${missingCtl.join(", ")}`);
  }

  const findings = [];
  const passed = [];
  let totalDeduction = 0;
  for (const rule of RULES) {
    const evList = Array.from(state.evidence[rule.id]).sort(asciiSort);
    if (evList.length > 0) {
      totalDeduction += rule.deduction;
      findings.push({
        id: rule.id,
        severity: rule.severity,
        deduction: rule.deduction,
        title: rule.title,
        fix: rule.fix,
        evidence: evList,
      });
    } else {
      passed.push({ id: rule.id, title: rule.title });
    }
  }

  const score = Math.max(0, 100 - totalDeduction);
  const { grade, posture, color } = classifyScore(score);
  return {
    schema: "valun-audit-report/1",
    tool_version: VERSION,
    target: targetLabel,
    read_only: true,
    offline: true,
    secrets_redacted: true,
    files_scanned: state.filesScanned.length,
    scanned_paths: [...state.filesScanned].sort(asciiSort),
    score,
    max_score: 100,
    grade,
    posture,
    badge_color: color,
    failed_rules: findings.length,
    passed_rules: passed.length,
    redacted_secret_keys: Array.from(state.secretKeyNames).sort(asciiSort),
    findings,
    passed,
  };
}

function scanPaths(files, root, targetLabel) {
  const state = createState();
  for (const fpath of files) {
    let isFile = false;
    try {
      isFile = fs.statSync(fpath).isFile();
    } catch {
      isFile = false;
    }
    if (!isFile) continue;
    const base = path.basename(fpath);
    const ext = path.extname(fpath).toLowerCase();
    const rel = safeRel(fpath, root);
    if (isEnvFile(base)) scanEnvFile(fpath, rel, state);
    else if (ext === ".json") scanJsonFile(fpath, rel, state);
    else if (ext === ".toml") scanTomlFile(fpath, rel, state);
    else if (CODE_EXTENSIONS.has(ext)) scanCodeFile(fpath, rel, state);
  }
  return finalizeReport(state, targetLabel);
}

function renderTerminal(report, useColor = false) {
  const c = (code, txt) => (useColor ? `\x1b[${code}m${txt}\x1b[0m` : txt);
  const score = report.score;
  const colorCode = score >= 90 ? "32" : score >= 70 ? "36" : score >= 40 ? "33" : "31";
  const lines = [
    "=".repeat(72),
    c("1", `valun-audit v${report.tool_version} — Blast-Radius Exposure Report (read-only, offline)`),
    "=".repeat(72),
    `Target:        ${report.target}`,
    `Files scanned: ${report.files_scanned}`,
    `Score:         ${c(`1;${colorCode}`, `${score}/100`)} (${report.grade} · ${report.posture})`,
    `Rules passed:  ${report.passed_rules}/7   Failed: ${report.failed_rules}/7`,
    "Secrets:       Values are NEVER printed (key names redacted only)",
  ];
  if (report.redacted_secret_keys.length > 0) {
    lines.push(`Exposed keys:  ${report.redacted_secret_keys.join(", ")}`);
  }
  lines.push("-".repeat(72));
  if (report.findings.length === 0) {
    lines.push(c("32", "PASS: All 7 MCP & agent exposure checks passed (100/100 HARDENED)."));
  } else {
    for (const f of report.findings) {
      const sevCol = f.severity === "CRITICAL" || f.severity === "HIGH" ? "31" : "33";
      lines.push(`[${f.id}] ${c(sevCol, f.severity)} (-${f.deduction}) ${f.title}`);
      for (const ev of f.evidence) lines.push(`  - ${ev}`);
      lines.push(`  Fix: ${f.fix}`);
    }
  }
  lines.push("-".repeat(72));
  lines.push("Quickstart 1-command defense:");
  lines.push("  python -m valun_core.runtime_proxy --host 127.0.0.1 --port 8787");
  lines.push("=".repeat(72));
  return lines.join("\n") + "\n";
}

function renderMarkdown(report) {
  const lines = [
    "# Valun MCP & Agent Exposure Posture Card",
    "",
    `- **Target:** \`${report.target}\``,
    `- **Score:** **\`${report.score}/100\`** (\`${report.grade} · ${report.posture}\`)`,
    `- **Checks:** \`${report.passed_rules}/7\` passed · \`${report.failed_rules}/7\` failed`,
    `- **Files Scanned:** \`${report.files_scanned}\` (read-only, 100% offline, zero secret values recorded)`,
    `- **Scanner:** \`valun-audit v${report.tool_version}\``,
    "",
  ];
  if (report.redacted_secret_keys.length > 0) {
    const keysFmt = report.redacted_secret_keys.map((k) => `\`${k}\``).join(", ");
    lines.push(`> **Redacted Secret Key Names Detected:** ${keysFmt} *(values omitted)*`);
    lines.push("");
  }
  if (report.findings.length === 0) {
    lines.push("All 7 MCP and agent spend-safety checks passed. No findings.");
    lines.push("");
  } else {
    lines.push("| Rule | Severity | Deduction | Finding | 1-Command Fix |");
    lines.push("| --- | --- | ---: | --- | --- |");
    for (const f of report.findings) {
      const title = f.title.replace(/\|/g, "\\|");
      const fix = f.fix.replace(/\|/g, "\\|");
      lines.push(`| \`${f.id}\` | \`${f.severity}\` | \`-${f.deduction}\` | ${title} | ${fix} |`);
    }
    lines.push("");
    lines.push("## Evidence (Redacted)");
    lines.push("");
    for (const f of report.findings) {
      lines.push(`### \`${f.id}\` — ${f.title}`);
      for (const ev of f.evidence) lines.push(`- \`${ev}\``);
      lines.push("");
    }
  }
  lines.push("---");
  lines.push("*Generated offline by `valun-audit`. Zero network calls; zero raw secret bytes stored.*");
  lines.push("");
  return lines.join("\n");
}

function renderSvg(report) {
  const leftLabel = "valun-audit";
  const rightLabel = `${report.score}/100 · ${report.posture}`;
  const color = report.badge_color;
  const leftW = 92;
  const rightW = Math.max(124, rightLabel.length * 7 + 20);
  const totalW = leftW + rightW;
  const leftX = (leftW / 2 + 6).toFixed(1);
  const rightX = (leftW + rightW / 2).toFixed(1);
  const titleTxt = xmlEscape(`${leftLabel}: ${rightLabel}`);
  const rightEsc = xmlEscape(rightLabel);
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="28" role="img" aria-label="${titleTxt}">`,
    `  <title>${titleTxt}</title>`,
    `  <rect width="${leftW}" height="28" rx="4" fill="#0E1520"/>`,
    `  <rect x="${leftW - 4}" width="${rightW + 4}" height="28" rx="4" fill="#070B12"/>`,
    `  <rect x="0.5" y="0.5" width="${totalW - 1}" height="27" rx="4" fill="none" stroke="${color}" stroke-opacity="0.65"/>`,
    `  <circle cx="14" cy="14" r="4" fill="${color}"/>`,
    `  <text x="${leftX}" y="18" fill="#F1F5F9" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700" text-anchor="middle">${leftLabel}</text>`,
    `  <text x="${rightX}" y="18" fill="${color}" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700" text-anchor="middle">${rightEsc}</text>`,
    `</svg>`,
    "",
  ].join("\n");
}

const FIXTURE_ALIASES = {
  exposed: "01_exposed_production",
  partial: "02_partially_guarded",
  hardened: "03_valun_hardened",
  redaction: "04_secret_redaction_torture",
  torture: "04_secret_redaction_torture",
};

function resolveFixture(fixtureArg) {
  const direct = path.resolve(fixtureArg);
  if (fs.existsSync(direct) && fs.statSync(direct).isDirectory()) return direct;
  const canonical = FIXTURE_ALIASES[String(fixtureArg || "").toLowerCase()] || fixtureArg;
  const named = path.join(__dirname, "fixtures", canonical);
  if (fs.existsSync(named) && fs.statSync(named).isDirectory()) return named;
  throw new Error(`Fixture not found: ${fixtureArg}`);
}

function parseArgs(argv) {
  const args = {
    targetDir: null,
    fixture: null,
    discover: false,
    dryRun: false,
    homeDir: null,
    outDir: null,
    asJson: false,
    noColor: false,
    failUnder: null,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--target-dir") args.targetDir = argv[++i] ?? null;
    else if (a === "--fixture") args.fixture = argv[++i] ?? null;
    else if (a === "--home-dir") args.homeDir = argv[++i] ?? null;
    else if (a === "--out-dir") args.outDir = argv[++i] ?? null;
    else if (a === "--fail-under") {
      const raw = argv[++i];
      args.failUnder = Number.parseInt(raw, 10);
      if (!Number.isFinite(args.failUnder)) throw new Error(`Invalid --fail-under value: ${raw}`);
    } else if (a === "--discover") args.discover = true;
    else if (a === "--dry-run") args.dryRun = true;
    else if (a === "--json") args.asJson = true;
    else if (a === "--no-color") args.noColor = true;
    else if (a === "-h" || a === "--help") args.help = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return args;
}

function usage() {
  return [
    "usage: valun_audit.mjs [--target-dir DIR | --fixture NAME | --discover] [--dry-run]",
    "                       [--home-dir DIR] [--out-dir DIR] [--json] [--no-color] [--fail-under N]",
    "",
  ].join("\n");
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n`);
    return 1;
  }
  if (args.help) {
    process.stdout.write(usage());
    return 0;
  }

  let report;
  let discoveryInfo = null;
  if (args.fixture) {
    let targetPath;
    try {
      targetPath = resolveFixture(args.fixture);
    } catch (err) {
      process.stderr.write(`error: ${err.message}\n`);
      return 1;
    }
    report = scanPaths(collectTargetFiles(targetPath), targetPath, path.basename(targetPath));
  } else if (args.targetDir) {
    const targetPath = path.resolve(args.targetDir);
    if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isDirectory()) {
      process.stderr.write(`error: target directory not found: ${targetPath}\n`);
      return 1;
    }
    report = scanPaths(collectTargetFiles(targetPath), targetPath, path.basename(targetPath));
  } else {
    discoveryInfo = standardDiscoveryPaths(args.homeDir);
    const existing = discoveryInfo.filter((d) => d.exists).map((d) => d.path);
    const label = args.dryRun && !args.discover ? "standard-mcp-discovery (dry-run)" : "standard-mcp-discovery";
    report = scanPaths(existing, null, label);
    report.discovery_paths = discoveryInfo;
  }

  if (args.outDir && !args.dryRun) {
    const outDir = path.resolve(args.outDir);
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, "audit_posture.md"), renderMarkdown(report), "utf8");
    fs.writeFileSync(path.join(outDir, "audit_badge.svg"), renderSvg(report), "utf8");
  }

  if (args.asJson) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    const useColor = !args.noColor && Boolean(process.stdout.isTTY);
    process.stdout.write(renderTerminal(report, useColor));
    if (discoveryInfo !== null) {
      process.stdout.write("Discovery locations checked:\n");
      for (const item of discoveryInfo) {
        process.stdout.write(`  [${item.exists ? "FOUND" : "absent"}] ${item.label}: ${item.path}\n`);
      }
    }
  }

  if (args.failUnder !== null && report.score < args.failUnder) return 2;
  return 0;
}

function isDirectEntrypoint() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return path.resolve(process.argv[1]) === __filename;
  }
}

if (isDirectEntrypoint()) {
  process.exitCode = main(process.argv.slice(2));
}

export {
  RULES,
  classifyScore,
  collectTargetFiles,
  main,
  parseTomlSubset,
  renderMarkdown,
  renderSvg,
  renderTerminal,
  sanitizeUrl,
  scanPaths,
  standardDiscoveryPaths,
};
