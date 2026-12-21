#!/usr/bin/env node
/**
 * @valun/x402 zero-dependency CLI entrypoint (`npx @valun/x402 audit ...`).
 *
 * Pure Node 20+ built-ins only (0 third-party dependencies, 0 network calls).
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { main as runAudit } from "./valun_audit.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));

function usage() {
  return [
    `@valun/x402 v${PKG.version} — zero-dependency CLI`,
    "",
    "Usage:",
    "  npx @valun/x402 audit [--target-dir DIR | --fixture NAME | --discover] [options]",
    "  npx @valun/x402 --version",
    "  npx @valun/x402 --help",
    "",
    "Built-in audit fixtures: exposed, partial, hardened, redaction",
    "",
  ].join("\n");
}

export function main(argv) {
  const args = Array.isArray(argv) ? argv : [];
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help") {
    process.stdout.write(usage());
    return 0;
  }
  if (args[0] === "-v" || args[0] === "--version") {
    process.stdout.write(`@valun/x402 ${PKG.version}\n`);
    return 0;
  }
  if (args[0] === "audit") {
    return runAudit(args.slice(1));
  }
  process.stderr.write(`error: unknown subcommand ${JSON.stringify(args[0])} (expected 'audit')\n`);
  process.stderr.write(usage());
  return 1;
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
