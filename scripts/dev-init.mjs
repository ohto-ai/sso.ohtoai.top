#!/usr/bin/env node
/**
 * Generate local-only secrets for apps/auth and apps/blog.
 * Safe to run repeatedly: existing .dev.vars files are left untouched unless
 * --force is passed.
 */
import {
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const authVarsPath = join(root, "apps", "auth", ".dev.vars");
const blogVarsPath = join(root, "apps", "blog", ".dev.vars");
const force = process.argv.includes("--force");

function randomSecret() {
  return randomBytes(32).toString("base64url");
}

function generateSigningJwk() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = privateKey.export({ format: "jwk" });
  return JSON.stringify({
    ...jwk,
    kid: randomUUID(),
    alg: "ES256",
    use: "sig",
  });
}

function parseVars(path) {
  if (!existsSync(path)) return null;
  const map = new Map();
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const index = trimmed.indexOf("=");
    if (index === -1) continue;
    map.set(trimmed.slice(0, index).trim(), trimmed.slice(index + 1));
  }
  return map;
}

function serializeVars(map, header) {
  const lines = [`# ${header}`];
  for (const [key, value] of map) lines.push(`${key}=${value}`);
  return `${lines.join("\n")}\n`;
}

let authVars = parseVars(authVarsPath);
let authCreated = false;

if (!authVars || force) {
  authVars = new Map([
    ["ISSUER", "http://127.0.0.1:8789"],
    ["SIGNING_KEY_JWK", generateSigningJwk()],
    ["INTERNAL_SECRET", randomSecret()],
    ["ADMIN_TOKEN", randomSecret()],
    ["ENVIRONMENT", "development"],
  ]);
  writeFileSync(
    authVarsPath,
    serializeVars(
      authVars,
      "Local development only. Never commit or deploy these values.",
    ),
    "utf8",
  );
  authCreated = true;
}

const internalSecret = authVars.get("INTERNAL_SECRET");
if (!internalSecret) {
  console.error(
    "apps/auth/.dev.vars exists but has no INTERNAL_SECRET. Re-run with --force.",
  );
  process.exit(1);
}

let blogVars = parseVars(blogVarsPath);
let blogCreated = false;

if (!blogVars || force) {
  blogVars = new Map([
    ["AUTH_ORIGIN", "http://127.0.0.1:8789"],
    ["OAUTH_CLIENT_ID", "blog"],
    ["OAUTH_CLIENT_SECRET", "run-npm-run-dev-seed"],
    ["OAUTH_REDIRECT_URI", "http://127.0.0.1:8790/auth/callback"],
    ["OAUTH_SCOPES", "openid profile email offline_access"],
    ["INTERNAL_SECRET", internalSecret],
  ]);
  writeFileSync(
    blogVarsPath,
    serializeVars(
      blogVars,
      "Local development only. `npm run dev:seed` fills in the real client secret.",
    ),
    "utf8",
  );
  blogCreated = true;
}

console.log("Local development files:");
console.log(`  ${authCreated ? "created" : "kept"}  apps/auth/.dev.vars`);
console.log(`  ${blogCreated ? "created" : "kept"}  apps/blog/.dev.vars`);
if (!authCreated || !blogCreated) {
  console.log("Existing files were not modified. Use --force to regenerate.");
}
console.log("\nNext:");
console.log("  1. npm run dev:auth     # terminal 1");
console.log("  2. npm run dev:seed     # seeds a local user + OAuth client");
console.log("  3. npm run dev:blog     # terminal 2");
console.log("  4. Open http://127.0.0.1:8790/admin");