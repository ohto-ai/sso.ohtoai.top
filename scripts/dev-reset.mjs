#!/usr/bin/env node
/**
 * Remove local test accounts and OAuth clients left behind by e2e runs.
 * Keeps the seeded admin user and the demo blog client by default.
 * Requires `npm run dev:auth` to be running.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));

function fail(message) {
  console.error(`\n${message}\n`);
  process.exit(1);
}

function parseVars(path) {
  const map = new Map();
  if (!existsSync(path)) return map;
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const index = trimmed.indexOf("=");
    if (index === -1) continue;
    map.set(trimmed.slice(0, index).trim(), trimmed.slice(index + 1));
  }
  return map;
}

const authVarsPath = join(root, "apps", "auth", ".dev.vars");
if (!existsSync(authVarsPath)) {
  fail("apps/auth/.dev.vars is missing. Run `npm run dev:init` first.");
}
const authVars = parseVars(authVarsPath);
const adminToken = process.env.ADMIN_TOKEN || authVars.get("ADMIN_TOKEN");
const origin = (
  process.env.AUTH_ORIGIN ||
  authVars.get("ISSUER") ||
  "http://127.0.0.1:8789"
).replace(/\/+$/, "");
const keepEmail = (
  process.env.DEV_KEEP_USER_EMAIL || "admin@local.test"
).toLowerCase();
const keepClient = process.env.DEV_KEEP_CLIENT_ID || "blog";

if (!adminToken) {
  fail("ADMIN_TOKEN is missing from apps/auth/.dev.vars.");
}

async function api(path, init = {}) {
  const response = await fetch(`${origin}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${adminToken}`,
      ...(init.headers || {}),
    },
  });
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  if (!response.ok) {
    fail(
      `${init.method || "GET"} ${path} failed with HTTP ${response.status}: ${text}`,
    );
  }
  return data;
}

async function main() {
  try {
    const health = await fetch(`${origin}/health`);
    if (!health.ok) throw new Error(`HTTP ${health.status}`);
  } catch {
    fail(
      `Cannot reach ${origin}. Start the auth server first with \`npm run dev:auth\`.\n` +
        "If you just deleted the local KV state, run `npm run dev:seed` afterwards.",
    );
  }

  const { users } = await api("/admin/users");
  let removedUsers = 0;
  for (const user of users) {
    if ((user.email || "").toLowerCase() === keepEmail) continue;
    await api(`/admin/users/${encodeURIComponent(user.id)}`, {
      method: "DELETE",
    });
    removedUsers += 1;
  }

  const { clients } = await api("/admin/clients");
  let removedClients = 0;
  for (const client of clients) {
    if (client.client_id === keepClient) continue;
    await api(`/admin/clients/${encodeURIComponent(client.client_id)}`, {
      method: "DELETE",
    });
    removedClients += 1;
  }

  console.log(
    `Removed ${removedUsers} test account(s) and ${removedClients} test client(s).`,
  );
  console.log(`Kept account ${keepEmail} and client ${keepClient}.`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
