#!/usr/bin/env node
/**
 * Assign a user to a permission group. Matches the user by email or id.
 *
 * Example:
 *   npm run set-user-group -- --email me@example.com --group super-admin
 */
const argv = process.argv.slice(2);
const options = {
  origin:
    process.env.SSO_ORIGIN ||
    process.env.AUTH_ORIGIN ||
    "http://127.0.0.1:8789",
  adminToken:
    process.env.SSO_ADMIN_TOKEN || process.env.ADMIN_TOKEN || "",
  email: "",
  id: "",
  group: "",
};

for (let i = 0; i < argv.length; i += 1) {
  const raw = argv[i];
  let flag = raw;
  let inlineValue;
  if (raw.startsWith("--") && raw.includes("=")) {
    const index = raw.indexOf("=");
    flag = raw.slice(0, index);
    inlineValue = raw.slice(index + 1);
  }
  const nextValue = () => inlineValue ?? argv[++i] ?? "";
  switch (flag) {
    case "--origin":
      options.origin = nextValue();
      break;
    case "--admin-token":
      options.adminToken = nextValue();
      break;
    case "--email":
      options.email = nextValue();
      break;
    case "--id":
      options.id = nextValue();
      break;
    case "--group":
      options.group = nextValue();
      break;
    case "--help":
    case "-h":
      printHelp();
      process.exit(0);
      break;
    default:
      if (raw.startsWith("--")) fail(`Unknown option: ${raw}`);
  }
}

if (!options.email && !options.id) {
  fail("--email or --id is required. See --help.");
}
if (!options.group) fail("--group is required. See --help.");
if (!options.adminToken) fail("Set SSO_ADMIN_TOKEN or pass --admin-token.");

options.origin = options.origin.replace(/\/+$/, "");

async function main() {
  const usersResponse = await fetch(`${options.origin}/admin/users`, {
    headers: { Authorization: `Bearer ${options.adminToken}` },
  });
  const usersText = await usersResponse.text();
  if (!usersResponse.ok) {
    fail(`GET /admin/users failed: HTTP ${usersResponse.status} ${usersText}`);
  }
  const { users } = JSON.parse(usersText);
  const email = options.email.trim().toLowerCase();
  const user = options.id
    ? users.find((item) => item.id === options.id)
    : users.find((item) => (item.email || "").toLowerCase() === email);
  if (!user) fail("User not found.");

  const response = await fetch(
    `${options.origin}/admin/users/${encodeURIComponent(user.id)}/group`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${options.adminToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ group_id: options.group }),
    },
  );
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  if (!response.ok) fail(`HTTP ${response.status}: ${JSON.stringify(data)}`);
  console.log(
    `Updated ${user.email || user.id}: group -> ${data.user.group_id}`,
  );
  console.log("The user's refresh tokens were revoked; new permissions apply on next refresh/login.");
}

function printHelp() {
  console.log(`Assign a user to a permission group

Options:
  --origin <url>          Auth server origin (default: env SSO_ORIGIN or http://127.0.0.1:8789)
  --admin-token <token>   Admin bearer token (or env SSO_ADMIN_TOKEN / ADMIN_TOKEN)
  --email <email>         Match user by email
  --id <user_id>          Match user by id (alternative to --email)
  --group <group_id>      Target permission group (e.g. super-admin or a custom group id)

Example:
  npm run set-user-group -- --email me@example.com --group super-admin`);
}

function fail(message) {
  console.error(`\n${message}\n`);
  process.exit(1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
