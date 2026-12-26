#!/usr/bin/env node
/**
 * Create a user, or reset an existing user's password.
 * A password reset also invalidates that user's SSO sessions and refresh tokens.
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
  name: "",
  password: process.env.SSO_USER_PASSWORD || "",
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
    case "--name":
      options.name = nextValue();
      break;
    case "--password":
      options.password = nextValue();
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
      if (raw.startsWith("--")) {
        fail(`Unknown option: ${raw}`);
      }
  }
}

if (!options.email) fail("--email is required. See --help.");
if (!options.adminToken) fail("Set SSO_ADMIN_TOKEN or pass --admin-token.");

if (!options.password) {
  options.password = await readHidden("Password (min 10 chars): ");
  if (process.stdin.isTTY) {
    const confirmation = await readHidden("Confirm password: ");
    if (confirmation !== options.password) {
      fail("Passwords do not match.");
    }
  }
}

if (options.password.length < 10) {
  fail("Password must be at least 10 characters.");
}
options.origin = options.origin.replace(/\/+$/, "");

const response = await fetch(`${options.origin}/admin/users`, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${options.adminToken}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    email: options.email,
    password: options.password,
    name: options.name || undefined,
    group_id: options.group || undefined,
  }),
});

const text = await response.text();
let data;
try {
  data = JSON.parse(text);
} catch {
  data = { raw: text };
}

if (!response.ok) {
  fail(`HTTP ${response.status}: ${JSON.stringify(data, null, 2)}`);
}

if (data.created) {
  console.log(`Created user: ${data.user.email}`);
} else {
  console.log(`Reset password for: ${data.user.email}`);
  console.log("Existing SSO sessions and refresh tokens were revoked.");
}
console.log(`  name: ${data.user.name}`);
console.log(`  id:   ${data.user.id}`);
if (data.user.group_id) console.log(`  group: ${data.user.group_id}`);

async function readHidden(prompt) {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString("utf8").split(/\r?\n/)[0] || "";
  }

  return new Promise((resolve) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    stdout.write(prompt);

    let value = "";
    const finish = () => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener("data", onData);
      stdout.write("\n");
    };
    const onData = (chunk) => {
      for (const char of chunk) {
        if (char === "\r" || char === "\n") {
          finish();
          resolve(value);
          return;
        }
        if (char === "\u0003") {
          finish();
          process.exit(130);
        }
        if (char === "\u007f" || char === "\b") {
          if (value) {
            value = value.slice(0, -1);
            stdout.write("\b \b");
          }
          continue;
        }
        if (char >= " ") {
          value += char;
          stdout.write("*");
        }
      }
    };
    stdin.on("data", onData);
  });
}

function printHelp() {
  console.log(`Create or update a user

Options:
  --origin <url>          Auth server origin (default: env SSO_ORIGIN or http://127.0.0.1:8789)
  --admin-token <token>   Admin bearer token (or env SSO_ADMIN_TOKEN / ADMIN_TOKEN)
  --email <email>         User email (required)
  --name <name>           Display name
  --password <password>   Password (omit to be prompted; env SSO_USER_PASSWORD works too)
  --group <group_id>      Permission group (default: default; super-admin for administrators)

Example:
  npm run create-user -- --email me@example.com --name "Ohto" --group super-admin`);
}

function fail(message) {
  console.error(`\n${message}\n`);
  process.exit(1);
}