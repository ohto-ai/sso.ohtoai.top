#!/usr/bin/env node
/**
 * Register or update an OAuth client on a running SSO auth server.
 *
 * Example:
 *   npm run register-client -- \
 *     --origin https://sso.ohtoai.top \
 *     --client-id blog \
 *     --name "博客" \
 *     --redirect-uri https://blog-demo.ohtoai.top/auth/callback \
 *     --scope "openid profile email offline_access"
 */
const argv = process.argv.slice(2);
const options = {
  origin:
    process.env.SSO_ORIGIN ||
    process.env.AUTH_ORIGIN ||
    "http://127.0.0.1:8789",
  adminToken:
    process.env.SSO_ADMIN_TOKEN || process.env.ADMIN_TOKEN || "",
  clientId: "",
  name: "",
  redirectUris: [],
  scopes: [],
  public: false,
  trusted: false,
  rotateSecret: false,
  permissions: [],
  json: false,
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
    case "--client-id":
      options.clientId = nextValue();
      break;
    case "--name":
      options.name = nextValue();
      break;
    case "--redirect-uri":
      options.redirectUris.push(nextValue());
      break;
    case "--scope":
      options.scopes.push(
        ...nextValue()
          .split(/[\s,]+/)
          .map((scope) => scope.trim())
          .filter(Boolean),
      );
      break;
    case "--public":
      options.public = true;
      break;
    case "--trusted":
      options.trusted = true;
      break;
    case "--rotate-secret":
      options.rotateSecret = true;
      break;
    case "--permission": {
      const value = nextValue();
      const index = value.indexOf("=");
      const key = (index === -1 ? value : value.slice(0, index)).trim();
      const name = index === -1 ? key : value.slice(index + 1).trim() || key;
      if (!key) fail("--permission requires resource:action");
      options.permissions.push({ key, name });
      break;
    }
    case "--json":
      options.json = true;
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

if (!options.clientId) fail("--client-id is required. See --help.");
if (!options.adminToken) {
  fail("Set SSO_ADMIN_TOKEN or pass --admin-token.");
}
if (options.redirectUris.length === 0) {
  fail("At least one --redirect-uri is required.");
}
options.origin = options.origin.replace(/\/+$/, "");

const payload = {
  client_id: options.clientId,
  redirect_uris: options.redirectUris,
};
if (options.name) payload.name = options.name;
if (options.scopes.length > 0) payload.scopes = [...new Set(options.scopes)];
if (options.public) payload.public = true;
if (options.trusted) payload.trusted = true;
if (options.rotateSecret) payload.rotate_secret = true;
if (options.permissions.length > 0) payload.permissions = options.permissions;

const response = await fetch(`${options.origin}/admin/clients`, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${options.adminToken}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify(payload),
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

if (options.json) {
  console.log(JSON.stringify(data, null, 2));
  process.exit(0);
}

console.log(`${data.created ? "Created" : "Updated"} client: ${data.client.client_id}`);
console.log(`  name:        ${data.client.name}`);
console.log(`  redirects:   ${data.client.redirect_uris.join(", ")}`);
console.log(`  scopes:      ${data.client.scopes.join(" ")}`);
console.log(`  public:      ${data.client.public}`);
console.log(`  trusted:     ${data.client.trusted}`);
if (data.client_secret) {
  console.log(`\n  client_secret: ${data.client_secret}`);
  console.log("\nThis secret is shown only once. Store it as an encrypted Worker secret:");
  console.log("  npx wrangler secret put OAUTH_CLIENT_SECRET --config <your-worker>/wrangler.jsonc");
} else if (!data.client.public) {
  console.log("\n  client_secret: (unchanged)");
  console.log("  Use --rotate-secret to generate a new one.");
}

function printHelp() {
  console.log(`Register an OAuth client

Options:
  --origin <url>          Auth server origin (default: env SSO_ORIGIN or http://127.0.0.1:8789)
  --admin-token <token>   Admin bearer token (or env SSO_ADMIN_TOKEN / ADMIN_TOKEN)
  --client-id <id>        Stable client identifier (required)
  --name <name>           Display name (default: client id)
  --redirect-uri <url>    Exact callback URL; repeatable (required)
  --scope <scopes>        Space/comma separated; repeatable
                          (default: openid profile email offline_access)
  --public                Public client, no client_secret
  --trusted               Skip the consent screen for this first-party client
  --rotate-secret         Generate a new client_secret
  --permission <r:a[=name]>  Register a permission key (repeatable; default: admin:access)
  --json                  Print the raw JSON response

Example:
  npm run register-client -- --client-id blog --name "博客" \\
    --redirect-uri https://blog-demo.ohtoai.top/auth/callback`);
}

function fail(message) {
  console.error(`\n${message}\n`);
  process.exit(1);
}