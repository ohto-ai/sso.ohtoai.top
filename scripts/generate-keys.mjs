#!/usr/bin/env node
/**
 * Generate production secrets for the auth Worker.
 * The private JWK should be stored as the SIGNING_KEY_JWK Worker secret.
 */
import {
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from "node:crypto";

function randomSecret() {
  return randomBytes(32).toString("base64url");
}

const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = {
  ...privateKey.export({ format: "jwk" }),
  kid: randomUUID(),
  alg: "ES256",
  use: "sig",
};

console.log("Add these as encrypted Worker secrets (never commit them):\n");
console.log("SIGNING_KEY_JWK");
console.log(JSON.stringify(jwk));
console.log("\nINTERNAL_SECRET");
console.log(randomSecret());
console.log("\nADMIN_TOKEN");
console.log(randomSecret());

console.log(`
Commands:

  cd apps/auth
  npx wrangler secret put SIGNING_KEY_JWK
  npx wrangler secret put INTERNAL_SECRET
  npx wrangler secret put ADMIN_TOKEN

Use the same INTERNAL_SECRET in every resource server:

  cd apps/blog
  npx wrangler secret put INTERNAL_SECRET

The resource server's OAUTH_CLIENT_SECRET is generated separately when you
register its client: npm run register-client -- --client-id blog ...
`);