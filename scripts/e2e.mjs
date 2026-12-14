#!/usr/bin/env node
/**
 * End-to-end checks for the local SSO stack.
 *
 * Start both Workers first:
 *   npm run dev:auth     # terminal 1
 *   npm run dev:seed
 *   npm run dev:blog     # terminal 2
 *   npm run test:e2e
 */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const authVars = parseVars(join(root, "apps", "auth", ".dev.vars"));
const blogVars = parseVars(join(root, "apps", "blog", ".dev.vars"));

const authOrigin = (
  process.env.AUTH_ORIGIN ||
  authVars.ISSUER ||
  "http://127.0.0.1:8789"
).replace(/\/+$/, "");
const blogOrigin = (
  process.env.BLOG_ORIGIN ||
  new URL(blogVars.OAUTH_REDIRECT_URI || "http://127.0.0.1:8790").origin
).replace(/\/+$/, "");
const adminToken = process.env.ADMIN_TOKEN || authVars.ADMIN_TOKEN || "";
const internalSecret =
  process.env.INTERNAL_SECRET || authVars.INTERNAL_SECRET || "";
const email = process.env.E2E_USER_EMAIL || "admin@local.test";
const password = process.env.E2E_USER_PASSWORD || "dev-password-123";

if (!adminToken || !internalSecret) {
  fail("Missing ADMIN_TOKEN/INTERNAL_SECRET in apps/auth/.dev.vars. Run npm run dev:init.");
}

function isLoopback(url) {
  const host = new URL(url).hostname;
  return host === "127.0.0.1" || host === "localhost" || host === "[::1]";
}

if (
  (!isLoopback(authOrigin) || !isLoopback(blogOrigin)) &&
  process.env.ALLOW_REMOTE_E2E !== "1"
) {
  fail(
    "Refusing to run this destructive test against a non-local server. " +
      "It creates/resets users and clients. Set ALLOW_REMOTE_E2E=1 only if you know what you are doing.",
  );
}

let passed = 0;
let failed = 0;

function check(condition, message, detail) {
  if (condition) {
    passed += 1;
    console.log(`  ok  ${message}`);
  } else {
    failed += 1;
    console.error(`  FAIL ${message}${detail ? `\n       ${detail}` : ""}`);
  }
}

function fail(message) {
  console.error(`\n${message}\n`);
  process.exit(1);
}

function parseVars(path) {
  if (!existsSync(path)) return {};
  const result = {};
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const index = trimmed.indexOf("=");
    if (index === -1) continue;
    result[trimmed.slice(0, index).trim()] = trimmed.slice(index + 1);
  }
  return result;
}

function newJar() {
  return new Map();
}

function storeCookies(jar, response) {
  for (const header of response.headers.getSetCookie()) {
    const [pair] = header.split(";");
    const index = pair.indexOf("=");
    if (index === -1) continue;
    const name = pair.slice(0, index);
    const value = pair.slice(index + 1);
    if (value === "") jar.delete(name);
    else jar.set(name, value);
  }
}

async function request(jar, input, init = {}) {
  const url = new URL(input, authOrigin);
  const headers = new Headers(init.headers || {});
  if (jar && jar.size > 0) {
    headers.set(
      "Cookie",
      [...jar.entries()].map(([name, value]) => `${name}=${value}`).join("; "),
    );
  }
  const response = await fetch(url, {
    ...init,
    headers,
    redirect: "manual",
  });
  if (jar) storeCookies(jar, response);
  return response;
}

function form(values) {
  return new URLSearchParams(values).toString();
}

function decodeHtml(value) {
  return value
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">");
}

function hidden(html, name) {
  const match = html.match(
    new RegExp(`name="${name}"\\s+value="([^"]*)"`),
  );
  return match ? decodeHtml(match[1]) : null;
}

function base64url(buffer) {
  return Buffer.from(buffer).toString("base64url");
}

function makePkce() {
  const verifier = base64url(randomBytes(32));
  const challenge = base64url(
    createHash("sha256").update(verifier).digest(),
  );
  return { verifier, challenge };
}

function decodeJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

async function admin(path, init = {}) {
  const response = await fetch(`${authOrigin}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${adminToken}`,
      "Content-Type": "application/json",
      ...(init.headers || {}),
    },
  });
  const text = await response.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  if (!response.ok) {
    fail(`${path} failed: HTTP ${response.status} ${text}`);
  }
  return data;
}

async function loginIfNeeded(jar, response) {
  if (response.status !== 200) return response;
  const html = await response.clone().text();
  if (!html.includes('action="/login"')) return response;

  const csrf = hidden(html, "csrf");
  const returnTo = hidden(html, "return_to");
  check(Boolean(csrf && returnTo), "login page contains CSRF and return_to");
  const login = await request(jar, `${authOrigin}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      csrf,
      return_to: returnTo,
      email,
      password,
    }),
  });
  check(login.status === 303, "login returns 303", `status=${login.status}`);
  const location = login.headers.get("location");
  return request(jar, new URL(location, authOrigin));
}

async function consentIfNeeded(jar, response) {
  if (response.status !== 200) return response;
  const html = await response.clone().text();
  if (!html.includes('action="/consent"')) return response;

  const csrf = hidden(html, "csrf");
  const requestId = hidden(html, "request_id");
  check(Boolean(csrf && requestId), "consent page contains CSRF and request_id");
  return request(jar, `${authOrigin}/consent`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      csrf,
      request_id: requestId,
      decision: "approve",
      remember: "1",
    }),
  });
}

async function authorize(jar, options) {
  const { challenge } = options.pkce;
  const url = new URL("/authorize", authOrigin);
  url.searchParams.set("client_id", options.clientId);
  url.searchParams.set("redirect_uri", options.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", options.scopes.join(" "));
  url.searchParams.set("state", options.state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (options.nonce) url.searchParams.set("nonce", options.nonce);
  if (options.prompt) url.searchParams.set("prompt", options.prompt);

  let response = await request(jar, url);
  response = await loginIfNeeded(jar, response);
  response = await consentIfNeeded(jar, response);

  if (response.status !== 302) {
    const body = await response.clone().text();
    throw new Error(
      `authorize did not redirect (status ${response.status}): ${body.slice(0, 300)}`,
    );
  }
  const location = new URL(response.headers.get("location"), authOrigin);
  return {
    response,
    location,
    code: location.searchParams.get("code"),
    error: location.searchParams.get("error"),
  };
}

async function tokenRequest(values, basic) {
  const headers = {
    "Content-Type": "application/x-www-form-urlencoded",
  };
  if (basic) {
    headers.Authorization = `Basic ${Buffer.from(
      `${basic.clientId}:${basic.clientSecret}`,
    ).toString("base64")}`;
  }
  const response = await fetch(`${authOrigin}/token`, {
    method: "POST",
    headers,
    body: form(values),
  });
  const text = await response.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  return { response, data };
}

async function validateToken(accessToken, clientId = "e2e-client") {
  const response = await fetch(`${authOrigin}/internal/validate`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "X-Internal-Secret": internalSecret,
      "X-Expected-Client-Id": clientId,
    },
  });
  return { response, data: await response.json() };
}

async function main() {
  const health = await fetch(`${authOrigin}/health`);
  if (!health.ok) fail(`Auth server is not healthy at ${authOrigin}`);
  const blogHome = await fetch(`${blogOrigin}/`);
  if (!blogHome.ok) fail(`Blog server is not running at ${blogOrigin}`);

  console.log(`\nAuth: ${authOrigin}\nBlog: ${blogOrigin}\n`);

  console.log("Admin seeding");
  await admin("/admin/users", {
    method: "POST",
    body: JSON.stringify({
      email,
      password,
      name: "E2E Admin",
    }),
  });
  const confidential = await admin("/admin/clients", {
    method: "POST",
    body: JSON.stringify({
      client_id: "e2e-client",
      name: "E2E Confidential Client",
      redirect_uris: ["http://127.0.0.1:9999/callback"],
      scopes: ["openid", "profile", "email", "offline_access"],
      public: false,
      trusted: false,
      rotate_secret: true,
    }),
  });
  check(
    Boolean(confidential.client_secret),
    "confidential client secret issued",
  );

  await admin("/admin/clients", {
    method: "POST",
    body: JSON.stringify({
      client_id: "e2e-public",
      name: "E2E Public Client",
      redirect_uris: ["http://127.0.0.1:9999/public-callback"],
      scopes: ["openid", "email"],
      public: true,
      trusted: true,
    }),
  });

  console.log("\nMetadata");
  const discovery = await fetch(
    `${authOrigin}/.well-known/openid-configuration`,
  ).then((response) => response.json());
  check(discovery.issuer === authOrigin, "discovery issuer matches", discovery.issuer);
  check(
    discovery.authorization_endpoint === `${authOrigin}/authorize`,
    "discovery authorization endpoint",
  );
  check(
    discovery.code_challenge_methods_supported?.includes("S256"),
    "S256 advertised",
  );
  const jwks = await fetch(`${authOrigin}/jwks`).then((response) =>
    response.json(),
  );
  check(jwks.keys?.length === 1, "JWKS contains one key");
  check(jwks.keys?.[0]?.kty === "EC" && jwks.keys[0].crv === "P-256", "JWKS is P-256");
  check(jwks.keys?.[0]?.d === undefined, "JWKS does not expose private key");

  console.log("\nAuthorization code + PKCE (confidential, Basic auth)");
  const jar = newJar();
  const pkce = makePkce();
  const auth = await authorize(jar, {
    clientId: "e2e-client",
    redirectUri: "http://127.0.0.1:9999/callback",
    scopes: ["openid", "profile", "email", "offline_access"],
    state: "e2e-state",
    nonce: "e2e-nonce",
    pkce,
  });
  check(auth.code !== null, "authorization code returned");
  check(
    auth.location.searchParams.get("state") === "e2e-state",
    "state preserved",
  );
  check(
    auth.location.searchParams.get("iss") === authOrigin,
    "RFC 9207 iss returned",
  );

  const exchanged = await tokenRequest(
    {
      grant_type: "authorization_code",
      code: auth.code,
      redirect_uri: "http://127.0.0.1:9999/callback",
      code_verifier: pkce.verifier,
    },
    {
      clientId: "e2e-client",
      clientSecret: confidential.client_secret,
    },
  );
  check(exchanged.response.status === 200, "token exchange succeeds");
  const tokens = exchanged.data;
  const accessClaims = decodeJwt(tokens.access_token);
  const idClaims = decodeJwt(tokens.id_token);
  check(accessClaims?.iss === authOrigin, "access token issuer");
  check(accessClaims?.aud === "e2e-client", "access token audience");
  check(accessClaims?.token_use === "access", "access token token_use");
  check(accessClaims?.email === email, "access token email claim");
  check(idClaims?.nonce === "e2e-nonce", "ID token nonce");
  check(idClaims?.aud === "e2e-client", "ID token audience");
  check(Boolean(tokens.refresh_token), "refresh token issued");

  console.log("\nValidation and userinfo");
  let validated = await validateToken(tokens.access_token);
  check(validated.response.status === 200 && validated.data.active === true, "internal validate active");
  check(validated.data.email === email, "validate returns email");
  const userinfo = await fetch(`${authOrigin}/userinfo`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  const userinfoBody = await userinfo.json();
  check(userinfo.status === 200 && userinfoBody.email === email, "userinfo returns email");

  console.log("\nRefresh rotation");
  const refreshed = await tokenRequest(
    {
      grant_type: "refresh_token",
      refresh_token: tokens.refresh_token,
      client_id: "e2e-client",
      client_secret: confidential.client_secret,
    },
    null,
  );
  check(refreshed.response.status === 200, "refresh succeeds");
  check(
    refreshed.data.refresh_token &&
      refreshed.data.refresh_token !== tokens.refresh_token,
    "refresh token rotated",
  );
  const replay = await tokenRequest(
    {
      grant_type: "refresh_token",
      refresh_token: tokens.refresh_token,
      client_id: "e2e-client",
      client_secret: confidential.client_secret,
    },
    null,
  );
  check(
    replay.response.status === 400 && replay.data.error === "invalid_grant",
    "old refresh token is rejected",
  );

  console.log("\nRevocation");
  const revokeRefresh = await fetch(`${authOrigin}/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      token: refreshed.data.refresh_token,
      client_id: "e2e-client",
      client_secret: confidential.client_secret,
    }),
  });
  check(revokeRefresh.status === 200, "refresh revocation returns 200");
  const afterRevoke = await tokenRequest(
    {
      grant_type: "refresh_token",
      refresh_token: refreshed.data.refresh_token,
      client_id: "e2e-client",
      client_secret: confidential.client_secret,
    },
    null,
  );
  check(
    afterRevoke.response.status === 400,
    "revoked refresh token is unusable",
  );

  const revokeAccess = await fetch(`${authOrigin}/revoke`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${Buffer.from(
        `e2e-client:${confidential.client_secret}`,
      ).toString("base64")}`,
    },
    body: form({ token: refreshed.data.access_token }),
  });
  check(revokeAccess.status === 200, "access revocation returns 200");
  validated = await validateToken(refreshed.data.access_token);
  check(validated.response.status === 401, "revoked access token rejected");

  console.log("\nPublic client (PKCE only)");
  const publicJar = newJar();
  const publicPkce = makePkce();
  const publicAuth = await authorize(publicJar, {
    clientId: "e2e-public",
    redirectUri: "http://127.0.0.1:9999/public-callback",
    scopes: ["openid", "email"],
    state: "public-state",
    pkce: publicPkce,
  });
  check(Boolean(publicAuth.code), "public client code returned");
  const publicToken = await tokenRequest({
    grant_type: "authorization_code",
    code: publicAuth.code,
    redirect_uri: "http://127.0.0.1:9999/public-callback",
    client_id: "e2e-public",
    code_verifier: publicPkce.verifier,
  });
  check(publicToken.response.status === 200, "public client token exchange succeeds");
  check(
    decodeJwt(publicToken.data.access_token)?.aud === "e2e-public",
    "public token audience",
  );

  console.log("\nPKCE rejection");
  const badJar = newJar();
  const badPkce = makePkce();
  const badAuth = await authorize(badJar, {
    clientId: "e2e-client",
    redirectUri: "http://127.0.0.1:9999/callback",
    scopes: ["openid", "email"],
    state: "bad-pkce",
    pkce: badPkce,
  });
  const badExchange = await tokenRequest(
    {
      grant_type: "authorization_code",
      code: badAuth.code,
      redirect_uri: "http://127.0.0.1:9999/callback",
      client_id: "e2e-client",
      client_secret: confidential.client_secret,
      code_verifier: makePkce().verifier,
    },
    null,
  );
  check(
    badExchange.response.status === 400 &&
      badExchange.data.error === "invalid_grant",
    "wrong code_verifier rejected",
  );

  console.log("\nprompt=login re-authentication");
  const loginPromptJar = newJar();
  const loginPromptPkce = makePkce();
  const loginPromptAuth = await authorize(loginPromptJar, {
    clientId: "e2e-client",
    redirectUri: "http://127.0.0.1:9999/callback",
    scopes: ["openid", "email"],
    state: "login-prompt",
    prompt: "login",
    pkce: loginPromptPkce,
  });
  check(
    Boolean(loginPromptAuth.code),
    "prompt=login completes without a login loop",
  );

  console.log("\nprompt=none without a session");
  const noneJar = newJar();
  const nonePkce = makePkce();
  const noneUrl = new URL("/authorize", authOrigin);
  noneUrl.searchParams.set("client_id", "e2e-client");
  noneUrl.searchParams.set("redirect_uri", "http://127.0.0.1:9999/callback");
  noneUrl.searchParams.set("response_type", "code");
  noneUrl.searchParams.set("scope", "openid email");
  noneUrl.searchParams.set("state", "none-state");
  noneUrl.searchParams.set("code_challenge", nonePkce.challenge);
  noneUrl.searchParams.set("code_challenge_method", "S256");
  noneUrl.searchParams.set("prompt", "none");
  const noneResponse = await request(noneJar, noneUrl);
  const noneLocation = new URL(
    noneResponse.headers.get("location"),
    authOrigin,
  );
  check(noneResponse.status === 302, "prompt=none redirects");
  check(
    noneLocation.searchParams.get("error") === "login_required",
    "prompt=none returns login_required",
  );

  console.log("\nBlog resource server (Service Binding)");
  const blogJar = newJar();
  const adminWithoutSession = await request(blogJar, `${blogOrigin}/admin`);
  check(
    adminWithoutSession.status === 302 &&
      adminWithoutSession.headers.get("location")?.startsWith("/auth/login"),
    "protected /admin redirects to login",
  );

  const begin = await request(
    blogJar,
    new URL(adminWithoutSession.headers.get("location"), blogOrigin),
  );
  check(begin.status === 302, "blog login redirects to auth");
  let blogOauthResponse = await request(
    blogJar,
    begin.headers.get("location"),
  );
  blogOauthResponse = await loginIfNeeded(blogJar, blogOauthResponse);
  blogOauthResponse = await consentIfNeeded(blogJar, blogOauthResponse);
  check(blogOauthResponse.status === 302, "blog authorization redirects to callback");
  const blogCallback = new URL(blogOauthResponse.headers.get("location"));
  check(
    blogCallback.origin === blogOrigin,
    "callback returns to blog origin",
  );
  const callbackResponse = await request(blogJar, blogCallback);
  check(callbackResponse.status === 303, "blog callback creates session");
  check(
    callbackResponse.headers.get("location") === "/admin",
    "blog callback redirects to /admin",
  );
  const adminPage = await request(blogJar, `${blogOrigin}/admin`);
  const adminHtml = await adminPage.text();
  check(adminPage.status === 200, "authenticated /admin returns 200");
  check(adminHtml.includes(email), "admin page shows SSO email");
  const me = await request(blogJar, `${blogOrigin}/api/me`);
  const meBody = await me.json();
  check(me.status === 200 && meBody.user?.email === email, "/api/me returns session user");

  const logout = await request(blogJar, `${blogOrigin}/auth/logout`);
  check(logout.status === 303, "blog logout redirects");
  const adminAfterLogout = await request(blogJar, `${blogOrigin}/admin`);
  check(
    adminAfterLogout.status === 302,
    "blog logout clears session",
  );

  console.log("\nSSO account center and global logout");
  const account = await request(jar, `${authOrigin}/account`);
  const accountHtml = await account.text();
  check(
    account.status === 200 && accountHtml.includes(email),
    "account page shows SSO user",
  );
  const accountCsrf = hidden(accountHtml, "csrf");
  check(Boolean(accountCsrf), "account page has logout CSRF");
  const globalLogout = await request(jar, `${authOrigin}/logout`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ csrf: accountCsrf }),
  });
  const globalLogoutHtml = await globalLogout.text();
  check(
    globalLogout.status === 200 && globalLogoutHtml.includes("已退出登录"),
    "global logout succeeds",
  );
  const accountAfterLogout = await request(jar, `${authOrigin}/account`);
  check(
    (await accountAfterLogout.text()).includes("未登录"),
    "global logout clears SSO session",
  );

  console.log(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});