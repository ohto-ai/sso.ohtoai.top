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
      group_id: "super-admin",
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

  console.log("\nMock social login, linking and account merge");

  async function mockLogin(jar, options) {
    const startUrl = new URL("/auth/mock/start", authOrigin);
    startUrl.searchParams.set("provider", options.provider);
    if (options.returnTo) startUrl.searchParams.set("return_to", options.returnTo);
    const start = await request(jar, startUrl);
    if (start.status !== 200) {
      throw new Error(`mock start failed: ${start.status}`);
    }
    const html = await start.clone().text();
    const csrf = hidden(html, "csrf");
    return request(jar, `${authOrigin}/auth/mock/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({
        csrf,
        provider: options.provider,
        mode: options.mode || "login",
        return_to: options.returnTo || "",
        email: options.email || "",
        name: options.name || "",
      }),
    });
  }

  async function authorizeWithMock(jar, options, mock) {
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

    let response = await request(jar, url);
    const loginHtml = await response.clone().text();
    check(
      response.status === 200 && loginHtml.includes("/auth/mock/start"),
      `login page offers mock ${mock.provider} login`,
    );
    const returnTo = hidden(loginHtml, "return_to");
    const mockResponse = await mockLogin(jar, { ...mock, returnTo });
    check(
      mockResponse.status === 303,
      `mock ${mock.provider} login redirects`,
      `status=${mockResponse.status}`,
    );
    response = await request(
      jar,
      new URL(mockResponse.headers.get("location"), authOrigin),
    );
    response = await consentIfNeeded(jar, response);
    if (response.status !== 302) {
      const body = await response.clone().text();
      throw new Error(
        `authorize after mock login did not redirect (status ${response.status}): ${body.slice(0, 300)}`,
      );
    }
    const location = new URL(response.headers.get("location"), authOrigin);
    return {
      code: location.searchParams.get("code"),
      error: location.searchParams.get("error"),
    };
  }

  async function exchangeMockCode(code, pkce) {
    const exchanged = await tokenRequest(
      {
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/callback",
        code_verifier: pkce.verifier,
        client_id: "e2e-client",
        client_secret: confidential.client_secret,
      },
      null,
    );
    check(exchanged.response.status === 200, "mock login token exchange succeeds");
    return exchanged.data;
  }

  const runId = randomBytes(4).toString("hex");
  const socialEmail = `social-${runId}@local.test`;
  const githubJar = newJar();
  const githubPkce = makePkce();
  const githubAuth = await authorizeWithMock(
    githubJar,
    {
      clientId: "e2e-client",
      redirectUri: "http://127.0.0.1:9999/callback",
      scopes: ["openid", "profile", "email"],
      state: "github-state",
      pkce: githubPkce,
    },
    { provider: "github", email: socialEmail, name: "Social User" },
  );
  check(Boolean(githubAuth.code), "mock GitHub login returns authorization code");
  const githubTokens = await exchangeMockCode(githubAuth.code, githubPkce);
  const githubClaims = decodeJwt(githubTokens.id_token);
  const socialSub = githubClaims?.sub;
  check(githubClaims?.email === socialEmail, "mock GitHub account has email claim");
  check(githubClaims?.name === "Social User", "mock GitHub account has name claim");
  check(
    typeof socialSub === "string" && socialSub.startsWith("u_"),
    "account sub is random account id",
  );

  let adminUsers = (await admin("/admin/users")).users;
  const createdSocial = adminUsers.find((user) => user.email === socialEmail);
  check(
    Boolean(createdSocial) && createdSocial.id === socialSub,
    "login-as-registration created account",
  );
  check(createdSocial?.has_password === false, "third-party account has no password");

  // Google with the same verified email must auto-link to the same account.
  const googleJar = newJar();
  const googlePkce = makePkce();
  const googleAuth = await authorizeWithMock(
    googleJar,
    {
      clientId: "e2e-client",
      redirectUri: "http://127.0.0.1:9999/callback",
      scopes: ["openid", "profile", "email"],
      state: "google-state",
      pkce: googlePkce,
    },
    { provider: "google", email: socialEmail, name: "Social User G" },
  );
  const googleTokens = await exchangeMockCode(googleAuth.code, googlePkce);
  const googleClaims = decodeJwt(googleTokens.id_token);
  check(
    googleClaims?.sub === socialSub,
    "verified email auto-links Google to existing account",
  );
  adminUsers = (await admin("/admin/users")).users;
  check(
    adminUsers.filter((user) => user.email === socialEmail).length === 1,
    "no duplicate account for same verified email",
  );

  // QQ has no email: registers a separate account.
  const qqName = `QQ 用户 ${runId}`;
  const qqJar = newJar();
  const qqPkce = makePkce();
  const qqAuth = await authorizeWithMock(
    qqJar,
    {
      clientId: "e2e-client",
      redirectUri: "http://127.0.0.1:9999/callback",
      scopes: ["openid", "profile", "email"],
      state: "qq-state",
      pkce: qqPkce,
    },
    { provider: "qq", email: "", name: qqName },
  );
  const qqTokens = await exchangeMockCode(qqAuth.code, qqPkce);
  const qqClaims = decodeJwt(qqTokens.id_token);
  const qqSub = qqClaims?.sub;
  check(
    typeof qqSub === "string" && qqSub !== socialSub,
    "QQ without email creates a separate account",
  );
  check(qqClaims?.email === undefined, "QQ account has no email claim");

  const qqAccount = await request(qqJar, `${authOrigin}/account`);
  const qqAccountHtml = await qqAccount.text();
  check(
    qqAccountHtml.includes("登录方式") && qqAccountHtml.includes(qqName),
    "account center lists login methods",
  );
  check(
    qqAccountHtml.includes('action="/account/link/mock"'),
    "account center offers local mock linking",
  );
  const qqAccountCsrf = hidden(qqAccountHtml, "csrf");
  check(Boolean(qqAccountCsrf), "account page has CSRF for account actions");

  const linkMockForm = await request(qqJar, `${authOrigin}/account/link/mock`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ csrf: qqAccountCsrf, provider: "github" }),
  });
  const linkMockHtml = await linkMockForm.text();
  check(
    linkMockForm.status === 200 && linkMockHtml.includes("模拟 GitHub"),
    "mock link form renders",
  );
  const linkCsrf = hidden(linkMockHtml, "csrf");
  const conflict = await request(qqJar, `${authOrigin}/auth/mock/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      csrf: linkCsrf,
      provider: "github",
      mode: "link",
      return_to: "/account",
      email: socialEmail,
      name: "Social User",
    }),
  });
  const conflictHtml = await conflict.text();
  check(
    conflict.status === 200 && conflictHtml.includes("合并账户"),
    "linking an identity owned by another account asks to merge",
  );
  const mergeCsrf = hidden(conflictHtml, "csrf");
  const mergeToken = hidden(conflictHtml, "token");
  check(Boolean(mergeCsrf && mergeToken), "merge confirmation has CSRF and token");
  const mergeConfirm = await request(qqJar, `${authOrigin}/account/merge/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ csrf: mergeCsrf, token: mergeToken, decision: "approve" }),
  });
  check(
    mergeConfirm.status === 303 &&
      mergeConfirm.headers.get("location") === "/account?notice=merged",
    "explicit merge confirmation merges into current account",
  );

  const boundAccount = await request(qqJar, `${authOrigin}/account`);
  const boundHtml = await boundAccount.text();
  check(
    boundHtml.includes("登录方式") &&
      !boundHtml.includes('action="/account/link/mock"'),
    "already-bound providers are not offered for binding again",
  );
  const boundCsrf = hidden(boundHtml, "csrf");
  const duplicateBind = await request(qqJar, `${authOrigin}/account/link/mock`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ csrf: boundCsrf, provider: "github" }),
  });
  check(
    duplicateBind.status === 303 &&
      duplicateBind.headers.get("location") ===
        "/account?notice=provider_already_bound",
    "server rejects binding a second identity for the same provider",
  );

  adminUsers = (await admin("/admin/users")).users;
  const mergedAccount = adminUsers.find((user) => user.id === qqSub);
  check(
    Boolean(mergedAccount) && mergedAccount.email === socialEmail,
    "survivor account adopts merged email",
  );
  check(
    !adminUsers.some((user) => user.id === socialSub),
    "merged-away account is removed",
  );

  // After merge, the GitHub identity resolves to the survivor account.
  const afterMergeJar = newJar();
  const afterMergePkce = makePkce();
  const afterMergeAuth = await authorizeWithMock(
    afterMergeJar,
    {
      clientId: "e2e-client",
      redirectUri: "http://127.0.0.1:9999/callback",
      scopes: ["openid", "profile", "email"],
      state: "after-merge",
      pkce: afterMergePkce,
    },
    { provider: "github", email: socialEmail, name: "Social User" },
  );
  const afterMergeTokens = await exchangeMockCode(
    afterMergeAuth.code,
    afterMergePkce,
  );
  check(
    decodeJwt(afterMergeTokens.id_token)?.sub === qqSub,
    "moved identity logs into survivor account",
  );

  // Password-based merge of another account into the logged-in account.
  const mergeTargetEmail = `merge-${runId}@local.test`;
  await admin("/admin/users", {
    method: "POST",
    body: JSON.stringify({
      email: mergeTargetEmail,
      password: "merge-target-password",
      name: "Merge Target",
    }),
  });
  const mergeJar = newJar();
  const mergePkce = makePkce();
  const mergeAuth = await authorize(mergeJar, {
    clientId: "e2e-client",
    redirectUri: "http://127.0.0.1:9999/callback",
    scopes: ["openid", "email"],
    state: "password-merge",
    pkce: mergePkce,
  });
  check(Boolean(mergeAuth.code), "password account login before merge");
  const mergePage = await request(mergeJar, `${authOrigin}/account`);
  const mergePageHtml = await mergePage.text();
  const mergePageCsrf = hidden(mergePageHtml, "csrf");
  const passwordMerge = await request(mergeJar, `${authOrigin}/account/merge`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      csrf: mergePageCsrf,
      email: mergeTargetEmail,
      password: "merge-target-password",
    }),
  });
  check(
    passwordMerge.status === 303 &&
      passwordMerge.headers.get("location") === "/account?notice=merged",
    "password-based account merge succeeds",
  );
  adminUsers = (await admin("/admin/users")).users;
  check(
    !adminUsers.some((user) => user.email === mergeTargetEmail),
    "merged password account is removed",
  );

  // An account with only one credential cannot unlink it.
  const soloEmail = `solo-${runId}@local.test`;
  const soloJar = newJar();
  const soloPkce = makePkce();
  const soloAuth = await authorizeWithMock(
    soloJar,
    {
      clientId: "e2e-client",
      redirectUri: "http://127.0.0.1:9999/callback",
      scopes: ["openid", "profile", "email"],
      state: "solo-state",
      pkce: soloPkce,
    },
    { provider: "github", email: soloEmail, name: "Solo User" },
  );
  check(Boolean(soloAuth.code), "solo mock account created");
  const soloPage = await request(soloJar, `${authOrigin}/account`);
  const soloHtml = await soloPage.text();
  const soloCsrf = hidden(soloHtml, "csrf");
  check(
    !soloHtml.includes('action="/account/unlink"'),
    "last login method is not unlinkable in UI",
  );
  const soloSubject = `mock_${createHash("sha256")
    .update(`github:${soloEmail}`)
    .digest("hex")
    .slice(0, 24)}`;
  const soloUnlink = await request(soloJar, `${authOrigin}/account/unlink`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({ csrf: soloCsrf, provider: "github", subject: soloSubject }),
  });
  check(
    soloUnlink.status === 303 &&
      soloUnlink.headers.get("location") === "/account?notice=unlink_last",
    "server refuses to unlink the last login method",
  );

  console.log("\nPermissions: groups, inheritance and admin access");

  let groups = (await admin("/admin/groups")).groups;
  check(
    groups.some((group) => group.id === "default") &&
      groups.some((group) => group.id === "super-admin"),
    "built-in default and super-admin groups exist",
  );
  check(
    groups.find((group) => group.id === "super-admin")?.permissions?.includes("*"),
    "super-admin group grants wildcard permission",
  );

  const permRunId = `${runId}p`;
  const viewerEmail = `viewer-${permRunId}@local.test`;
  const viewerJar = newJar();
  const viewerPkce = makePkce();
  const viewerAuth = await authorizeWithMock(
    viewerJar,
    {
      clientId: "e2e-client",
      redirectUri: "http://127.0.0.1:9999/callback",
      scopes: ["openid", "profile", "email", "offline_access"],
      state: "viewer-state",
      pkce: viewerPkce,
    },
    { provider: "github", email: viewerEmail, name: "Viewer" },
  );
  const viewerTokens = await exchangeMockCode(viewerAuth.code, viewerPkce);
  const viewerClaims = decodeJwt(viewerTokens.access_token);
  const viewerSub = viewerClaims?.sub;
  check(
    Array.isArray(viewerClaims?.permissions) &&
      viewerClaims.permissions.length === 0,
    "new account has no permissions",
  );
  adminUsers = (await admin("/admin/users")).users;
  const viewerUser = adminUsers.find((user) => user.email === viewerEmail);
  check(
    viewerUser?.id === viewerSub && viewerUser?.group_id === "default",
    "new account belongs to default group",
  );

  // Viewer can log in to the blog but is blocked from its admin backend.
  const viewerBlogLogin = await request(
    viewerJar,
    `${blogOrigin}/auth/login?return_to=%2Fadmin`,
  );
  check(viewerBlogLogin.status === 302, "blog login redirects for viewer");
  let viewerBlogResponse = await request(
    viewerJar,
    viewerBlogLogin.headers.get("location"),
  );
  viewerBlogResponse = await consentIfNeeded(viewerJar, viewerBlogResponse);
  check(viewerBlogResponse.status === 302, "viewer authorizes blog client");
  const viewerBlogCallback = await request(
    viewerJar,
    new URL(viewerBlogResponse.headers.get("location"), blogOrigin),
  );
  check(viewerBlogCallback.status === 303, "viewer gets blog session");
  const viewerAdmin = await request(viewerJar, `${blogOrigin}/admin`);
  check(
    viewerAdmin.status === 403 &&
      (await viewerAdmin.text()).includes("无权访问管理后台"),
    "viewer without permission is blocked from blog admin",
  );

  const viewerConsole = await request(viewerJar, `${authOrigin}/console/groups`);
  check(viewerConsole.status === 403, "viewer cannot access SSO console");

  const parentGroup = await admin("/admin/groups", {
    method: "POST",
    body: JSON.stringify({
      name: `Blog Admin ${permRunId}`,
      permissions: ["blog:admin:access", "e2e-client:admin:access"],
    }),
  });
  const parentGroupId = parentGroup.group?.id;
  check(
    typeof parentGroupId === "string" && parentGroupId.startsWith("g_"),
    "custom permission group created via admin API",
  );
  const childGroup = await admin("/admin/groups", {
    method: "POST",
    body: JSON.stringify({
      name: `Blog Admin Child ${permRunId}`,
      parent_ids: [parentGroupId],
      permissions: [],
    }),
  });
  const childGroupId = childGroup.group?.id;
  check(
    typeof childGroupId === "string" && childGroupId.startsWith("g_"),
    "child permission group created with parent inheritance",
  );

  const badGroupResponse = await fetch(`${authOrigin}/admin/groups`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${adminToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      name: `Bad ${permRunId}`,
      permissions: ["blog:nope:access"],
    }),
  });
  check(badGroupResponse.status === 400, "unregistered permission is rejected");

  const cycleResponse = await fetch(
    `${authOrigin}/admin/groups/${encodeURIComponent(parentGroupId)}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${adminToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ parent_ids: [childGroupId] }),
    },
  );
  check(cycleResponse.status === 400, "cyclic group inheritance is rejected");

  await admin(`/admin/users/${encodeURIComponent(viewerSub)}/group`, {
    method: "POST",
    body: JSON.stringify({ group_id: childGroupId }),
  });
  adminUsers = (await admin("/admin/users")).users;
  check(
    adminUsers.find((user) => user.id === viewerSub)?.group_id === childGroupId,
    "user assigned to child group",
  );

  const oldRefresh = await tokenRequest(
    {
      grant_type: "refresh_token",
      refresh_token: viewerTokens.refresh_token,
      client_id: "e2e-client",
      client_secret: confidential.client_secret,
    },
    null,
  );
  check(
    oldRefresh.response.status === 400,
    "group change revokes existing refresh tokens",
  );

  const liveCheck = await fetch(`${authOrigin}/internal/check-permission`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${viewerTokens.access_token}`,
      "X-Internal-Secret": internalSecret,
      "X-Expected-Client-Id": "e2e-client",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ permission: "e2e-client:admin:access" }),
  });
  const liveCheckBody = await liveCheck.json();
  check(
    liveCheck.status === 200 &&
      liveCheckBody.active === true &&
      liveCheckBody.allowed === true,
    "live permission check sees inherited permission immediately",
  );

  const userPermission = await fetch(
    `${authOrigin}/internal/user-permission`,
    {
      method: "POST",
      headers: {
        "X-Internal-Secret": internalSecret,
        "X-Expected-Client-Id": "e2e-client",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        user_id: viewerSub,
        permission: "e2e-client:admin:access",
      }),
    },
  );
  const userPermissionBody = await userPermission.json();
  check(
    userPermission.status === 200 && userPermissionBody.allowed === true,
    "internal user-permission resolves inherited permission",
  );

  const viewerBlogLogin2 = await request(
    viewerJar,
    `${blogOrigin}/auth/login?return_to=%2Fadmin`,
  );
  let viewerBlogResponse2 = await request(
    viewerJar,
    viewerBlogLogin2.headers.get("location"),
  );
  viewerBlogResponse2 = await consentIfNeeded(viewerJar, viewerBlogResponse2);
  check(
    viewerBlogResponse2.status === 302,
    "viewer re-authorizes blog after permission grant",
  );
  const viewerBlogCallback2 = await request(
    viewerJar,
    new URL(viewerBlogResponse2.headers.get("location"), blogOrigin),
  );
  check(viewerBlogCallback2.status === 303, "viewer gets refreshed blog session");
  const viewerAdmin2 = await request(viewerJar, `${blogOrigin}/admin`);
  check(
    viewerAdmin2.status === 200,
    "inherited permission allows blog admin access",
  );

  // Console renders a login form when anonymous and preserves return_to.
  const consoleLoginJar = newJar();
  const consoleLoginPage = await request(
    consoleLoginJar,
    `${authOrigin}/console/groups`,
  );
  const consoleLoginHtml = await consoleLoginPage.text();
  const consoleLoginCsrf = hidden(consoleLoginHtml, "csrf");
  const consoleLoginReturnTo = hidden(consoleLoginHtml, "return_to");
  check(
    consoleLoginPage.status === 200 &&
      consoleLoginHtml.includes('action="/login"') &&
      consoleLoginHtml.includes("SSO 管理台"),
    "console renders login page when anonymous",
  );
  check(
    consoleLoginReturnTo === "/console/groups",
    "console login preserves return_to",
  );
  const consoleLogin = await request(consoleLoginJar, `${authOrigin}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      csrf: consoleLoginCsrf,
      return_to: consoleLoginReturnTo,
      email,
      password,
    }),
  });
  check(
    consoleLogin.status === 303 &&
      consoleLogin.headers.get("location") === "/console/groups",
    "password login returns to console",
  );

  const consoleJar = newJar();
  const consolePkce = makePkce();
  const consoleAuth = await authorize(consoleJar, {
    clientId: "e2e-client",
    redirectUri: "http://127.0.0.1:9999/callback",
    scopes: ["openid", "email"],
    state: "console-admin",
    pkce: consolePkce,
  });
  check(Boolean(consoleAuth.code), "super-admin authenticated for console");

  const consoleGroups = await request(consoleJar, `${authOrigin}/console/groups`);
  const consoleGroupsHtml = await consoleGroups.text();
  check(
    consoleGroups.status === 200 &&
      consoleGroupsHtml.includes("超级管理员") &&
      consoleGroupsHtml.includes(`Blog Admin ${permRunId}`),
    "console groups page renders for super-admin",
  );

  const consoleNew = await request(consoleJar, `${authOrigin}/console/groups/new`);
  const consoleNewHtml = await consoleNew.text();
  const consoleCsrf = hidden(consoleNewHtml, "csrf");
  const consoleCreate = await request(consoleJar, `${authOrigin}/console/groups`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form({
      csrf: consoleCsrf,
      name: `Console ${permRunId}`,
      description: "via console",
      permissions: "blog:*",
    }),
  });
  check(
    consoleCreate.status === 303 &&
      consoleCreate.headers.get("location") === "/console/groups?notice=group-created",
    "console creates permission group with wildcard permission",
  );

  const consoleUsers = await request(
    consoleJar,
    `${authOrigin}/console/users?q=${encodeURIComponent(viewerEmail)}`,
  );
  const consoleUsersHtml = await consoleUsers.text();
  check(
    consoleUsers.status === 200 &&
      consoleUsersHtml.includes("Viewer") &&
      consoleUsersHtml.includes(`Blog Admin Child ${permRunId}`),
    "console users page shows user and assignable groups",
  );

  const consoleClients = await request(
    consoleJar,
    `${authOrigin}/console/clients`,
  );
  const consoleClientsHtml = await consoleClients.text();
  check(
    consoleClients.status === 200 &&
      consoleClientsHtml.includes("e2e-client:admin:access"),
    "console clients page lists registered permission keys",
  );

  console.log(`\n${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});