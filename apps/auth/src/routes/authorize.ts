import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import {
  AUTH_CODE_TTL_SECONDS,
  LOGIN_ATTEMPT_LIMIT,
  SESSION_TTL_SECONDS,
  SUPPORTED_SCOPES,
  getIssuer,
  parseScopes,
} from "../config";
import {
  burnPasswordWork,
  randomToken,
  verifyPassword,
} from "../crypto";
import { ensureCsrfToken, verifyCsrfToken } from "../csrf";
import type { AppEnv } from "../env";
import { safeAuthorizeReturnTo, safeReturnTo } from "../http";
import {
  authorizationErrorRedirect,
  authorizationSuccessRedirect,
  scopesSatisfy,
} from "../oauth";
import { consentPage, errorPage, loginPage } from "../pages";
import { enabledProviders, isMockEnabled } from "../providers";
import {
  clearLoginAttempts,
  deleteConsent,
  getClient,
  getConsent,
  getLoginAttempts,
  getUserByEmail,
  normalizeEmail,
  putAuthCode,
  putAuthRequest,
  putConsent,
  recordFailedLogin,
  takeAuthRequest,
  type ClientRecord,
} from "../store";
import {
  loadSession,
  startSession,
  type ActiveSession,
} from "../session";

export const authorizeRoutes = new Hono<AppEnv>();

const PROMPT_VALUES = new Set(["none", "login", "consent"]);

interface ValidatedAuthorizeRequest {
  client: ClientRecord;
  redirectUri: string;
  scopes: string[];
  state?: string;
  nonce?: string;
  prompt: string[];
  codeChallenge?: string;
  codeChallengeMethod?: string;
}

authorizeRoutes.get("/authorize", async (c) => {
  const url = new URL(c.req.url);
  const params = url.searchParams;
  const clientId = (params.get("client_id") || "").trim();
  const redirectUri = params.get("redirect_uri") || "";
  const state = params.get("state") || undefined;
  const scopeRaw = params.get("scope") || "";
  const responseType = params.get("response_type") || "";
  const nonce = params.get("nonce") || undefined;
  const promptRaw = params.get("prompt") || "";
  const codeChallenge = params.get("code_challenge") || undefined;
  const codeChallengeMethod =
    params.get("code_challenge_method") || undefined;

  if (!clientId || clientId.length > 100) {
    return renderError(c, 400, "未知的客户端", "请求中没有有效的 client_id。", {
      code: "invalid_client",
    });
  }

  const client = await getClient(c.env, clientId);
  if (!client) {
    return renderError(c, 400, "未知的客户端", "client_id 未在授权服务器注册。", {
      code: "invalid_client",
    });
  }

  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return renderError(
      c,
      400,
      "回调地址无效",
      "redirect_uri 与客户端注册的回调地址不完全一致。",
      { code: "invalid_request", details: redirectUri || "(missing)" },
    );
  }

  const fail = (error: string, description: string) =>
    authorizationErrorRedirect(c.env, redirectUri, state, error, description);

  if (redirectUri.length > 2048) {
    return renderError(c, 400, "请求参数过长", "redirect_uri 超出允许长度。", {
      code: "invalid_request",
    });
  }
  if (state && state.length > 2048) {
    return fail("invalid_request", "state is too long");
  }
  if (nonce && nonce.length > 1024) {
    return fail("invalid_request", "nonce is too long");
  }
  if (scopeRaw.length > 1000) {
    return fail("invalid_request", "scope is too long");
  }

  if (responseType !== "code") {
    return fail(
      "unsupported_response_type",
      "Only response_type=code is supported",
    );
  }

  const scopes = parseScopes(scopeRaw);
  if (scopes.length === 0) {
    return fail("invalid_scope", "A scope is required");
  }
  const unknownScopes = scopes.filter(
    (scope) => !SUPPORTED_SCOPES.includes(scope) || !client.scopes.includes(scope),
  );
  if (unknownScopes.length > 0) {
    return fail(
      "invalid_scope",
      `Unsupported scope(s): ${unknownScopes.join(", ")}`,
    );
  }

  if (promptRaw.length > 100) {
    return fail("invalid_request", "prompt is too long");
  }
  const prompt = Array.from(
    new Set(promptRaw.split(/\s+/).filter(Boolean)),
  );
  if (prompt.some((value) => !PROMPT_VALUES.has(value))) {
    return fail("invalid_request", "Unsupported prompt value");
  }
  if (prompt.includes("none") && prompt.length > 1) {
    return fail("invalid_request", "prompt=none cannot be combined");
  }

  if (!codeChallenge) {
    return fail(
      "invalid_request",
      "PKCE code_challenge is required for all clients",
    );
  }
  if (codeChallengeMethod !== "S256") {
    return fail(
      "invalid_request",
      "Only code_challenge_method=S256 is supported",
    );
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) {
    return fail("invalid_request", "Malformed code_challenge");
  }

  const request: ValidatedAuthorizeRequest = {
    client,
    redirectUri,
    scopes,
    state,
    nonce,
    prompt,
    codeChallenge,
    codeChallengeMethod,
  };

  const session = await loadSession(c);
  const needsLogin = !session || prompt.includes("login");

  if (needsLogin) {
    if (prompt.includes("none")) {
      return fail("login_required", "No active session");
    }
    // Remove prompt=login from the URL we come back to, otherwise the
    // freshly-created session would immediately trigger another login page.
    const returnParams = new URLSearchParams(params);
    if (prompt.includes("login")) {
      const remainingPrompt = prompt.filter((value) => value !== "login");
      if (remainingPrompt.length > 0) {
        returnParams.set("prompt", remainingPrompt.join(" "));
      } else {
        returnParams.delete("prompt");
      }
    }
    return renderLogin(c, {
      returnTo: `${url.pathname}?${returnParams.toString()}`,
      clientName: client.name,
    });
  }

  if (!session) {
    return fail("login_required", "No active session");
  }

  // Trusted clients are auto-approved; only read stored consent when it can
  // actually change the decision.
  const remembered = client.trusted
    ? undefined
    : await getConsent(c.env, session.record.userId, client.client_id);
  const forceConsent = prompt.includes("consent");
  const autoApprove =
    !forceConsent &&
    (client.trusted || scopesSatisfy(remembered?.scopes, scopes));

  if (autoApprove) {
    return issueCode(c, request, session);
  }

  if (prompt.includes("none")) {
    return fail("consent_required", "Consent is required");
  }

  const requestId = await putAuthRequest(c.env, {
    clientId: client.client_id,
    redirectUri,
    scope: scopes.join(" "),
    state,
    nonce,
    codeChallenge,
    codeChallengeMethod,
    prompt: prompt.join(" "),
    userId: session.record.userId,
    createdAt: Math.floor(Date.now() / 1000),
  });

  return renderConsent(c, request, session, requestId);
});

authorizeRoutes.post("/login", async (c) => {
  const form = await readForm(c);
  if (!form) {
    return renderError(c, 400, "请求无效", "无法解析登录表单。", {
      code: "invalid_request",
    });
  }

  if (!(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期、Cookie 被浏览器拦截，或来源无效。请刷新页面后重新登录。",
      { code: "invalid_csrf" },
    );
  }

  const returnTo = safeReturnTo(form.return_to) || "/account";
  const emailInput = (form.email || "").trim();
  const password = form.password || "";

  if (!emailInput || !password || emailInput.length > 254 || password.length > 1024) {
    return renderLogin(c, {
      returnTo,
      email: emailInput,
      error: "请填写有效的邮箱和密码。",
      status: 400,
    });
  }

  const ip = requestIp(c);
  const attempts = await getLoginAttempts(c.env, ip);
  if (attempts >= LOGIN_ATTEMPT_LIMIT) {
    return renderLogin(c, {
      returnTo,
      email: emailInput,
      error: "尝试次数过多，请 15 分钟后再试。",
      status: 429,
    });
  }

  const email = normalizeEmail(emailInput);
  const user = await getUserByEmail(c.env, email);
  let valid = false;
  if (user?.passwordHash) {
    try {
      valid = await verifyPassword(password, user.passwordHash);
    } catch {
      valid = false;
    }
  } else {
    // Keep timing similar for unknown accounts and password-less accounts.
    await burnPasswordWork(password);
  }

  if (!valid || !user) {
    await recordFailedLogin(c.env, ip, attempts);
    return renderLogin(c, {
      returnTo,
      email: emailInput,
      error: "邮箱或密码不正确。",
      status: 401,
    });
  }

  // A clean login has no login_attempt key; deleting it unconditionally was
  // one avoidable KV delete on every sign-in.
  if (attempts > 0) {
    await clearLoginAttempts(c.env, ip);
  }
  await startSession(c, user);
  return c.redirect(returnTo, 303);
});

authorizeRoutes.post("/consent", async (c) => {
  const form = await readForm(c);
  if (!form) {
    return renderError(c, 400, "请求无效", "无法解析授权表单。", {
      code: "invalid_request",
    });
  }
  if (!(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期、Cookie 被浏览器拦截，或来源无效。请刷新页面后重新发起授权。",
      { code: "invalid_csrf" },
    );
  }

  const requestId = form.request_id || "";
  const record = requestId
    ? await takeAuthRequest(c.env, requestId)
    : null;
  if (!record) {
    return renderError(
      c,
      400,
      "授权请求已过期",
      "请回到应用重新点击登录。",
      { code: "expired_request" },
    );
  }

  const session = await loadSession(c);
  if (!session) {
    return c.redirect(buildAuthorizeUrl(c, record, true), 303);
  }
  if (session.record.userId !== record.userId) {
    return c.redirect(buildAuthorizeUrl(c, record, true), 303);
  }

  const client = await getClient(c.env, record.clientId);
  if (!client) {
    return renderError(c, 400, "客户端不存在", "该客户端已被删除。", {
      code: "invalid_client",
    });
  }

  if (!client.redirect_uris.includes(record.redirectUri)) {
    return renderError(
      c,
      400,
      "回调地址已失效",
      "该客户端的回调地址已被修改或删除。",
      { code: "invalid_request" },
    );
  }

  const scopes = parseScopes(record.scope);
  const invalidScopes = scopes.filter(
    (scope) => !SUPPORTED_SCOPES.includes(scope) || !client.scopes.includes(scope),
  );
  if (invalidScopes.length > 0) {
    return authorizationErrorRedirect(
      c.env,
      record.redirectUri,
      record.state,
      "invalid_scope",
      `Scope is no longer allowed: ${invalidScopes.join(", ")}`,
    );
  }

  if (form.decision !== "approve") {
    await deleteConsent(c.env, session.record.userId, client.client_id);
    return authorizationErrorRedirect(
      c.env,
      record.redirectUri,
      record.state,
      "access_denied",
      "The user denied the request",
    );
  }

  if (form.remember === "1") {
    const existing = await getConsent(
      c.env,
      session.record.userId,
      client.client_id,
    );
    const merged = Array.from(
      new Set([...(existing?.scopes ?? []), ...scopes]),
    );
    await putConsent(c.env, session.record.userId, client.client_id, {
      scopes: merged,
      createdAt: Math.floor(Date.now() / 1000),
    });
  } else {
    await deleteConsent(c.env, session.record.userId, client.client_id);
  }

  return issueCode(
    c,
    {
      client,
      redirectUri: record.redirectUri,
      scopes,
      state: record.state,
      nonce: record.nonce,
      prompt: parseScopes(record.prompt),
      codeChallenge: record.codeChallenge,
      codeChallengeMethod: record.codeChallengeMethod,
    },
    session,
  );
});

async function issueCode(
  c: Context<AppEnv>,
  request: ValidatedAuthorizeRequest,
  session: ActiveSession,
): Promise<Response> {
  const code = randomToken(32);
  const now = Math.floor(Date.now() / 1000);
  await putAuthCode(c.env, code, {
    clientId: request.client.client_id,
    redirectUri: request.redirectUri,
    scope: request.scopes.join(" "),
    sub: session.record.userId,
    email: session.record.email,
    name: session.record.name,
    authTime: session.record.authTime,
    sessionExpiresAt:
      session.record.expiresAt ??
      session.record.authTime + SESSION_TTL_SECONDS,
    nonce: request.nonce,
    codeChallenge: request.codeChallenge,
    codeChallengeMethod: request.codeChallengeMethod,
    expiresAt: now + AUTH_CODE_TTL_SECONDS,
  });
  return authorizationSuccessRedirect(
    c.env,
    request.redirectUri,
    code,
    request.state,
  );
}

async function renderLogin(
  c: Context<AppEnv>,
  options: {
    returnTo: string;
    clientName?: string;
    error?: string;
    email?: string;
    status?: ContentfulStatusCode;
  },
): Promise<Response> {
  const csrf = await ensureCsrfToken(c);
  const clientName =
    options.clientName ?? (await clientNameFromReturnTo(c, options.returnTo));
  return c.html(
    loginPage({
      csrf,
      returnTo: options.returnTo,
      clientName,
      email: options.email,
      error: options.error,
      issuer: getIssuer(c.env),
      providers: enabledProviders(c.env),
      mockEnabled: isMockEnabled(c.env),
    }),
    options.status ?? 200,
  );
}

async function renderConsent(
  c: Context<AppEnv>,
  request: ValidatedAuthorizeRequest,
  session: ActiveSession,
  requestId: string,
): Promise<Response> {
  const csrf = await ensureCsrfToken(c);
  let clientHost = "";
  try {
    clientHost = new URL(request.redirectUri).host;
  } catch {
    clientHost = request.redirectUri;
  }
  return c.html(
    consentPage({
      csrf,
      requestId,
      clientName: request.client.name,
      clientHost,
      userName: session.record.name,
      userEmail: session.record.email || "",
      scopes: request.scopes,
      issuer: getIssuer(c.env),
    }),
  );
}

async function clientNameFromReturnTo(
  c: Context<AppEnv>,
  returnTo: string,
): Promise<string | undefined> {
  if (returnTo === "/console" || returnTo.startsWith("/console/") || returnTo.startsWith("/console?")) {
    return "SSO 管理台";
  }
  try {
    const url = new URL(returnTo, "https://sso-return.invalid");
    const clientId = url.searchParams.get("client_id");
    if (!clientId) return undefined;
    const client = await getClient(c.env, clientId);
    return client?.name;
  } catch {
    return undefined;
  }
}

function renderError(
  c: Context<AppEnv>,
  status: ContentfulStatusCode,
  title: string,
  message: string,
  options: { code?: string; details?: string; retryUrl?: string } = {},
): Response {
  return c.html(
    errorPage({
      title,
      message,
      code: options.code,
      details: options.details,
      backHref: options.retryUrl || "/",
      issuer: getIssuer(c.env),
    }),
    status,
  );
}

function buildAuthorizeUrl(
  c: Context<AppEnv>,
  record: {
    clientId: string;
    redirectUri: string;
    scope: string;
    state?: string;
    nonce?: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
  },
  forceLogin: boolean,
): string {
  const url = new URL("/authorize", getIssuer(c.env));
  url.searchParams.set("client_id", record.clientId);
  url.searchParams.set("redirect_uri", record.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", record.scope);
  if (record.state) url.searchParams.set("state", record.state);
  if (record.nonce) url.searchParams.set("nonce", record.nonce);
  if (record.codeChallenge) {
    url.searchParams.set("code_challenge", record.codeChallenge);
    url.searchParams.set(
      "code_challenge_method",
      record.codeChallengeMethod || "S256",
    );
  }
  if (forceLogin) url.searchParams.set("prompt", "login");
  return url.toString();
}

async function readForm(
  c: Context<AppEnv>,
): Promise<Record<string, string> | null> {
  try {
    const body = await c.req.parseBody();
    const result: Record<string, string> = {};
    for (const [key, value] of Object.entries(body)) {
      if (typeof value === "string") result[key] = value;
    }
    return result;
  } catch {
    return null;
  }
}

function requestIp(c: Context<AppEnv>): string {
  const cf = c.req.header("CF-Connecting-IP");
  if (cf) return cf.slice(0, 100);
  const forwarded = c.req.header("X-Forwarded-For");
  if (forwarded) return (forwarded.split(",")[0] || "unknown").trim().slice(0, 100);
  return "unknown";
}