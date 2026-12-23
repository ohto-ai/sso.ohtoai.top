import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import {
  LOGIN_ATTEMPT_LIMIT,
  OAUTH_STATE_COOKIE_NAME,
  OAUTH_STATE_TTL_SECONDS,
  PROVIDER_NAMES,
  getIssuer,
  isProviderId,
  issuerIsSecure,
  type ProviderId,
} from "../config";
import { linkProfileToUser, resolveLoginAccount } from "../accounts";
import {
  burnPasswordWork,
  randomToken,
  sha256Hex,
  timingSafeEqual,
  verifyPassword,
} from "../crypto";
import { ensureCsrfToken, verifyCsrfToken } from "../csrf";
import type { AppEnv } from "../env";
import { safeAuthorizeReturnTo } from "../http";
import { errorPage, mergeConfirmPage, mockLoginPage } from "../pages";
import {
  buildProviderAuthorizeUrl,
  createGooglePkce,
  exchangeCodeForProfile,
  getProviderCredentials,
  isMockEnabled,
  normalizeProviderEmail,
  sanitizeProviderName,
  type ProviderProfile,
} from "../providers";
import {
  clearLoginAttempts,
  deleteIdentity,
  getIdentity,
  getLoginAttempts,
  getUserByEmail,
  getUserById,
  listIdentitiesForUser,
  mergeAccounts,
  normalizeEmail,
  putMergeRequest,
  putOAuthState,
  recordFailedLogin,
  takeMergeRequest,
  takeOAuthState,
  type OAuthStateRecord,
} from "../store";
import { loadSession, startSession } from "../session";

export const providerRoutes = new Hono<AppEnv>();

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

// ---------------------------------------------------------------------------
// Local development mock provider (never enabled in production)
// ---------------------------------------------------------------------------

providerRoutes.get("/auth/mock/start", async (c) => {
  if (!isMockEnabled(c.env)) {
    return renderError(c, 404, "页面不存在", "该页面仅在本地开发环境可用。", {
      code: "not_found",
    });
  }
  const provider = c.req.query("provider") || "github";
  if (!isProviderId(provider)) {
    return renderError(c, 400, "无效的模拟登录", "provider 参数无效。", {
      code: "invalid_request",
    });
  }
  const returnTo = safeAuthorizeReturnTo(c.req.query("return_to")) ?? "/account";
  return renderMockForm(c, provider, "login", returnTo);
});

providerRoutes.post("/auth/mock/login", async (c) => {
  if (!isMockEnabled(c.env)) {
    return renderError(c, 404, "页面不存在", "该页面仅在本地开发环境可用。", {
      code: "not_found",
    });
  }
  const form = await readForm(c);
  if (!form) {
    return renderError(c, 400, "请求无效", "无法解析表单。", {
      code: "invalid_request",
    });
  }
  if (!(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }

  const providerParam = form.provider || "";
  if (!isProviderId(providerParam)) {
    return renderError(c, 400, "无效的模拟登录", "provider 参数无效。", {
      code: "invalid_request",
    });
  }
  const mode = form.mode === "link" ? "link" : "login";
  const name =
    sanitizeProviderName(form.name) || `${PROVIDER_NAMES[providerParam]} 用户`;

  let email: string | undefined;
  if (providerParam !== "qq") {
    const rawEmail = (form.email || "").trim();
    if (rawEmail) {
      email = normalizeProviderEmail(rawEmail);
      if (!email) {
        return renderError(
          c,
          400,
          "邮箱格式无效",
          "请输入有效的邮箱地址，或留空。",
          { code: "invalid_email" },
        );
      }
    }
  }

  // Stable per provider + email/name so repeated mock logins hit the same
  // simulated identity.
  const subject = `mock_${(
    await sha256Hex(`${providerParam}:${email || name}`)
  ).slice(0, 24)}`;

  const profile: ProviderProfile = {
    provider: providerParam,
    subject,
    email,
    emailVerified: Boolean(email),
    name,
  };

  if (mode === "link") {
    const session = await loadSession(c);
    if (!session) {
      return renderError(c, 403, "未登录", "请先登录后再绑定登录方式。", {
        code: "login_required",
      });
    }
    return completeLinkFlow(c, session.record.userId, profile);
  }

  const returnTo = safeAuthorizeReturnTo(form.return_to) ?? "/account";
  return completeLoginFlow(c, profile, returnTo);
});

providerRoutes.post("/account/link/mock", async (c) => {
  if (!isMockEnabled(c.env)) {
    return renderError(c, 404, "页面不存在", "该页面仅在本地开发环境可用。", {
      code: "not_found",
    });
  }
  const session = await loadSession(c);
  if (!session) {
    return renderError(c, 401, "未登录", "请先登录后再绑定登录方式。", {
      code: "login_required",
    });
  }
  const form = await readForm(c);
  if (!form || !(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  const provider = form.provider || "";
  if (!isProviderId(provider)) {
    return renderError(c, 400, "无效的模拟登录", "provider 参数无效。", {
      code: "invalid_request",
    });
  }
  if (await hasIdentityForProvider(c, session.record.userId, provider)) {
    return c.redirect("/account?notice=provider_already_bound", 303);
  }
  return renderMockForm(c, provider, "link", "/account");
});

// ---------------------------------------------------------------------------
// Real providers: start + callback
// ---------------------------------------------------------------------------

providerRoutes.get("/auth/:provider/start", async (c) => {
  const providerParam = c.req.param("provider");
  if (!isProviderId(providerParam)) {
    return renderError(c, 404, "未知的登录方式", "不支持该第三方登录方式。", {
      code: "unknown_provider",
    });
  }
  if (!getProviderCredentials(c.env, providerParam)) {
    return renderError(
      c,
      404,
      "登录方式未启用",
      "认证中心尚未配置该第三方登录方式。",
      { code: "provider_disabled" },
    );
  }
  const returnTo = safeAuthorizeReturnTo(c.req.query("return_to")) ?? "/account";
  return startProviderFlow(c, providerParam, "login", returnTo, undefined);
});

providerRoutes.get("/auth/:provider/callback", async (c) => {
  const providerParam = c.req.param("provider");
  if (!isProviderId(providerParam)) {
    return renderError(c, 404, "未知的登录方式", "不支持该第三方登录方式。", {
      code: "unknown_provider",
    });
  }
  if (!getProviderCredentials(c.env, providerParam)) {
    return renderError(
      c,
      404,
      "登录方式未启用",
      "认证中心尚未配置该第三方登录方式。",
      { code: "provider_disabled" },
    );
  }

  const state = c.req.query("state") || "";
  const cookieState = getCookie(c, OAUTH_STATE_COOKIE_NAME) || "";
  deleteCookie(c, OAUTH_STATE_COOKIE_NAME, { path: "/" });
  if (
    !state ||
    state.length > 200 ||
    !cookieState ||
    !timingSafeEqual(state, cookieState)
  ) {
    return renderError(
      c,
      400,
      "登录请求无效",
      "state 校验失败，请重新发起登录。",
      { code: "invalid_state" },
    );
  }

  const record = await takeOAuthState(c.env, state);
  if (!record || record.provider !== providerParam) {
    return renderError(c, 400, "登录请求已过期", "请重新发起登录。", {
      code: "expired_state",
    });
  }

  if (c.req.query("error")) {
    return renderError(
      c,
      400,
      "第三方登录未完成",
      "你已取消授权，或第三方平台拒绝了登录请求。",
      { code: "access_denied" },
    );
  }

  const code = c.req.query("code") || "";
  if (!code || code.length > 4096) {
    return renderError(c, 400, "登录请求无效", "回调缺少授权码。", {
      code: "invalid_request",
    });
  }

  let profile: ProviderProfile;
  try {
    profile = await exchangeCodeForProfile(c.env, providerParam, code, {
      codeVerifier: record.codeVerifier,
      nonce: record.nonce,
    });
  } catch (error) {
    console.error("[sso] provider callback failed", providerParam, error);
    return renderError(
      c,
      400,
      "第三方登录失败",
      "无法验证第三方账号，请稍后重试。",
      { code: "provider_error" },
    );
  }

  if (record.mode === "link") {
    return completeLinkFlow(c, record.userId, profile, record.sessionHash);
  }
  const returnTo = safeAuthorizeReturnTo(record.returnTo) ?? "/account";
  return completeLoginFlow(c, profile, returnTo);
});

// ---------------------------------------------------------------------------
// Account center actions: link / unlink / merge
// ---------------------------------------------------------------------------

providerRoutes.post("/account/link/:provider", async (c) => {
  const session = await loadSession(c);
  if (!session) {
    return renderError(c, 401, "未登录", "请先登录后再绑定登录方式。", {
      code: "login_required",
    });
  }
  const providerParam = c.req.param("provider");
  if (!isProviderId(providerParam)) {
    return renderError(c, 404, "未知的登录方式", "不支持该第三方登录方式。", {
      code: "unknown_provider",
    });
  }
  if (!getProviderCredentials(c.env, providerParam)) {
    return renderError(
      c,
      404,
      "登录方式未启用",
      "认证中心尚未配置该第三方登录方式。",
      { code: "provider_disabled" },
    );
  }
  const form = await readForm(c);
  if (!form || !(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  if (await hasIdentityForProvider(c, session.record.userId, providerParam)) {
    return c.redirect("/account?notice=provider_already_bound", 303);
  }
  return startProviderFlow(
    c,
    providerParam,
    "link",
    "/account",
    session.record.userId,
    session.token,
  );
});

providerRoutes.post("/account/unlink", async (c) => {
  const session = await loadSession(c);
  if (!session) {
    return renderError(c, 401, "未登录", "请先登录后再管理登录方式。", {
      code: "login_required",
    });
  }
  const form = await readForm(c);
  if (!form || !(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }

  const providerParam = form.provider || "";
  const subject = form.subject || "";
  if (
    !isProviderId(providerParam) ||
    !subject ||
    subject.length > 300
  ) {
    return c.redirect("/account?notice=unlink_failed", 303);
  }

  const identity = await getIdentity(c.env, providerParam, subject);
  if (!identity || identity.userId !== session.record.userId) {
    return c.redirect("/account?notice=unlink_failed", 303);
  }

  const [user, identities] = await Promise.all([
    getUserById(c.env, session.record.userId),
    listIdentitiesForUser(c.env, session.record.userId),
  ]);
  const credentialCount = identities.length + (user?.passwordHash ? 1 : 0);
  if (credentialCount <= 1) {
    return c.redirect("/account?notice=unlink_last", 303);
  }

  await deleteIdentity(c.env, providerParam, subject);
  return c.redirect("/account?notice=unlinked", 303);
});

providerRoutes.post("/account/merge/confirm", async (c) => {
  const session = await loadSession(c);
  if (!session) {
    return renderError(c, 401, "未登录", "请先登录后再合并账户。", {
      code: "login_required",
    });
  }
  const form = await readForm(c);
  if (!form || !(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }

  const token = form.token || "";
  const record = token ? await takeMergeRequest(c.env, token) : null;
  if (!record) {
    return renderError(
      c,
      400,
      "合并请求已过期",
      "请刷新后重新绑定该登录方式。",
      { code: "expired_request" },
    );
  }
  if (record.toUserId !== session.record.userId) {
    return renderError(
      c,
      403,
      "账户不匹配",
      "合并请求与当前登录账户不一致。",
      { code: "account_mismatch" },
    );
  }
  if (form.decision !== "approve") {
    return c.redirect("/account?notice=merge_cancelled", 303);
  }
  if (record.provider && record.subject) {
    const identity = await getIdentity(
      c.env,
      record.provider,
      record.subject,
    );
    if (!identity || identity.userId !== record.fromUserId) {
      return c.redirect("/account?notice=merge_failed", 303);
    }
  }

  const merged = await mergeAccounts(
    c.env,
    record.fromUserId,
    record.toUserId,
  );
  if (!merged) {
    return c.redirect("/account?notice=merge_failed", 303);
  }
  return c.redirect("/account?notice=merged", 303);
});

providerRoutes.post("/account/merge", async (c) => {
  const session = await loadSession(c);
  if (!session) {
    return renderError(c, 401, "未登录", "请先登录后再合并账户。", {
      code: "login_required",
    });
  }
  const form = await readForm(c);
  if (!form || !(await verifyCsrfToken(c, form.csrf))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }

  const emailInput = (form.email || "").trim();
  const password = form.password || "";
  if (
    !emailInput ||
    !password ||
    emailInput.length > 254 ||
    password.length > 1024
  ) {
    return c.redirect("/account?notice=merge_failed", 303);
  }

  const ip = requestIp(c);
  const attempts = await getLoginAttempts(c.env, ip);
  if (attempts >= LOGIN_ATTEMPT_LIMIT) {
    return c.redirect("/account?notice=merge_rate_limited", 303);
  }

  const other = await getUserByEmail(c.env, normalizeEmail(emailInput));
  let valid = false;
  if (other?.passwordHash) {
    try {
      valid = await verifyPassword(password, other.passwordHash);
    } catch {
      valid = false;
    }
  } else {
    await burnPasswordWork(password);
  }

  if (!valid || !other) {
    await recordFailedLogin(c.env, ip, attempts);
    return c.redirect("/account?notice=merge_failed", 303);
  }
  if (attempts > 0) {
    await clearLoginAttempts(c.env, ip);
  }
  if (other.id === session.record.userId) {
    return c.redirect("/account?notice=merge_self", 303);
  }

  const merged = await mergeAccounts(c.env, other.id, session.record.userId);
  if (!merged) {
    return c.redirect("/account?notice=merge_failed", 303);
  }
  return c.redirect("/account?notice=merged", 303);
});

// ---------------------------------------------------------------------------
// Flow helpers
// ---------------------------------------------------------------------------

async function startProviderFlow(
  c: Context<AppEnv>,
  provider: ProviderId,
  mode: "login" | "link",
  returnTo: string,
  userId: string | undefined,
  sessionToken?: string,
): Promise<Response> {
  if (!getProviderCredentials(c.env, provider)) {
    return renderError(
      c,
      404,
      "登录方式未启用",
      "认证中心尚未配置该第三方登录方式。",
      { code: "provider_disabled" },
    );
  }

  const state = randomToken(24);
  const record: OAuthStateRecord = {
    provider,
    mode,
    returnTo,
    createdAt: nowSeconds(),
  };
  if (userId) record.userId = userId;
  if (sessionToken) record.sessionHash = await sha256Hex(sessionToken);

  let nonce: string | undefined;
  let codeChallenge: string | undefined;
  if (provider === "google") {
    const pkce = await createGooglePkce();
    nonce = randomToken(18);
    record.nonce = nonce;
    record.codeVerifier = pkce.verifier;
    codeChallenge = pkce.challenge;
  }

  await putOAuthState(c.env, state, record);
  setCookie(c, OAUTH_STATE_COOKIE_NAME, state, {
    httpOnly: true,
    secure: issuerIsSecure(getIssuer(c.env)),
    sameSite: "Lax",
    path: "/",
    maxAge: OAUTH_STATE_TTL_SECONDS,
  });

  const url = buildProviderAuthorizeUrl(c.env, provider, state, {
    nonce,
    codeChallenge,
  });
  return c.redirect(url, 302);
}

async function completeLoginFlow(
  c: Context<AppEnv>,
  profile: ProviderProfile,
  returnTo: string,
): Promise<Response> {
  const resolved = await resolveLoginAccount(c.env, profile);
  await startSession(c, resolved.user);
  return c.redirect(returnTo, 303);
}

async function completeLinkFlow(
  c: Context<AppEnv>,
  userId: string | undefined,
  profile: ProviderProfile,
  sessionHash?: string,
): Promise<Response> {
  const session = await loadSession(c);
  if (!session || !userId || session.record.userId !== userId) {
    return renderError(
      c,
      403,
      "登录状态已变化",
      "请重新登录后再绑定登录方式。",
      { code: "session_changed" },
    );
  }
  if (sessionHash) {
    const currentHash = await sha256Hex(session.token);
    if (!timingSafeEqual(currentHash, sessionHash)) {
      return renderError(
        c,
        403,
        "登录状态已变化",
        "请重新登录后再绑定登录方式。",
        { code: "session_changed" },
      );
    }
  }

  const identities = await listIdentitiesForUser(c.env, session.record.userId);
  const boundByAnotherIdentity = identities.some(
    (identity) =>
      identity.provider === profile.provider &&
      identity.subject !== profile.subject,
  );
  if (boundByAnotherIdentity) {
    return c.redirect("/account?notice=provider_already_bound", 303);
  }

  const result = await linkProfileToUser(c.env, session.record.userId, profile);
  if (result.status === "missing_user") {
    return renderError(
      c,
      400,
      "账户不存在",
      "当前 SSO 账户不存在，请重新登录。",
      { code: "account_missing" },
    );
  }
  if (result.status !== "conflict") {
    return c.redirect("/account?notice=linked", 303);
  }

  const token = await putMergeRequest(c.env, {
    fromUserId: result.conflictUser.id,
    toUserId: session.record.userId,
    provider: result.identity.provider,
    subject: result.identity.subject,
    createdAt: nowSeconds(),
  });
  const csrf = await ensureCsrfToken(c);
  return c.html(
    mergeConfirmPage({
      csrf,
      token,
      fromLabel:
        result.conflictUser.name ||
        result.conflictUser.email ||
        result.conflictUser.id,
      fromEmail: result.conflictUser.email,
      providerName: PROVIDER_NAMES[result.identity.provider],
      issuer: getIssuer(c.env),
    }),
  );
}

async function renderMockForm(
  c: Context<AppEnv>,
  provider: ProviderId,
  mode: "login" | "link",
  returnTo: string,
): Promise<Response> {
  const csrf = await ensureCsrfToken(c);
  return c.html(
    mockLoginPage({
      csrf,
      provider,
      providerName: PROVIDER_NAMES[provider],
      returnTo,
      mode,
      issuer: getIssuer(c.env),
    }),
  );
}

async function hasIdentityForProvider(
  c: Context<AppEnv>,
  userId: string,
  provider: ProviderId,
): Promise<boolean> {
  const identities = await listIdentitiesForUser(c.env, userId);
  return identities.some((identity) => identity.provider === provider);
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function renderError(
  c: Context<AppEnv>,
  status: ContentfulStatusCode,
  title: string,
  message: string,
  options: { code?: string; details?: string; backHref?: string } = {},
): Response {
  return c.html(
    errorPage({
      title,
      message,
      code: options.code,
      details: options.details,
      backHref: options.backHref || "/",
      issuer: getIssuer(c.env),
    }),
    status,
  );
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
  if (forwarded) {
    return (forwarded.split(",")[0] || "unknown").trim().slice(0, 100);
  }
  return "unknown";
}
