import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import {
  PROVIDER_NAMES,
  SUPPORTED_SCOPES,
  getIssuer,
} from "../config";
import { ensureCsrfToken, verifyCsrfToken } from "../csrf";
import type { AppEnv } from "../env";
import { formatTimestamp } from "../http";
import { getJwks } from "../jwt";
import { jsonResponse } from "../oauth";
import {
  accountPage,
  errorPage,
  homePage,
  loggedOutPage,
  logoutPage,
} from "../pages";
import { enabledProviders, isMockEnabled } from "../providers";
import { endSession, loadSession } from "../session";
import { getUserById, listIdentitiesForUser } from "../store";

export const metaRoutes = new Hono<AppEnv>();

const PUBLIC_CACHE = {
  "Cache-Control": "public, max-age=300",
  "Access-Control-Allow-Origin": "*",
};

const NO_STORE = { "Cache-Control": "no-store" };

metaRoutes.get("/", async (c) => {
  const session = await loadSession(c);
  return c.html(
    homePage({
      issuer: getIssuer(c.env),
      loggedIn: Boolean(session),
      email: session?.record.email,
      name: session?.record.name,
    }),
  );
});

metaRoutes.get("/health", async (c) => {
  let signingKey = false;
  try {
    await getJwks(c.env);
    signingKey = true;
  } catch {
    signingKey = false;
  }
  let issuer: string | null = null;
  try {
    issuer = getIssuer(c.env);
  } catch {
    issuer = null;
  }
  const checks = {
    issuer: Boolean(issuer),
    kv: Boolean(c.env.OAUTH_KV),
    signing_key: signingKey,
    internal_secret: Boolean(c.env.INTERNAL_SECRET),
    admin_token: Boolean(c.env.ADMIN_TOKEN),
  };
  const ok = Object.values(checks).every(Boolean);
  return jsonResponse(
    {
      ok,
      issuer,
      checks,
      providers: enabledProviders(c.env).map((provider) => provider.id),
      mock_provider: isMockEnabled(c.env),
    },
    ok ? 200 : 503,
    NO_STORE,
  );
});

metaRoutes.get("/.well-known/openid-configuration", discovery);
metaRoutes.get("/.well-known/oauth-authorization-server", discovery);

function discovery(c: Context<AppEnv>): Response {
  const issuer = getIssuer(c.env);
  return jsonResponse(
    {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      revocation_endpoint: `${issuer}/revoke`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      token_endpoint_auth_methods_supported: [
        "client_secret_basic",
        "client_secret_post",
        "none",
      ],
      revocation_endpoint_auth_methods_supported: [
        "client_secret_basic",
        "client_secret_post",
        "none",
      ],
      scopes_supported: [...SUPPORTED_SCOPES],
      claims_supported: [
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "email",
        "email_verified",
        "name",
      ],
      code_challenge_methods_supported: ["S256"],
      prompt_values_supported: ["none", "login", "consent"],
      authorization_response_iss_parameter_supported: true,
      claims_parameter_supported: false,
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
    },
    200,
    PUBLIC_CACHE,
  );
}

metaRoutes.get("/jwks", async (c) => {
  try {
    const jwks = await getJwks(c.env);
    return jsonResponse(jwks, 200, PUBLIC_CACHE);
  } catch (error) {
    console.error("Unable to serve JWKS:", error);
    return jsonResponse(
      { error: "server_error" },
      503,
      NO_STORE,
    );
  }
});

metaRoutes.get("/account", async (c) => {
  const session = await loadSession(c);
  if (!session) {
    return c.html(
      accountPage({
        issuer: getIssuer(c.env),
        loggedIn: false,
      }),
    );
  }

  const csrf = await ensureCsrfToken(c);
  const [user, identities] = await Promise.all([
    getUserById(c.env, session.record.userId),
    listIdentitiesForUser(c.env, session.record.userId),
  ]);
  const notice = ACCOUNT_NOTICES[c.req.query("notice") || ""];
  return c.html(
    accountPage({
      issuer: getIssuer(c.env),
      loggedIn: true,
      csrf,
      userId: session.record.userId,
      email: user?.email ?? session.record.email,
      name: user?.name ?? session.record.name,
      authTime: session.record.authTime,
      createdAt: user?.createdAt ?? session.record.createdAt,
      hasPassword: Boolean(user?.passwordHash),
      identities: identities.map((identity) => ({
        provider: identity.provider,
        providerName: PROVIDER_NAMES[identity.provider] || identity.provider,
        subject: identity.subject,
        label: identity.name || identity.email || identity.subject,
        meta: [
          identity.email ? `邮箱 ${identity.email}` : "",
          identity.linkedBy ? linkedByLabel(identity.linkedBy) : "",
          identity.linkedAt
            ? `绑定于 ${formatTimestamp(identity.linkedAt)}`
            : "",
        ]
          .filter(Boolean)
          .join(" · "),
      })),
      providers: enabledProviders(c.env),
      boundProviders: identities.map((identity) => identity.provider),
      mockEnabled: isMockEnabled(c.env),
      notice,
    }),
  );
});

metaRoutes.get("/logout", async (c) => {
  const session = await loadSession(c);
  if (!session) {
    return c.html(loggedOutPage(getIssuer(c.env)));
  }
  const csrf = await ensureCsrfToken(c);
  return c.html(
    logoutPage({
      csrf,
      email: session.record.email,
      issuer: getIssuer(c.env),
    }),
  );
});

metaRoutes.post("/logout", async (c) => {
  const form = await readForm(c);
  if (!form || !(await verifyCsrfToken(c, form.csrf))) {
    return renderError(c, 403, "安全校验失败", "表单已过期或 Cookie 被浏览器拦截，请刷新后重新操作。");
  }
  await endSession(c);
  return c.html(loggedOutPage(getIssuer(c.env)));
});

const ACCOUNT_NOTICES: Record<string, string> = {
  linked: "已绑定新的登录方式。",
  unlinked: "已解绑该登录方式。",
  unlink_last: "至少需要保留一种登录方式，无法解绑。",
  unlink_failed: "解绑失败，未找到该登录方式。",
  provider_already_bound: "当前账户已绑定该登录方式。如需更换，请先解绑或使用账户合并。",
  merged: "已将对方账户合并到当前账户。",
  merge_cancelled: "已取消合并。",
  merge_failed: "合并失败：账户不存在，或邮箱与密码不正确。",
  merge_self: "不能合并当前账户自身。",
  merge_rate_limited: "尝试次数过多，请稍后再试。",
};

function linkedByLabel(linkedBy: string): string {
  switch (linkedBy) {
    case "registration":
      return "首次登录创建";
    case "email":
      return "按已验证邮箱自动关联";
    case "manual":
      return "账户中心绑定";
    default:
      return "";
  }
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

function renderError(
  c: Context<AppEnv>,
  status: ContentfulStatusCode,
  title: string,
  message: string,
): Response {
  return c.html(
    errorPage({
      title,
      message,
      issuer: getIssuer(c.env),
    }),
    status,
  );
}