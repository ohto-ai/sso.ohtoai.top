import { Hono } from "hono";
import type { Context } from "hono";
import { SESSION_TTL_SECONDS, SUPPORTED_SCOPES, parseScopes } from "../config";
import {
  base64UrlEncode,
  sha256Bytes,
  timingSafeEqual,
} from "../crypto";
import type { AppEnv } from "../env";
import { verifyAccessToken } from "../jwt";
import { getUserClientPermissions } from "../permissions";
import {
  authenticateClient,
  bearerError,
  extractBearerToken,
  issueTokens,
  jsonResponse,
  scopesSatisfy,
  tokenError,
  tokenRequestError,
  verifyPresentedAccessToken,
} from "../oauth";
import {
  getRefreshToken,
  revokeAccessTokenJti,
  revokeRefreshToken,
  takeAuthCode,
  takeRefreshToken,
  type ClientRecord,
} from "../store";

export const tokenRoutes = new Hono<AppEnv>();

const NO_STORE: Record<string, string> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

tokenRoutes.post("/token", async (c) => {
  const params = await readParams(c);
  if (!params) {
    return tokenRequestError("invalid_request", "Malformed request body");
  }

  const auth = await authenticateClient(c.env, c.req.raw, params);
  if (!auth.ok) {
    return tokenError(
      auth.failure.error,
      auth.failure.description,
      auth.failure.status,
    );
  }

  switch (params.grant_type) {
    case "authorization_code":
      return handleAuthorizationCode(c, auth.client, params);
    case "refresh_token":
      return handleRefreshToken(c, auth.client, params);
    case undefined:
    case "":
      return tokenRequestError("invalid_request", "grant_type is required");
    default:
      return tokenRequestError(
        "unsupported_grant_type",
        `Unsupported grant_type: ${params.grant_type}`,
      );
  }
});

async function handleAuthorizationCode(
  c: Context<AppEnv>,
  client: ClientRecord,
  params: Record<string, string>,
): Promise<Response> {
  const code = params.code || "";
  if (!code) {
    return tokenRequestError("invalid_request", "code is required");
  }
  if (code.length > 256) {
    return tokenRequestError("invalid_grant", "Invalid authorization code");
  }

  const record = await takeAuthCode(c.env, code);
  if (!record) {
    return tokenRequestError(
      "invalid_grant",
      "Authorization code is invalid, expired or already used",
    );
  }
  if (record.clientId !== client.client_id) {
    return tokenRequestError("invalid_grant", "Authorization code mismatch");
  }
  if (record.expiresAt <= Math.floor(Date.now() / 1000)) {
    return tokenRequestError("invalid_grant", "Authorization code expired");
  }

  const redirectUri = params.redirect_uri || "";
  if (redirectUri !== record.redirectUri) {
    return tokenRequestError("invalid_grant", "redirect_uri mismatch");
  }

  if (!record.codeChallenge) {
    return tokenRequestError("invalid_grant", "PKCE is required");
  }
  const verifier = params.code_verifier || "";
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) {
    return tokenRequestError(
      "invalid_grant",
      "A valid code_verifier is required",
    );
  }
  const computed = base64UrlEncode(await sha256Bytes(verifier));
  if (!timingSafeEqual(computed, record.codeChallenge)) {
    return tokenRequestError("invalid_grant", "PKCE verification failed");
  }

  const tokens = await issueTokens(c.env, {
    client,
    subject: {
      sub: record.sub,
      email: record.email,
      name: record.name,
    },
    scope: record.scope,
    authTime: record.authTime,
    sessionExpiresAt:
      record.sessionExpiresAt ??
      record.authTime + SESSION_TTL_SECONDS,
    nonce: record.nonce,
    permissions: await getUserClientPermissions(
      c.env,
      record.sub,
      client.client_id,
    ),
  });

  return jsonResponse(tokens.body, 200, NO_STORE);
}

async function handleRefreshToken(
  c: Context<AppEnv>,
  client: ClientRecord,
  params: Record<string, string>,
): Promise<Response> {
  const rawToken = params.refresh_token || "";
  if (!rawToken) {
    return tokenRequestError("invalid_request", "refresh_token is required");
  }

  const record = await takeRefreshToken(c.env, rawToken);
  if (!record) {
    return tokenRequestError(
      "invalid_grant",
      "Refresh token is invalid, expired or already used",
    );
  }
  if (record.clientId !== client.client_id) {
    return tokenRequestError("invalid_grant", "Refresh token mismatch");
  }
  if (record.expiresAt <= Math.floor(Date.now() / 1000)) {
    return tokenRequestError("invalid_grant", "Refresh token expired");
  }

  let scopes = parseScopes(record.scope);
  if (params.scope !== undefined) {
    const requested = parseScopes(params.scope);
    if (
      requested.length === 0 ||
      requested.some((scope) => !SUPPORTED_SCOPES.includes(scope)) ||
      !scopesSatisfy(scopes, requested)
    ) {
      return tokenRequestError(
        "invalid_scope",
        "Requested scope exceeds the original grant",
      );
    }
    scopes = requested;
  }

  const tokens = await issueTokens(c.env, {
    client,
    subject: {
      sub: record.sub,
      email: record.email,
      name: record.name,
    },
    scope: scopes.join(" "),
    authTime: record.authTime,
    sessionExpiresAt:
      record.sessionExpiresAt ??
      record.authTime + SESSION_TTL_SECONDS,
    permissions: await getUserClientPermissions(
      c.env,
      record.sub,
      client.client_id,
    ),
  });

  return jsonResponse(tokens.body, 200, NO_STORE);
}

tokenRoutes.post("/revoke", async (c) => {
  const params = await readParams(c);
  if (!params) {
    return tokenRequestError("invalid_request", "Malformed request body");
  }

  const auth = await authenticateClient(c.env, c.req.raw, params);
  if (!auth.ok) {
    return tokenError(
      auth.failure.error,
      auth.failure.description,
      auth.failure.status,
    );
  }

  const token = params.token || "";
  if (token) {
    const refresh = await getRefreshToken(c.env, token);
    if (refresh && refresh.clientId === auth.client.client_id) {
      await revokeRefreshToken(c.env, token);
    } else {
      try {
        const claims = await verifyAccessToken(c.env, token);
        if (claims.aud === auth.client.client_id) {
          await revokeAccessTokenJti(c.env, claims.jti, claims.exp);
        }
      } catch {
        // RFC 7009: unknown or invalid tokens still return 200.
      }
    }
  }

  return new Response(null, { status: 200, headers: NO_STORE });
});

const userinfo = async (c: Context<AppEnv>): Promise<Response> => {
  const token = extractBearerToken(c.req.raw);
  if (!token) {
    return bearerError("invalid_token", "Missing access token");
  }

  let claims;
  try {
    claims = await verifyPresentedAccessToken(c.env, token);
  } catch {
    return bearerError("invalid_token", "Invalid or expired access token");
  }

  const scopes = parseScopes(claims.scope);
  if (!scopes.includes("openid")) {
    return bearerError(
      "insufficient_scope",
      "The openid scope is required",
      403,
      'scope="openid"',
    );
  }

  const body: Record<string, unknown> = { sub: claims.sub };
  if (scopes.includes("email") && claims.email) {
    body.email = claims.email;
    body.email_verified = true;
  }
  if (scopes.includes("profile") && claims.name) {
    body.name = claims.name;
  }

  return jsonResponse(body, 200, NO_STORE);
};

tokenRoutes.get("/userinfo", userinfo);
tokenRoutes.post("/userinfo", userinfo);

tokenRoutes.post("/internal/validate", async (c) => {
  const expectedSecret = c.env.INTERNAL_SECRET || "";
  const providedSecret = c.req.header("X-Internal-Secret") || "";
  if (!expectedSecret) {
    return jsonResponse(
      { active: false, error: "server_error" },
      503,
      NO_STORE,
    );
  }
  if (!timingSafeEqual(providedSecret, expectedSecret)) {
    // 403 (not 401) tells resource servers this is a configuration/outage
    // problem rather than an invalid user token, so they do not destroy
    // otherwise-valid local sessions.
    return jsonResponse({ active: false, error: "forbidden" }, 403, NO_STORE);
  }

  const token = extractBearerToken(c.req.raw);
  if (!token) {
    return jsonResponse({ active: false }, 401, NO_STORE);
  }

  const expectedClientId = (
    c.req.header("X-Expected-Client-Id") || ""
  ).trim();
  if (expectedClientId.length > 100) {
    return jsonResponse({ active: false }, 401, NO_STORE);
  }

  try {
    const claims = await verifyPresentedAccessToken(
      c.env,
      token,
      expectedClientId || undefined,
    );
    return jsonResponse(
      {
        active: true,
        sub: claims.sub,
        email: claims.email,
        name: claims.name,
        scope: claims.scope,
        client_id: claims.clientId,
        permissions: claims.permissions,
        iat: claims.iat,
        exp: claims.exp,
        sso_session_exp: claims.sessionExpiresAt ?? null,
      },
      200,
      NO_STORE,
    );
  } catch {
    return jsonResponse({ active: false }, 401, NO_STORE);
  }
});

tokenRoutes.post("/internal/user-permission", async (c) => {
  const expectedSecret = c.env.INTERNAL_SECRET || "";
  const providedSecret = c.req.header("X-Internal-Secret") || "";
  if (!expectedSecret) {
    return jsonResponse(
      { allowed: false, error: "server_error" },
      503,
      NO_STORE,
    );
  }
  if (!timingSafeEqual(providedSecret, expectedSecret)) {
    return jsonResponse({ allowed: false, error: "forbidden" }, 403, NO_STORE);
  }

  const clientId = (c.req.header("X-Expected-Client-Id") || "").trim();
  if (!clientId || clientId.length > 100) {
    return jsonResponse(
      { allowed: false, error: "invalid_request" },
      400,
      NO_STORE,
    );
  }

  let userId = "";
  let permission = "";
  try {
    const body = (await c.req.json()) as unknown;
    if (body && typeof body === "object" && !Array.isArray(body)) {
      const record = body as Record<string, unknown>;
      if (typeof record.user_id === "string") userId = record.user_id.trim();
      if (typeof record.permission === "string") {
        permission = record.permission.trim();
      }
    }
  } catch {
    // Handled by validation below.
  }
  if (
    !userId ||
    userId.length > 200 ||
    !permission ||
    permission.length > 200
  ) {
    return jsonResponse(
      { allowed: false, error: "invalid_request" },
      400,
      NO_STORE,
    );
  }

  const permissions = await getUserClientPermissions(
    c.env,
    userId,
    clientId,
  );
  return jsonResponse(
    {
      allowed: permissions.includes(permission),
      client_id: clientId,
      permissions,
    },
    200,
    NO_STORE,
  );
});

tokenRoutes.post("/internal/check-permission", async (c) => {
  const expectedSecret = c.env.INTERNAL_SECRET || "";
  const providedSecret = c.req.header("X-Internal-Secret") || "";
  if (!expectedSecret) {
    return jsonResponse(
      { active: false, allowed: false, error: "server_error" },
      503,
      NO_STORE,
    );
  }
  if (!timingSafeEqual(providedSecret, expectedSecret)) {
    return jsonResponse(
      { active: false, allowed: false, error: "forbidden" },
      403,
      NO_STORE,
    );
  }

  const token = extractBearerToken(c.req.raw);
  if (!token) {
    return jsonResponse({ active: false, allowed: false }, 401, NO_STORE);
  }
  const expectedClientId = (
    c.req.header("X-Expected-Client-Id") || ""
  ).trim();
  if (expectedClientId.length > 100) {
    return jsonResponse({ active: false, allowed: false }, 401, NO_STORE);
  }

  let permission = "";
  try {
    const body = (await c.req.json()) as unknown;
    if (body && typeof body === "object" && !Array.isArray(body)) {
      const value = (body as Record<string, unknown>).permission;
      if (typeof value === "string") permission = value.trim();
    }
  } catch {
    // Handled by the validation below.
  }
  if (!permission || permission.length > 200) {
    return jsonResponse(
      { active: false, allowed: false, error: "invalid_request" },
      400,
      NO_STORE,
    );
  }

  try {
    const claims = await verifyPresentedAccessToken(
      c.env,
      token,
      expectedClientId || undefined,
    );
    const permissions = await getUserClientPermissions(
      c.env,
      claims.sub,
      claims.clientId,
    );
    return jsonResponse(
      {
        active: true,
        allowed: permissions.includes(permission),
        sub: claims.sub,
        client_id: claims.clientId,
        permissions,
      },
      200,
      NO_STORE,
    );
  } catch {
    return jsonResponse({ active: false, allowed: false }, 401, NO_STORE);
  }
});

async function readParams(
  c: Context<AppEnv>,
): Promise<Record<string, string> | null> {
  const contentType = (c.req.header("Content-Type") || "").toLowerCase();
  try {
    if (contentType.includes("application/json")) {
      const body = (await c.req.json()) as unknown;
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return null;
      }
      return stringRecord(body as Record<string, unknown>);
    }
    const body = await c.req.parseBody();
    return stringRecord(body);
  } catch {
    return null;
  }
}

function stringRecord(value: Record<string, unknown>): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "string") result[key] = item;
  }
  return result;
}