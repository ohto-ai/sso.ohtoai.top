import {
  ACCESS_TOKEN_TTL_SECONDS,
  REFRESH_TOKEN_TTL_SECONDS,
  getIssuer,
  parseScopes,
} from "./config";
import {
  randomToken,
  sha256Hex,
  timingSafeEqual,
} from "./crypto";
import type { Env } from "./env";
import {
  createRefreshToken,
  getClient,
  isAccessTokenRevoked,
  type ClientRecord,
  type RefreshTokenRecord,
} from "./store";
import {
  signAccessToken,
  signIdToken,
  verifyAccessToken,
  type AccessTokenClaims,
} from "./jwt";

export interface OAuthFailure {
  error: string;
  description: string;
  status: number;
  headers?: Record<string, string>;
}

export type ClientAuthResult =
  | { ok: true; client: ClientRecord }
  | { ok: false; failure: OAuthFailure };

export interface TokenSubject {
  sub: string;
  email?: string;
  name?: string;
}

export interface IssuedTokenSet {
  body: Record<string, unknown>;
  accessToken: string;
  accessExpiresAt: number;
  refreshToken?: string;
}

const NO_STORE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  Pragma: "no-cache",
};

export function jsonResponse(
  body: unknown,
  status: number = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...headers,
    },
  });
}

export function oauthErrorResponse(
  error: string,
  description: string,
  status: number = 400,
  headers: Record<string, string> = {},
): Response {
  return jsonResponse(
    { error, error_description: description },
    status,
    { ...NO_STORE_HEADERS, ...headers },
  );
}

export function tokenError(
  error: string,
  description: string,
  status: number = 400,
): Response {
  const headers: Record<string, string> = { ...NO_STORE_HEADERS };
  if (error === "invalid_client") {
    headers["WWW-Authenticate"] =
      'Basic realm="sso", charset="UTF-8", error="invalid_client"';
  }
  return oauthErrorResponse(error, description, status, headers);
}

export function redirectResponse(
  location: string,
  status: number = 302,
): Response {
  return new Response(null, {
    status,
    headers: {
      Location: location,
      ...NO_STORE_HEADERS,
    },
  });
}

export function authorizationRedirect(
  redirectUri: string,
  params: Record<string, string | undefined>,
): Response {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, value);
  }
  return redirectResponse(url.toString());
}

export function authorizationErrorRedirect(
  env: Env,
  redirectUri: string,
  state: string | undefined,
  error: string,
  description?: string,
): Response {
  return authorizationRedirect(redirectUri, {
    error,
    error_description: description,
    state,
    iss: getIssuer(env),
  });
}

export function authorizationSuccessRedirect(
  env: Env,
  redirectUri: string,
  code: string,
  state: string | undefined,
): Response {
  return authorizationRedirect(redirectUri, {
    code,
    state,
    iss: getIssuer(env),
  });
}

export function tokenRequestError(
  error: string,
  description: string,
): Response {
  return tokenError(error, description, 400);
}

// ---------------------------------------------------------------------------
// Client authentication (RFC 6749 §2.3)
// ---------------------------------------------------------------------------

function parseBasicAuthorization(header: string): {
  clientId: string;
  clientSecret: string;
} | null {
  const match = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(header);
  if (!match) return null;
  let decoded: string;
  try {
    decoded = atob(match[1] ?? "");
  } catch {
    return null;
  }
  const index = decoded.indexOf(":");
  if (index === -1) return null;
  let clientId = decoded.slice(0, index);
  let clientSecret = decoded.slice(index + 1);
  try {
    clientId = decodeURIComponent(clientId);
    clientSecret = decodeURIComponent(clientSecret);
  } catch {
    // Some clients encode the pair without form-urlencoding; use raw values.
  }
  return { clientId, clientSecret };
}

export async function authenticateClient(
  env: Env,
  request: Request,
  params: Record<string, string>,
): Promise<ClientAuthResult> {
  const authorization = request.headers.get("Authorization");
  let basic: { clientId: string; clientSecret: string } | null = null;

  if (authorization) {
    if (!/^Basic\s/i.test(authorization)) {
      return {
        ok: false,
        failure: {
          error: "invalid_client",
          description: "Unsupported client authentication method",
          status: 401,
        },
      };
    }
    basic = parseBasicAuthorization(authorization);
    if (!basic) {
      return {
        ok: false,
        failure: {
          error: "invalid_client",
          description: "Malformed Basic authorization header",
          status: 401,
        },
      };
    }
    if (params.client_secret) {
      return {
        ok: false,
        failure: {
          error: "invalid_client",
          description: "Multiple client authentication methods",
          status: 401,
        },
      };
    }
  }

  const clientId = (basic?.clientId ?? params.client_id ?? "").trim();
  const clientSecret = basic?.clientSecret ?? params.client_secret ?? "";

  if (basic && params.client_id && params.client_id !== basic.clientId) {
    return {
      ok: false,
      failure: {
        error: "invalid_client",
        description: "client_id does not match Basic credentials",
        status: 401,
      },
    };
  }
  if (!clientId) {
    return {
      ok: false,
      failure: {
        error: "invalid_client",
        description: "Missing client_id",
        status: 401,
      },
    };
  }

  const client = await getClient(env, clientId);
  const suppliedHash = clientSecret ? await sha256Hex(clientSecret) : "";
  const expectedHash = client?.secret_hash ?? "";
  const secretMatches =
    Boolean(client && clientSecret) &&
    timingSafeEqual(suppliedHash, expectedHash);

  if (!client) {
    return {
      ok: false,
      failure: {
        error: "invalid_client",
        description: "Client authentication failed",
        status: 401,
      },
    };
  }

  if (client.public) {
    if (clientSecret) {
      return {
        ok: false,
        failure: {
          error: "invalid_client",
          description: "Public clients must not send a client_secret",
          status: 401,
        },
      };
    }
    return { ok: true, client };
  }

  if (!clientSecret || !secretMatches) {
    return {
      ok: false,
      failure: {
        error: "invalid_client",
        description: "Client authentication failed",
        status: 401,
      },
    };
  }

  return { ok: true, client };
}

// ---------------------------------------------------------------------------
// Token issuance
// ---------------------------------------------------------------------------

export async function issueTokens(
  env: Env,
  input: {
    client: ClientRecord;
    subject: TokenSubject;
    scope: string;
    authTime: number;
    sessionExpiresAt: number;
    nonce?: string;
    permissions?: string[];
  },
): Promise<IssuedTokenSet> {
  const scopes = parseScopes(input.scope);
  const includeEmail = scopes.includes("email")
    ? input.subject.email
    : undefined;
  const includeName = scopes.includes("profile")
    ? input.subject.name
    : undefined;

  const access = await signAccessToken(env, {
    sub: input.subject.sub,
    clientId: input.client.client_id,
    scope: scopes.join(" "),
    email: includeEmail,
    name: includeName,
    permissions: input.permissions ?? [],
    sessionExpiresAt: input.sessionExpiresAt,
  });

  const body: Record<string, unknown> = {
    access_token: access.token,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    scope: scopes.join(" "),
    sso_session_exp: input.sessionExpiresAt,
  };

  if (scopes.includes("openid")) {
    body.id_token = await signIdToken(env, {
      sub: input.subject.sub,
      clientId: input.client.client_id,
      email: includeEmail,
      name: includeName,
      nonce: input.nonce,
      authTime: input.authTime,
    });
  }

  let refreshToken: string | undefined;
  if (scopes.includes("offline_access")) {
    refreshToken = randomToken(32);
    const now = Math.floor(Date.now() / 1000);
    const record: RefreshTokenRecord = {
      clientId: input.client.client_id,
      sub: input.subject.sub,
      email: input.subject.email,
      name: input.subject.name,
      scope: scopes.join(" "),
      authTime: input.authTime,
      sessionExpiresAt: input.sessionExpiresAt,
      expiresAt: now + REFRESH_TOKEN_TTL_SECONDS,
    };
    await createRefreshToken(env, refreshToken, record);
    body.refresh_token = refreshToken;
  }

  return {
    body,
    accessToken: access.token,
    accessExpiresAt: access.expiresAt,
    refreshToken,
  };
}

// ---------------------------------------------------------------------------
// Access-token verification helpers
// ---------------------------------------------------------------------------

export function extractBearerToken(request: Request): string | null {
  const header = request.headers.get("Authorization") || "";
  if (!/^Bearer\s/i.test(header)) return null;
  const token = header.slice(7).trim();
  return token || null;
}

export async function verifyPresentedAccessToken(
  env: Env,
  token: string,
  expectedClientId?: string,
): Promise<AccessTokenClaims> {
  const claims = await verifyAccessToken(env, token);
  if (await isAccessTokenRevoked(env, claims.jti)) {
    throw new Error("Access token has been revoked");
  }
  if (expectedClientId && claims.aud !== expectedClientId) {
    throw new Error("Access token audience mismatch");
  }
  return claims;
}

export function bearerError(
  error: string,
  description: string,
  status: number = 401,
  extraChallenge?: string,
): Response {
  const challenge = [
    `Bearer error="${error}"`,
    `error_description="${description.replace(/"/g, "")}"`,
    extraChallenge,
  ]
    .filter(Boolean)
    .join(", ");
  return jsonResponse(
    { error, error_description: description },
    status,
    {
      ...NO_STORE_HEADERS,
      "WWW-Authenticate": challenge,
    },
  );
}

export function scopesSatisfy(
  granted: string[] | undefined,
  requested: string[],
): boolean {
  if (!granted || granted.length === 0) return requested.length === 0;
  const set = new Set(granted);
  return requested.every((scope) => set.has(scope));
}

export function clientPublicView(client: ClientRecord): Record<string, unknown> {
  const { secret_hash: secretHash, ...rest } = client;
  return {
    ...rest,
    has_secret: Boolean(secretHash),
  };
}