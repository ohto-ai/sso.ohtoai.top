/**
 * Minimal OAuth 2.1 / OIDC client for Cloudflare Workers.
 *
 * It implements the browser-facing authorization-code + PKCE flow, keeps the
 * resulting tokens in KV behind an opaque session cookie, validates access
 * tokens through the auth Worker (preferably via a Service Binding), and
 * refreshes rotated tokens transparently.
 */

export const GRAVATAR_BASE_URL = "https://avatar.ohtoai.top";

function sha256Hex(value: string): string {
  const bytes = new TextEncoder().encode(value);
  const bitLength = bytes.length * 8;
  const paddedLength = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLength);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const high = Math.floor(bitLength / 0x100000000);
  const low = bitLength >>> 0;
  view.setUint32(paddedLength - 8, high);
  view.setUint32(paddedLength - 4, low);

  const constants = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const state = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];

  const rightRotate = (value: number, count: number) =>
    (value >>> count) | (value << (32 - count));

  for (let offset = 0; offset < paddedLength; offset += 64) {
    const words = new Uint32Array(64);
    for (let index = 0; index < 16; index++) {
      words[index] = view.getUint32(offset + index * 4);
    }
    for (let index = 16; index < 64; index++) {
      const s0 =
        rightRotate(words[index - 15], 7) ^
        rightRotate(words[index - 15], 18) ^
        (words[index - 15] >>> 3);
      const s1 =
        rightRotate(words[index - 2], 17) ^
        rightRotate(words[index - 2], 19) ^
        (words[index - 2] >>> 10);
      words[index] =
        (words[index - 16] + s0 + words[index - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, h] = state;
    for (let index = 0; index < 64; index++) {
      const sum1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
      const choose = (e & f) ^ (~e & g);
      const temp1 = (h + sum1 + choose + constants[index] + words[index]) >>> 0;
      const sum0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (sum0 + majority) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    state[0] = (state[0] + a) >>> 0;
    state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0;
    state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0;
    state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0;
    state[7] = (state[7] + h) >>> 0;
  }

  return state.map((word) => word.toString(16).padStart(8, "0")).join("");
}

export function gravatarUrl(
  email: string | undefined,
  size = 96,
): string | undefined {
  const normalizedEmail = (email || "").trim().toLowerCase();
  if (!normalizedEmail) return undefined;

  const hash = sha256Hex(normalizedEmail);
  return `${GRAVATAR_BASE_URL}/avatar/${hash}?s=${size}&d=identicon`;
}

export interface KVNamespaceLike {
  get(key: string): Promise<string | null>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface ServiceBindingLike {
  fetch(input: Request): Promise<Response>;
}

export interface SsoClientEnv {
  SESSIONS: KVNamespaceLike;
  AUTH?: ServiceBindingLike;
  INTERNAL_SECRET: string;
}

export interface SsoClientConfig {
  /** Auth server origin, e.g. https://sso.ohtoai.top (must equal `issuer`). */
  issuer: string;
  clientId: string;
  /** Omit for public clients (PKCE only). */
  clientSecret?: string;
  /** The exact callback URL registered for this client. */
  redirectUri: string;
  scopes?: string[];
  /** Defaults to `sso_session`. */
  sessionCookieName?: string;
  /** Defaults to 7 days. */
  sessionTtlSeconds?: number;
}

export interface SsoUser {
  sub: string;
  email?: string;
  name?: string;
  scope: string;
  /** Effective full permission keys for this client (`site:resource:action`). */
  permissions?: string[];
}

/**
 * Check a permission from the token/session snapshot (no extra KV or network
 * call). The auth server expands wildcards, so keys are usually concrete; the
 * wildcard checks keep this safe if a pattern ever reaches the client.
 */
export function hasPermission(
  user: Pick<SsoUser, "permissions"> | null | undefined,
  permission: string,
): boolean {
  const value = permission.trim();
  if (!user?.permissions?.length || !value) return false;
  for (const granted of user.permissions) {
    if (granted === "*" || granted === value) return true;
    if (granted.endsWith(":*") && value.startsWith(granted.slice(0, -1))) {
      return true;
    }
  }
  return false;
}

export interface AuthenticateResult {
  user: SsoUser;
  accessToken: string;
  expiresAt: number;
  /** Present when the session cookie was renewed (sliding expiry). */
  setCookie?: string;
}

export type CallbackResult =
  | {
      ok: true;
      returnTo: string;
      setCookies: string[];
    }
  | {
      ok: false;
      error: string;
      description?: string;
      setCookies: string[];
    };

interface SessionRecord {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
  user: SsoUser;
  createdAt: number;
}

interface StateRecord {
  verifier: string;
  returnTo: string;
  createdAt: number;
}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

interface ValidateResponse {
  active?: boolean;
  sub?: string;
  email?: string;
  name?: string;
  scope?: string;
  permissions?: string[];
  exp?: number;
}

const STATE_TTL_SECONDS = 600;
const REFRESH_LEEWAY_SECONDS = 30;
const DEFAULT_SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const AUTH_TIMEOUT_MS = 10_000;

export class SsoClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scopes: string[];
  readonly sessionCookieName: string;
  readonly sessionStateCookieName: string;
  readonly sessionTtlSeconds: number;

  private readonly env: SsoClientEnv;
  private readonly clientSecret?: string;
  private readonly secureCookies: boolean;

  constructor(env: SsoClientEnv, config: SsoClientConfig) {
    this.env = env;
    this.issuer = normalizeOrigin(config.issuer);
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret || undefined;
    this.redirectUri = config.redirectUri;
    this.scopes = config.scopes?.length
      ? config.scopes
      : ["openid", "profile", "email", "offline_access"];
    this.sessionCookieName = config.sessionCookieName || "sso_session";
    this.sessionStateCookieName = `${this.sessionCookieName}_state`;
    this.sessionTtlSeconds =
      config.sessionTtlSeconds || DEFAULT_SESSION_TTL_SECONDS;
    this.secureCookies = this.issuer.startsWith("https://");

    if (!this.issuer.startsWith("http://") && !this.issuer.startsWith("https://")) {
      throw new Error("SSO issuer must be an absolute http(s) origin");
    }
    if (!this.clientId) throw new Error("SSO clientId is required");
    if (!this.redirectUri) throw new Error("SSO redirectUri is required");
  }

  /**
   * Start the authorization-code flow. Returns a redirect response that also
   * pins the OAuth `state` to this browser via an HttpOnly cookie.
   */
  async beginLogin(returnTo: string = "/"): Promise<Response> {
    const safeReturnTo = normalizeReturnTo(returnTo);
    const state = randomToken(32);
    const verifier = randomToken(32);
    const challenge = await sha256Base64Url(verifier);

    const record: StateRecord = {
      verifier,
      returnTo: safeReturnTo,
      createdAt: Date.now(),
    };
    await this.env.SESSIONS.put(
      stateKey(state),
      JSON.stringify(record),
      { expirationTtl: STATE_TTL_SECONDS },
    );

    const url = new URL("/authorize", this.issuer);
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", this.redirectUri);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", this.scopes.join(" "));
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");

    const headers = new Headers({ Location: url.toString() });
    headers.append(
      "Set-Cookie",
      serializeCookie(this.sessionStateCookieName, state, {
        maxAge: STATE_TTL_SECONDS,
        secure: this.secureCookies,
      }),
    );
    return new Response(null, { status: 302, headers });
  }

  /**
   * Handle the OAuth callback: verify state, exchange the code, validate the
   * new access token, and create a server-side session.
   */
  async completeLogin(request: Request): Promise<CallbackResult> {
    const url = new URL(request.url);
    const state = url.searchParams.get("state") || "";
    const cookieState = parseCookie(
      request.headers.get("Cookie"),
      this.sessionStateCookieName,
    );
    const clearStateCookie = serializeCookie(this.sessionStateCookieName, "", {
      maxAge: 0,
      secure: this.secureCookies,
    });

    if (!state || !cookieState || !timingSafeEqual(state, cookieState)) {
      return {
        ok: false,
        error: "invalid_state",
        description: "OAuth state 不匹配或已丢失，请重新登录。",
        setCookies: [clearStateCookie],
      };
    }

    const stored = await this.env.SESSIONS.get(stateKey(state));
    await this.env.SESSIONS.delete(stateKey(state));
    if (!stored) {
      return {
        ok: false,
        error: "invalid_state",
        description: "登录请求已过期，请重新发起登录。",
        setCookies: [clearStateCookie],
      };
    }

    let record: StateRecord;
    try {
      record = JSON.parse(stored) as StateRecord;
    } catch {
      return {
        ok: false,
        error: "invalid_state",
        description: "登录请求数据损坏，请重新发起登录。",
        setCookies: [clearStateCookie],
      };
    }

    const issuerParam = url.searchParams.get("iss");
    if (issuerParam && normalizeOrigin(issuerParam) !== this.issuer) {
      return {
        ok: false,
        error: "invalid_issuer",
        description: "授权服务器的 issuer 与当前配置不一致。",
        setCookies: [clearStateCookie],
      };
    }

    const oauthError = url.searchParams.get("error");
    if (oauthError) {
      return {
        ok: false,
        error: oauthError,
        description: url.searchParams.get("error_description") || undefined,
        setCookies: [clearStateCookie],
      };
    }

    const code = url.searchParams.get("code");
    if (!code) {
      return {
        ok: false,
        error: "missing_code",
        description: "回调地址中没有授权码。",
        setCookies: [clearStateCookie],
      };
    }

    const tokens = await this.exchangeCode(code, record.verifier);
    if (!tokens) {
      return {
        ok: false,
        error: "token_exchange_failed",
        description: "无法用授权码换取令牌，请重新登录。",
        setCookies: [clearStateCookie],
      };
    }

    const validated = await this.validateToken(tokens.access_token);
    if (!validated) {
      return {
        ok: false,
        error: "invalid_token",
        description: "授权服务器拒绝了这个访问令牌。",
        setCookies: [clearStateCookie],
      };
    }

    const now = Date.now();
    const session: SessionRecord = {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: validated.expiresAt,
      user: validated.user,
      createdAt: now,
    };
    const sessionId = randomToken(32);
    await this.env.SESSIONS.put(
      sessionKey(sessionId),
      JSON.stringify(session),
      { expirationTtl: this.sessionTtlSeconds },
    );

    const sessionCookie = serializeCookie(this.sessionCookieName, sessionId, {
      maxAge: this.sessionTtlSeconds,
      secure: this.secureCookies,
    });

    return {
      ok: true,
      returnTo: normalizeReturnTo(record.returnTo),
      setCookies: [sessionCookie, clearStateCookie],
    };
  }

  /**
   * Authenticate a request using a Bearer token or the session cookie.
   * Returns `null` when the request has no valid identity.
   */
  async authenticate(request: Request): Promise<AuthenticateResult | null> {
    const authorization = request.headers.get("Authorization") || "";
    if (authorization.toLowerCase().startsWith("bearer ")) {
      const bearer = authorization.slice(7).trim();
      if (!bearer) return null;
      const validated = await this.validateToken(bearer);
      if (!validated) return null;
      return {
        user: validated.user,
        accessToken: bearer,
        expiresAt: validated.expiresAt,
      };
    }

    const sessionId = parseCookie(
      request.headers.get("Cookie"),
      this.sessionCookieName,
    );
    if (!sessionId) return null;

    const raw = await this.env.SESSIONS.get(sessionKey(sessionId));
    if (!raw) return null;

    let session: SessionRecord;
    try {
      session = JSON.parse(raw) as SessionRecord;
    } catch {
      await this.env.SESSIONS.delete(sessionKey(sessionId));
      return null;
    }

    if (!session.accessToken || !session.user) {
      await this.env.SESSIONS.delete(sessionKey(sessionId));
      return null;
    }

    if (session.expiresAt <= Math.floor(Date.now() / 1000) + REFRESH_LEEWAY_SECONDS) {
      const refreshed = await this.refreshSession(sessionId, session);
      if (refreshed) {
        return {
          user: refreshed.user,
          accessToken: refreshed.accessToken,
          expiresAt: refreshed.expiresAt,
          setCookie: this.renewSessionCookie(sessionId),
        };
      }
      await this.env.SESSIONS.delete(sessionKey(sessionId));
      return null;
    }

    const validated = await this.validateToken(session.accessToken);
    if (!validated) {
      await this.env.SESSIONS.delete(sessionKey(sessionId));
      return null;
    }

    if (validated.user.sub !== session.user.sub) {
      await this.env.SESSIONS.delete(sessionKey(sessionId));
      return null;
    }

    return {
      user: validated.user,
      accessToken: session.accessToken,
      expiresAt: validated.expiresAt,
    };
  }

  /** Delete the server-side session and return the cookie-clearing header. */
  async logout(request: Request): Promise<string> {
    const sessionId = parseCookie(
      request.headers.get("Cookie"),
      this.sessionCookieName,
    );
    if (sessionId) {
      await this.env.SESSIONS.delete(sessionKey(sessionId));
    }
    return this.clearSessionCookie();
  }

  /** A Set-Cookie header value that removes the browser session cookie. */
  clearSessionCookie(): string {
    return serializeCookie(this.sessionCookieName, "", {
      maxAge: 0,
      secure: this.secureCookies,
    });
  }

  private renewSessionCookie(sessionId: string): string {
    return serializeCookie(this.sessionCookieName, sessionId, {
      maxAge: this.sessionTtlSeconds,
      secure: this.secureCookies,
    });
  }

  private async refreshSession(
    sessionId: string,
    session: SessionRecord,
  ): Promise<SessionRecord | null> {
    if (!session.refreshToken) return null;

    const params = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: session.refreshToken,
      client_id: this.clientId,
    });
    if (this.clientSecret) params.set("client_secret", this.clientSecret);

    let response: Response;
    try {
      response = await this.authFetch("/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: params.toString(),
      });
    } catch (error) {
      throw new Error(`SSO token refresh failed: ${String(error)}`);
    }

    if (response.status === 400 || response.status === 401) {
      return null;
    }
    if (!response.ok) {
      throw new Error(`SSO token refresh returned HTTP ${response.status}`);
    }

    const tokens = (await response.json()) as TokenResponse;
    if (!tokens.access_token || typeof tokens.expires_in !== "number") {
      return null;
    }

    const validated = await this.validateToken(tokens.access_token);
    if (!validated) return null;
    if (validated.user.sub !== session.user.sub) return null;

    const next: SessionRecord = {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token ?? session.refreshToken,
      expiresAt: validated.expiresAt,
      user: validated.user,
      createdAt: session.createdAt,
    };
    await this.env.SESSIONS.put(
      sessionKey(sessionId),
      JSON.stringify(next),
      { expirationTtl: this.sessionTtlSeconds },
    );
    return next;
  }

  private async exchangeCode(
    code: string,
    verifier: string,
  ): Promise<TokenResponse | null> {
    const params = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri,
      client_id: this.clientId,
      code_verifier: verifier,
    });
    if (this.clientSecret) params.set("client_secret", this.clientSecret);

    let response: Response;
    try {
      response = await this.authFetch("/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: params.toString(),
      });
    } catch (error) {
      throw new Error(`SSO token exchange failed: ${String(error)}`);
    }

    if (!response.ok) return null;
    const tokens = (await response.json()) as TokenResponse;
    if (!tokens.access_token || typeof tokens.expires_in !== "number") {
      return null;
    }
    return tokens;
  }

  private async validateToken(accessToken: string): Promise<{
    user: SsoUser;
    expiresAt: number;
  } | null> {
    if (!this.env.INTERNAL_SECRET) {
      throw new Error("INTERNAL_SECRET is not configured");
    }

    const response = await this.authFetch("/internal/validate", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "X-Internal-Secret": this.env.INTERNAL_SECRET,
        "X-Expected-Client-Id": this.clientId,
      },
    });

    if (response.status === 401) return null;
    if (!response.ok) {
      throw new Error(`SSO token validation returned HTTP ${response.status}`);
    }

    const body = (await response.json()) as ValidateResponse;
    if (!body.active || !body.sub) return null;

    return {
      user: {
        sub: body.sub,
        email: body.email,
        name: body.name,
        scope: body.scope || "",
        permissions: Array.isArray(body.permissions)
          ? body.permissions.filter(
              (item): item is string => typeof item === "string",
            )
          : [],
      },
      expiresAt:
        typeof body.exp === "number"
          ? body.exp
          : Math.floor(Date.now() / 1000) + 300,
    };
  }

  /**
   * Live permission check for sensitive operations (e.g. destructive admin
   * actions): resolves the user's current group on the auth server instead of
   * trusting the access-token snapshot, so group / permission revocations take
   * effect immediately. Performs a token validation plus one live lookup, so
   * use it only on high-risk handlers, not on every request.
   */
  async checkPermission(request: Request, permission: string): Promise<boolean> {
    const normalized = permission.trim();
    if (!normalized) return false;
    if (!this.env.INTERNAL_SECRET) {
      throw new Error("INTERNAL_SECRET is not configured");
    }
    const auth = await this.authenticate(request);
    if (!auth) return false;

    const response = await this.authFetch("/internal/check-permission", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${auth.accessToken}`,
        "X-Internal-Secret": this.env.INTERNAL_SECRET,
        "X-Expected-Client-Id": this.clientId,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ permission: normalized }),
    });
    if (response.status === 401 || response.status === 403) return false;
    if (!response.ok) {
      throw new Error(
        `SSO permission check returned HTTP ${response.status}`,
      );
    }
    const body = (await response.json()) as {
      active?: boolean;
      allowed?: boolean;
    };
    return Boolean(body.active && body.allowed);
  }

  /**
   * Use the internal Service Binding. A public fallback is allowed only for
   * loopback issuers during local development; production must stay on the
   * private binding so tokens and the internal secret never cross the public
   * network.
   */
  private async authFetch(path: string, init: RequestInit): Promise<Response> {
    const url = new URL(path, this.issuer).toString();
    const options: RequestInit = {
      ...init,
      signal: AbortSignal.timeout(AUTH_TIMEOUT_MS),
    };
    const allowLocalFallback = isLoopbackOrigin(this.issuer);

    if (!this.env.AUTH) {
      if (!allowLocalFallback) {
        throw new Error(
          "AUTH Service Binding is required for non-local SSO issuers",
        );
      }
      return fetch(url, options);
    }

    try {
      return await this.env.AUTH.fetch(new Request(url, options));
    } catch (error) {
      if (!allowLocalFallback) throw error;
      console.warn(
        `[sso-client] Service Binding call failed, falling back to ${url}`,
        error,
      );
    }
    return fetch(url, options);
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function normalizeOrigin(value: string): string {
  return value.replace(/\/+$/, "");
}

function isLoopbackOrigin(value: string): boolean {
  try {
    const hostname = new URL(value).hostname;
    return (
      hostname === "localhost" ||
      hostname === "127.0.0.1" ||
      hostname === "[::1]" ||
      hostname === "::1"
    );
  } catch {
    return false;
  }
}

/** Only allow same-origin absolute paths as post-login destinations. */
export function normalizeReturnTo(
  value: unknown,
  fallback: string = "/",
): string {
  if (typeof value !== "string") return fallback;
  const candidate = value.trim();
  if (!candidate.startsWith("/")) return fallback;
  if (candidate.startsWith("//") || candidate.startsWith("/\\")) return fallback;
  try {
    const parsed = new URL(candidate, "https://sso-return.invalid");
    if (parsed.origin !== "https://sso-return.invalid") return fallback;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}

function stateKey(state: string): string {
  return `sso_state:${state}`;
}

function sessionKey(sessionId: string): string {
  return `sso_session:${sessionId}`;
}

function randomToken(bytes: number): string {
  const data = new Uint8Array(bytes);
  crypto.getRandomValues(data);
  return base64UrlEncode(data);
}

async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  return base64UrlEncode(new Uint8Array(digest));
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function timingSafeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  let diff = aBytes.length ^ bBytes.length;
  const length = Math.max(aBytes.length, bBytes.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function parseCookie(
  header: string | null,
  name: string,
): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;
    const key = part.slice(0, index).trim();
    if (key !== name) continue;
    const raw = part.slice(index + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return undefined;
}

function serializeCookie(
  name: string,
  value: string,
  options: { maxAge: number; secure: boolean },
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    "Path=/",
    `Max-Age=${Math.max(0, Math.floor(options.maxAge))}`,
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}