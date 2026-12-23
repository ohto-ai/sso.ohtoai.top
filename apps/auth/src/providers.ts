import { createRemoteJWKSet, jwtVerify } from "jose";
import {
  PROVIDER_IDS,
  PROVIDER_NAMES,
  getIssuer,
  type ProviderId,
} from "./config";
import { base64UrlEncode, randomToken, sha256Bytes } from "./crypto";
import type { Env } from "./env";

export interface ProviderCredentials {
  clientId: string;
  clientSecret: string;
}

export interface ProviderProfile {
  provider: ProviderId;
  subject: string;
  email?: string;
  emailVerified: boolean;
  name?: string;
  avatarUrl?: string;
}

export interface ProviderButtonInfo {
  id: ProviderId;
  name: string;
}

const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
let googleKeySet: ReturnType<typeof createRemoteJWKSet> | null = null;

function cleanEnv(value: string | undefined): string {
  return (value || "").trim();
}

export function getProviderCredentials(
  env: Env,
  provider: ProviderId,
): ProviderCredentials | null {
  switch (provider) {
    case "github": {
      const clientId = cleanEnv(env.GITHUB_CLIENT_ID);
      const clientSecret = cleanEnv(env.GITHUB_CLIENT_SECRET);
      return clientId && clientSecret ? { clientId, clientSecret } : null;
    }
    case "google": {
      const clientId = cleanEnv(env.GOOGLE_CLIENT_ID);
      const clientSecret = cleanEnv(env.GOOGLE_CLIENT_SECRET);
      return clientId && clientSecret ? { clientId, clientSecret } : null;
    }
    case "qq": {
      const clientId = cleanEnv(env.QQ_APP_ID);
      const clientSecret = cleanEnv(env.QQ_APP_KEY);
      return clientId && clientSecret ? { clientId, clientSecret } : null;
    }
  }
}

export function enabledProviders(env: Env): ProviderButtonInfo[] {
  return PROVIDER_IDS.filter(
    (id) => getProviderCredentials(env, id) !== null,
  ).map((id) => ({ id, name: PROVIDER_NAMES[id] }));
}

/**
 * Local-only simulated provider. The mock login screens and routes exist only
 * when ENVIRONMENT=development (set in local .dev.vars, never in production).
 */
export function isMockEnabled(env: Env): boolean {
  return cleanEnv(env.ENVIRONMENT).toLowerCase() === "development";
}

export function providerCallbackUrl(env: Env, provider: ProviderId): string {
  return `${getIssuer(env)}/auth/${provider}/callback`;
}

export function buildProviderAuthorizeUrl(
  env: Env,
  provider: ProviderId,
  state: string,
  options: { nonce?: string; codeChallenge?: string } = {},
): string {
  const credentials = getProviderCredentials(env, provider);
  if (!credentials) {
    throw new Error(`Provider ${provider} is not configured`);
  }
  const redirectUri = providerCallbackUrl(env, provider);

  if (provider === "github") {
    const url = new URL("https://github.com/login/oauth/authorize");
    url.searchParams.set("client_id", credentials.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", "read:user user:email");
    url.searchParams.set("state", state);
    url.searchParams.set("allow_signup", "true");
    return url.toString();
  }

  if (provider === "google") {
    const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    url.searchParams.set("client_id", credentials.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "openid email profile");
    url.searchParams.set("state", state);
    if (options.nonce) url.searchParams.set("nonce", options.nonce);
    if (options.codeChallenge) {
      url.searchParams.set("code_challenge", options.codeChallenge);
      url.searchParams.set("code_challenge_method", "S256");
    }
    url.searchParams.set("prompt", "select_account");
    return url.toString();
  }

  const url = new URL("https://graph.qq.com/oauth2.0/authorize");
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", credentials.clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("state", state);
  url.searchParams.set("scope", "get_user_info");
  return url.toString();
}

export async function createGooglePkce(): Promise<{
  verifier: string;
  challenge: string;
}> {
  const verifier = randomToken(32);
  const challenge = base64UrlEncode(await sha256Bytes(verifier));
  return { verifier, challenge };
}

export async function exchangeCodeForProfile(
  env: Env,
  provider: ProviderId,
  code: string,
  options: { codeVerifier?: string; nonce?: string } = {},
): Promise<ProviderProfile> {
  const credentials = getProviderCredentials(env, provider);
  if (!credentials) {
    throw new Error(`Provider ${provider} is not configured`);
  }
  const redirectUri = providerCallbackUrl(env, provider);
  switch (provider) {
    case "github":
      return exchangeGitHub(credentials, code, redirectUri);
    case "google":
      return exchangeGoogle(credentials, code, redirectUri, options);
    case "qq":
      return exchangeQq(credentials, code, redirectUri);
  }
}

async function exchangeGitHub(
  credentials: ProviderCredentials,
  code: string,
  redirectUri: string,
): Promise<ProviderProfile> {
  const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
      "User-Agent": "ohtoai-sso",
    },
    body: new URLSearchParams({
      client_id: credentials.clientId,
      client_secret: credentials.clientSecret,
      code,
      redirect_uri: redirectUri,
    }),
  });
  const tokenData = await readJson(tokenResponse);
  const accessToken =
    typeof tokenData.access_token === "string" ? tokenData.access_token : "";
  if (!tokenResponse.ok || !accessToken) {
    throw new Error("GitHub token exchange failed");
  }

  const headers = {
    Authorization: `Bearer ${accessToken}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "ohtoai-sso",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  const userResponse = await fetch("https://api.github.com/user", { headers });
  const userData = await readJson(userResponse);
  if (!userResponse.ok) throw new Error("GitHub user request failed");

  const rawId = userData.id;
  const subject =
    typeof rawId === "number" || typeof rawId === "string" ? String(rawId) : "";
  if (!/^\d+$/.test(subject)) throw new Error("GitHub user id missing");

  let email: string | undefined;
  let emailVerified = false;
  try {
    const emailsResponse = await fetch("https://api.github.com/user/emails", {
      headers,
    });
    if (emailsResponse.ok) {
      const payload = (await emailsResponse.json()) as unknown;
      let primary: { email?: unknown; primary?: unknown } | undefined;
      let fallback: { email?: unknown; primary?: unknown } | undefined;
      if (Array.isArray(payload)) {
        for (const item of payload) {
          if (!item || typeof item !== "object") continue;
          const entry = item as Record<string, unknown>;
          if (entry.verified !== true) continue;
          if (entry.primary === true) {
            primary = entry;
            break;
          }
          if (!fallback) fallback = entry;
        }
      }
      const chosen = primary ?? fallback;
      const cleaned = chosen ? normalizeProviderEmail(chosen.email) : undefined;
      if (cleaned) {
        email = cleaned;
        emailVerified = true;
      }
    }
  } catch {
    // Email is optional; private profiles may not expose one.
  }

  return {
    provider: "github",
    subject,
    email,
    emailVerified,
    name:
      sanitizeProviderName(userData.name) ||
      sanitizeProviderName(userData.login),
    avatarUrl: normalizeAvatarUrl(userData.avatar_url),
  };
}

async function exchangeGoogle(
  credentials: ProviderCredentials,
  code: string,
  redirectUri: string,
  options: { codeVerifier?: string; nonce?: string },
): Promise<ProviderProfile> {
  const params = new URLSearchParams({
    code,
    client_id: credentials.clientId,
    client_secret: credentials.clientSecret,
    redirect_uri: redirectUri,
    grant_type: "authorization_code",
  });
  if (options.codeVerifier) params.set("code_verifier", options.codeVerifier);

  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params,
  });
  const tokenData = await readJson(tokenResponse);
  const idToken =
    typeof tokenData.id_token === "string" ? tokenData.id_token : "";
  if (!tokenResponse.ok || !idToken) {
    throw new Error("Google token exchange failed");
  }

  if (!googleKeySet) {
    googleKeySet = createRemoteJWKSet(new URL(GOOGLE_JWKS_URL));
  }
  const { payload } = await jwtVerify(idToken, googleKeySet, {
    audience: credentials.clientId,
  });
  if (
    payload.iss !== "https://accounts.google.com" &&
    payload.iss !== "accounts.google.com"
  ) {
    throw new Error("Google issuer mismatch");
  }
  if (!options.nonce || payload.nonce !== options.nonce) {
    throw new Error("Google nonce mismatch");
  }
  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new Error("Google subject missing");
  }

  const email = normalizeProviderEmail(payload.email);
  const emailVerified = email !== undefined && payload.email_verified === true;

  return {
    provider: "google",
    subject: payload.sub,
    email: emailVerified ? email : undefined,
    emailVerified,
    name: sanitizeProviderName(payload.name),
    avatarUrl: normalizeAvatarUrl(payload.picture),
  };
}

async function exchangeQq(
  credentials: ProviderCredentials,
  code: string,
  redirectUri: string,
): Promise<ProviderProfile> {
  const tokenUrl = new URL("https://graph.qq.com/oauth2.0/token");
  tokenUrl.searchParams.set("grant_type", "authorization_code");
  tokenUrl.searchParams.set("client_id", credentials.clientId);
  tokenUrl.searchParams.set("client_secret", credentials.clientSecret);
  tokenUrl.searchParams.set("code", code);
  tokenUrl.searchParams.set("redirect_uri", redirectUri);
  tokenUrl.searchParams.set("fmt", "json");
  const tokenResponse = await fetch(tokenUrl.toString(), {
    headers: { Accept: "application/json" },
  });
  const tokenData = parseQqResponse(await tokenResponse.text());
  const accessToken =
    typeof tokenData.access_token === "string" ? tokenData.access_token : "";
  if (!tokenResponse.ok || !accessToken) {
    throw new Error("QQ token exchange failed");
  }

  const meUrl = new URL("https://graph.qq.com/oauth2.0/me");
  meUrl.searchParams.set("access_token", accessToken);
  meUrl.searchParams.set("fmt", "json");
  const meResponse = await fetch(meUrl.toString(), {
    headers: { Accept: "application/json" },
  });
  const meData = parseQqResponse(await meResponse.text());
  const openid = typeof meData.openid === "string" ? meData.openid.trim() : "";
  if (!meResponse.ok || !openid || openid.length > 200) {
    throw new Error("QQ openid missing");
  }

  const infoUrl = new URL("https://graph.qq.com/user/get_user_info");
  infoUrl.searchParams.set("access_token", accessToken);
  infoUrl.searchParams.set("oauth_consumer_key", credentials.clientId);
  infoUrl.searchParams.set("openid", openid);
  const infoResponse = await fetch(infoUrl.toString(), {
    headers: { Accept: "application/json" },
  });
  const infoData = parseQqResponse(await infoResponse.text());
  if (!infoResponse.ok) throw new Error("QQ user info request failed");
  if (infoData.ret !== undefined && Number(infoData.ret) !== 0) {
    throw new Error("QQ user info rejected");
  }

  return {
    provider: "qq",
    subject: openid,
    // QQ Connect does not provide an email address.
    email: undefined,
    emailVerified: false,
    name: sanitizeProviderName(infoData.nickname),
    avatarUrl:
      normalizeAvatarUrl(infoData.figureurl_qq_2) ||
      normalizeAvatarUrl(infoData.figureurl_qq_1),
  };
}

export function normalizeProviderEmail(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const email = value.trim().toLowerCase();
  if (!email || email.length > 254) return undefined;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return undefined;
  return email;
}

export function sanitizeProviderName(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const name = value.trim().replace(/\s+/g, " ");
  if (!name) return undefined;
  return name.length > 100 ? name.slice(0, 100) : name;
}

function normalizeAvatarUrl(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 2048) return undefined;
  try {
    const url = new URL(trimmed);
    return url.protocol === "https:" ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}

async function readJson(response: Response): Promise<Record<string, unknown>> {
  try {
    const data = (await response.json()) as unknown;
    return data && typeof data === "object" && !Array.isArray(data)
      ? (data as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

/**
 * QQ Connect responses are inconsistent: some endpoints return plain JSON,
 * others wrap it in `callback( {...} );`, and error responses may be
 * form-encoded query strings.
 */
function parseQqResponse(text: string): Record<string, unknown> {
  let trimmed = text.trim();
  if (trimmed.startsWith("callback(")) {
    const open = trimmed.indexOf("(");
    const close = trimmed.lastIndexOf(")");
    if (open !== -1 && close > open) {
      trimmed = trimmed.slice(open + 1, close).trim().replace(/;$/, "");
    }
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fall through to query-string parsing.
  }
  if (trimmed.includes("=")) {
    const params = new URLSearchParams(trimmed);
    const result: Record<string, unknown> = {};
    for (const [key, value] of params.entries()) {
      result[key] = value;
    }
    return result;
  }
  return {};
}
