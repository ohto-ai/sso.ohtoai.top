import type { Env } from "./env";

export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const ID_TOKEN_TTL_SECONDS = 15 * 60;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const AUTH_CODE_TTL_SECONDS = 5 * 60;
export const AUTH_REQUEST_TTL_SECONDS = 10 * 60;
export const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
export const CONSENT_TTL_SECONDS = 180 * 24 * 60 * 60;
export const LOGIN_ATTEMPT_WINDOW_SECONDS = 15 * 60;
export const LOGIN_ATTEMPT_LIMIT = 10;

export const SESSION_COOKIE_NAME = "sso_session";
export const CSRF_COOKIE_NAME = "sso_csrf";
export const OAUTH_STATE_COOKIE_NAME = "sso_oauth_state";
export const OAUTH_STATE_TTL_SECONDS = 10 * 60;
export const MERGE_REQUEST_TTL_SECONDS = 10 * 60;

export type ProviderId = "github" | "google" | "qq";

export const PROVIDER_IDS: ProviderId[] = ["github", "google", "qq"];

export const PROVIDER_NAMES: Record<ProviderId, string> = {
  github: "GitHub",
  google: "Google",
  qq: "QQ",
};

export function isProviderId(value: string): value is ProviderId {
  return value === "github" || value === "google" || value === "qq";
}

export interface PermissionDefinition {
  /** `resource:action`, e.g. `admin:access`. Namespaced per client. */
  key: string;
  name: string;
  description?: string;
}

export const DEFAULT_CLIENT_PERMISSIONS: PermissionDefinition[] = [
  {
    key: "admin:access",
    name: "管理后台访问",
    description: "访问该站点的管理后台及其管理 API",
  },
];

export const DEFAULT_GROUP_ID = "default";
export const SUPER_ADMIN_GROUP_ID = "super-admin";
export const SSO_ADMIN_PERMISSION = "sso:admin";
/** Multi-parent / inheritance traversal guard. */
export const MAX_GROUP_DEPTH = 10;

export const SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: "确认你的身份",
  profile: "读取你的昵称和基本资料",
  email: "读取你的邮箱地址",
  offline_access: "在你离开后保持登录状态（刷新令牌）",
};

export const SUPPORTED_SCOPES = Object.keys(SCOPE_DESCRIPTIONS);

export function getIssuer(env: Pick<Env, "ISSUER">): string {
  const issuer = (env.ISSUER || "").trim().replace(/\/+$/, "");
  if (!issuer) {
    throw new Error("ISSUER is not configured");
  }

  let parsed: URL;
  try {
    parsed = new URL(issuer);
  } catch {
    throw new Error("ISSUER must be an absolute URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("ISSUER must use http or https");
  }
  if (parsed.origin !== issuer) {
    throw new Error(
      "ISSUER must be a canonical origin without path, query, hash or default port",
    );
  }
  return issuer;
}

export function issuerIsSecure(issuer: string): boolean {
  return issuer.startsWith("https://");
}

export function parseScopes(raw: string | null | undefined): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  const scopes: string[] = [];
  for (const scope of raw.split(/\s+/)) {
    if (!scope || seen.has(scope)) continue;
    seen.add(scope);
    scopes.push(scope);
  }
  return scopes;
}