import {
  AUTH_CODE_TTL_SECONDS,
  AUTH_REQUEST_TTL_SECONDS,
  CONSENT_TTL_SECONDS,
  LOGIN_ATTEMPT_WINDOW_SECONDS,
  REFRESH_TOKEN_TTL_SECONDS,
  SESSION_TTL_SECONDS,
} from "./config";
import { randomToken, sha256Hex } from "./crypto";
import type { Env } from "./env";

export interface UserRecord {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  createdAt: number;
  updatedAt: number;
}

export interface ClientRecord {
  client_id: string;
  name: string;
  redirect_uris: string[];
  scopes: string[];
  public: boolean;
  trusted: boolean;
  secret_hash?: string;
  created_at: number;
  updated_at: number;
}

export interface SessionRecord {
  userId: string;
  email: string;
  name: string;
  /** Epoch seconds of the actual password login. */
  authTime: number;
  /** Absolute SSO session expiry (epoch seconds). */
  expiresAt?: number;
  createdAt: number;
}

export interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  scope: string;
  sub: string;
  email?: string;
  name?: string;
  authTime: number;
  /** Absolute SSO session expiry, propagated to resource servers. */
  sessionExpiresAt: number;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  expiresAt: number;
}

export interface RefreshTokenRecord {
  clientId: string;
  sub: string;
  email?: string;
  name?: string;
  scope: string;
  authTime: number;
  /** Absolute SSO session expiry, propagated to resource servers. */
  sessionExpiresAt: number;
  expiresAt: number;
}

export interface AuthRequestRecord {
  clientId: string;
  redirectUri: string;
  scope: string;
  state?: string;
  nonce?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  prompt?: string;
  userId: string;
  createdAt: number;
}

export interface ConsentRecord {
  scopes: string[];
  createdAt: number;
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

async function getJson<T>(
  env: Env,
  key: string,
): Promise<T | null> {
  const raw = await env.OAUTH_KV.get(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

async function putJson(
  env: Env,
  key: string,
  value: unknown,
  expirationTtl?: number,
): Promise<void> {
  await env.OAUTH_KV.put(
    key,
    JSON.stringify(value),
    expirationTtl
      ? { expirationTtl: Math.max(60, Math.floor(expirationTtl)) }
      : undefined,
  );
}

async function listKeys(
  env: Env,
  prefix: string,
  limit: number = 5_000,
): Promise<string[]> {
  const names: string[] = [];
  let cursor: string | undefined;
  do {
    const result = await env.OAUTH_KV.list({ prefix, cursor });
    for (const key of result.keys) names.push(key.name);
    if (result.list_complete) break;
    cursor = result.cursor;
  } while (cursor && names.length < limit);
  return names.slice(0, limit);
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

function userKey(email: string): string {
  return `user:${normalizeEmail(email)}`;
}

export function userKeyForEmail(email: string): string {
  return userKey(email);
}

export async function getUserByEmail(
  env: Env,
  email: string,
): Promise<UserRecord | null> {
  return getJson<UserRecord>(env, userKey(email));
}

export async function putUser(env: Env, user: UserRecord): Promise<void> {
  await putJson(env, userKey(user.email), user);
}

export async function listUsers(env: Env): Promise<UserRecord[]> {
  const keys = await listKeys(env, "user:");
  const users = await Promise.all(
    keys.map((key) => getJson<UserRecord>(env, key)),
  );
  return users
    .filter((user): user is UserRecord => Boolean(user))
    .sort((a, b) => a.createdAt - b.createdAt);
}

// ---------------------------------------------------------------------------
// OAuth clients
// ---------------------------------------------------------------------------

export function clientKey(clientId: string): string {
  return `client:${clientId}`;
}

export async function getClient(
  env: Env,
  clientId: string,
): Promise<ClientRecord | null> {
  if (!clientId || clientId.length > 100) return null;
  return getJson<ClientRecord>(env, clientKey(clientId));
}

export async function putClient(
  env: Env,
  client: ClientRecord,
): Promise<void> {
  await putJson(env, clientKey(client.client_id), client);
}

export async function deleteClient(
  env: Env,
  clientId: string,
): Promise<void> {
  await env.OAUTH_KV.delete(clientKey(clientId));
}

export async function listClients(env: Env): Promise<ClientRecord[]> {
  const keys = await listKeys(env, "client:");
  const clients = await Promise.all(
    keys.map((key) => getJson<ClientRecord>(env, key)),
  );
  return clients
    .filter((client): client is ClientRecord => Boolean(client))
    .sort((a, b) => a.created_at - b.created_at);
}

// ---------------------------------------------------------------------------
// Browser sessions
// ---------------------------------------------------------------------------

async function sessionKey(rawToken: string): Promise<string> {
  return `session:${await sha256Hex(rawToken)}`;
}

export async function createSession(
  env: Env,
  rawToken: string,
  record: SessionRecord,
): Promise<void> {
  await putJson(env, await sessionKey(rawToken), record, SESSION_TTL_SECONDS);
}

export async function getSession(
  env: Env,
  rawToken: string,
): Promise<SessionRecord | null> {
  return getJson<SessionRecord>(env, await sessionKey(rawToken));
}

export async function deleteSession(
  env: Env,
  rawToken: string,
): Promise<void> {
  await env.OAUTH_KV.delete(await sessionKey(rawToken));
}

export async function deleteRefreshTokensForClient(
  env: Env,
  clientId: string,
): Promise<void> {
  const keys = await listKeys(env, "refresh:");
  await Promise.all(
    keys.map(async (key) => {
      const record = await getJson<RefreshTokenRecord>(env, key);
      if (record?.clientId === clientId) {
        await env.OAUTH_KV.delete(key);
      }
    }),
  );
}

export async function deleteConsentsForClient(
  env: Env,
  clientId: string,
): Promise<void> {
  const suffix = `:${clientId}`;
  const keys = await listKeys(env, "consent:");
  await Promise.all(
    keys
      .filter((key) => key.endsWith(suffix))
      .map((key) => env.OAUTH_KV.delete(key)),
  );
}

export async function deleteSessionsForUser(
  env: Env,
  userId: string,
): Promise<void> {
  const keys = await listKeys(env, "session:");
  await Promise.all(
    keys.map(async (key) => {
      const record = await getJson<SessionRecord>(env, key);
      if (record?.userId === userId) {
        await env.OAUTH_KV.delete(key);
      }
    }),
  );
}

// ---------------------------------------------------------------------------
// Authorization codes
// ---------------------------------------------------------------------------

export async function putAuthCode(
  env: Env,
  code: string,
  record: AuthCodeRecord,
): Promise<void> {
  await putJson(env, `code:${code}`, record, AUTH_CODE_TTL_SECONDS);
}

export async function takeAuthCode(
  env: Env,
  code: string,
): Promise<AuthCodeRecord | null> {
  const key = `code:${code}`;
  const record = await getJson<AuthCodeRecord>(env, key);
  if (record) await env.OAUTH_KV.delete(key);
  return record;
}

// ---------------------------------------------------------------------------
// Refresh tokens
// ---------------------------------------------------------------------------

async function refreshKey(rawToken: string): Promise<string> {
  return `refresh:${await sha256Hex(rawToken)}`;
}

export async function createRefreshToken(
  env: Env,
  rawToken: string,
  record: RefreshTokenRecord,
): Promise<void> {
  await putJson(
    env,
    await refreshKey(rawToken),
    record,
    REFRESH_TOKEN_TTL_SECONDS,
  );
}

export async function getRefreshToken(
  env: Env,
  rawToken: string,
): Promise<RefreshTokenRecord | null> {
  return getJson<RefreshTokenRecord>(env, await refreshKey(rawToken));
}

export async function takeRefreshToken(
  env: Env,
  rawToken: string,
): Promise<RefreshTokenRecord | null> {
  const key = await refreshKey(rawToken);
  const record = await getJson<RefreshTokenRecord>(env, key);
  if (record) await env.OAUTH_KV.delete(key);
  return record;
}

export async function revokeRefreshToken(
  env: Env,
  rawToken: string,
): Promise<void> {
  await env.OAUTH_KV.delete(await refreshKey(rawToken));
}

export async function deleteRefreshTokensForUser(
  env: Env,
  userId: string,
): Promise<void> {
  const keys = await listKeys(env, "refresh:");
  await Promise.all(
    keys.map(async (key) => {
      const record = await getJson<RefreshTokenRecord>(env, key);
      if (record?.sub === userId) {
        await env.OAUTH_KV.delete(key);
      }
    }),
  );
}

// ---------------------------------------------------------------------------
// Access-token revocation list
// ---------------------------------------------------------------------------

export async function revokeAccessTokenJti(
  env: Env,
  jti: string,
  exp: number,
): Promise<void> {
  const ttl = exp - Math.floor(Date.now() / 1000);
  if (ttl <= 0) return;
  await putJson(env, `revoked:${jti}`, 1, ttl);
}

export async function isAccessTokenRevoked(
  env: Env,
  jti: string,
): Promise<boolean> {
  const value = await env.OAUTH_KV.get(`revoked:${jti}`);
  return value !== null;
}

// ---------------------------------------------------------------------------
// Pending consent
// ---------------------------------------------------------------------------

export async function putAuthRequest(
  env: Env,
  record: AuthRequestRecord,
): Promise<string> {
  const requestId = randomToken(24);
  await putJson(
    env,
    `authreq:${requestId}`,
    record,
    AUTH_REQUEST_TTL_SECONDS,
  );
  return requestId;
}

export async function takeAuthRequest(
  env: Env,
  requestId: string,
): Promise<AuthRequestRecord | null> {
  const key = `authreq:${requestId}`;
  const record = await getJson<AuthRequestRecord>(env, key);
  if (record) await env.OAUTH_KV.delete(key);
  return record;
}

function consentKey(userId: string, clientId: string): string {
  return `consent:${userId}:${clientId}`;
}

export async function getConsent(
  env: Env,
  userId: string,
  clientId: string,
): Promise<ConsentRecord | null> {
  return getJson<ConsentRecord>(env, consentKey(userId, clientId));
}

export async function putConsent(
  env: Env,
  userId: string,
  clientId: string,
  record: ConsentRecord,
): Promise<void> {
  await putJson(
    env,
    consentKey(userId, clientId),
    record,
    CONSENT_TTL_SECONDS,
  );
}

export async function deleteConsent(
  env: Env,
  userId: string,
  clientId: string,
): Promise<void> {
  await env.OAUTH_KV.delete(consentKey(userId, clientId));
}

// ---------------------------------------------------------------------------
// Login throttling (best effort; KV is eventually consistent)
// ---------------------------------------------------------------------------

export async function getLoginAttempts(
  env: Env,
  ip: string,
): Promise<number> {
  const record = await getJson<{ count: number }>(
    env,
    `login_attempt:${ip}`,
  );
  return record?.count ?? 0;
}

export async function recordFailedLogin(
  env: Env,
  ip: string,
  currentAttempts?: number,
): Promise<void> {
  const current = currentAttempts ?? (await getLoginAttempts(env, ip));
  await putJson(
    env,
    `login_attempt:${ip}`,
    { count: current + 1 },
    LOGIN_ATTEMPT_WINDOW_SECONDS,
  );
}

export async function clearLoginAttempts(
  env: Env,
  ip: string,
): Promise<void> {
  await env.OAUTH_KV.delete(`login_attempt:${ip}`);
}