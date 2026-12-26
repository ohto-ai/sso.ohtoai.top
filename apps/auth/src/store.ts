import {
  AUTH_CODE_TTL_SECONDS,
  AUTH_REQUEST_TTL_SECONDS,
  CONSENT_TTL_SECONDS,
  DEFAULT_CLIENT_PERMISSIONS,
  DEFAULT_GROUP_ID,
  LOGIN_ATTEMPT_WINDOW_SECONDS,
  MERGE_REQUEST_TTL_SECONDS,
  OAUTH_STATE_TTL_SECONDS,
  REFRESH_TOKEN_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  SUPER_ADMIN_GROUP_ID,
  type PermissionDefinition,
  type ProviderId,
} from "./config";
import { randomToken, sha256Hex } from "./crypto";
import type { Env } from "./env";

export interface UserRecord {
  id: string;
  email?: string;
  emailVerified?: boolean;
  name: string;
  passwordHash?: string;
  /** Single permission group; defaults to the built-in `default` group. */
  groupId?: string;
  createdAt: number;
  updatedAt: number;
  mergedFrom?: Array<{ id: string; email?: string; mergedAt: number }>;
}

export interface PermissionGroupRecord {
  id: string;
  name: string;
  description?: string;
  /** Groups this group inherits permissions from. */
  parentIds: string[];
  /** Full permission keys or wildcard patterns (`*`, `site:*`, `site:resource:*`). */
  permissions: string[];
  builtIn?: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface IdentityRecord {
  provider: ProviderId;
  subject: string;
  userId: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  avatarUrl?: string;
  linkedAt: number;
  lastLoginAt?: number;
  linkedBy: "registration" | "email" | "manual";
}

export interface ClientRecord {
  client_id: string;
  name: string;
  redirect_uris: string[];
  scopes: string[];
  public: boolean;
  trusted: boolean;
  secret_hash?: string;
  permissions?: PermissionDefinition[];
  created_at: number;
  updated_at: number;
}

export interface SessionRecord {
  userId: string;
  email?: string;
  name: string;
  /** Epoch seconds of the actual password or provider login. */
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

export interface OAuthStateRecord {
  provider: ProviderId;
  mode: "login" | "link";
  returnTo: string;
  userId?: string;
  /** sha256 of the SSO session token that started a link flow. */
  sessionHash?: string;
  nonce?: string;
  codeVerifier?: string;
  createdAt: number;
}

export interface MergeRequestRecord {
  fromUserId: string;
  toUserId: string;
  provider?: ProviderId;
  subject?: string;
  createdAt: number;
}

export interface MergeResult {
  fromUserId: string;
  toUserId: string;
  movedIdentities: number;
  movedConsents: number;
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
// Users (accounts)
//
// Canonical layout:
//   user:<accountId>                 -> UserRecord (accountId is the OIDC sub)
//   email:<normalized email>         -> accountId (optional, unique index)
//   identity:<provider>:<subject>    -> IdentityRecord
//
// Older deployments keyed accounts as user:<email>. Those records are
// migrated lazily on first read (getUserByEmail / listUsers).
// ---------------------------------------------------------------------------

function userKeyById(id: string): string {
  return `user:${id}`;
}

function emailIndexKey(email: string): string {
  return `email:${normalizeEmail(email)}`;
}

function legacyUserKey(email: string): string {
  return `user:${normalizeEmail(email)}`;
}

function normalizeUser(user: UserRecord): UserRecord {
  const email = user.email ? normalizeEmail(user.email) : undefined;
  const normalized: UserRecord = {
    ...user,
    name: user.name || email || "用户",
    groupId: user.groupId || DEFAULT_GROUP_ID,
  };
  if (email) {
    normalized.email = email;
    normalized.emailVerified = user.emailVerified ?? true;
  } else {
    delete normalized.email;
    normalized.emailVerified = false;
  }
  return normalized;
}

export async function getUserById(
  env: Env,
  id: string,
): Promise<UserRecord | null> {
  if (!id || id.length > 200 || id.includes("@")) return null;
  const user = await getJson<UserRecord>(env, userKeyById(id));
  return user && user.id === id ? normalizeUser(user) : null;
}

export async function getUserByEmail(
  env: Env,
  email: string,
): Promise<UserRecord | null> {
  const normalized = normalizeEmail(email);
  if (!normalized) return null;

  const ownerId = await env.OAUTH_KV.get(emailIndexKey(normalized));
  if (ownerId) {
    const user = await getUserById(env, ownerId);
    if (user) return user;
  }

  // Legacy layout: the account record itself lived at user:<email>.
  const legacy = await getJson<UserRecord>(env, legacyUserKey(normalized));
  if (
    legacy &&
    legacy.id &&
    legacy.email &&
    normalizeEmail(legacy.email) === normalized
  ) {
    const migrated = normalizeUser(legacy);
    await env.OAUTH_KV.put(
      userKeyById(migrated.id),
      JSON.stringify(migrated),
    );
    await env.OAUTH_KV.put(emailIndexKey(normalized), migrated.id);
    await env.OAUTH_KV.delete(legacyUserKey(normalized));
    return migrated;
  }
  return null;
}

export async function putUser(
  env: Env,
  user: UserRecord,
  previousEmail?: string | null,
): Promise<UserRecord> {
  const record = normalizeUser(user);
  await env.OAUTH_KV.put(userKeyById(record.id), JSON.stringify(record));

  const oldEmail = previousEmail ? normalizeEmail(previousEmail) : undefined;
  const newEmail = record.email;
  if (oldEmail && oldEmail !== newEmail) {
    const key = emailIndexKey(oldEmail);
    if ((await env.OAUTH_KV.get(key)) === record.id) {
      await env.OAUTH_KV.delete(key);
    }
  }
  if (newEmail) {
    await env.OAUTH_KV.put(emailIndexKey(newEmail), record.id);
  }
  return record;
}

export async function deleteUserRecord(
  env: Env,
  user: UserRecord,
): Promise<void> {
  await env.OAUTH_KV.delete(userKeyById(user.id));
  if (user.email) {
    const key = emailIndexKey(user.email);
    if ((await env.OAUTH_KV.get(key)) === user.id) {
      await env.OAUTH_KV.delete(key);
    }
  }
}

export async function deleteAccount(
  env: Env,
  userId: string,
): Promise<boolean> {
  const user = await getUserById(env, userId);
  if (!user) return false;

  const identityKeys = await listKeys(env, "identity:");
  const consentKeys = await listKeys(env, "consent:");
  const consentPrefix = `consent:${userId}:`;
  const mergeRequestKeys = await listKeys(env, "merge_req:");

  await Promise.all([
    ...identityKeys.map(async (key) => {
      const record = await getJson<IdentityRecord>(env, key);
      if (record?.userId === userId) await env.OAUTH_KV.delete(key);
    }),
    ...consentKeys
      .filter((key) => key.startsWith(consentPrefix))
      .map((key) => env.OAUTH_KV.delete(key)),
    ...mergeRequestKeys.map(async (key) => {
      const record = await getJson<MergeRequestRecord>(env, key);
      if (record?.fromUserId === userId || record?.toUserId === userId) {
        await env.OAUTH_KV.delete(key);
      }
    }),
    deleteSessionsForUser(env, userId),
    deleteRefreshTokensForUser(env, userId),
    deleteAuthCodesForUser(env, userId),
    deleteAuthRequestsForUser(env, userId),
  ]);
  await deleteUserRecord(env, user);
  return true;
}

export async function listUsers(env: Env): Promise<UserRecord[]> {
  const keys = await listKeys(env, "user:");
  const seen = new Map<string, UserRecord>();
  for (const key of keys) {
    const record = await getJson<UserRecord>(env, key);
    if (!record || !record.id) continue;
    const canonicalKey = userKeyById(record.id);
    if (key !== canonicalKey) {
      const email = record.email ? normalizeEmail(record.email) : "";
      if (email && key === legacyUserKey(email)) {
        // Legacy email-keyed account: migrate it to the canonical layout.
        const migrated = normalizeUser(record);
        await env.OAUTH_KV.put(canonicalKey, JSON.stringify(migrated));
        const indexKey = emailIndexKey(email);
        if (!(await env.OAUTH_KV.get(indexKey))) {
          await env.OAUTH_KV.put(indexKey, migrated.id);
        }
        await env.OAUTH_KV.delete(key);
        seen.set(migrated.id, migrated);
        continue;
      }
      // Unknown stray key: still expose the account once.
      if (!seen.has(record.id)) seen.set(record.id, normalizeUser(record));
      continue;
    }
    seen.set(record.id, normalizeUser(record));
  }
  return [...seen.values()].sort((a, b) => a.createdAt - b.createdAt);
}

// ---------------------------------------------------------------------------
// Third-party identities
// ---------------------------------------------------------------------------

function identityKey(provider: ProviderId, subject: string): string {
  return `identity:${provider}:${subject}`;
}

export async function getIdentity(
  env: Env,
  provider: ProviderId,
  subject: string,
): Promise<IdentityRecord | null> {
  if (!subject || subject.length > 300) return null;
  return getJson<IdentityRecord>(env, identityKey(provider, subject));
}

export async function putIdentity(
  env: Env,
  identity: IdentityRecord,
): Promise<void> {
  await putJson(env, identityKey(identity.provider, identity.subject), identity);
}

export async function deleteIdentity(
  env: Env,
  provider: ProviderId,
  subject: string,
): Promise<void> {
  await env.OAUTH_KV.delete(identityKey(provider, subject));
}

export async function listIdentitiesForUser(
  env: Env,
  userId: string,
): Promise<IdentityRecord[]> {
  const keys = await listKeys(env, "identity:");
  const records = await Promise.all(
    keys.map((key) => getJson<IdentityRecord>(env, key)),
  );
  return records
    .filter(
      (record): record is IdentityRecord =>
        record !== null && record.userId === userId,
    )
    .sort((a, b) => a.linkedAt - b.linkedAt);
}

// ---------------------------------------------------------------------------
// OAuth state (third-party login / account linking)
// ---------------------------------------------------------------------------

export async function putOAuthState(
  env: Env,
  state: string,
  record: OAuthStateRecord,
): Promise<void> {
  await putJson(
    env,
    `oauth_state:${state}`,
    record,
    OAUTH_STATE_TTL_SECONDS,
  );
}

export async function takeOAuthState(
  env: Env,
  state: string,
): Promise<OAuthStateRecord | null> {
  const key = `oauth_state:${state}`;
  const record = await getJson<OAuthStateRecord>(env, key);
  if (record) await env.OAUTH_KV.delete(key);
  return record;
}

// ---------------------------------------------------------------------------
// Pending account merges
// ---------------------------------------------------------------------------

export async function putMergeRequest(
  env: Env,
  record: MergeRequestRecord,
): Promise<string> {
  const token = randomToken(24);
  await putJson(
    env,
    `merge_req:${token}`,
    record,
    MERGE_REQUEST_TTL_SECONDS,
  );
  return token;
}

export async function takeMergeRequest(
  env: Env,
  token: string,
): Promise<MergeRequestRecord | null> {
  const key = `merge_req:${token}`;
  const record = await getJson<MergeRequestRecord>(env, key);
  if (record) await env.OAUTH_KV.delete(key);
  return record;
}

// ---------------------------------------------------------------------------
// Account merge
// ---------------------------------------------------------------------------

export async function deleteAuthCodesForUser(
  env: Env,
  userId: string,
): Promise<void> {
  const keys = await listKeys(env, "code:");
  await Promise.all(
    keys.map(async (key) => {
      const record = await getJson<AuthCodeRecord>(env, key);
      if (record?.sub === userId) {
        await env.OAUTH_KV.delete(key);
      }
    }),
  );
}

export async function deleteAuthRequestsForUser(
  env: Env,
  userId: string,
): Promise<void> {
  const keys = await listKeys(env, "authreq:");
  await Promise.all(
    keys.map(async (key) => {
      const record = await getJson<AuthRequestRecord>(env, key);
      if (record?.userId === userId) {
        await env.OAUTH_KV.delete(key);
      }
    }),
  );
}

/**
 * Fold `fromUserId` into `toUserId`.
 *
 * The surviving account keeps its id (and therefore its OIDC sub). Identities,
 * email, password (only when the survivor has none) and remembered consents
 * move to the survivor; the old account's sessions, refresh tokens, pending
 * authorization codes/requests and the account record itself are removed.
 */
export async function mergeAccounts(
  env: Env,
  fromUserId: string,
  toUserId: string,
): Promise<MergeResult | null> {
  if (!fromUserId || !toUserId || fromUserId === toUserId) return null;
  const [from, to] = await Promise.all([
    getUserById(env, fromUserId),
    getUserById(env, toUserId),
  ]);
  if (!from || !to) return null;

  const now = Math.floor(Date.now() / 1000);

  // Pick the survivor's email: keep its own if present, otherwise adopt the
  // merged account's email so the user does not lose their email login.
  const adoptedEmail = !to.email && from.email ? from.email : undefined;
  const survivor: UserRecord = {
    ...to,
    email: to.email ?? adoptedEmail,
    emailVerified: to.email
      ? Boolean(to.emailVerified ?? true)
      : Boolean(from.emailVerified ?? false),
    passwordHash: to.passwordHash || from.passwordHash,
    name: to.name || from.name,
    updatedAt: now,
    mergedFrom: [
      ...(to.mergedFrom ?? []),
      {
        id: from.id,
        ...(from.email ? { email: from.email } : {}),
        mergedAt: now,
      },
    ],
  };

  await putUser(env, survivor, to.email);

  // Release the merged account's email index unless the survivor adopted it.
  if (from.email && normalizeEmail(from.email) !== survivor.email) {
    const oldKey = emailIndexKey(from.email);
    if ((await env.OAUTH_KV.get(oldKey)) === from.id) {
      await env.OAUTH_KV.delete(oldKey);
    }
  }

  const identityKeys = await listKeys(env, "identity:");
  let movedIdentities = 0;
  await Promise.all(
    identityKeys.map(async (key) => {
      const record = await getJson<IdentityRecord>(env, key);
      if (record?.userId === fromUserId) {
        await putJson(env, key, { ...record, userId: toUserId });
        movedIdentities += 1;
      }
    }),
  );

  const consentKeys = await listKeys(env, "consent:");
  let movedConsents = 0;
  const fromConsentPrefix = `consent:${fromUserId}:`;
  for (const key of consentKeys) {
    if (!key.startsWith(fromConsentPrefix)) continue;
    const clientId = key.slice(fromConsentPrefix.length);
    const record = await getJson<ConsentRecord>(env, key);
    if (record) {
      const targetKey = consentKey(toUserId, clientId);
      const existing = await getJson<ConsentRecord>(env, targetKey);
      const merged: ConsentRecord = {
        scopes: Array.from(
          new Set([...(existing?.scopes ?? []), ...record.scopes]),
        ),
        createdAt: existing?.createdAt ?? record.createdAt,
      };
      await putJson(env, targetKey, merged, CONSENT_TTL_SECONDS);
      movedConsents += 1;
    }
    await env.OAUTH_KV.delete(key);
  }

  await Promise.all([
    deleteSessionsForUser(env, fromUserId),
    deleteRefreshTokensForUser(env, fromUserId),
    deleteAuthCodesForUser(env, fromUserId),
    deleteAuthRequestsForUser(env, fromUserId),
  ]);
  await deleteUserRecord(env, from);

  return { fromUserId, toUserId, movedIdentities, movedConsents };
}

// ---------------------------------------------------------------------------
// OAuth clients
// ---------------------------------------------------------------------------

export function clientKey(clientId: string): string {
  return `client:${clientId}`;
}

export function normalizeClient(client: ClientRecord): ClientRecord {
  const permissions =
    client.permissions && client.permissions.length > 0
      ? client.permissions
      : DEFAULT_CLIENT_PERMISSIONS.map((item) => ({ ...item }));
  return { ...client, permissions };
}

export async function getClient(
  env: Env,
  clientId: string,
): Promise<ClientRecord | null> {
  if (!clientId || clientId.length > 100) return null;
  const client = await getJson<ClientRecord>(env, clientKey(clientId));
  return client ? normalizeClient(client) : null;
}

export async function putClient(
  env: Env,
  client: ClientRecord,
): Promise<void> {
  await putJson(env, clientKey(client.client_id), normalizeClient(client));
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
    .map(normalizeClient)
    .sort((a, b) => a.created_at - b.created_at);
}

// ---------------------------------------------------------------------------
// Permission groups
// ---------------------------------------------------------------------------

function groupKey(groupId: string): string {
  return `group:${groupId}`;
}

export async function getGroup(
  env: Env,
  groupId: string,
): Promise<PermissionGroupRecord | null> {
  if (!groupId || groupId.length > 100) return null;
  return getJson<PermissionGroupRecord>(env, groupKey(groupId));
}

export async function putGroup(
  env: Env,
  group: PermissionGroupRecord,
): Promise<void> {
  await putJson(env, groupKey(group.id), group);
}

export async function deleteGroupRecord(
  env: Env,
  groupId: string,
): Promise<void> {
  await env.OAUTH_KV.delete(groupKey(groupId));
}

/**
 * Make sure the built-in `default` and `super-admin` groups exist.
 * Called from admin/console paths (never from hot request paths).
 */
export async function ensureBuiltinGroups(env: Env): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const [defaultGroup, superAdmin] = await Promise.all([
    getGroup(env, DEFAULT_GROUP_ID),
    getGroup(env, SUPER_ADMIN_GROUP_ID),
  ]);
  const writes: Promise<void>[] = [];
  if (!defaultGroup) {
    writes.push(
      putGroup(env, {
        id: DEFAULT_GROUP_ID,
        name: "默认用户",
        description: "新账户的默认权限组，没有任何管理权限",
        parentIds: [],
        permissions: [],
        builtIn: true,
        createdAt: now,
        updatedAt: now,
      }),
    );
  }
  if (!superAdmin) {
    writes.push(
      putGroup(env, {
        id: SUPER_ADMIN_GROUP_ID,
        name: "超级管理员",
        description: "拥有所有站点权限和 SSO 管理台权限",
        parentIds: [],
        permissions: ["*"],
        builtIn: true,
        createdAt: now,
        updatedAt: now,
      }),
    );
  }
  if (writes.length > 0) await Promise.all(writes);
}

export async function listGroups(env: Env): Promise<PermissionGroupRecord[]> {
  await ensureBuiltinGroups(env);
  const keys = await listKeys(env, "group:");
  const groups = await Promise.all(
    keys.map((key) => getJson<PermissionGroupRecord>(env, key)),
  );
  const normalized = groups
    .filter((group): group is PermissionGroupRecord => Boolean(group))
    .map((group) => ({
      ...group,
      parentIds: Array.isArray(group.parentIds) ? group.parentIds : [],
      permissions: Array.isArray(group.permissions) ? group.permissions : [],
    }));
  // Built-in groups first, then by creation time.
  return normalized.sort((a, b) => {
    if (Boolean(a.builtIn) !== Boolean(b.builtIn)) {
      return a.builtIn ? -1 : 1;
    }
    return a.createdAt - b.createdAt;
  });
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
  await deleteRefreshTokensForUsers(env, new Set([userId]));
}

/** Delete refresh tokens for several users with a single KV list call. */
export async function deleteRefreshTokensForUsers(
  env: Env,
  userIds: Set<string>,
): Promise<void> {
  if (userIds.size === 0) return;
  const keys = await listKeys(env, "refresh:");
  await Promise.all(
    keys.map(async (key) => {
      const record = await getJson<RefreshTokenRecord>(env, key);
      if (record?.sub && userIds.has(record.sub)) {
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
