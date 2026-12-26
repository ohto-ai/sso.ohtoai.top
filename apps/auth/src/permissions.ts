import {
  DEFAULT_CLIENT_PERMISSIONS,
  DEFAULT_GROUP_ID,
  MAX_GROUP_DEPTH,
  SSO_ADMIN_PERMISSION,
  SUPER_ADMIN_GROUP_ID,
  type PermissionDefinition,
} from "./config";
import { randomToken } from "./crypto";
import type { Env } from "./env";
import {
  deleteGroupRecord,
  deleteRefreshTokensForUser,
  deleteRefreshTokensForUsers,
  ensureBuiltinGroups,
  getClient,
  getGroup,
  getUserById,
  listClients,
  listGroups,
  listUsers,
  putGroup,
  putUser,
  type ClientRecord,
  type PermissionGroupRecord,
  type UserRecord,
} from "./store";

const PERMISSION_PART_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

// ---------------------------------------------------------------------------
// Permission matching
// ---------------------------------------------------------------------------

/**
 * Match a granted permission pattern against a concrete full permission key.
 * Supported patterns: `*`, `<client_id>:*`, `<client_id>:<resource>:*`,
 * and exact full keys. `sso:admin` is a built-in permission key.
 */
export function permissionMatches(pattern: string, permission: string): boolean {
  const value = pattern.trim();
  if (!value) return false;
  if (value === "*") return true;
  if (value.endsWith(":*")) return permission.startsWith(value.slice(0, -1));
  return value === permission;
}

export function hasMatchingPermission(
  granted: Iterable<string>,
  permission: string,
): boolean {
  for (const pattern of granted) {
    if (permissionMatches(pattern, permission)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Client permission definitions
// ---------------------------------------------------------------------------

export function clientPermissionDefinitions(
  client: ClientRecord,
): PermissionDefinition[] {
  return client.permissions && client.permissions.length > 0
    ? client.permissions
    : DEFAULT_CLIENT_PERMISSIONS.map((item) => ({ ...item }));
}

/** Full permission keys namespaced by client: `<client_id>:<resource>:<action>`. */
export function clientPermissionFullKeys(client: ClientRecord): string[] {
  return clientPermissionDefinitions(client).map(
    (definition) => `${client.client_id}:${definition.key}`,
  );
}

export function isValidPermissionKey(key: string): boolean {
  const parts = key.split(":");
  return (
    parts.length === 2 &&
    PERMISSION_PART_RE.test(parts[0] ?? "") &&
    PERMISSION_PART_RE.test(parts[1] ?? "")
  );
}

/**
 * Parse a client's `permissions` JSON value. Accepts objects
 * `{ key, name?, description? }` or bare `"resource:action"` strings.
 */
export function parsePermissionDefinitions(
  value: unknown,
): PermissionDefinition[] | null {
  if (!Array.isArray(value) || value.length > 50) return null;
  const result: PermissionDefinition[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    let key: string;
    let name: string | undefined;
    let description: string | undefined;
    if (typeof item === "string") {
      key = item.trim();
    } else if (item && typeof item === "object" && !Array.isArray(item)) {
      const record = item as Record<string, unknown>;
      key = typeof record.key === "string" ? record.key.trim() : "";
      if (record.name !== undefined) {
        if (typeof record.name !== "string") return null;
        name = record.name.trim();
      }
      if (record.description !== undefined) {
        if (typeof record.description !== "string") return null;
        description = record.description.trim();
      }
    } else {
      return null;
    }
    if (!isValidPermissionKey(key)) return null;
    if (seen.has(key)) continue;
    seen.add(key);
    if (name !== undefined && name.length > 100) return null;
    if (description !== undefined && description.length > 300) return null;
    result.push({
      key,
      name: name || key,
      ...(description ? { description } : {}),
    });
  }
  return result;
}

// ---------------------------------------------------------------------------
// Group resolution
// ---------------------------------------------------------------------------

/**
 * Resolve the raw (unexpanded) permissions granted to a group, following
 * parent links transitively. Uses direct KV gets only (no list) and guards
 * against cycles with a visited set plus a depth limit.
 */
export async function resolveGroupPermissions(
  env: Env,
  groupId: string | undefined,
): Promise<string[]> {
  const start = groupId || DEFAULT_GROUP_ID;
  const visited = new Set<string>();
  const permissions = new Set<string>();
  const stack: Array<{ id: string; depth: number }> = [
    { id: start, depth: 0 },
  ];

  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) break;
    const { id, depth } = current;
    if (!id || visited.has(id) || depth > MAX_GROUP_DEPTH) continue;
    visited.add(id);
    const group = await getGroup(env, id);
    if (!group) continue;
    for (const permission of group.permissions ?? []) {
      if (typeof permission === "string" && permission.trim()) {
        permissions.add(permission.trim());
      }
    }
    for (const parentId of group.parentIds ?? []) {
      if (typeof parentId === "string" && parentId) {
        stack.push({ id: parentId, depth: depth + 1 });
      }
    }
  }

  return [...permissions];
}

export async function resolveUserRawPermissions(
  env: Env,
  user: Pick<UserRecord, "groupId">,
): Promise<string[]> {
  return resolveGroupPermissions(env, user.groupId);
}

/** Expand wildcard patterns into concrete full keys registered by `client`. */
export function expandPermissionsForClient(
  client: ClientRecord,
  rawPermissions: Iterable<string>,
): string[] {
  const list = Array.isArray(rawPermissions)
    ? rawPermissions
    : [...rawPermissions];
  return clientPermissionFullKeys(client).filter((key) =>
    hasMatchingPermission(list, key),
  );
}

/** Effective concrete permissions of a user for a specific client. */
export async function getUserClientPermissions(
  env: Env,
  userId: string,
  clientId: string,
): Promise<string[]> {
  const [user, client] = await Promise.all([
    getUserById(env, userId),
    getClient(env, clientId),
  ]);
  if (!user || !client) return [];
  const raw = await resolveGroupPermissions(env, user.groupId);
  return expandPermissionsForClient(client, raw);
}

/** Check a single (possibly built-in like `sso:admin`) permission. */
export async function userHasPermission(
  env: Env,
  user: Pick<UserRecord, "groupId">,
  permission: string,
): Promise<boolean> {
  const raw = await resolveGroupPermissions(env, user.groupId);
  return hasMatchingPermission(raw, permission);
}

export async function userIsConsoleAdmin(
  env: Env,
  user: Pick<UserRecord, "groupId">,
): Promise<boolean> {
  return userHasPermission(env, user, SSO_ADMIN_PERMISSION);
}

// ---------------------------------------------------------------------------
// Group validation and mutations
// ---------------------------------------------------------------------------

export interface GroupInput {
  name: string;
  description?: string;
  parentIds: string[];
  permissions: string[];
}

export type GroupMutationResult =
  | { ok: true; group: PermissionGroupRecord }
  | { ok: false; status: number; error: string };

export function validatePermissionEntry(
  entry: string,
  clients: ClientRecord[],
): boolean {
  const value = entry.trim();
  if (!value) return false;
  if (value === "*") return true;
  if (value === SSO_ADMIN_PERMISSION || value === "sso:*") return true;

  const colon = value.indexOf(":");
  if (colon <= 0) return false;
  const clientId = value.slice(0, colon);
  const rest = value.slice(colon + 1);
  const client = clients.find((item) => item.client_id === clientId);
  if (!client) return false;

  const definitions = clientPermissionDefinitions(client);
  if (rest === "*") return true;
  if (rest.endsWith(":*")) {
    const resource = rest.slice(0, -2);
    if (!PERMISSION_PART_RE.test(resource)) return false;
    return definitions.some((definition) =>
      definition.key.startsWith(`${resource}:`),
    );
  }
  return definitions.some(
    (definition) => `${clientId}:${definition.key}` === value,
  );
}

function cleanStringList(values: unknown, maxItems: number): string[] | null {
  if (values === undefined) return [];
  if (!Array.isArray(values)) return null;
  const result: string[] = [];
  const seen = new Set<string>();
  for (const value of values) {
    if (typeof value !== "string") return null;
    const trimmed = value.trim();
    if (!trimmed || trimmed.length > 200) return null;
    if (seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
    if (result.length > maxItems) return null;
  }
  return result;
}

function wouldCreateCycle(
  groups: PermissionGroupRecord[],
  groupId: string | null,
  parentIds: string[],
): boolean {
  if (!groupId) return false;
  const byId = new Map<string, PermissionGroupRecord>(
    groups.map((group) => [group.id, group]),
  );
  for (const parentId of parentIds) {
    if (parentId === groupId) return true;
    const visited = new Set<string>();
    const stack: string[] = [parentId];
    while (stack.length > 0) {
      const current: string | undefined = stack.pop();
      if (!current || visited.has(current)) continue;
      visited.add(current);
      if (current === groupId) return true;
      const group = byId.get(current);
      if (!group) continue;
      for (const next of group.parentIds ?? []) stack.push(next);
    }
  }
  return false;
}

async function validateGroupData(
  env: Env,
  groupId: string | null,
  input: {
    name?: unknown;
    description?: unknown;
    parentIds?: unknown;
    permissions?: unknown;
  },
): Promise<{ ok: true; data: GroupInput } | { ok: false; error: string }> {
  const name = typeof input.name === "string" ? input.name.trim() : "";
  if (!name || name.length > 80) {
    return { ok: false, error: "名称必填，且不超过 80 个字符。" };
  }

  let description: string | undefined;
  if (input.description !== undefined) {
    if (typeof input.description !== "string") {
      return { ok: false, error: "描述格式无效。" };
    }
    const trimmed = input.description.trim();
    if (trimmed.length > 200) {
      return { ok: false, error: "描述不能超过 200 个字符。" };
    }
    description = trimmed || undefined;
  }

  const parentIds = cleanStringList(input.parentIds, 20);
  if (!parentIds) {
    return { ok: false, error: "父级权限组格式无效或数量过多。" };
  }
  const permissions = cleanStringList(input.permissions, 200);
  if (!permissions) {
    return { ok: false, error: "权限列表格式无效或数量过多。" };
  }

  const [groups, clients] = await Promise.all([
    listGroups(env),
    listClients(env),
  ]);
  const groupIds = new Set(groups.map((group) => group.id));
  for (const parentId of parentIds) {
    if (groupId && parentId === groupId) {
      return { ok: false, error: "权限组不能继承自身。" };
    }
    if (!groupIds.has(parentId)) {
      return { ok: false, error: `父级权限组不存在：${parentId}` };
    }
  }
  if (wouldCreateCycle(groups, groupId, parentIds)) {
    return { ok: false, error: "权限组继承关系不能形成循环。" };
  }
  for (const entry of permissions) {
    if (!validatePermissionEntry(entry, clients)) {
      return { ok: false, error: `未注册或无效的权限：${entry}` };
    }
  }

  return { ok: true, data: { name, description, parentIds, permissions } };
}

function collectDescendantGroupIds(
  groups: PermissionGroupRecord[],
  roots: Iterable<string>,
): Set<string> {
  const affected = new Set<string>(roots);
  let changed = true;
  while (changed) {
    changed = false;
    for (const group of groups) {
      if (affected.has(group.id)) continue;
      if ((group.parentIds ?? []).some((parentId) => affected.has(parentId))) {
        affected.add(group.id);
        changed = true;
      }
    }
  }
  return affected;
}

/** Revoke refresh tokens for every user whose group is in `groupIds`. */
async function revokeRefreshTokensForGroups(
  env: Env,
  groupIds: Set<string>,
): Promise<void> {
  if (groupIds.size === 0) return;
  const users = await listUsers(env);
  const userIds = new Set(
    users
      .filter((user) => groupIds.has(user.groupId || DEFAULT_GROUP_ID))
      .map((user) => user.id),
  );
  await deleteRefreshTokensForUsers(env, userIds);
}

export async function createGroup(
  env: Env,
  input: {
    name?: unknown;
    description?: unknown;
    parentIds?: unknown;
    permissions?: unknown;
  },
): Promise<GroupMutationResult> {
  await ensureBuiltinGroups(env);
  const validated = await validateGroupData(env, null, input);
  if (!validated.ok) return { ok: false, status: 400, error: validated.error };
  const now = Math.floor(Date.now() / 1000);
  const group: PermissionGroupRecord = {
    id: `g_${randomToken(12)}`,
    name: validated.data.name,
    ...(validated.data.description
      ? { description: validated.data.description }
      : {}),
    parentIds: validated.data.parentIds,
    permissions: validated.data.permissions,
    createdAt: now,
    updatedAt: now,
  };
  await putGroup(env, group);
  return { ok: true, group };
}

export async function updateGroup(
  env: Env,
  groupId: string,
  input: {
    name?: unknown;
    description?: unknown;
    parentIds?: unknown;
    permissions?: unknown;
  },
): Promise<GroupMutationResult> {
  await ensureBuiltinGroups(env);
  const existing = await getGroup(env, groupId);
  if (!existing) return { ok: false, status: 404, error: "权限组不存在。" };
  if (existing.builtIn) {
    return { ok: false, status: 400, error: "内置权限组不可修改。" };
  }
  const validated = await validateGroupData(env, groupId, input);
  if (!validated.ok) return { ok: false, status: 400, error: validated.error };
  const group: PermissionGroupRecord = {
    ...existing,
    name: validated.data.name,
    parentIds: validated.data.parentIds,
    permissions: validated.data.permissions,
    updatedAt: Math.floor(Date.now() / 1000),
  };
  if (validated.data.description) group.description = validated.data.description;
  else delete group.description;
  await putGroup(env, group);

  const groups = await listGroups(env);
  const affected = collectDescendantGroupIds(groups, [groupId]);
  await revokeRefreshTokensForGroups(env, affected);

  return { ok: true, group };
}

export async function deleteGroup(
  env: Env,
  groupId: string,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  await ensureBuiltinGroups(env);
  const existing = await getGroup(env, groupId);
  if (!existing) return { ok: false, status: 404, error: "权限组不存在。" };
  if (existing.builtIn) {
    return { ok: false, status: 400, error: "内置权限组不可删除。" };
  }
  const [groups, users] = await Promise.all([listGroups(env), listUsers(env)]);
  if (groups.some((group) => (group.parentIds ?? []).includes(groupId))) {
    return {
      ok: false,
      status: 409,
      error: "有其他权限组继承了该权限组，请先移除继承关系。",
    };
  }
  const members = users.filter(
    (user) => (user.groupId || DEFAULT_GROUP_ID) === groupId,
  );
  if (members.length > 0) {
    return {
      ok: false,
      status: 409,
      error: `仍有 ${members.length} 个账户属于该权限组，请先调整这些账户的权限组。`,
    };
  }
  await deleteGroupRecord(env, groupId);
  return { ok: true };
}

export async function setUserGroup(
  env: Env,
  userId: string,
  groupIdInput: string,
): Promise<
  | { ok: true; user: UserRecord }
  | { ok: false; status: number; error: string }
> {
  await ensureBuiltinGroups(env);
  const groupId = groupIdInput.trim() || DEFAULT_GROUP_ID;
  const group = await getGroup(env, groupId);
  if (!group) return { ok: false, status: 400, error: "权限组不存在。" };
  const existing = await getUserById(env, userId);
  if (!existing) return { ok: false, status: 404, error: "账户不存在。" };
  if ((existing.groupId || DEFAULT_GROUP_ID) === groupId) {
    return { ok: true, user: existing };
  }
  const user: UserRecord = {
    ...existing,
    groupId,
    updatedAt: Math.floor(Date.now() / 1000),
  };
  const saved = await putUser(env, user, existing.email);
  await deleteRefreshTokensForUser(env, userId);
  return { ok: true, user: saved };
}

// ---------------------------------------------------------------------------
// Console form option helpers
// ---------------------------------------------------------------------------

export interface PermissionOption {
  value: string;
  label: string;
}

/** All assignable permission checkboxes for the group editor. */
export function buildPermissionOptions(
  clients: ClientRecord[],
): { value: string; label: string; group: string }[] {
  const options: { value: string; label: string; group: string }[] = [
    { value: "*", label: "全部权限（*）", group: "通配符" },
    {
      value: "sso:*",
      label: "SSO 管理台全部权限（sso:*）",
      group: "通配符",
    },
    {
      value: SSO_ADMIN_PERMISSION,
      label: "SSO 管理台访问（sso:admin）",
      group: "系统",
    },
  ];
  for (const client of clients) {
    const definitions = clientPermissionDefinitions(client);
    const resources = new Set<string>();
    for (const definition of definitions) {
      const resource = definition.key.split(":")[0] ?? "";
      if (resource) resources.add(resource);
    }
    options.push({
      value: `${client.client_id}:*`,
      label: `${client.name} 全部权限（${client.client_id}:*）`,
      group: `站点 · ${client.name}`,
    });
    for (const resource of resources) {
      options.push({
        value: `${client.client_id}:${resource}:*`,
        label: `${client.name} · ${resource} 全部动作（${client.client_id}:${resource}:*）`,
        group: `站点 · ${client.name}`,
      });
    }
    for (const definition of definitions) {
      options.push({
        value: `${client.client_id}:${definition.key}`,
        label: `${client.name} · ${definition.name}（${client.client_id}:${definition.key}）`,
        group: `站点 · ${client.name}`,
      });
    }
  }
  return options;
}
