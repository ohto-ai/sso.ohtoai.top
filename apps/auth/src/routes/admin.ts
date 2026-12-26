import { Hono } from "hono";
import type { Context } from "hono";
import {
  DEFAULT_CLIENT_PERMISSIONS,
  DEFAULT_GROUP_ID,
  SUPPORTED_SCOPES,
} from "../config";
import {
  hashPassword,
  randomToken,
  sha256Hex,
  timingSafeEqual,
} from "../crypto";
import type { AppEnv } from "../env";
import {
  clientPublicView,
  extractBearerToken,
} from "../oauth";
import {
  createGroup,
  deleteGroup,
  parsePermissionDefinitions,
  setUserGroup,
  updateGroup,
} from "../permissions";
import {
  deleteAccount,
  deleteClient,
  deleteConsentsForClient,
  deleteRefreshTokensForClient,
  deleteRefreshTokensForUser,
  deleteSessionsForUser,
  ensureBuiltinGroups,
  getClient,
  getGroup,
  getUserByEmail,
  getUserById,
  listClients,
  listGroups,
  listUsers,
  mergeAccounts,
  normalizeEmail,
  putClient,
  putUser,
  type ClientRecord,
  type UserRecord,
} from "../store";

export const adminRoutes = new Hono<AppEnv>();

const CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

adminRoutes.use("*", async (c, next) => {
  const expected = c.env.ADMIN_TOKEN || "";
  if (!expected) {
    return c.json(
      { error: "admin_not_configured", message: "ADMIN_TOKEN is not set" },
      503,
    );
  }
  const token = extractBearerToken(c.req.raw);
  if (!token || !timingSafeEqual(token, expected)) {
    return c.json({ error: "unauthorized" }, 401);
  }
  await next();
  c.header("Cache-Control", "no-store");
});

adminRoutes.get("/", (c) =>
  c.json({
    name: "ohtoai SSO admin API",
    endpoints: [
      "GET /admin/clients",
      "POST /admin/clients",
      "DELETE /admin/clients/:client_id",
      "GET /admin/users",
      "POST /admin/users",
      "DELETE /admin/users/:user_id",
      "POST /admin/users/:user_id/group",
      "POST /admin/users/merge",
      "GET /admin/groups",
      "POST /admin/groups",
      "PATCH /admin/groups/:group_id",
      "DELETE /admin/groups/:group_id",
    ],
  }),
);

adminRoutes.get("/clients", async (c) => {
  const clients = await listClients(c.env);
  return c.json({ clients: clients.map(clientPublicView) });
});

adminRoutes.post("/clients", async (c) => {
  const body = await readJson(c);
  if (!body) return badRequest(c, "Body must be a JSON object");

  const requestedClientId = optionalString(body.client_id, 64);
  if (body.client_id !== undefined && !requestedClientId) {
    return badRequest(c, "client_id must be a string of at most 64 chars");
  }
  if (requestedClientId && !CLIENT_ID_RE.test(requestedClientId)) {
    return badRequest(
      c,
      "client_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}",
    );
  }

  const existing = requestedClientId
    ? await getClient(c.env, requestedClientId)
    : null;
  const clientId = requestedClientId || `client_${randomToken(12)}`;

  const nameValue =
    body.name === undefined
      ? existing?.name ?? clientId
      : requiredString(body.name, 100);
  if (!nameValue) {
    return badRequest(c, "name must be 1-100 chars");
  }

  const redirectUrisValue =
    body.redirect_uris === undefined
      ? existing?.redirect_uris
      : parseRedirectUris(body.redirect_uris);
  if (!redirectUrisValue || redirectUrisValue.length === 0) {
    return badRequest(
      c,
      "redirect_uris must be a non-empty array of HTTPS URLs (localhost HTTP is allowed)",
    );
  }

  const scopesValue =
    body.scopes === undefined
      ? existing?.scopes ?? [...SUPPORTED_SCOPES]
      : parseScopesArray(body.scopes);
  if (!scopesValue) {
    return badRequest(
      c,
      `scopes must be a non-empty array drawn from: ${SUPPORTED_SCOPES.join(", ")}`,
    );
  }

  const isPublic = readBoolean(body.public, existing?.public ?? false);
  if (isPublic === null) return badRequest(c, "public must be a boolean");
  const trusted = readBoolean(body.trusted, existing?.trusted ?? false);
  if (trusted === null) return badRequest(c, "trusted must be a boolean");
  const rotateSecret = readBoolean(body.rotate_secret, false);
  if (rotateSecret === null) return badRequest(c, "rotate_secret must be a boolean");

  let secretHash = existing?.secret_hash;
  let clientSecret: string | undefined;

  if (isPublic) {
    secretHash = undefined;
  } else if (!secretHash || rotateSecret) {
    clientSecret = randomToken(32);
    secretHash = await sha256Hex(clientSecret);
  }

  const permissionsValue =
    body.permissions === undefined
      ? existing?.permissions ??
        DEFAULT_CLIENT_PERMISSIONS.map((item) => ({ ...item }))
      : parsePermissionDefinitions(body.permissions);
  if (!permissionsValue) {
    return badRequest(
      c,
      "permissions must be an array of { key: 'resource:action', name?, description? }",
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const client: ClientRecord = {
    client_id: clientId,
    name: nameValue,
    redirect_uris: redirectUrisValue,
    scopes: scopesValue,
    public: isPublic,
    trusted,
    secret_hash: secretHash,
    permissions: permissionsValue,
    created_at: existing?.created_at ?? now,
    updated_at: now,
  };
  await putClient(c.env, client);

  return c.json({
    created: !existing,
    client: clientPublicView(client),
    client_secret: clientSecret,
    warning: clientSecret
      ? "Store client_secret now. It is not displayed again."
      : undefined,
  });
});

adminRoutes.delete("/clients/:clientId", async (c) => {
  const clientId = c.req.param("clientId");
  const existing = await getClient(c.env, clientId);
  if (!existing) {
    return c.json({ error: "not_found" }, 404);
  }
  await deleteClient(c.env, clientId);
  await deleteRefreshTokensForClient(c.env, clientId);
  await deleteConsentsForClient(c.env, clientId);
  return c.json({ deleted: true, client_id: clientId });
});

adminRoutes.get("/users", async (c) => {
  const users = await listUsers(c.env);
  return c.json({
    users: users.map((user) => ({
      id: user.id,
      email: user.email ?? null,
      name: user.name,
      email_verified: Boolean(user.emailVerified),
      has_password: Boolean(user.passwordHash),
      group_id: user.groupId ?? DEFAULT_GROUP_ID,
      created_at: user.createdAt,
      updated_at: user.updatedAt,
    })),
  });
});

adminRoutes.post("/users/:userId/group", async (c) => {
  const body = await readJson(c);
  if (!body) return badRequest(c, "Body must be a JSON object");
  const userId = c.req.param("userId");
  const groupId = typeof body.group_id === "string" ? body.group_id.trim() : "";
  if (!groupId) return badRequest(c, "group_id is required");
  const result = await setUserGroup(c.env, userId, groupId);
  if (!result.ok) {
    return c.json(
      { error: "invalid_request", message: result.error },
      result.status as 400,
    );
  }
  return c.json({
    updated: true,
    user: {
      id: result.user.id,
      email: result.user.email ?? null,
      name: result.user.name,
      group_id: result.user.groupId ?? DEFAULT_GROUP_ID,
    },
  });
});

adminRoutes.get("/groups", async (c) => {
  const groups = await listGroups(c.env);
  return c.json({ groups });
});

adminRoutes.post("/groups", async (c) => {
  const body = await readJson(c);
  if (!body) return badRequest(c, "Body must be a JSON object");
  const result = await createGroup(c.env, {
    name: body.name,
    description: body.description,
    parentIds: body.parent_ids,
    permissions: body.permissions,
  });
  if (!result.ok) {
    return c.json(
      { error: "invalid_request", message: result.error },
      result.status as 400,
    );
  }
  return c.json({ created: true, group: result.group }, 201);
});

adminRoutes.patch("/groups/:groupId", async (c) => {
  const body = await readJson(c);
  if (!body) return badRequest(c, "Body must be a JSON object");
  const groupId = c.req.param("groupId");
  const existing = await getGroup(c.env, groupId);
  if (!existing) return c.json({ error: "not_found" }, 404);
  const result = await updateGroup(c.env, groupId, {
    name: body.name === undefined ? existing.name : body.name,
    description:
      body.description === undefined ? existing.description : body.description,
    parentIds: body.parent_ids === undefined ? existing.parentIds : body.parent_ids,
    permissions:
      body.permissions === undefined ? existing.permissions : body.permissions,
  });
  if (!result.ok) {
    return c.json(
      { error: "invalid_request", message: result.error },
      result.status as 400,
    );
  }
  return c.json({ updated: true, group: result.group });
});

adminRoutes.delete("/groups/:groupId", async (c) => {
  const groupId = c.req.param("groupId");
  const result = await deleteGroup(c.env, groupId);
  if (!result.ok) {
    return c.json(
      { error: "invalid_request", message: result.error },
      result.status as 400,
    );
  }
  return c.json({ deleted: true, group_id: groupId });
});

adminRoutes.post("/users/merge", async (c) => {
  const body = await readJson(c);
  if (!body) return badRequest(c, "Body must be a JSON object");

  const from = requiredString(body.from, 200);
  const to = requiredString(body.to, 200);
  if (!from || !to) {
    return badRequest(c, "from and to user ids are required");
  }
  if (from === to) {
    return badRequest(c, "from and to must differ");
  }

  const result = await mergeAccounts(c.env, from, to);
  if (!result) {
    return c.json(
      { error: "not_found", message: "Both accounts must exist" },
      404,
    );
  }
  return c.json({ merged: true, ...result });
});

adminRoutes.delete("/users/:userId", async (c) => {
  const userId = c.req.param("userId");
  const deleted = await deleteAccount(c.env, userId);
  if (!deleted) {
    return c.json({ error: "not_found" }, 404);
  }
  return c.json({ deleted: true, user_id: userId });
});

adminRoutes.post("/users", async (c) => {
  const body = await readJson(c);
  if (!body) return badRequest(c, "Body must be a JSON object");

  const emailValue = requiredString(body.email, 254);
  if (!emailValue) return badRequest(c, "email is required");
  const email = normalizeEmail(emailValue);
  if (!EMAIL_RE.test(email)) return badRequest(c, "email is invalid");

  const password = typeof body.password === "string" ? body.password : "";
  if (password.length < 10 || password.length > 1024) {
    return badRequest(c, "password must be between 10 and 1024 characters");
  }

  const nameValue =
    body.name === undefined ? undefined : requiredString(body.name, 100);
  if (body.name !== undefined && !nameValue) {
    return badRequest(c, "name must be 1-100 chars");
  }

  let requestedGroupId: string | undefined;
  if (body.group_id !== undefined) {
    if (typeof body.group_id !== "string" || !body.group_id.trim()) {
      return badRequest(c, "group_id must be a non-empty string");
    }
    requestedGroupId = body.group_id.trim();
    await ensureBuiltinGroups(c.env);
    if (!(await getGroup(c.env, requestedGroupId))) {
      return badRequest(c, "group_id does not exist");
    }
  }

  const existing = await getUserByEmail(c.env, email);
  const now = Math.floor(Date.now() / 1000);
  const passwordHash = await hashPassword(password);
  const groupId =
    requestedGroupId ?? existing?.groupId ?? DEFAULT_GROUP_ID;

  const user: UserRecord = existing
    ? {
        ...existing,
        email,
        emailVerified: true,
        name: nameValue || existing.name,
        passwordHash,
        groupId,
        updatedAt: now,
      }
    : {
        id: `u_${randomToken(18)}`,
        email,
        emailVerified: true,
        name: nameValue || email.split("@")[0] || email,
        passwordHash,
        groupId,
        createdAt: now,
        updatedAt: now,
      };
  const saved = await putUser(c.env, user, existing?.email);

  if (existing) {
    // Password reset must invalidate existing browser sessions and refresh
    // tokens for this user.
    await deleteSessionsForUser(c.env, saved.id);
    await deleteRefreshTokensForUser(c.env, saved.id);
  }

  return c.json({
    created: !existing,
    user: {
      id: saved.id,
      email: saved.email ?? null,
      name: saved.name,
      group_id: saved.groupId ?? DEFAULT_GROUP_ID,
      created_at: saved.createdAt,
      updated_at: saved.updatedAt,
    },
  });
});

async function readJson(
  c: Context<AppEnv>,
): Promise<Record<string, unknown> | null> {
  try {
    const body = (await c.req.json()) as unknown;
    if (!body || typeof body !== "object" || Array.isArray(body)) return null;
    return body as Record<string, unknown>;
  } catch {
    return null;
  }
}

function badRequest(c: Context<AppEnv>, message: string): Response {
  return c.json({ error: "invalid_request", message }, 400);
}

function requiredString(value: unknown, max: number): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > max) return null;
  return trimmed;
}

function optionalString(value: unknown, max: number): string | null {
  if (value === undefined) return null;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > max) return null;
  return trimmed;
}

function readBoolean(value: unknown, fallback: boolean): boolean | null {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") return null;
  return value;
}

function parseRedirectUris(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length === 0 || value.length > 20) {
    return null;
  }
  const result: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") return null;
    const uri = item.trim();
    if (!uri || uri.length > 2048) return null;
    if (!isAllowedRedirectUri(uri)) return null;
    if (!result.includes(uri)) result.push(uri);
  }
  return result;
}

function isAllowedRedirectUri(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.hash) return false;
  if (url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  if (url.protocol !== "http:") return false;
  return (
    url.hostname === "localhost" ||
    url.hostname === "127.0.0.1" ||
    url.hostname === "[::1]" ||
    url.hostname === "::1"
  );
}

function parseScopesArray(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length === 0) return null;
  const scopes: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") return null;
    if (!SUPPORTED_SCOPES.includes(item)) return null;
    if (!scopes.includes(item)) scopes.push(item);
  }
  return scopes;
}