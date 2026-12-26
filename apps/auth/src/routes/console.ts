import { Hono } from "hono";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import {
  DEFAULT_GROUP_ID,
  getIssuer,
  type PermissionDefinition,
} from "../config";
import {
  consoleClientsPage,
  consoleGroupFormPage,
  consoleGroupsPage,
  consoleUsersPage,
} from "../console-pages";
import { ensureCsrfToken, verifyCsrfToken } from "../csrf";
import type { AppEnv } from "../env";
import { safeConsoleReturnTo } from "../http";
import { errorPage, loginPage } from "../pages";
import {
  buildPermissionOptions,
  createGroup,
  deleteGroup,
  parsePermissionDefinitions,
  setUserGroup,
  updateGroup,
  userIsConsoleAdmin,
} from "../permissions";
import { enabledProviders, isMockEnabled } from "../providers";
import { loadSession } from "../session";
import {
  getClient,
  getGroup,
  getUserById,
  listClients,
  listGroups,
  listUsers,
  putClient,
  type ClientRecord,
} from "../store";

export const consoleRoutes = new Hono<AppEnv>();

const NOTICES: Record<string, string> = {
  "group-created": "权限组已创建。",
  "group-updated": "权限组已保存。",
  "group-deleted": "权限组已删除。",
  "user-group": "用户的权限组已更新。",
  "client-permissions": "站点的权限 key 已保存。",
};

consoleRoutes.use("*", async (c, next) => {
  const session = await loadSession(c);
  if (!session) {
    if (c.req.method !== "GET") {
      return renderError(
        c,
        401,
        "未登录",
        "请先登录 SSO 后再访问管理台。",
        { code: "login_required" },
      );
    }
    return renderConsoleLogin(c);
  }

  const user = await getUserById(c.env, session.record.userId);
  if (!user) {
    return renderError(c, 401, "账户不存在", "请重新登录 SSO。", {
      code: "account_missing",
    });
  }

  const allowed = await userIsConsoleAdmin(c.env, user);
  if (!allowed) {
    return renderError(
      c,
      403,
      "无权访问管理台",
      "只有拥有 sso:admin 权限的账户可以访问 SSO 管理台。",
      { code: "access_denied" },
    );
  }

  c.set("consoleUser", user);
  await next();
});

consoleRoutes.get("/", (c) => c.redirect("/console/groups", 302));

// ---------------------------------------------------------------------------
// Permission groups
// ---------------------------------------------------------------------------

consoleRoutes.get("/groups", async (c) => {
  const csrf = await ensureCsrfToken(c);
  const [groups, users] = await Promise.all([
    listGroups(c.env),
    listUsers(c.env),
  ]);
  const memberCounts: Record<string, number> = {};
  for (const user of users) {
    const groupId = user.groupId || DEFAULT_GROUP_ID;
    memberCounts[groupId] = (memberCounts[groupId] ?? 0) + 1;
  }
  return c.html(
    consoleGroupsPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      groups,
      memberCounts,
      notice: NOTICES[c.req.query("notice") || ""],
    }),
  );
});

consoleRoutes.get("/groups/new", async (c) => {
  const csrf = await ensureCsrfToken(c);
  const [groups, clients] = await Promise.all([
    listGroups(c.env),
    listClients(c.env),
  ]);
  return c.html(
    consoleGroupFormPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      name: "",
      description: "",
      parentIds: [],
      permissions: [],
      allGroups: groups,
      permissionOptions: buildPermissionOptions(clients),
      isNew: true,
    }),
  );
});

consoleRoutes.post("/groups", async (c) => {
  const form = await readFormAll(c);
  if (!form || !(await verifyCsrfToken(c, formString(form, "csrf")))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  const input = {
    name: formString(form, "name"),
    description: formString(form, "description"),
    parentIds: formList(form, "parentIds"),
    permissions: formList(form, "permissions"),
  };
  const result = await createGroup(c.env, input);
  if (result.ok) return c.redirect("/console/groups?notice=group-created", 303);

  const csrf = await ensureCsrfToken(c);
  const [groups, clients] = await Promise.all([
    listGroups(c.env),
    listClients(c.env),
  ]);
  return c.html(
    consoleGroupFormPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      name: input.name,
      description: input.description,
      parentIds: input.parentIds,
      permissions: input.permissions,
      allGroups: groups,
      permissionOptions: buildPermissionOptions(clients),
      error: result.error,
      isNew: true,
    }),
    result.status as ContentfulStatusCode,
  );
});

consoleRoutes.get("/groups/:groupId/edit", async (c) => {
  const groupId = c.req.param("groupId");
  const group = await getGroup(c.env, groupId);
  if (!group) {
    return renderError(c, 404, "权限组不存在", "该权限组可能已被删除。", {
      code: "not_found",
    });
  }
  if (group.builtIn) {
    return renderError(
      c,
      400,
      "内置权限组不可编辑",
      "默认用户和超级管理员是内置权限组，不能修改其权限。",
      { code: "builtin_group" },
    );
  }
  const csrf = await ensureCsrfToken(c);
  const [groups, clients] = await Promise.all([
    listGroups(c.env),
    listClients(c.env),
  ]);
  return c.html(
    consoleGroupFormPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      groupId: group.id,
      name: group.name,
      description: group.description || "",
      parentIds: group.parentIds ?? [],
      permissions: group.permissions ?? [],
      allGroups: groups,
      permissionOptions: buildPermissionOptions(clients),
      isNew: false,
    }),
  );
});

consoleRoutes.post("/groups/:groupId", async (c) => {
  const form = await readFormAll(c);
  if (!form || !(await verifyCsrfToken(c, formString(form, "csrf")))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  const groupId = c.req.param("groupId");
  const input = {
    name: formString(form, "name"),
    description: formString(form, "description"),
    parentIds: formList(form, "parentIds"),
    permissions: formList(form, "permissions"),
  };
  const result = await updateGroup(c.env, groupId, input);
  if (result.ok) return c.redirect("/console/groups?notice=group-updated", 303);

  if (result.status === 404) {
    return renderError(c, 404, "权限组不存在", "该权限组可能已被删除。", {
      code: "not_found",
    });
  }
  if (result.status === 400 && !(await getGroup(c.env, groupId))) {
    return renderError(c, 404, "权限组不存在", "该权限组可能已被删除。", {
      code: "not_found",
    });
  }
  const existing = await getGroup(c.env, groupId);
  if (existing?.builtIn) {
    return renderError(c, 400, "内置权限组不可编辑", result.error, {
      code: "builtin_group",
    });
  }
  const csrf = await ensureCsrfToken(c);
  const [groups, clients] = await Promise.all([
    listGroups(c.env),
    listClients(c.env),
  ]);
  return c.html(
    consoleGroupFormPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      groupId,
      name: input.name,
      description: input.description,
      parentIds: input.parentIds,
      permissions: input.permissions,
      allGroups: groups,
      permissionOptions: buildPermissionOptions(clients),
      error: result.error,
      isNew: false,
    }),
    result.status as ContentfulStatusCode,
  );
});

consoleRoutes.post("/groups/:groupId/delete", async (c) => {
  const form = await readFormAll(c);
  if (!form || !(await verifyCsrfToken(c, formString(form, "csrf")))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  const groupId = c.req.param("groupId");
  const result = await deleteGroup(c.env, groupId);
  if (result.ok) return c.redirect("/console/groups?notice=group-deleted", 303);

  const csrf = await ensureCsrfToken(c);
  const [groups, users] = await Promise.all([
    listGroups(c.env),
    listUsers(c.env),
  ]);
  const memberCounts: Record<string, number> = {};
  for (const user of users) {
    const id = user.groupId || DEFAULT_GROUP_ID;
    memberCounts[id] = (memberCounts[id] ?? 0) + 1;
  }
  return c.html(
    consoleGroupsPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      groups,
      memberCounts,
      error: result.error,
    }),
    result.status as ContentfulStatusCode,
  );
});

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

consoleRoutes.get("/users", async (c) => {
  const csrf = await ensureCsrfToken(c);
  const query = (c.req.query("q") || "").trim().slice(0, 100);
  const [users, groups] = await Promise.all([
    listUsers(c.env),
    listGroups(c.env),
  ]);
  const needle = query.toLowerCase();
  const filtered = needle
    ? users.filter((user) =>
        [user.email || "", user.name || "", user.id]
          .join("\n")
          .toLowerCase()
          .includes(needle),
      )
    : users;
  return c.html(
    consoleUsersPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      users: filtered.slice(0, 200),
      groups,
      query,
      notice: NOTICES[c.req.query("notice") || ""],
    }),
  );
});

consoleRoutes.post("/users/:userId/group", async (c) => {
  const form = await readFormAll(c);
  if (!form || !(await verifyCsrfToken(c, formString(form, "csrf")))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  const result = await setUserGroup(
    c.env,
    c.req.param("userId"),
    formString(form, "group_id"),
  );
  if (!result.ok) {
    return renderError(c, result.status as ContentfulStatusCode, "更新失败", result.error, {
      code: "invalid_request",
    });
  }
  return c.redirect("/console/users?notice=user-group", 303);
});

// ---------------------------------------------------------------------------
// Clients and their permission definitions
// ---------------------------------------------------------------------------

consoleRoutes.get("/clients", async (c) => {
  const csrf = await ensureCsrfToken(c);
  const clients = await listClients(c.env);
  return c.html(
    consoleClientsPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      clients,
      notice: NOTICES[c.req.query("notice") || ""],
    }),
  );
});

consoleRoutes.post("/clients/:clientId/permissions", async (c) => {
  const form = await readFormAll(c);
  if (!form || !(await verifyCsrfToken(c, formString(form, "csrf")))) {
    return renderError(
      c,
      403,
      "安全校验失败",
      "表单已过期，请刷新页面后重试。",
      { code: "invalid_csrf" },
    );
  }
  const clientId = c.req.param("clientId");
  const client = await getClient(c.env, clientId);
  if (!client) {
    return renderError(c, 404, "站点不存在", "该客户端可能已被删除。", {
      code: "not_found",
    });
  }
  const parsed = parsePermissionsTextarea(formString(form, "permissions"));
  if (!parsed || parsed.length === 0) {
    return renderClientsWithError(
      c,
      "权限格式无效：每行应为 `资源:动作 | 名称 | 描述`，资源与动作只能使用小写字母、数字、下划线和连字符，且至少保留一个权限。",
    );
  }
  await putClient(c.env, {
    ...client,
    permissions: parsed,
    updated_at: Math.floor(Date.now() / 1000),
  });
  return c.redirect("/console/clients?notice=client-permissions", 303);
});

function parsePermissionsTextarea(
  text: string,
): PermissionDefinition[] | null {
  const candidates: PermissionDefinition[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split("|").map((part) => part.trim());
    const key = parts[0] || "";
    const name = parts[1] || key;
    const description = parts.slice(2).join(" | ").trim();
    candidates.push({
      key,
      name,
      ...(description ? { description } : {}),
    });
    if (candidates.length > 50) return null;
  }
  if (candidates.length === 0) return null;
  return parsePermissionDefinitions(candidates);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function renderConsoleLogin(c: Context<AppEnv>): Promise<Response> {
  const csrf = await ensureCsrfToken(c);
  const url = new URL(c.req.url);
  const returnTo =
    safeConsoleReturnTo(`${url.pathname}${url.search}`) || "/console";
  return c.html(
    loginPage({
      csrf,
      returnTo,
      clientName: "SSO 管理台",
      issuer: getIssuerSafe(c),
      providers: enabledProviders(c.env),
      mockEnabled: isMockEnabled(c.env),
    }),
  );
}

async function renderClientsWithError(
  c: Context<AppEnv>,
  message: string,
): Promise<Response> {
  const csrf = await ensureCsrfToken(c);
  const clients: ClientRecord[] = await listClients(c.env);
  return c.html(
    consoleClientsPage({
      issuer: getIssuerSafe(c),
      csrf,
      userName: consoleUserName(c),
      userEmail: consoleUserEmail(c),
      clients,
      error: message,
    }),
    400,
  );
}

function renderError(
  c: Context<AppEnv>,
  status: ContentfulStatusCode,
  title: string,
  message: string,
  options: { code?: string; details?: string } = {},
): Response {
  return c.html(
    errorPage({
      title,
      message,
      code: options.code,
      details: options.details,
      backHref: "/console",
      backLabel: "返回管理台",
      issuer: getIssuerSafe(c),
    }),
    status,
  );
}

function consoleUserName(c: Context<AppEnv>): string {
  const user = c.get("consoleUser");
  return user?.name || user?.email || "管理员";
}

function consoleUserEmail(c: Context<AppEnv>): string {
  const user = c.get("consoleUser");
  return user?.email || "";
}

function getIssuerSafe(c: Context<AppEnv>): string {
  try {
    return getIssuer(c.env);
  } catch {
    return "";
  }
}

async function readFormAll(
  c: Context<AppEnv>,
): Promise<Record<string, string | string[]> | null> {
  try {
    const body = await c.req.parseBody({ all: true });
    const result: Record<string, string | string[]> = {};
    for (const [key, value] of Object.entries(body)) {
      if (typeof value === "string") {
        result[key] = value;
      } else if (Array.isArray(value)) {
        result[key] = value.filter(
          (item): item is string => typeof item === "string",
        );
      }
    }
    return result;
  } catch {
    return null;
  }
}

function formString(
  form: Record<string, string | string[]>,
  key: string,
): string {
  const value = form[key];
  return typeof value === "string" ? value : "";
}

function formList(
  form: Record<string, string | string[]>,
  key: string,
): string[] {
  const value = form[key];
  if (typeof value === "string") return value ? [value] : [];
  if (Array.isArray(value)) return value;
  return [];
}
