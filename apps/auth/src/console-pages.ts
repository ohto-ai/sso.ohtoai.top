import type { PermissionOption } from "./permissions";
import { gravatarUrl } from "@ohtoai/sso-client";
import {
  brand,
  layout,
} from "./pages";
import { escapeHtml, formatTimestamp } from "./http";
import {
  DEFAULT_GROUP_ID,
  type PermissionDefinition,
} from "./config";
import {
  clientPermissionDefinitions,
  clientPermissionFullKeys,
} from "./permissions";
import type {
  ClientRecord,
  PermissionGroupRecord,
  UserRecord,
} from "./store";

type ConsoleTab = "groups" | "users" | "clients";

interface ConsoleShellOptions {
  title: string;
  active: ConsoleTab;
  userName: string;
  userEmail?: string;
  issuer?: string;
  notice?: string;
  error?: string;
  body: string;
}

function noticeBlock(message?: string): string {
  return message
    ? `<div class="notice" role="status">${escapeHtml(message)}</div>`
    : "";
}

function errorBlock(message?: string): string {
  return message
    ? `<div class="alert" role="alert">${escapeHtml(message)}</div>`
    : "";
}

function consoleShell(options: ConsoleShellOptions): string {
  const navItem = (tab: ConsoleTab, href: string, label: string) =>
    `<a href="${href}" class="${options.active === tab ? "active" : ""}">${label}</a>`;
  const avatarUrl = gravatarUrl(options.userEmail, 64);
  const avatar = avatarUrl
    ? `<img class="console-avatar" src="${escapeHtml(avatarUrl)}" alt="" width="24" height="24" referrerpolicy="no-referrer">`
    : `<span class="console-avatar console-avatar-fallback" aria-hidden="true">${escapeHtml((options.userName || "管").trim().charAt(0).toUpperCase())}</span>`;
  const body = `<main class="card console">
  ${brand()}
  <nav class="console-nav">
    ${navItem("groups", "/console/groups", "权限组")}
    ${navItem("users", "/console/users", "用户")}
    ${navItem("clients", "/console/clients", "站点权限")}
    <span class="spacer"></span>
    <span class="console-user" title="${escapeHtml(options.userEmail || options.userName)}">
      ${avatar}
      <span class="console-muted">${escapeHtml(options.userName)}</span>
    </span>
    <a href="/account">账户中心</a>
  </nav>
  ${noticeBlock(options.notice)}
  ${errorBlock(options.error)}
  ${options.body}
</main>`;
  return layout({
    title: options.title,
    body,
    issuer: options.issuer,
  });
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

export interface ConsoleGroupsPageOptions {
  issuer: string;
  csrf: string;
  userName: string;
  userEmail?: string;
  groups: PermissionGroupRecord[];
  memberCounts: Record<string, number>;
  notice?: string;
  error?: string;
}

export function consoleGroupsPage(options: ConsoleGroupsPageOptions): string {
  const byId = new Map(options.groups.map((group) => [group.id, group]));
  const rows = options.groups
    .map((group) => {
      const parents = (group.parentIds ?? [])
        .map((id) => byId.get(id)?.name || id)
        .map((name) => `<span class="console-tag">${escapeHtml(name)}</span>`)
        .join("");
      const permissions =
        group.permissions && group.permissions.length > 0
          ? group.permissions
              .map(
                (permission) =>
                  `<span class="console-tag">${escapeHtml(permission)}</span>`,
              )
              .join("")
          : `<span class="console-muted">无</span>`;
      const memberCount = options.memberCounts[group.id] ?? 0;
      const actions = group.builtIn
        ? `<span class="console-muted">内置</span>`
        : `<div class="console-actions">
            <a class="link" href="/console/groups/${escapeHtml(encodeURIComponent(group.id))}/edit">编辑</a>
            <form method="post" action="/console/groups/${escapeHtml(encodeURIComponent(group.id))}/delete" style="display:inline">
              <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
              <button class="btn-link" type="submit">删除</button>
            </form>
          </div>`;
      return `<tr>
        <td>
          <div class="cred-name">${escapeHtml(group.name)} ${group.builtIn ? `<span class="tag">内置</span>` : ""}</div>
          <div class="console-muted">${escapeHtml(group.id)}${group.description ? ` · ${escapeHtml(group.description)}` : ""}</div>
        </td>
        <td>${parents || `<span class="console-muted">无</span>`}</td>
        <td>${permissions}</td>
        <td>${memberCount}</td>
        <td>${actions}</td>
      </tr>`;
    })
    .join("");

  const body = `<div class="console-head">
    <h1>权限组</h1>
    <a class="btn btn-primary btn-small" href="/console/groups/new" style="width:auto">新建权限组</a>
  </div>
  <p class="console-muted">一个账户只能属于一个权限组；权限组可以继承多个父组，有效权限为自身与所有祖先组权限的并集。支持通配符 <code>*</code>、<code>站点:*</code>、<code>站点:资源:*</code>；<code>sso:admin</code> 可访问 SSO 管理台。</p>
  <table class="console-table">
    <thead><tr><th>名称</th><th>继承自</th><th>权限</th><th>成员</th><th>操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="5" class="console-muted">暂无权限组</td></tr>`}</tbody>
  </table>`;

  return consoleShell({
    title: "权限组",
    active: "groups",
    userName: options.userName,
    userEmail: options.userEmail,
    issuer: options.issuer,
    notice: options.notice,
    error: options.error,
    body,
  });
}

export interface ConsoleGroupFormOptions {
  issuer: string;
  csrf: string;
  userName: string;
  userEmail?: string;
  groupId?: string;
  name: string;
  description: string;
  parentIds: string[];
  permissions: string[];
  allGroups: PermissionGroupRecord[];
  permissionOptions: PermissionOption[];
  error?: string;
  isNew: boolean;
}

export function consoleGroupFormPage(
  options: ConsoleGroupFormOptions,
): string {
  const selectedParents = new Set(options.parentIds);
  const selectedPermissions = new Set(options.permissions);

  const parentItems = options.allGroups
    .filter((group) => group.id !== options.groupId)
    .map(
      (group) => `<label>
        <input type="checkbox" name="parentIds" value="${escapeHtml(group.id)}" ${selectedParents.has(group.id) ? "checked" : ""}>
        <span>${escapeHtml(group.name)} <span class="console-muted">(${escapeHtml(group.id)})</span></span>
      </label>`,
    )
    .join("");

  const knownValues = new Set(options.permissionOptions.map((option) => option.value));
  const extras: PermissionOption[] = [...selectedPermissions]
    .filter((value) => !knownValues.has(value))
    .map((value) => ({ value, label: value }));
  const allOptions = [...options.permissionOptions, ...extras];

  const grouped = new Map<string, PermissionOption[]>();
  for (const option of allOptions) {
    const key = "group" in option ? (option as { group?: string }).group || "其他" : "其他";
    const list = grouped.get(key) ?? [];
    list.push(option);
    grouped.set(key, list);
  }
  const permissionItems = [...grouped.entries()]
    .map(
      ([groupLabel, list]) =>
        `<div class="group-label">${escapeHtml(groupLabel)}</div>${list
          .map(
            (option) => `<label>
              <input type="checkbox" name="permissions" value="${escapeHtml(option.value)}" ${selectedPermissions.has(option.value) ? "checked" : ""}>
              <span>${escapeHtml(option.label)}</span>
            </label>`,
          )
          .join("")}`,
    )
    .join("");

  const action = options.isNew
    ? "/console/groups"
    : `/console/groups/${encodeURIComponent(options.groupId || "")}`;

  const body = `<div class="console-head">
    <h1>${options.isNew ? "新建权限组" : "编辑权限组"}</h1>
    <a class="link" href="/console/groups">返回列表</a>
  </div>
  <form class="console-form" method="post" action="${escapeHtml(action)}">
    <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
    <div class="field" style="margin-bottom:0">
      <label for="group-name">名称</label>
      <input id="group-name" name="name" type="text" value="${escapeHtml(options.name)}" maxlength="80" required>
    </div>
    <div class="field" style="margin-bottom:0">
      <label for="group-desc">描述（可选）</label>
      <input id="group-desc" name="description" type="text" value="${escapeHtml(options.description)}" maxlength="200">
    </div>
    <div>
      <label style="display:block;margin-bottom:7px;font-size:13px;font-weight:600">继承父组（可多选）</label>
      <div class="console-checks">${parentItems || `<span class="console-muted">没有可继承的权限组</span>`}</div>
    </div>
    <div>
      <label style="display:block;margin-bottom:7px;font-size:13px;font-weight:600">直接权限</label>
      <div class="console-checks">${permissionItems || `<span class="console-muted">没有可分配的权限</span>`}</div>
    </div>
    <div class="console-actions">
      <button class="btn btn-primary btn-small" type="submit">${options.isNew ? "创建" : "保存"}</button>
      <a class="btn btn-secondary btn-small" href="/console/groups">取消</a>
    </div>
  </form>
  <p class="hint">权限变更会立即影响新授权；已签发的访问令牌最长 15 分钟后随刷新更新（会主动撤销受影响账户的刷新令牌）。</p>`;

  return consoleShell({
    title: options.isNew ? "新建权限组" : "编辑权限组",
    active: "groups",
    userName: options.userName,
    userEmail: options.userEmail,
    issuer: options.issuer,
    error: options.error,
    body,
  });
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

export interface ConsoleUsersPageOptions {
  issuer: string;
  csrf: string;
  userName: string;
  userEmail?: string;
  users: UserRecord[];
  groups: PermissionGroupRecord[];
  query: string;
  notice?: string;
  error?: string;
}

export function consoleUsersPage(options: ConsoleUsersPageOptions): string {
  const groupName = new Map(options.groups.map((group) => [group.id, group.name]));
  const rows = options.users
    .map((user) => {
      const currentGroupId = user.groupId || DEFAULT_GROUP_ID;
      const optionsHtml = options.groups
        .map(
          (group) =>
            `<option value="${escapeHtml(group.id)}" ${group.id === currentGroupId ? "selected" : ""}>${escapeHtml(group.name)}</option>`,
        )
        .join("");
      return `<tr>
        <td>
          <div class="cred-name">${escapeHtml(user.name || user.email || user.id)}</div>
          <div class="console-muted">${escapeHtml(user.email || "未绑定邮箱")}</div>
        </td>
        <td><span class="console-muted">${escapeHtml(user.id)}</span></td>
        <td>
          <form method="post" action="/console/users/${escapeHtml(encodeURIComponent(user.id))}/group" class="console-actions">
            <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
            <select class="inline-select" name="group_id">${optionsHtml}</select>
            <button class="btn btn-secondary btn-small" type="submit">保存</button>
          </form>
        </td>
      </tr>`;
    })
    .join("");

  const body = `<div class="console-head">
    <h1>用户</h1>
    <form method="get" action="/console/users" class="console-actions">
      <input type="text" name="q" value="${escapeHtml(options.query)}" placeholder="搜索邮箱 / 名称 / ID" style="height:34px;width:220px">
      <button class="btn btn-secondary btn-small" type="submit">搜索</button>
    </form>
  </div>
  <p class="console-muted">为新注册用户默认分配「默认用户」组（无任何权限）。把账户分配到含有 <code>站点:admin:access</code> 或通配符的权限组后，该账户才能进入对应站点的管理后台。</p>
  <table class="console-table">
    <thead><tr><th>用户</th><th>用户 ID</th><th>权限组</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="3" class="console-muted">没有匹配的用户</td></tr>`}</tbody>
  </table>
  <p class="console-muted">当前权限组：${escapeHtml(
    [...groupName.values()].join(" / ") || "无",
  )}</p>`;

  return consoleShell({
    title: "用户",
    active: "users",
    userName: options.userName,
    userEmail: options.userEmail,
    issuer: options.issuer,
    notice: options.notice,
    error: options.error,
    body,
  });
}

// ---------------------------------------------------------------------------
// Clients and their permission keys
// ---------------------------------------------------------------------------

export interface ConsoleClientsPageOptions {
  issuer: string;
  csrf: string;
  userName: string;
  userEmail?: string;
  clients: ClientRecord[];
  notice?: string;
  error?: string;
}

function clientPermissionsText(definitions: PermissionDefinition[]): string {
  return definitions
    .map((definition) =>
      [definition.key, definition.name, definition.description || ""].join(" | "),
    )
    .join("\n");
}

export function consoleClientsPage(
  options: ConsoleClientsPageOptions,
): string {
  const cards = options.clients
    .map((client) => {
      const definitions = clientPermissionDefinitions(client);
      const fullKeys = clientPermissionFullKeys(client)
        .map((key) => `<span class="console-tag">${escapeHtml(key)}</span>`)
        .join("");
      return `<div class="cred" style="display:block;margin-bottom:12px">
        <div class="cred-name">${escapeHtml(client.name)} <span class="console-muted">${escapeHtml(client.client_id)}</span></div>
        <div class="cred-meta">${client.public ? "公开客户端" : "机密客户端"} · ${client.trusted ? "信任（免 Consent）" : "需要 Consent"}</div>
        <div style="margin:8px 0">${fullKeys}</div>
        <details class="merge-box">
          <summary>编辑该站点的权限 key</summary>
          <p class="merge-help">每行一个：<code>资源:动作 | 名称 | 描述</code>。完整权限名为 <code>站点:资源:动作</code>，例如 <code>${escapeHtml(client.client_id)}:admin:access</code>。保存后新增权限在用户下次刷新令牌或重新登录后生效。</p>
          <form method="post" action="/console/clients/${escapeHtml(encodeURIComponent(client.client_id))}/permissions">
            <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
            <div class="field">
              <textarea name="permissions" required>${escapeHtml(clientPermissionsText(definitions))}</textarea>
            </div>
            <button class="btn btn-secondary btn-small" type="submit">保存权限</button>
          </form>
        </details>
      </div>`;
    })
    .join("");

  const body = `<div class="console-head">
    <h1>站点权限</h1>
  </div>
  <p class="console-muted">各站点在 SSO 注册自己的权限 key；完整的权限名称由站点、资源、动作组成（<code>站点:资源:动作</code>）。目前每个站点默认注册了 <code>admin:access</code>，对应完整权限 <code>&lt;client_id&gt;:admin:access</code>，用于保护该站点的管理后台。</p>
  ${cards || `<p class="console-muted">还没有注册任何站点客户端。</p>`}`;

  return consoleShell({
    title: "站点权限",
    active: "clients",
    userName: options.userName,
    userEmail: options.userEmail,
    issuer: options.issuer,
    notice: options.notice,
    error: options.error,
    body,
  });
}

export function consoleFormatTime(seconds: number | undefined): string {
  return seconds ? formatTimestamp(seconds) : "—";
}
