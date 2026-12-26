# 新增服务接入指南

把一个新的 Cloudflare Worker 接入 ohtoai SSO，需要做三件事：

1. 在认证中心注册一个 OAuth 客户端，拿到 `client_id` / `client_secret`；
2. 给业务 Worker 配置 Service Binding、会话 KV 和环境变量；
3. 在业务 Worker 中加入登录、回调、鉴权中间件和退出路由。

`@ohtoai/sso-client` 已把 OAuth 与令牌管理封装好；完整可运行示例见 [`apps/blog`](../apps/blog)。

## 1. 注册客户端

```bash
npm run register-client -- \
  --origin https://sso.ohtoai.top \
  --client-id notes \
  --name "笔记" \
  --redirect-uri https://notes.example.com/auth/callback \
  --scope "openid profile email offline_access"
```

需要 `SSO_ADMIN_TOKEN`（或 `--admin-token`）环境变量，值与认证中心的 `ADMIN_TOKEN` 相同。

输出中的 `client_secret` 只显示一次。回调地址必须与实际请求逐字符一致；生产环境必须是 HTTPS。本地开发可以额外注册 `http://127.0.0.1:<端口>/auth/callback`。

- 服务端 Worker 用机密客户端（默认）；
- 无法安全保存 secret 的客户端用 `--public`，没有 secret，强制 PKCE；`/token` 默认不开放 CORS，纯浏览器 SPA 建议使用 BFF；
- 完全自控的第一方应用可以加 `--trusted` 跳过 Consent；
- 新增 scope 后要重新执行注册命令（省略 `--rotate-secret` 可保留原 secret）。

## 2. 配置 Wrangler

```jsonc
{
  "name": "notes",
  "main": "src/index.ts",
  "compatibility_date": "2025-11-01",
  "routes": [{ "pattern": "notes.example.com", "custom_domain": true }],

  "kv_namespaces": [
    // 为每个资源服务器单独创建：
    // npx wrangler kv namespace create NOTES_SESSIONS
    { "binding": "SESSIONS", "id": "你的 KV namespace id" }
  ],

  "services": [
    // service 必须等于认证 Worker 的 name
    { "binding": "AUTH", "service": "sso-auth" }
  ],

  "vars": {
    "AUTH_ORIGIN": "https://sso.ohtoai.top",
    "OAUTH_CLIENT_ID": "notes",
    "OAUTH_REDIRECT_URI": "https://notes.example.com/auth/callback",
    "OAUTH_SCOPES": "openid profile email offline_access"
  }
}
```

设置两个加密 Secret：

```bash
cd apps/notes
npx wrangler secret put OAUTH_CLIENT_SECRET   # 注册客户端时返回
npx wrangler secret put INTERNAL_SECRET       # 与认证中心一致
```

生产环境必须配置 `AUTH` Service Binding：`/token` 与 `/internal/validate` 都走平台内部，不经过公网。只有当 issuer 是 `localhost` / `127.0.0.1` 时，SDK 才允许在绑定暂不可用时回退到 `AUTH_ORIGIN`，方便本地同时启动两个 dev server。

## 3. 引入 SDK

如果新 Worker 就在本仓库的 workspace 里：

```json
{
  "dependencies": {
    "@ohtoai/sso-client": "*"
  }
}
```

执行一次 `npm install`。如果新 Worker 在独立仓库，直接复制 [`packages/sso-client/src/index.ts`](../packages/sso-client/src/index.ts) 为 `src/sso-client.ts` 也可以；它是纯 TypeScript，无第三方依赖，Wrangler 会直接打包。

## 4. 接入代码

下面是最小可用的 Hono 示例（错误页可替换成你自己的 UI）：

```ts
import { Hono } from "hono";
import {
  SsoClient,
  normalizeReturnTo,
  type KVNamespaceLike,
  type SsoUser,
} from "@ohtoai/sso-client";

interface Bindings {
  SESSIONS: KVNamespace;
  AUTH?: Fetcher;
  INTERNAL_SECRET: string;
  AUTH_ORIGIN: string;
  OAUTH_CLIENT_ID: string;
  OAUTH_CLIENT_SECRET?: string;
  OAUTH_REDIRECT_URI: string;
  OAUTH_SCOPES?: string;
}

interface Variables {
  user: SsoUser;
  expiresAt: number;
}

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

// 只有这些路径需要登录。公开页面不要放进来。
const PROTECTED_PATHS = [/^\/admin(?:\/|$)/, /^\/api\/me$/];

function ssoFor(c: { env: Bindings }): SsoClient {
  return new SsoClient(
    {
      SESSIONS: c.env.SESSIONS as unknown as KVNamespaceLike,
      AUTH: c.env.AUTH
        ? { fetch: (request: Request) => c.env.AUTH!.fetch(request) }
        : undefined,
      INTERNAL_SECRET: c.env.INTERNAL_SECRET,
    },
    {
      issuer: c.env.AUTH_ORIGIN,
      clientId: c.env.OAUTH_CLIENT_ID,
      clientSecret: c.env.OAUTH_CLIENT_SECRET,
      redirectUri: c.env.OAUTH_REDIRECT_URI,
      scopes: (c.env.OAUTH_SCOPES || "openid profile email offline_access")
        .split(/\s+/)
        .filter(Boolean),
      sessionCookieName: "notes_session",
      // sessionTtlSeconds: 7 * 24 * 60 * 60, // 默认 7 天
    },
  );
}

app.use("*", async (c, next) => {
  if (!PROTECTED_PATHS.some((pattern) => pattern.test(c.req.path))) {
    return next();
  }

  let auth;
  try {
    auth = await ssoFor(c).authenticate(c.req.raw);
  } catch (error) {
    console.error("SSO unavailable", error);
    return c.text("认证服务暂时不可用", 503);
  }

  if (!auth) {
    if (c.req.path.startsWith("/api/")) {
      return c.json({ error: "unauthorized" }, 401);
    }
    const returnTo = `${c.req.path}${new URL(c.req.url).search}`;
    return c.redirect(`/auth/login?return_to=${encodeURIComponent(returnTo)}`);
  }

  if (auth.setCookie) {
    // 令牌刚好自动刷新时，续期浏览器 Cookie
    c.header("Set-Cookie", auth.setCookie, { append: true });
  }
  c.set("user", auth.user);
  c.set("expiresAt", auth.expiresAt);
  await next();
});

// 发起登录：生成 state + PKCE，跳转认证中心
app.get("/auth/login", (c) => {
  const returnTo = normalizeReturnTo(c.req.query("return_to"), "/");
  return ssoFor(c).beginLogin(returnTo);
});

// 回调：校验 state、换令牌、创建本地服务端会话
app.get("/auth/callback", async (c) => {
  const result = await ssoFor(c).completeLogin(c.req.raw);

  if (!result.ok) {
    const response = c.text(`登录失败：${result.error}`, 400);
    for (const cookie of result.setCookies) {
      response.headers.append("Set-Cookie", cookie);
    }
    return response;
  }

  const response = c.redirect(result.returnTo, 303);
  for (const cookie of result.setCookies) {
    response.headers.append("Set-Cookie", cookie);
  }
  return response;
});

// 只退出当前应用；全局退出在认证中心的 /account
app.get("/auth/logout", async (c) => {
  const cookie = await ssoFor(c).logout(c.req.raw);
  const response = c.redirect("/", 303);
  response.headers.append("Set-Cookie", cookie);
  return response;
});

app.get("/admin", (c) => {
  const user = c.get("user");
  return c.html(`<h1>你好，${user.name ?? user.email}</h1>`);
});

app.get("/api/me", (c) =>
  c.json({
    user: c.get("user"),
    expires_at: c.get("expiresAt"),
  }),
);

export default app;
```

几个容易忽略的点：

- `beginLogin()` 直接返回完整的 302 响应（含 state Cookie），直接 `return` 即可。
- `completeLogin()` 与 `logout()` 返回 `Set-Cookie` 字符串数组/字符串，需要手动 append 到响应上。
- `authenticate()` 同时支持浏览器 Cookie 和 `Authorization: Bearer <access token>`；因此 `/api/me` 也可以被脚本直接调用。
- 认证服务不可用时应该返回 503，而不是把用户当成未登录并重定向，否则会造成循环。
- 未捕获的异常会表现为 500；不要把 raw token 写进错误页或日志。

## 5. 保护哪些路径

示例用显式白名单思路：只列出需要登录的前缀。

```ts
const PROTECTED_PATHS = [
  /^\/admin(?:\/|$)/,
  /^\/api\/private(?:\/|$)/,
  /^\/api\/me$/,
];
```

博客的公开文章 `/posts/*`、首页 `/`、公开 API `/api/public/*` 不在列表中，因此完全不需要认证。新增路由时只需改这里。

如果要“全站默认保护、少数公开”，改成公开白名单：

```ts
const PUBLIC_PATHS = [/^\/$/, /^\/posts(?:\/|$)/, /^\/auth\//];
app.use("*", async (c, next) => {
  if (PUBLIC_PATHS.some((pattern) => pattern.test(c.req.path))) {
    return next();
  }
  // ...鉴权逻辑
});
```

注意 `/auth/login`、`/auth/callback`、`/auth/logout` 必须永远公开，否则会无限重定向。

## 6. 用户信息、scope 与令牌

`authenticate()` 返回：

```ts
{
  user: {
    sub: string;       // 稳定的用户 ID
    email?: string;    // 仅在令牌含 email scope 时存在
    name?: string;     // 仅在令牌含 profile scope 时存在
    scope: string;     // 完整 scope 字符串
  };
  accessToken: string;
  expiresAt: number;   // 访问令牌过期时间（Unix 秒）
  setCookie?: string;  // 自动刷新后需要续期的会话 Cookie
}
```

- 业务逻辑请使用 `sub` 作为主键；邮箱可能变化，展示用即可。
- 如果页面要显示邮箱，注册客户端和请求 scope 都要包含 `email`，否则令牌里不会有。
- `offline_access` 决定是否签发刷新令牌。没有它时，访问令牌 15 分钟后过期，SDK 会清掉本地会话，用户需要重新经过 SSO（通常无需输密码）。
- 访问令牌的 `aud` 是当前 `client_id`；`/internal/validate` 会校验调用方传入的预期 client id。
- 不要把 access token 返回给前端，也不要写进 URL；SDK 把它保存在服务端 KV。

## 7. Consent 与 trusted 客户端

默认每个用户 + 每个客户端第一次授权时展示 Consent 页；“记住此应用”会保存 180 天，后续直接放行。请求新 scope 时会再次展示。

`--trusted` 跳过 Consent，适合完全自控的第一方应用。注册后也可以重新调用 `register-client` 并带 `--trusted` 切换。公共客户端（`--public`）通常也应配合 `--trusted`，否则首次仍需用户点击。

## 7.1 站点权限检查（可选）

每个客户端默认注册了 `admin:access` 权限，完整权限名为 `<client_id>:admin:access`。登录用户的访问令牌会携带该站点的 `permissions` 声明（SDK 已解析到 `user.permissions`），任意已登录用户仍可访问公开内容，但管理后台路由应检查权限：

```ts
import { hasPermission } from "@ohtoai/sso-client";

app.get("/admin", (c) => {
  const required = `${c.env.OAUTH_CLIENT_ID}:admin:access`;
  if (!hasPermission(c.get("user"), required)) {
    return c.text("Forbidden", 403);
  }
  // ...
});
```

- `hasPermission(user, key)` 只读令牌里的权限快照，不产生额外的 KV / 网络请求；
- 对删除、改设置等敏感写操作，可用 `await ssoFor(c).checkPermission(c.req.raw, required)` 实时查询用户当前权限组（多几次 KV 读，适合低频写操作）；
- 登录用户所属权限组由管理员在 SSO 管理台 `https://sso.ohtoai.top/console` 分配；权限变更后，SDK 会自动通过刷新令牌获得新的权限声明（受影响用户的刷新令牌会被主动撤销）。

## 8. 会话、刷新与退出

- 浏览器只保存一个随机 `HttpOnly` Cookie（默认 `sso_session` / 自定义的 `notes_session`）；令牌在业务 Worker 的 `SESSIONS` KV 中。
- 访问令牌剩余 30 秒时，SDK 会自动用刷新令牌换新，并轮换刷新令牌；会话 KV 的 TTL 与 Cookie Max-Age 会续期。
- 刷新失败、令牌被撤销或用户被重置密码时，SDK 删除本地会话并返回未登录；中间件会重新发起授权。
- `/auth/logout` 只清除当前应用的本地会话。要退出整个 SSO，请访问认证中心的 `/account` 并退出。
- 业务 Worker 之间不共享 Cookie；它们通过认证中心的 SSO 会话实现“登录一次，多处静默授权”。

## 9. 可选：本地 JWKS 验签

默认推荐 Service Binding + `/internal/validate`：能即时看到撤销名单，也无需管理公钥。若出于延迟考虑要本地验签：

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const jwks = createRemoteJWKSet(new URL(`${c.env.AUTH_ORIGIN}/jwks`));

const { payload } = await jwtVerify(token, jwks, {
  issuer: c.env.AUTH_ORIGIN,
  audience: c.env.OAUTH_CLIENT_ID,
  algorithms: ["ES256"],
});

if (payload.token_use !== "access") throw new Error("wrong token type");
```

注意：

- 本地验签**看不到** `/revoke` 的撤销名单和用户密码重置；需要即时注销的接口仍应调用 `/internal/validate`。
- 公钥缓存最长 5 分钟；轮换签名密钥后会有短暂失败窗口。
- 把 `createRemoteJWKSet` 放在模块顶层缓存，避免每个请求都拉 JWKS。

## 10. 验收清单

- [ ] `/authorize` 请求中的 `redirect_uri` 与注册值完全一致。
- [ ] `/auth/login` 设置了 state Cookie，`/auth/callback` 能校验通过。
- [ ] 回调后业务 Worker 的会话 Cookie 为 `HttpOnly`；生产环境有 `Secure`。
- [ ] 刷新页面仍保持登录，访问令牌过期后能自动刷新。
- [ ] 公开页面不触发登录跳转；受保护页面未登录会跳转。
- [ ] `/api/*` 未登录返回 401，而不是 HTML。
- [ ] 退出后受保护页面重新跳转登录。
- [ ] 认证中心 `/account` 能看到用户，并能全局退出。
- [ ] `INTERNAL_SECRET` 与认证中心一致；`/internal/validate` 返回 `active: true`。
- [ ] 重置该用户密码后，旧业务会话在下次请求时失效。

## 11. 排错

| 现象 | 排查 |
| --- | --- |
| `invalid_client` | `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET` 错误；客户端被轮换；发送了 Basic 又发送 body secret |
| `invalid_grant` | 回调地址不一致、授权码过期或重复使用、PKCE verifier 没存住 |
| `redirect_uri` 错误页 | 注册地址与请求地址不是逐字符一致（协议、端口、斜杠） |
| 403 / 503（校验端点） | `INTERNAL_SECRET` 不一致或认证服务不可用；SDK 会保留本地会话并返回 503 |
| `invalid_token` / 401 | `AUTH_ORIGIN` 与 ISSUER 不一致、令牌 audience 不是当前客户端、令牌已撤销 |
| 登录后回到应用又跳登录 | 回调地址域名/Cookie 域名不一致；浏览器阻止了第三方 Cookie；系统时间偏差 |
| 本地 Service Binding 一直 401 | 机器上残留了旧的 `sso-auth` wrangler dev 进程；确保同名 Worker 只有一个在运行 |
| 本地 Cookie 不生效 | 使用 `127.0.0.1` 或 `localhost` 时保持与 `.dev.vars` 中的 origin 完全一致；不要混用 |
| Consent 反复出现 | Cookie 被清除、scope 扩大，或客户端未加 `--trusted`；检查 KV 中 `consent:` 记录 |

需要协议细节时，直接查看：

- [`apps/auth/src/routes/authorize.ts`](../apps/auth/src/routes/authorize.ts)
- [`apps/auth/src/routes/token.ts`](../apps/auth/src/routes/token.ts)
- [`packages/sso-client/src/index.ts`](../packages/sso-client/src/index.ts)