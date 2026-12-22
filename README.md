# ohtoai SSO

在 Cloudflare Workers 上自托管 OAuth 2.1 / OpenID Connect 单点登录。

一个独立的授权服务器 Worker + 任意多个资源服务器 Worker。用户在认证中心登录一次，之后访问博客、音乐、网盘、图床等应用时，只需在首次使用时确认一次授权。没有独立服务器、没有 Docker、没有 Cloudflare Access，也不依赖任何第三方身份服务。

> 示例域名：`https://sso.ohtoai.top`（认证中心）与 `https://blog-demo.ohtoai.top`（示例博客）。换成你自己的域名时，请同步修改 `wrangler.jsonc`、`ISSUER` 和客户端回调地址。

## 特性

- **OAuth 2.1 授权码流程**：仅支持 `response_type=code`，所有客户端强制 PKCE（S256），机密客户端支持 `client_secret_basic` / `client_secret_post`。
- **OIDC**：Discovery、JWKS、ID Token、UserInfo；`iss` 与自定义域名严格一致。
- **登录与授权页**：邮箱 + 密码登录，Consent 页面支持“记住此应用”，账户中心与退出登录。
- **令牌**：ES256 JWT 访问令牌（15 分钟）、刷新令牌（30 天，轮换）、撤销接口。
- **内部校验**：资源服务器通过 Service Binding 调用 `/internal/validate`，生产环境禁止回退到公网；接口另有共享密钥保护。
- **资源服务器 SDK**：`@ohtoai/sso-client` 封装登录、回调、服务端会话、自动刷新、令牌校验与退出。
- **管理能力**：管理 API + 三个 CLI 脚本：创建用户、注册客户端、生成密钥。
- **安全默认值**：HttpOnly/SameSite Cookie、CSRF 双提交、严格 CSP、登录限流、密码 PBKDF2、客户端密钥只存哈希、授权码一次性、刷新令牌轮换。
- **零运行时依赖蔓延**：授权服务器只依赖 Hono 与 jose；用户数据全部在 KV。

## 架构

```text
                      ① 访问受保护页面
┌──────────┐  ───────────────────────────────►  ┌──────────────────┐
│  浏览器   │                                    │   博客 Worker     │
│          │  ◄── 302 /auth/login?return_to=…   │  (资源服务器)     │
│          │                                    │                  │
│          │  ② 重定向 /authorize                │  KV: 本地会话     │
│          │  ───────────────────────────────►  └─────────┬────────┘
│          │                                             │
│          │        ┌────────────────────────┐            │ ④ /token
│          │  ③     │   sso-auth Worker      │ ◄──────────┘   (Service Binding)
│          │ ◄─────►│   登录 / Consent       │
│          │        │   KV: 用户 / 客户端 /   │
│          │        │      会话 / 授权码 /    │
│          │        │      刷新令牌 / 授权    │
│          │        └───────────┬────────────┘
│          │                    │ ⑤ /internal/validate
│          │  ⑥ callback?code   │    (Service Binding，带共享密钥)
│          │ ◄──────────────────┘
└──────────┘
```

1. 浏览器访问业务 Worker 的受保护路由，没有本地会话。
2. 业务 Worker 跳转到自己的 `/auth/login`，生成 `state` + PKCE，再跳转授权服务器 `/authorize`。
3. 授权服务器检查自己的 SSO 会话；没有则展示登录页，有则按需展示 Consent 页。
4. 授权服务器带着授权码重定向回业务 Worker 的 callback；业务 Worker 在服务端用授权码 + `code_verifier` 换令牌（优先 Service Binding）。
5. 业务 Worker 把令牌与用户信息存进自己的 KV，浏览器只拿到一个不可读的随机会话 ID。
6. 后续请求由业务 Worker 读取本地会话，通过 Service Binding 调用 `/internal/validate` 确认令牌仍有效，并把用户信息注入请求上下文。

## 目录

```text
apps/auth/                授权服务器 Worker（OAuth/OIDC + 登录 + 管理 API）
apps/blog/                示例资源服务器（博客）与接入代码
packages/sso-client/      资源服务器 SDK
scripts/                  本地初始化、种子数据、CLI、E2E 测试
docs/deploy.md            从零部署说明
docs/integrate.md         新增服务接入指南
```

## 本地跑起来

要求 Node.js >= 22.12（Wrangler 4 的要求）。

```bash
npm install
npm run dev:init          # 生成 apps/*/.dev.vars（随机密钥，仅本地使用）
npm run dev:auth          # 终端 1：http://127.0.0.1:8789
npm run dev:seed          # 终端 2：创建本地用户 + blog 客户端，写入 client secret
npm run dev:blog          # 终端 3：http://127.0.0.1:8790
```

打开 <http://127.0.0.1:8790/admin>，使用：

```text
邮箱：admin@local.test
密码：dev-password-123
```

首次会跳到认证中心登录并展示 Consent；之后同一 SSO 会话下会自动完成。跑完整套协议与博客接入测试（需要两个 dev server 都在运行）：

```bash
npm run test:e2e
```

> 如果重新执行 `npm run dev:seed`，client secret 会轮换；已经启动的 `dev:blog` 需要重启才能读到新值。

> 本地统一使用 `127.0.0.1` 而不是 `localhost`：Wrangler 默认绑定 IPv4，而 `localhost` 可能先解析到 IPv6，命中机器上的其他服务。如果 8789/8790 被占用，请同时修改 `apps/*/package.json` 的端口、`.dev.vars` 里的地址、注册的回调地址与 `dev-init.mjs` 的默认值。

## 部署

完整步骤见 [docs/deploy.md](docs/deploy.md)，核心顺序：

1. 创建两个 KV namespace，把 id 填进各自的 `wrangler.jsonc`。
2. 把 `apps/auth/wrangler.jsonc` 的 `ISSUER` 和自定义域名改成你的认证域名（两者必须完全一致）。
3. `npm run gen-keys` 生成密钥；用 `wrangler secret put` 设置 `SIGNING_KEY_JWK`、`INTERNAL_SECRET`、`ADMIN_TOKEN`。
4. `npm run deploy:auth`，访问 `/health` 确认全部为 `true`。
5. 用 `npm run create-user` 创建用户；用 `npm run register-client` 注册业务 Worker，保存只显示一次的 `client_secret`。
6. 配置业务 Worker 的 Service Binding、KV、环境变量和密钥，部署后用浏览器走一遍 `/admin` 登录。

新增一个业务 Worker 见 [docs/integrate.md](docs/integrate.md)。

## 端点

认证中心（以 `ISSUER` 为前缀）：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/authorize` | 授权码流程入口，展示登录或 Consent 页 |
| POST | `/login` | 邮箱密码登录（CSRF 保护） |
| POST | `/consent` | 确认或拒绝授权（CSRF 保护） |
| POST | `/token` | 授权码 / 刷新令牌换取令牌 |
| POST | `/revoke` | RFC 7009 撤销刷新令牌或访问令牌 |
| GET/POST | `/userinfo` | OIDC UserInfo |
| POST | `/internal/validate` | 内部令牌校验（`X-Internal-Secret`） |
| GET | `/.well-known/openid-configuration` | OIDC Discovery |
| GET | `/.well-known/oauth-authorization-server` | OAuth AS Metadata |
| GET | `/jwks` | ES256 公钥 |
| GET | `/health` | 配置与密钥自检 |
| GET | `/account` | 账户中心（SSO 会话） |
| GET/POST | `/logout` | 确认退出 / 清除 SSO 会话 |
| GET/POST | `/admin/clients` | 列出 / 注册或更新客户端（Bearer `ADMIN_TOKEN`） |
| DELETE | `/admin/clients/:id` | 删除客户端 |
| GET/POST | `/admin/users` | 列出 / 创建用户或重置密码 |

### Scopes

| Scope | 作用 |
| --- | --- |
| `openid` | 签发 ID Token，允许调用 UserInfo |
| `profile` | 在令牌与 UserInfo 中包含 `name` |
| `email` | 在令牌与 UserInfo 中包含 `email` / `email_verified` |
| `offline_access` | 签发刷新令牌 |

客户端必须在其注册的 `scopes` 中包含请求的 scope；访问令牌的 `aud` 是 `client_id`。

### 令牌与生命周期

| 项目 | 默认值 |
| --- | --- |
| 访问令牌 | 15 分钟，ES256 JWT |
| ID Token | 15 分钟 |
| 授权码 | 5 分钟，一次性 |
| 刷新令牌 | 30 天，每次使用后轮换 |
| SSO 浏览器会话 | 30 天（KV + HttpOnly Cookie） |
| Consent 记忆 | 180 天 |
| 业务 Worker 本地会话 | 7 天（可在 `SsoClient` 配置） |
| 登录失败限制 | 10 次 / 15 分钟 / IP（尽力而为） |

访问令牌声明包括 `iss`、`sub`、`aud`、`client_id`、`scope`、`iat`、`exp`、`jti`、`token_use=access`，以及按 scope 裁剪的 `email` / `name`。

## 安全设计

- 授权码绑定 `client_id`、`redirect_uri`、PKCE challenge、用户与 scope；换取后立即删除。所有客户端都必须使用 PKCE。
- `redirect_uri` 必须与注册值逐字符一致；登录后的 `return_to` 只允许同源相对路径。
- 密码使用 PBKDF2-SHA256（100,000 次、独立盐），未知邮箱也会执行等价计算以减小时序差异。
- 客户端密钥只保存 SHA-256 哈希；授权服务器不保存明文 secret。
- 刷新令牌存储哈希，使用即轮换；撤销后立即失效。
- 登录/Consent/退出表单均有 CSRF Cookie + hidden token + Origin 校验。
- 会话 Cookie 为 `HttpOnly` + `SameSite=Lax`；HTTPS 下自动加 `Secure`。
- 页面带严格 CSP、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`nosniff`。
- `/internal/validate` 首先检查共享密钥，再校验 JWT 签名、issuer、audience、`token_use` 与撤销名单。
- 管理 API 只接受高熵 `ADMIN_TOKEN`；管理操作不暴露密码哈希。

## 已知边界

- **KV 是最终一致的**。授权码 5 分钟有效、签发后通常紧接着在同一边缘换取，个人使用足够。若要求跨全球严格的一次性原子消费，应把授权码/刷新令牌迁到 Durable Objects。
- 通过 JWKS 在本地验签看不到撤销名单。需要即时撤销能力时，请使用 `/internal/validate`（示例 SDK 默认如此）。
- 全局退出只清除 SSO 会话，不会远程清除各业务 Worker 已建立的本地会话；它们会随过期或各自退出而失效。
- 管理端没有网页 UI，只有 Bearer Token 保护的 JSON API 与 CLI；也没有开放注册、找回密码、MFA。密码重置由管理员执行。
- PBKDF2 在登录时会消耗几十毫秒 CPU。免费 Workers 计划的 10ms CPU 限制可能不够；建议使用 Workers Paid 计划。
- 未实现 RP-Initiated Logout、动态客户端注册、JARM、PAR 等扩展。
- 签发密钥为单密钥，没有多密钥重叠轮换；轮换后旧访问令牌会在最长 15 分钟内失效。

## 为什么不用 `@cloudflare/workers-oauth-provider`

该库主要面向 MCP 资源服务器的授权场景，协议模型和端点集合与这里的“独立 OIDC 认证中心 + 多个业务 Worker + 预注册客户端 + 登录/Consent/账户中心”并不完全贴合。本项目只需要 Hono 与 jose，自行实现授权码、PKCE、刷新、撤销和内部校验，端点、声明、错误处理和部署方式都可控，也便于阅读与二次开发。

## 常用命令

| 命令 | 说明 |
| --- | --- |
| `npm run dev:init` | 生成本地 `.dev.vars`（已有文件不覆盖） |
| `npm run dev:auth` | 本地启动认证中心（8789） |
| `npm run dev:seed` | 创建本地用户与 blog 客户端 |
| `npm run dev:blog` | 本地启动博客（8790） |
| `npm run test:e2e` | 50+ 项本地端到端检查 |
| `npm run gen-keys` | 生成生产用 ES256 私钥与随机密钥 |
| `npm run create-user -- …` | 创建用户或重置密码 |
| `npm run register-client -- …` | 注册 / 更新 OAuth 客户端 |
| `npm run typecheck` | 三个 workspace 的 TypeScript 检查 |
| `npm run deploy:auth` / `deploy:blog` | 部署对应 Worker |

## 文档

- [部署说明](docs/deploy.md)
- [新增服务接入指南](docs/integrate.md)