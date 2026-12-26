# ohtoai SSO

在 Cloudflare Workers 上自托管 OAuth 2.1 / OpenID Connect 单点登录。

一个独立的授权服务器 Worker + 任意多个资源服务器 Worker。用户在认证中心登录一次，之后访问博客、音乐、网盘、图床等应用时，只需在首次使用时确认一次授权。没有独立服务器、没有 Docker、没有 Cloudflare Access，也不依赖任何第三方身份服务。

> 示例域名：`https://sso.ohtoai.top`（认证中心）与 `https://blog-demo.ohtoai.top`（示例博客）。换成你自己的域名时，请同步修改 `wrangler.jsonc`、`ISSUER` 和客户端回调地址。

## 特性

- **OAuth 2.1 授权码流程**：仅支持 `response_type=code`，所有客户端强制 PKCE（S256），机密客户端支持 `client_secret_basic` / `client_secret_post`。
- **OIDC**：Discovery、JWKS、ID Token、UserInfo；`iss` 与自定义域名严格一致。
- **登录与授权页**：邮箱 + 密码登录，以及 GitHub / Google / QQ 第三方登录（首次登录自动创建账户），Consent 页面支持“记住此应用”，账户中心与退出登录。
- **账户与登录方式分离**：账户以随机 `id` 为主键（即 OIDC `sub`），邮箱和第三方身份都是指向账户的索引；支持在账户中心绑定/解绑登录方式，以及显式合并两个账户。
- **本地模拟登录**：`ENVIRONMENT=development` 时提供模拟 GitHub / Google / QQ 登录，无需真实第三方应用即可测试注册、自动关联与账户合并。
- **令牌**：ES256 JWT 访问令牌（15 分钟）、刷新令牌（30 天，轮换）、撤销接口。
- **内部校验**：资源服务器通过 Service Binding 调用 `/internal/validate`，生产环境禁止回退到公网；接口另有共享密钥保护。
- **资源服务器 SDK**：`@ohtoai/sso-client` 封装登录、回调、服务端会话、自动刷新、令牌校验与退出。
- **管理能力**：管理 API + CLI 脚本（创建用户、分配权限组、注册客户端、生成密钥）+ `/console` 网页管理台。
- **权限管理**：权限组支持多父继承与通配符，账户属于一个组；站点注册 `站点:资源:动作` 权限 key（默认 `admin:access`），SSO 在访问令牌中下发该站点的完整权限声明，SDK 提供 `hasPermission` 与高危操作实时 `checkPermission`。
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

### 本地试用第三方登录

本地 `.dev.vars` 默认带有 `ENVIRONMENT=development`，此时登录页会出现“本地模拟 GitHub / Google / QQ 登录”入口，可以直接测试：

- 首次用任意模拟身份登录 → 自动创建账户并在账户中心显示该登录方式；
- GitHub 与 Google 使用**同一个已验证邮箱** → 自动关联到同一个账户；
- QQ 不提供邮箱 → 默认创建独立账户，可在账户中心绑定其他方式；
- 在账户中心绑定一个已属于其他账户的第三方身份 → 提示确认合并两个账户；
- 绑定/解绑登录方式、输入另一账户邮箱密码合并账户。

也可以配置真实第三方登录（在 `apps/auth/.dev.vars` 中加入并重启 `dev:auth`）：

```text
# GitHub OAuth App
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
# Google OAuth 2.0 Client
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
# QQ 互联
QQ_APP_ID=...
QQ_APP_KEY=...
```

回调地址分别为：

```text
http://127.0.0.1:8789/auth/github/callback
http://127.0.0.1:8789/auth/google/callback
http://127.0.0.1:8789/auth/qq/callback
```

只有同时配置了某个 Provider 的 id 与 secret，登录页才会显示对应入口。生产环境把 ISSUER 换成正式域名后，回调地址改为 `https://sso.ohtoai.top/auth/<provider>/callback`。

> 如果重新执行 `npm run dev:seed`，client secret 会轮换；已经启动的 `dev:blog` 需要重启才能读到新值。

> `npm run test:e2e` 会在本地 KV 里留下测试账户和 `e2e-*` 客户端；试用前可执行 `npm run dev:reset` 清理（保留 `admin@local.test` 和 `blog` 客户端，需要 `dev:auth` 正在运行）。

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
| GET | `/auth/:provider/start` | 发起 GitHub / Google / QQ 登录（`provider` = `github` / `google` / `qq`） |
| GET | `/auth/:provider/callback` | 第三方登录回调 |
| POST | `/account/link/:provider` | 已登录账户绑定第三方登录方式（CSRF 保护） |
| POST | `/account/unlink` | 解绑登录方式（至少保留一种凭据） |
| POST | `/account/merge` | 输入另一账户邮箱密码并将其合并到当前账户 |
| POST | `/account/merge/confirm` | 确认合并与当前账户冲突的第三方身份所属账户 |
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
| GET/POST | `/admin/users` | 列出 / 创建用户或重置密码（可带 `group_id`） |
| DELETE | `/admin/users/:user_id` | 删除账户及其登录方式、会话与授权 |
| POST | `/admin/users/:user_id/group` | 修改账户所属权限组（`{ group_id }`） |
| POST | `/admin/users/merge` | 管理员将 `from` 账户合并进 `to` 账户（`{ from, to }`） |
| GET/POST | `/admin/groups` | 列出 / 创建权限组 |
| PATCH/DELETE | `/admin/groups/:group_id` | 更新 / 删除权限组 |
| GET | `/console` | SSO 管理台（需要 `sso:admin` 权限的 SSO 会话） |
| POST | `/internal/check-permission` | 内部实时权限检查（Bearer 令牌 + `X-Internal-Secret`） |
| POST | `/internal/user-permission` | 内部按用户 ID 实时查询站点权限（`X-Internal-Secret`） |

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
- 第三方登录：一次性 `state`（KV + HttpOnly Cookie 双重校验）、Google 校验 `id_token` 签名/nonce/audience 并要求 `email_verified`，GitHub 只采信已验证邮箱；QQ 不提供邮箱，账户可无邮箱。
- 账户绑定需要已登录会话 + CSRF；绑定到其他账户的第三方身份不会静默合并，必须显式确认；解绑时至少保留一种登录凭据。
- 本地模拟登录仅在 `ENVIRONMENT=development` 时启用，生产部署不设置该变量即关闭。

## 第三方登录与账户模型

KV 键布局：

```text
user:<accountId>               账户主数据（accountId 即 OIDC sub，永不变）
email:<normalized email>       邮箱 → accountId 索引（可选，唯一）
identity:<provider>:<subject>  第三方身份 → accountId 索引
```

登录解析顺序：

1. `identity:<provider>:<subject>` 命中 → 登录对应账户；
2. 未命中且 Provider 返回**已验证邮箱**，`email:<email>` 命中 → 自动绑定到该账户；
3. 都不命中 → 新建账户（登录即注册）。

合并规则：存活账户保留自己的 `sub`；被合并账户的 identities、邮箱（存活账户没有邮箱时）、密码（存活账户没有密码时）和已记住的 Consent 移到存活账户；被合并账户的会话、授权码、刷新令牌和账户记录会被删除。下游资源服务器本地会话里缓存的旧 `sub` 无法被立即改写，会在令牌过期或刷新失败后随重新登录切换。

旧版本以 `user:<email>` 存储的账户会在首次按邮箱查询或列出用户时自动迁移到 `user:<accountId>` + `email:` 索引，`id` / `sub` 保持不变。

## 权限管理

权限 key 全名为 `站点:资源:动作`（如 `blog:admin:access`）。每个客户端默认注册一个 `admin:access` 权限，完整名为 `<client_id>:admin:access`，可通过管理台或 `register-client --permission` 增加/修改。

KV 键布局：

```text
group:<groupId>   权限组：{ name, parentIds[], permissions[], builtIn? }
                   permissions 支持完整 key 与通配符 *、站点:*、站点:资源:*
user:<accountId>  账户：groupId 字段（单组，默认 default）
```

- 权限组可继承多个父组（DAG，写入时环检测 + 深度上限）；账户有效权限 = 自身组 ∪ 所有祖先组。
- 内置组：`default`（无权限，新账户默认）与 `super-admin`（`*`）；内置组不可修改/删除。
- `/authorize` 与 `/token` 正常签发时，SSO 把该站点实际拥有的具体权限展开写入访问令牌的 `permissions` 声明；`/internal/validate` 直接返回，不增加 KV 读。
- SDK：`hasPermission(user, "blog:admin:access")` 检查令牌里的权限（零额外 KV/网络）；`await sso.checkPermission(request, "blog:admin:access")` 实时查权限组（只有高危写操作建议使用，多几次 KV 读）。
- 修改账户权限组或权限组继承/权限时，会撤销受影响账户的 refresh tokens；已签发的访问令牌最长 15 分钟内随过期/刷新更新。
- `/console` 管理台：权限组（继承与权限勾选）、用户（搜索与分配权限组）、站点权限（编辑权限 key），需要账户拥有 `sso:admin` 权限（`super-admin` 组的 `*` 自动包含）。
- 升级到带权限版本后，已有账户默认落入 `default` 组（没有任何站点权限）。先用管理员 Token 把管理员账户放进 `super-admin`：

```bash
npm run set-user-group -- --origin https://sso.ohtoai.top --admin-token "$ADMIN_TOKEN" \
  --email you@example.com --group super-admin
```

然后访问 `https://sso.ohtoai.top/console`，为需要进入某个管理后台的账户创建权限组并分配。

业务站点侧示例（示例博客 `/admin` 已这样实现）：

```ts
import { hasPermission } from "@ohtoai/sso-client";
const required = `${c.env.OAUTH_CLIENT_ID}:admin:access`;
if (!hasPermission(c.get("user"), required)) return c.text("Forbidden", 403);
```

## 已知边界

- **KV 是最终一致的**。授权码 5 分钟有效、签发后通常紧接着在同一边缘换取，个人使用足够。若要求跨全球严格的一次性原子消费，应把授权码/刷新令牌迁到 Durable Objects。
- 通过 JWKS 在本地验签看不到撤销名单。需要即时撤销能力时，请使用 `/internal/validate`（示例 SDK 默认如此）。
- 全局退出只清除 SSO 会话，不会远程清除各业务 Worker 已建立的本地会话；它们会随过期或各自退出而失效。
- 管理端没有网页 UI，只有 Bearer Token 保护的 JSON API 与 CLI；没有找回密码与 MFA。密码重置由管理员执行。
- 第三方登录即注册：启用任一 Provider 后，任何拥有该平台账号的人都能创建 SSO 账户。若只想允许特定用户，请只启用受控 Provider，或后续在解析逻辑中加入邮箱/身份白名单；`trusted` 客户端会自动授权，需确认哪些应用可以这样信任所有已注册用户。
- 第三方登录依赖 KV 的最终一致性，同一已验证邮箱并发首次注册可能产生重复账户（个人规模可接受）；遇到时可在账户中心显式合并。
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
| `npm run dev:reset` | 删除本地测试账户与测试客户端（保留 seed 管理员和 blog 客户端） |
| `npm run set-user-group -- --email … --group …` | 把账户分配到指定权限组（管理员 API） |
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