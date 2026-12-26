# 部署说明

本文以 `sso.ohtoai.top`（认证中心）和 `blog-demo.ohtoai.top`（示例博客）为例。换成自己的域名时，需要同步修改四处：

1. `apps/auth/wrangler.jsonc` 的 `ISSUER` 与 `routes`；
2. `apps/blog/wrangler.jsonc` 的 `routes`、`AUTH_ORIGIN`、`OAUTH_REDIRECT_URI`；
3. 注册客户端时的 `--redirect-uri`；
4. 各 Worker 的 KV namespace id 与 Secret。

## 0. 前置条件

- 一个 Cloudflare 账户，域名所在 zone 已接入 Cloudflare。
- Node.js >= 22.12（Wrangler 4.160 的要求）。
- 已执行 `npx wrangler login`。
- 建议使用 Workers Paid 计划：登录密码哈希使用 PBKDF2 100,000 次迭代，免费计划的 10ms CPU 限制可能不够。

```bash
npm install
npx wrangler login
```

## 1. 创建 KV namespace

认证中心：

```bash
cd apps/auth
npx wrangler kv namespace create OAUTH_KV
```

输出中的 `id = "..."` 填到 `apps/auth/wrangler.jsonc`：

```jsonc
"kv_namespaces": [
  { "binding": "OAUTH_KV", "id": "真实 id" }
]
```

示例博客：

```bash
cd ../blog
npx wrangler kv namespace create BLOG_SESSIONS
```

填写到 `apps/blog/wrangler.jsonc` 的 `SESSIONS` binding。每个业务 Worker 都需要自己的会话 KV；不要复用认证中心的 `OAUTH_KV`。

## 2. 配置认证域名与 issuer

编辑 `apps/auth/wrangler.jsonc`：

```jsonc
"workers_dev": false,
"routes": [{ "pattern": "sso.ohtoai.top", "custom_domain": true }],
"vars": { "ISSUER": "https://sso.ohtoai.top" }
```

要求：

- `ISSUER` 必须是完整的公开 origin，**不带结尾斜杠**，协议为 `https`。
- `ISSUER` 的主机名与 `routes.pattern` 必须完全一致。
- 不要在后期随意更换域名；issuer 变化会让所有已签发令牌、Discovery 缓存和已注册回调失效。
- `workers_dev: false` 可以避免同一套服务从 workers.dev 另一个 origin 被访问，减少 issuer 混乱。

如果只想先试用 workers.dev：将 `workers_dev` 设为 `true`，删除 `routes`，把 `ISSUER` 改成 `https://sso-auth.<你的子域>.workers.dev`。正式使用前换回自定义域名，并重新登录所有应用。

## 3. 生成并设置密钥

在仓库根目录：

```bash
npm run gen-keys
```

输出包含三段一次性密钥：

- `SIGNING_KEY_JWK`：ES256 私钥 JWK（一行 JSON，内含 `kid`）。
- `INTERNAL_SECRET`：内部校验接口共享密钥。
- `ADMIN_TOKEN`：管理 API 的 Bearer Token。

立即把三者保存到密码管理器。然后：

```bash
cd apps/auth
npx wrangler secret put SIGNING_KEY_JWK
# 粘贴一整行 JSON，回车
npx wrangler secret put INTERNAL_SECRET
npx wrangler secret put ADMIN_TOKEN
```

非交互式写法（注意会留在 shell history）：

```bash
printf '%s' '<SIGNING_KEY_JWK_JSON>' | npx wrangler secret put SIGNING_KEY_JWK
```

`SIGNING_KEY_JWK` 必须是 P-256 私钥，包含 `kty=EC`、`crv=P-256`、`d`、`x`、`y`、`kid`。`npm run gen-keys` 生成的值可直接使用；不要自己拼一个缺字段的 JWK。

### 3.1 可选：配置第三方登录

不配置任何第三方登录时，认证中心只提供邮箱密码登录。按需设置以下 Secret（成对出现才会启用对应 Provider）：

```bash
cd apps/auth
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put QQ_APP_ID
npx wrangler secret put QQ_APP_KEY
```

在各平台的开发者后台登记的回调地址：

```text
https://sso.ohtoai.top/auth/github/callback
https://sso.ohtoai.top/auth/google/callback
https://sso.ohtoai.top/auth/qq/callback
```

说明：

- GitHub 需要 `read:user user:email` 权限，认证中心只采信已验证邮箱；
- Google 走 OIDC，认证中心会校验 `id_token` 的签名、`aud`、`nonce` 和 `email_verified`；
- QQ 互联不提供邮箱，首次 QQ 登录创建的账户没有邮箱，之后可在账户中心绑定其他登录方式；QQ 应用需审核通过并登记回调域名；
- **不要在生产环境设置 `ENVIRONMENT=development`**，本地模拟登录仅在该值下启用；
- 第三方登录即注册：启用 Provider 后，任何拥有该平台账号的用户都能创建 SSO 账户，请结合业务应用的授权策略使用。

## 4. 部署认证中心

```bash
cd apps/auth
npx wrangler deploy
```

或从根目录：

```bash
npm run deploy:auth
```

首次部署会为 `sso.ohtoai.top` 创建自定义域名与 DNS 记录。完成后检查：

```bash
curl -s https://sso.ohtoai.top/health
```

期望：

```json
{
  "ok": true,
  "issuer": "https://sso.ohtoai.top",
  "checks": {
    "issuer": true,
    "kv": true,
    "signing_key": true,
    "internal_secret": true,
    "admin_token": true
  }
}
```

任一为 `false` 时不要继续：

| 字段 | 检查 |
| --- | --- |
| `issuer` | `ISSUER` 是否为空 |
| `kv` | KV binding 是否存在 |
| `signing_key` | Secret 是否为合法 ES256 私钥 JWK |
| `internal_secret` | Secret 是否设置 |
| `admin_token` | Secret 是否设置 |

再确认 Discovery 与 JWKS：

```bash
curl -s https://sso.ohtoai.top/.well-known/openid-configuration
curl -s https://sso.ohtoai.top/jwks
```

Discovery 的 `issuer` 必须与 `ISSUER` 一致。JWKS 只应包含公钥字段（`kty`、`crv`、`x`、`y`、`kid`、`alg`、`use`），不能出现 `d`。

## 5. 创建第一个用户

在设置 `ADMIN_TOKEN` 的同一个 shell 中：

```bash
# Bash / Git Bash
export SSO_ADMIN_TOKEN='第 3 步生成的 ADMIN_TOKEN'

# PowerShell
# $env:SSO_ADMIN_TOKEN = "第 3 步生成的 ADMIN_TOKEN"

npm run create-user -- \
  --origin https://sso.ohtoai.top \
  --email you@example.com \
  --name "Ohto" \
  --group super-admin
```

脚本会以隐藏输入的方式要求密码（至少 10 位）。也可以显式传 `--password`，但不建议，因为会进入 shell history。

说明：

- 对同一个邮箱再次执行会**重置密码**。
- 重置密码会自动清除该用户的 SSO 会话与刷新令牌。
- 用户 ID 是不可猜测的随机值，作为 OIDC `sub`；`sub` 不会随邮箱变化。
- 管理端没有公开注册入口；后续用户都用这个脚本创建。
- `--group super-admin` 让该账户拥有所有站点权限和 `/console` 管理台权限；不传则进入 `default` 组（无任何权限）。
- **从旧版本升级**：已有账户会默认落入 `default` 组。先执行下面的命令把管理员账户放进 `super-admin`，否则升级后连管理后台都进不去：

```bash
npm run set-user-group -- \
  --origin https://sso.ohtoai.top \
  --admin-token "$SSO_ADMIN_TOKEN" \
  --email you@example.com \
  --group super-admin
```

之后用 SSO 登录即可访问 `https://sso.ohtoai.top/console` 管理权限组、用户分组和各站点的权限 key。权限组支持多父继承和通配符（`*`、`blog:*`、`blog:admin:*`）。每个客户端默认注册 `<client_id>:admin:access`，站点管理后台应检查该权限（见 [integrate.md](integrate.md)）。

## 6. 注册业务客户端

为示例博客注册客户端：

```bash
npm run register-client -- \
  --origin https://sso.ohtoai.top \
  --client-id blog \
  --name "博客" \
  --redirect-uri https://blog-demo.ohtoai.top/auth/callback \
  --scope "openid profile email offline_access"
```

不传 `--permission` 时客户端自动注册默认权限 `admin:access`（完整名 `<client_id>:admin:access`）；需要更多权限 key 时可用 `--permission resource:action=显示名称` 重复指定，注册后也可在 `/console` 的“站点权限”页面编辑。

输出示例：

```text
Created client: blog
  ...
  client_secret: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

This secret is shown only once. ...
```

`client_secret` **只显示一次**，请立即保存。丢失或泄漏时用 `--rotate-secret` 重新生成：

```bash
npm run register-client -- --origin ... --client-id blog \
  --redirect-uri https://blog-demo.ohtoai.top/auth/callback --rotate-secret
```

其他参数：

- `--public`：公共客户端，不生成 secret，强制 PKCE。适合无法安全保存 secret 的客户端。注意当前 `/token` 未开放 CORS，纯浏览器 SPA 需要改用 BFF，或自行给令牌端点增加受控的 CORS。
- `--trusted`：第一方应用，跳过 Consent 页面。只对你自己完全控制的应用使用。
- 一个业务 Worker 建议有一个稳定的 `client_id`；回调地址可以注册多个（例如生产 + 本地开发），但请求时必须逐字符匹配其中之一。

## 7. 配置并部署示例博客

编辑 `apps/blog/wrangler.jsonc`：

```jsonc
"routes": [{ "pattern": "blog-demo.ohtoai.top", "custom_domain": true }],
"vars": {
  "AUTH_ORIGIN": "https://sso.ohtoai.top",
  "OAUTH_CLIENT_ID": "blog",
  "OAUTH_REDIRECT_URI": "https://blog-demo.ohtoai.top/auth/callback",
  "OAUTH_SCOPES": "openid profile email offline_access"
},
"services": [{ "binding": "AUTH", "service": "sso-auth" }],
"kv_namespaces": [
  { "binding": "SESSIONS", "id": "第 1 步的 BLOG_SESSIONS id" }
]
```

注意：

- `services[].service` 必须等于认证 Worker 的 `name`（`sso-auth`），且两个 Worker 在同一个 Cloudflare 账户。
- `OAUTH_REDIRECT_URI` 必须与注册时的 `--redirect-uri` 完全一致，包括协议、端口和结尾斜杠。
- 如果博客使用已有的 Worker，把 `name`/`main`/域名换成你的项目即可；核心是 Service Binding、KV 和四个变量。

设置两个 Secret：

```bash
cd apps/blog
npx wrangler secret put OAUTH_CLIENT_SECRET
# 粘贴第 6 步返回的 client_secret

npx wrangler secret put INTERNAL_SECRET
# 粘贴第 3 步的 INTERNAL_SECRET，必须与认证中心一致
```

部署：

```bash
npx wrangler deploy
# 或从根目录：npm run deploy:blog
```

## 8. 验收

1. 打开 `https://blog-demo.ohtoai.top/`：公开文章应直接可访问。
2. 打开 `https://blog-demo.ohtoai.top/admin`：应跳转到 `https://sso.ohtoai.top/authorize?...`。
3. 输入第 5 步创建的用户：首次应看到 Consent 页面，点“允许访问”。
4. 回到博客 `/admin`，页面应显示 SSO 邮箱与 `sub`。
5. 点“退出博客”应清除博客会话；再次访问 `/admin` 会重新走授权（若 SSO 会话仍在，通常只需极短时间自动完成）。
6. 打开 `https://sso.ohtoai.top/account`，可查看 SSO 会话并退出全局登录。
7. 用浏览器开发者工具确认：
   - 回调地址里只有 `code` 与 `state`，没有 access token；
   - `blog_session` 与 `sso_session` 均为 `HttpOnly`；
   - HTTPS 下 Cookie 带 `Secure`。

## 9. 运维与轮换

### 重置用户密码

```bash
npm run create-user -- --origin https://sso.ohtoai.top --email you@example.com
```

会同时撤销该用户的 SSO 会话与刷新令牌；已签发的访问令牌最长 15 分钟后失效。

### 轮换 ADMIN_TOKEN

```bash
cd apps/auth
npx wrangler secret put ADMIN_TOKEN
```

更新你本地脚本环境里的 `SSO_ADMIN_TOKEN` 即可。旧 token 立即失效。

### 轮换 INTERNAL_SECRET

需要同时更新认证中心和**所有**资源服务器：

```bash
cd apps/auth && npx wrangler secret put INTERNAL_SECRET
cd ../blog && npx wrangler secret put INTERNAL_SECRET
```

两者未同时更新期间，资源服务器的校验会失败，用户可能被要求重新登录。建议在低峰期一次性完成。

### 轮换签名密钥

```bash
npm run gen-keys   # 只取 SIGNING_KEY_JWK
cd apps/auth
npx wrangler secret put SIGNING_KEY_JWK
```

当前实现只有一个 active key：

- 旧访问令牌/ID Token 会在最长 15 分钟内陆续失效；
- 使用 `/internal/validate` 的资源服务器立即使用新公钥；
- 自行缓存 JWKS 的客户端最长 5 分钟后才拿到新公钥，期间校验可能失败；
- 刷新令牌仍可用，刷新后会拿到新密钥签发的访问令牌。

建议低峰期操作，或后续扩展 JWKS 支持双密钥重叠。

### 备份

用户、客户端、Consent 都只存在 KV 中。至少要保存好：

- 每个客户端的 `client_secret`（服务器上只有哈希，丢了只能轮换）；
- `ADMIN_TOKEN`、`SIGNING_KEY_JWK`、`INTERNAL_SECRET`；
- 用户可以通过 `create-user` 重置密码，不必备份明文密码。

需要完整备份时，可通过 Cloudflare API 导出 KV；Wrangler 也提供 `wrangler kv bulk get`（open beta），使用前先确认当前版本的行为。

## 10. 生产检查清单

- [ ] `ISSUER` 与自定义域名完全一致，HTTPS，无结尾斜杠。
- [ ] `/health` 五项全部为 `true`。
- [ ] `SIGNING_KEY_JWK` 是 `gen-keys` 生成的有效私钥，且没有提交到仓库。
- [ ] `.dev.vars` 只存在于本地，已被 `.gitignore` 忽略。
- [ ] KV id 已替换两个占位值。
- [ ] 认证 Worker 与业务 Worker 在同一账户，Service Binding 的 `service` 名称正确。
- [ ] 所有资源服务器的 `INTERNAL_SECRET` 与认证中心一致。
- [ ] `ADMIN_TOKEN` 为高熵随机值，存放在密码管理器。
- [ ] 注册的回调地址与实际 `OAUTH_REDIRECT_URI` 逐字符一致。
- [ ] 用浏览器完整走通登录、Consent、后台访问、退出、密码重置。
- [ ] 确认 `workers_dev` 已关闭，避免从第二个 origin 访问认证中心。

## 常见部署错误

| 现象 | 原因 |
| --- | --- |
| `/health` 的 `signing_key=false` | `SIGNING_KEY_JWK` 不是合法 ES256 私钥 JWK，或粘贴时被换行截断 |
| Discovery 的 issuer 对不上 | `ISSUER` 与域名不一致、多了结尾斜杠、或者访问了 workers.dev |
| 部署时报 KV namespace 不存在 | `wrangler.jsonc` 里还是 `1111…` / `2222…` 占位 id |
| 登录后回调 `invalid_client` | 业务 Worker 的 `OAUTH_CLIENT_SECRET` 与注册值不一致，或客户端已被轮换 |
| 回调 `invalid_grant` | `redirect_uri` 不匹配、授权码已用过/过期、PKCE verifier 丢失 |
| 资源服务器 403/503，但令牌刚签发 | `INTERNAL_SECRET` 不一致，或 `AUTH_ORIGIN` 指向了另一个 issuer |
| 浏览器登录后仍跳回登录页 | Cookie 被拦截、回调地址域名不一致，或系统时间偏差过大 |
| 本地 Service Binding 一直 401 | 机器上可能残留了旧 `sso-auth` dev 进程；结束所有旧的 `wrangler dev` 后重启，确保同名 Worker 只有一个在运行 |