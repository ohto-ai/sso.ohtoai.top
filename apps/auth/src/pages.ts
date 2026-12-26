import {
  PROVIDER_IDS,
  PROVIDER_NAMES,
  SCOPE_DESCRIPTIONS,
  type ProviderId,
} from "./config";
import { escapeHtml, formatTimestamp } from "./http";
import { gravatarUrl } from "@ohtoai/sso-client";

export const STYLE = `
:root {
  color-scheme: light dark;
  --bg: #f3f5fb;
  --panel: #ffffff;
  --panel-soft: #f8fafc;
  --text: #111827;
  --muted: #667085;
  --line: #e4e7ec;
  --accent: #4f46e5;
  --accent-2: #0891b2;
  --accent-soft: #eef2ff;
  --danger: #b42318;
  --danger-bg: #fef3f2;
  --danger-line: #fecdca;
  --shadow: 0 24px 70px -28px rgba(15, 23, 42, .35), 0 2px 8px rgba(15, 23, 42, .04);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #080c18;
    --panel: #111827;
    --panel-soft: #0f172a;
    --text: #f3f4f6;
    --muted: #98a2b3;
    --line: #273244;
    --accent: #818cf8;
    --accent-2: #22d3ee;
    --accent-soft: #1e1b4b;
    --danger: #fda29b;
    --danger-bg: #3b1219;
    --danger-line: #7a271a;
    --shadow: 0 30px 80px -30px rgba(0, 0, 0, .8);
  }
}
* { box-sizing: border-box; }
html, body { min-height: 100%; }
body {
  margin: 0;
  padding: 40px 18px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 18px;
  background:
    radial-gradient(900px 480px at 15% -10%, rgba(79, 70, 229, .16), transparent 60%),
    radial-gradient(800px 420px at 95% 0%, rgba(8, 145, 178, .14), transparent 55%),
    var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
    "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.card {
  width: 100%;
  max-width: 440px;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 20px;
  padding: 32px;
  box-shadow: var(--shadow);
}
.card.wide { max-width: 560px; }
.brand { display: flex; align-items: center; gap: 11px; margin-bottom: 26px; }
.mark {
  width: 38px; height: 38px; border-radius: 11px; flex: none;
  display: grid; place-items: center;
  background: linear-gradient(135deg, var(--accent), var(--accent-2));
  box-shadow: 0 8px 20px -8px rgba(79, 70, 229, .8);
}
.mark svg { width: 29px; height: 29px; display: block; }
.brand-name { font-size: 15px; font-weight: 700; letter-spacing: -.01em; }
.brand-sub { font-size: 12px; color: var(--muted); margin-top: -2px; }
h1 { margin: 0 0 8px; font-size: 23px; line-height: 1.3; letter-spacing: -.025em; }
.lede { margin: 0 0 24px; color: var(--muted); font-size: 14px; }
.lede strong { color: var(--text); font-weight: 600; }
.field { margin-bottom: 16px; }
label { display: block; margin-bottom: 7px; font-size: 13px; font-weight: 600; }
input[type="email"], input[type="password"], input[type="text"] {
  width: 100%; height: 46px; padding: 0 13px;
  border: 1px solid var(--line); border-radius: 11px;
  background: var(--panel-soft); color: var(--text);
  font: inherit; font-size: 15px; outline: none;
  transition: border-color .15s, box-shadow .15s, background .15s;
}
input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 18%, transparent); background: var(--panel); }
.btn {
  width: 100%; height: 46px; border: 0; border-radius: 11px;
  display: inline-flex; align-items: center; justify-content: center;
  font: inherit; font-size: 15px; font-weight: 650; cursor: pointer;
  transition: transform .12s, opacity .15s, background .15s;
}
.btn:active { transform: translateY(1px); }
.btn-primary {
  color: #fff;
  background: linear-gradient(135deg, #4f46e5, #0891b2);
  box-shadow: 0 10px 22px -12px rgba(79, 70, 229, .9);
}
.btn-primary:hover { opacity: .93; }
.btn-secondary {
  margin-top: 10px; color: var(--text);
  background: transparent; border: 1px solid var(--line);
}
.btn-secondary:hover { background: var(--panel-soft); }
.btn-danger {
  color: #fff; background: #b42318;
}
.provider-list { display: grid; gap: 10px; }
.provider-list form { margin: 0; }
.provider-list .btn-secondary { margin-top: 0; }
.cred-list { display: grid; gap: 8px; margin: 0 0 20px; }
.cred {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 10px 12px; border: 1px solid var(--line); border-radius: 11px;
  background: var(--panel-soft);
}
.cred-main { min-width: 0; }
.cred-name { font-size: 13px; font-weight: 650; overflow-wrap: anywhere; }
.cred-meta { color: var(--muted); font-size: 12px; overflow-wrap: anywhere; }
.cred-actions { flex: none; display: flex; align-items: center; gap: 8px; }
.tag {
  display: inline-flex; align-items: center; padding: 3px 8px;
  border-radius: 999px; background: var(--accent-soft); color: var(--accent);
  font-size: 11px; font-weight: 700;
}
.btn-link {
  background: none; border: 0; padding: 0; color: var(--accent);
  font: inherit; font-size: 12.5px; font-weight: 600; cursor: pointer;
}
.btn-link:hover { text-decoration: underline; }
.notice {
  margin: 0 0 18px; padding: 11px 13px; border-radius: 10px;
  background: var(--accent-soft); border: 1px solid var(--line);
  color: var(--text); font-size: 13.5px;
}
.merge-box { margin: 0 0 6px; }
.merge-box summary { cursor: pointer; color: var(--accent); font-size: 13px; font-weight: 600; }
.merge-box[open] summary { margin-bottom: 12px; }
.merge-help { color: var(--muted); font-size: 12.5px; margin: 0 0 12px; }
.card.console { max-width: 900px; }
.console-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; margin: 0 0 22px; padding-bottom: 12px; border-bottom: 1px solid var(--line); font-size: 13.5px; }
.console-nav a { color: var(--muted); text-decoration: none; font-weight: 600; }
.console-nav a.active, .console-nav a:hover { color: var(--accent); }
.console-nav .spacer { flex: 1; }
.console-user { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.console-avatar { width: 24px; height: 24px; flex: none; display: grid; place-items: center; object-fit: cover; border: 1px solid var(--line); background: var(--panel-soft); color: var(--muted); font-size: 11px; font-weight: 700; overflow: hidden; }
.console-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
.console-head h1 { margin: 0; }
.console-table { width: 100%; border-collapse: collapse; font-size: 13px; margin: 0 0 18px; }
.console-table th, .console-table td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
.console-table th { color: var(--muted); font-size: 12px; font-weight: 700; }
.console-tag { display: inline-flex; align-items: center; padding: 2px 7px; margin: 2px 4px 2px 0; border-radius: 999px; background: var(--accent-soft); color: var(--accent); font-size: 11px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.console-muted { color: var(--muted); font-size: 12.5px; }
.console-form { display: grid; gap: 14px; }
.console-form textarea { width: 100%; min-height: 140px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 11px; background: var(--panel-soft); color: var(--text); font: inherit; font-size: 13px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.console-checks { display: grid; gap: 6px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 11px; background: var(--panel-soft); max-height: 300px; overflow: auto; }
.console-checks label { display: flex; align-items: flex-start; gap: 8px; font-size: 12.5px; font-weight: 500; cursor: pointer; }
.console-checks input { width: 15px; height: 15px; margin-top: 2px; accent-color: var(--accent); flex: none; }
.console-checks .group-label { font-size: 11px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; color: var(--muted); margin-top: 8px; }
.console-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.inline-select { height: 34px; padding: 0 8px; border: 1px solid var(--line); border-radius: 9px; background: var(--panel-soft); color: var(--text); font: inherit; font-size: 12.5px; }
.btn-small { height: 34px; width: auto; padding: 0 12px; font-size: 12.5px; margin-top: 0; }
.alert {
  margin: 0 0 18px; padding: 11px 13px; border-radius: 10px;
  background: var(--danger-bg); border: 1px solid var(--danger-line);
  color: var(--danger); font-size: 13.5px;
}
.hint { margin: 18px 0 0; text-align: center; color: var(--muted); font-size: 12.5px; }
.hint a, .link { color: var(--accent); text-decoration: none; font-weight: 600; }
.hint a:hover, .link:hover { text-decoration: underline; }
.divider { height: 1px; background: var(--line); border: 0; margin: 22px 0; }
.user {
  display: flex; align-items: center; gap: 12px; padding: 13px;
  border: 1px solid var(--line); border-radius: 12px; background: var(--panel-soft);
  margin-bottom: 22px;
}
.avatar {
  width: 38px; height: 38px; border-radius: 999px; flex: none;
  display: block; object-fit: cover; background: var(--panel-soft);
}
.user-name { font-weight: 650; font-size: 14px; overflow-wrap: anywhere; }
.user-email { color: var(--muted); font-size: 12.5px; overflow-wrap: anywhere; }
.section-label { font-size: 12px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); margin: 0 0 10px; }
.scopes { list-style: none; padding: 0; margin: 0 0 22px; display: grid; gap: 9px; }
.scope {
  display: grid; grid-template-columns: 24px 1fr; gap: 10px; align-items: start;
  padding: 11px 12px; border: 1px solid var(--line); border-radius: 11px;
  background: var(--panel-soft);
}
.check {
  width: 20px; height: 20px; border-radius: 999px; display: grid; place-items: center;
  background: var(--accent-soft); color: var(--accent); font-size: 12px; font-weight: 800;
  margin-top: 1px;
}
.scope-name { font-size: 13.5px; font-weight: 650; }
.scope-desc { color: var(--muted); font-size: 12.5px; }
.remember {
  display: flex; align-items: center; gap: 9px; margin: 0 0 18px;
  color: var(--muted); font-size: 13px; cursor: pointer;
}
.remember input { width: 16px; height: 16px; accent-color: var(--accent); }
.redirect-note {
  margin: 0 0 16px; color: var(--muted); font-size: 12.5px;
  padding: 10px 12px; border-radius: 9px; background: var(--panel-soft);
  border: 1px dashed var(--line);
}
.redirect-note code { font-size: 12px; color: var(--text); overflow-wrap: anywhere; }
.kv { display: grid; gap: 10px; margin: 18px 0 24px; }
.kv-row { display: grid; grid-template-columns: 92px 1fr; gap: 12px; font-size: 13px; }
.kv-key { color: var(--muted); }
.kv-val { color: var(--text); overflow-wrap: anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 9px;
  border-radius: 999px; background: var(--accent-soft); color: var(--accent);
  font-size: 11.5px; font-weight: 700;
}
.page-footer { color: var(--muted); font-size: 11.5px; text-align: center; }
.page-footer a { color: inherit; }
.endpoints { margin: 18px 0 24px; padding: 14px; border: 1px solid var(--line); border-radius: 12px; background: var(--panel-soft); }
.endpoints div { display: flex; justify-content: space-between; gap: 14px; font-size: 12px; padding: 4px 0; }
.endpoints span:first-child { color: var(--muted); }
.endpoints code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
.error-code { display: inline-block; margin-bottom: 10px; padding: 3px 9px; border-radius: 999px; background: var(--danger-bg); border: 1px solid var(--danger-line); color: var(--danger); font-size: 11.5px; font-weight: 700; }
.actions { display: grid; gap: 10px; }
code.inline { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .92em; }
@media (max-width: 520px) {
  body { padding: 22px 14px; justify-content: flex-start; }
  .card { padding: 24px 20px; border-radius: 16px; }
  h1 { font-size: 21px; }
}
/* Unified style: square corners everywhere */
*, *::before, *::after { border-radius: 0 !important; }
`;

interface LayoutOptions {
  title: string;
  body: string;
  showFooter?: boolean;
  issuer?: string;
}

export function layout({
  title,
  body,
  showFooter = true,
  issuer,
}: LayoutOptions): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>${escapeHtml(title)} · ohtoai SSO</title>
<style>${STYLE}</style>
</head>
<body>
${body}
${showFooter ? `<footer class="page-footer">ohtoai SSO · ${issuer ? `<a href="${escapeHtml(issuer)}">${escapeHtml(new URL(issuer).host)}</a>` : "自托管身份中心"}</footer>` : ""}
</body>
</html>`;
}

export function brand(): string {
  return `<div class="brand">
  <div class="mark" aria-hidden="true">
    <svg viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
      <path d="M31.2 11.2C26.7 6.8 19.1 5.7 12.5 9.1 6.4 12.2 4.5 18.3 7 23.2" stroke="white" stroke-width="1.7" stroke-linecap="round" stroke-opacity=".72"/>
      <path d="M8.8 28.8c4.5 4.4 12.1 5.5 18.7 2.1 6.1-3.1 8-9.2 5.5-14.1" stroke="white" stroke-width="1.7" stroke-linecap="round" stroke-opacity=".72"/>
      <path d="M20 11.7a8.3 8.3 0 1 0 7.3 12.2" stroke="white" stroke-width="2.4" stroke-linecap="round"/>
      <path d="m20 14.5 1.8 3.7 3.7 1.8-3.7 1.8-1.8 3.7-1.8-3.7-3.7-1.8 3.7-1.8 1.8-3.7Z" fill="white"/>
      <circle cx="32.5" cy="11.5" r="2.1" fill="#A5F3FC"/>
      <circle cx="7.5" cy="28.5" r="2.1" fill="#C7D2FE"/>
    </svg>
  </div>
  <div>
    <div class="brand-name">ohtoai SSO</div>
    <div class="brand-sub">统一身份认证</div>
  </div>
</div>`;
}

function avatar(name: string, email?: string): string {
  const url = gravatarUrl(email, 96);
  const label = escapeHtml(name || email || "用户");
  return url
    ? `<img class="avatar" src="${escapeHtml(url)}" alt="${label}" width="38" height="38" referrerpolicy="no-referrer">`
    : `<div class="avatar" aria-label="${label}"></div>`;
}

function errorBlock(message?: string): string {
  if (!message) return "";
  return `<div class="alert" role="alert">${escapeHtml(message)}</div>`;
}

export interface ProviderButton {
  id: string;
  name: string;
}

export interface LoginPageOptions {
  csrf: string;
  returnTo: string;
  clientName?: string;
  email?: string;
  error?: string;
  issuer?: string;
  providers?: ProviderButton[];
  mockEnabled?: boolean;
}

export function loginPage(options: LoginPageOptions): string {
  const title = options.clientName
    ? `登录以继续访问 ${options.clientName}`
    : "登录到 ohtoai SSO";
  const returnToParam = encodeURIComponent(options.returnTo);
  const providerLinks = (options.providers ?? [])
    .map(
      (provider) =>
        `<a class="btn btn-secondary" href="/auth/${escapeHtml(encodeURIComponent(provider.id))}/start?return_to=${escapeHtml(returnToParam)}">使用 ${escapeHtml(provider.name)} 登录</a>`,
    )
    .join("");
  const providerSection = providerLinks
    ? `<div class="divider"></div>
  <p class="section-label">或使用第三方账号登录</p>
  <div class="provider-list">${providerLinks}</div>`
    : "";
  const mockLinks = options.mockEnabled
    ? PROVIDER_IDS.map(
        (id) =>
          `<a class="btn btn-secondary" href="/auth/mock/start?provider=${id}&return_to=${escapeHtml(returnToParam)}">本地模拟 ${escapeHtml(PROVIDER_NAMES[id])} 登录</a>`,
      ).join("")
    : "";
  const mockSection = mockLinks
    ? `<div class="divider"></div>
  <p class="section-label">本地开发 · 模拟第三方登录</p>
  <div class="provider-list">${mockLinks}</div>`
    : "";
  const body = `<main class="card">
  ${brand()}
  <h1>${escapeHtml(title)}</h1>
  <p class="lede">使用你的 ohtoai 账户继续。登录一次，即可访问所有接入 SSO 的应用。</p>
  ${errorBlock(options.error)}
  <form method="post" action="/login" autocomplete="on">
    <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
    <input type="hidden" name="return_to" value="${escapeHtml(options.returnTo)}">
    <div class="field">
      <label for="email">邮箱</label>
      <input id="email" name="email" type="email" inputmode="email" autocomplete="username"
        placeholder="you@example.com" value="${escapeHtml(options.email || "")}" required autofocus>
    </div>
    <div class="field">
      <label for="password">密码</label>
      <input id="password" name="password" type="password" autocomplete="current-password"
        placeholder="••••••••" required>
    </div>
    <button class="btn btn-primary" type="submit">登录</button>
  </form>
  ${providerSection}
  ${mockSection}
  <p class="hint">首次使用第三方登录会自动创建账户；登录后可在账户中心绑定多种登录方式。</p>
</main>`;
  return layout({
    title: "登录",
    body,
    issuer: options.issuer,
  });
}

export interface ConsentPageOptions {
  csrf: string;
  requestId: string;
  clientName: string;
  clientHost: string;
  userName: string;
  userEmail: string;
  scopes: string[];
  error?: string;
  issuer?: string;
}

export function consentPage(options: ConsentPageOptions): string {
  const scopeItems = options.scopes
    .map((scope) => {
      const description = SCOPE_DESCRIPTIONS[scope] || "访问此应用所需的权限";
      return `<li class="scope">
        <span class="check" aria-hidden="true">✓</span>
        <span>
          <div class="scope-name">${escapeHtml(scope)}</div>
          <div class="scope-desc">${escapeHtml(description)}</div>
        </span>
      </li>`;
    })
    .join("");

  const body = `<main class="card">
  ${brand()}
  <h1>授权 ${escapeHtml(options.clientName)}</h1>
  <p class="lede">以当前身份继续，并向此应用授予以下权限。</p>
  ${errorBlock(options.error)}
  <div class="user">
    ${avatar(options.userName, options.userEmail)}
    <div>
      <div class="user-name">${escapeHtml(options.userName || options.userEmail)}</div>
      <div class="user-email">${escapeHtml(options.userEmail)}</div>
    </div>
  </div>
  <p class="section-label">申请权限</p>
  <ul class="scopes">${scopeItems}</ul>
  <p class="redirect-note">授权后将返回 <code>${escapeHtml(options.clientHost)}</code></p>
  <form method="post" action="/consent">
    <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
    <input type="hidden" name="request_id" value="${escapeHtml(options.requestId)}">
    <label class="remember">
      <input type="checkbox" name="remember" value="1" checked>
      记住此应用，下次自动授权
    </label>
    <div class="actions">
      <button class="btn btn-primary" type="submit" name="decision" value="approve">允许访问</button>
      <button class="btn btn-secondary" type="submit" name="decision" value="deny">拒绝</button>
    </div>
  </form>
  <p class="hint">你可以随时在 <a href="/account">账户中心</a> 退出 SSO 登录。</p>
</main>`;
  return layout({
    title: "授权",
    body,
    issuer: options.issuer,
  });
}

export interface ErrorPageOptions {
  title?: string;
  message: string;
  code?: string;
  details?: string;
  backHref?: string;
  backLabel?: string;
  issuer?: string;
}

export function errorPage(options: ErrorPageOptions): string {
  const details = options.details
    ? `<div class="redirect-note" style="white-space:pre-wrap">${escapeHtml(options.details)}</div>`
    : "";
  const body = `<main class="card">
  ${brand()}
  <h1>${escapeHtml(options.title || "出了点问题")}</h1>
  ${options.code ? `<div class="error-code">${escapeHtml(options.code)}</div>` : ""}
  <p class="lede">${escapeHtml(options.message)}</p>
  ${details}
  <a class="btn btn-primary" href="${escapeHtml(options.backHref || "/")}">${escapeHtml(options.backLabel || "返回首页")}</a>
</main>`;
  return layout({ title: "错误", body, issuer: options.issuer });
}

export interface HomePageOptions {
  issuer: string;
  loggedIn: boolean;
  email?: string;
  name?: string;
}

export function homePage(options: HomePageOptions): string {
  const body = `<main class="card wide">
  ${brand()}
  <div class="pill">OAuth 2.1 · OIDC · ES256</div>
  <h1 style="margin-top:14px">一套账户，访问所有服务</h1>
  <p class="lede">这是 ohtoai 的统一身份认证中心。博客、音乐、网盘等应用在这里完成登录，并通过内部 Service Binding 验证身份。</p>
  ${
    options.loggedIn
      ? `<div class="user">
          ${avatar(options.name || "", options.email || "")}
          <div>
            <div class="user-name">${escapeHtml(options.name || options.email || "已登录")}</div>
            <div class="user-email">${escapeHtml(options.email || "")}</div>
          </div>
        </div>
        <a class="btn btn-primary" href="/account">进入账户中心</a>`
      : `<p class="redirect-note">当前未登录。请从任一接入 SSO 的应用点击登录，认证完成后会自动返回该应用。</p>`
  }
  <div class="endpoints">
    <div><span>Issuer</span><code>${escapeHtml(options.issuer)}</code></div>
    <div><span>Discovery</span><code>/.well-known/openid-configuration</code></div>
    <div><span>JWKS</span><code>/jwks</code></div>
  </div>
</main>`;
  return layout({ title: "首页", body, issuer: options.issuer });
}

export interface AccountIdentityView {
  provider: string;
  providerName: string;
  subject: string;
  label: string;
  meta: string;
}

export interface AccountPageOptions {
  issuer: string;
  loggedIn: boolean;
  csrf?: string;
  userId?: string;
  email?: string;
  name?: string;
  authTime?: number;
  createdAt?: number;
  hasPassword?: boolean;
  identities?: AccountIdentityView[];
  providers?: ProviderButton[];
  boundProviders?: string[];
  mockEnabled?: boolean;
  notice?: string;
}

export function accountPage(options: AccountPageOptions): string {
  if (!options.loggedIn) {
    const body = `<main class="card">
  ${brand()}
  <h1>未登录</h1>
  <p class="lede">当前没有有效的 SSO 会话。请回到任意一个接入 SSO 的应用，点击登录入口。</p>
  <p class="redirect-note">出于安全考虑，授权服务器只接受已注册客户端发起的登录请求。</p>
  <a class="btn btn-primary" href="/">返回首页</a>
</main>`;
    return layout({ title: "账户中心", body, issuer: options.issuer });
  }

  const csrf = options.csrf || "";
  const identities = options.identities ?? [];
  const hasPassword = Boolean(options.hasPassword);
  const boundProviders = new Set(options.boundProviders ?? []);
  const canUnlink = identities.length + (hasPassword ? 1 : 0) > 1;

  const identityRows = identities
    .map(
      (identity) => `<div class="cred">
      <div class="cred-main">
        <div class="cred-name">${escapeHtml(identity.providerName)} · ${escapeHtml(identity.label)}</div>
        <div class="cred-meta">${escapeHtml(identity.meta)}</div>
      </div>
      <div class="cred-actions">
        ${
          canUnlink
            ? `<form method="post" action="/account/unlink">
          <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
          <input type="hidden" name="provider" value="${escapeHtml(identity.provider)}">
          <input type="hidden" name="subject" value="${escapeHtml(identity.subject)}">
          <button class="btn-link" type="submit">解绑</button>
        </form>`
            : ""
        }
      </div>
    </div>`,
    )
    .join("");

  const bindForms = (options.providers ?? [])
    .filter((provider) => !boundProviders.has(provider.id))
    .map(
      (provider) => `<form method="post" action="/account/link/${escapeHtml(encodeURIComponent(provider.id))}">
        <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
        <button class="btn btn-secondary" type="submit">绑定 ${escapeHtml(provider.name)}</button>
      </form>`,
    )
    .join("");
  const mockBindForms = options.mockEnabled
    ? PROVIDER_IDS.filter((id) => !boundProviders.has(id))
        .map(
          (id) => `<form method="post" action="/account/link/mock">
        <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
        <input type="hidden" name="provider" value="${id}">
        <button class="btn btn-secondary" type="submit">模拟绑定 ${escapeHtml(PROVIDER_NAMES[id])}</button>
      </form>`,
        )
        .join("")
    : "";
  const bindSection =
    bindForms || mockBindForms
      ? `<p class="section-label">${bindForms ? "绑定新的登录方式" : "本地开发 · 模拟绑定"}</p>
  ${bindForms ? `<div class="provider-list">${bindForms}</div>` : ""}
  ${
    mockBindForms
      ? `${bindForms ? `<p class="section-label" style="margin-top:16px">本地开发 · 模拟绑定</p>` : ""}<div class="provider-list">${mockBindForms}</div>`
      : ""
  }`
      : "";

  const notice = options.notice
    ? `<div class="notice" role="status">${escapeHtml(options.notice)}</div>`
    : "";

  const body = `<main class="card">
  ${brand()}
  <h1>账户中心</h1>
  <p class="lede">这是你的统一身份。退出后，下次访问任何应用都需要重新登录。</p>
  ${notice}
  <div class="user">
    ${avatar(options.name || "", options.email)}
    <div>
      <div class="user-name">${escapeHtml(options.name || options.email || "")}</div>
      <div class="user-email">${escapeHtml(options.email || "未绑定邮箱")}</div>
    </div>
  </div>
  <div class="kv">
    <div class="kv-row"><div class="kv-key">用户 ID</div><div class="kv-val">${escapeHtml(options.userId || "")}</div></div>
    <div class="kv-row"><div class="kv-key">本次登录</div><div class="kv-val">${options.authTime ? escapeHtml(formatTimestamp(options.authTime)) : "—"}</div></div>
    <div class="kv-row"><div class="kv-key">创建时间</div><div class="kv-val">${options.createdAt ? escapeHtml(formatTimestamp(options.createdAt)) : "—"}</div></div>
  </div>
  <p class="section-label">登录方式</p>
  <div class="cred-list">
    <div class="cred">
      <div class="cred-main">
        <div class="cred-name">邮箱密码</div>
        <div class="cred-meta">${escapeHtml(options.email || "未绑定邮箱")} · ${hasPassword ? "已设置" : "未设置"}</div>
      </div>
      <div class="cred-actions"><span class="tag">${hasPassword ? "已启用" : "未设置"}</span></div>
    </div>
    ${identityRows}
  </div>
  ${bindSection}
  <hr class="divider">
  <details class="merge-box">
    <summary>合并另一个账户</summary>
    <p class="merge-help">如果之前用不同登录方式重复注册了账户，可以把另一个账户合并到当前账户：保留当前账户的用户 ID，移动对方的登录方式和授权，并撤销对方的会话。需要输入对方账户的邮箱和密码；若对方账户只有第三方登录，请直接绑定同一个第三方账号，系统会提示合并。</p>
    <form method="post" action="/account/merge">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <div class="field">
        <label for="merge-email">对方账户邮箱</label>
        <input id="merge-email" name="email" type="email" autocomplete="off" required>
      </div>
      <div class="field">
        <label for="merge-password">对方账户密码</label>
        <input id="merge-password" name="password" type="password" autocomplete="off" required>
      </div>
      <button class="btn btn-secondary" type="submit">合并到当前账户</button>
    </form>
  </details>
  <hr class="divider">
  <form method="post" action="/logout">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
    <button class="btn btn-danger" type="submit">退出 SSO 登录</button>
  </form>
  <p class="hint">退出 SSO 不会自动清除各应用自己保存的会话，它们会在过期或主动退出后失效。</p>
</main>`;
  return layout({ title: "账户中心", body, issuer: options.issuer });
}

export interface MergeConfirmPageOptions {
  csrf: string;
  token: string;
  fromLabel: string;
  fromEmail?: string;
  providerName: string;
  issuer?: string;
}

export function mergeConfirmPage(options: MergeConfirmPageOptions): string {
  const fromDetail = options.fromEmail
    ? `${escapeHtml(options.fromLabel)}（${escapeHtml(options.fromEmail)}）`
    : escapeHtml(options.fromLabel);
  const body = `<main class="card">
  ${brand()}
  <h1>合并账户？</h1>
  <p class="lede">你刚刚验证的 <strong>${escapeHtml(options.providerName)}</strong> 账号已绑定到另一个 SSO 账户 ${fromDetail}。</p>
  <div class="alert" role="alert">合并后，该账户的登录方式和已记住的授权会并入当前账户，原账户会被删除，原账户的会话、授权码和刷新令牌立即失效。此操作不可撤销。</div>
  <form method="post" action="/account/merge/confirm">
    <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
    <input type="hidden" name="token" value="${escapeHtml(options.token)}">
    <div class="actions">
      <button class="btn btn-danger" type="submit" name="decision" value="approve">合并到当前账户</button>
      <button class="btn btn-secondary" type="submit" name="decision" value="deny">取消</button>
    </div>
  </form>
</main>`;
  return layout({ title: "合并账户", body, issuer: options.issuer });
}

export interface MockLoginPageOptions {
  csrf: string;
  provider: ProviderId;
  providerName: string;
  returnTo: string;
  mode: "login" | "link";
  error?: string;
  issuer?: string;
}

export function mockLoginPage(options: MockLoginPageOptions): string {
  const defaultEmail =
    options.provider === "qq" ? "" : "alice@example.com";
  const defaultName =
    options.provider === "qq"
      ? "QQ 用户"
      : `Alice (${options.providerName})`;
  const emailField =
    options.provider === "qq"
      ? `<div class="redirect-note">QQ 登录不提供邮箱，账户可以先不绑定邮箱。</div>`
      : `<div class="field">
      <label for="mock-email">模拟邮箱（可选，视为已验证）</label>
      <input id="mock-email" name="email" type="email" inputmode="email"
        placeholder="alice@example.com" value="${escapeHtml(defaultEmail)}">
    </div>`;
  const body = `<main class="card">
  ${brand()}
  <div class="pill">本地开发 · 模拟 ${escapeHtml(options.providerName)}</div>
  <h1 style="margin-top:14px">模拟 ${escapeHtml(options.providerName)} 登录</h1>
  <p class="lede">${
    options.mode === "link"
      ? `将以当前 SSO 账户绑定一个模拟的 ${escapeHtml(options.providerName)} 身份。`
      : "此页面仅在本地开发环境可用，用于测试第三方登录、自动绑定和账户合并。"
  }</p>
  ${errorBlock(options.error)}
  <form method="post" action="/auth/mock/login">
    <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
    <input type="hidden" name="provider" value="${escapeHtml(options.provider)}">
    <input type="hidden" name="mode" value="${escapeHtml(options.mode)}">
    <input type="hidden" name="return_to" value="${escapeHtml(options.returnTo)}">
    ${emailField}
    <div class="field">
      <label for="mock-name">显示名称</label>
      <input id="mock-name" name="name" type="text" autocomplete="off"
        value="${escapeHtml(defaultName)}" required>
    </div>
    <button class="btn btn-primary" type="submit">继续</button>
  </form>
  <p class="hint">相同 Provider + 相同邮箱/名称会得到同一个模拟身份。</p>
</main>`;
  return layout({ title: "模拟登录", body, issuer: options.issuer });
}

export interface LogoutPageOptions {
  csrf: string;
  email?: string;
  issuer: string;
}

export function logoutPage(options: LogoutPageOptions): string {
  const body = `<main class="card">
  ${brand()}
  <h1>退出 SSO 登录？</h1>
  <p class="lede">当前账户为 <strong>${escapeHtml(options.email || "当前账户")}</strong>。退出后，下次访问任何应用都需要重新登录。</p>
  <form method="post" action="/logout">
    <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
    <div class="actions">
      <button class="btn btn-danger" type="submit">退出登录</button>
      <a class="btn btn-secondary" href="/account">取消</a>
    </div>
  </form>
</main>`;
  return layout({ title: "退出登录", body, issuer: options.issuer });
}

export function loggedOutPage(issuer: string): string {
  const body = `<main class="card">
  ${brand()}
  <h1>已退出登录</h1>
  <p class="lede">SSO 会话已清除。你仍可能已登录某些独立应用，直到它们各自的会话过期。</p>
  <a class="btn btn-primary" href="/">返回首页</a>
</main>`;
  return layout({ title: "已退出", body, issuer });
}