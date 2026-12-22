import type { Post } from "./posts";
import { gravatarUrl } from "@ohtoai/sso-client";

const STYLE = `
:root {
  color-scheme: light dark;
  --bg: #f7f8fc;
  --panel: #ffffff;
  --panel-soft: #f3f5fa;
  --text: #101828;
  --muted: #667085;
  --line: #e4e7ec;
  --accent: #4f46e5;
  --accent-2: #0891b2;
  --accent-soft: #eef2ff;
  --ok: #027a48;
  --ok-bg: #ecfdf3;
  --danger: #b42318;
  --shadow: 0 18px 50px -28px rgba(15, 23, 42, .35);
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
    --ok: #6ce9a6;
    --ok-bg: #053321;
    --danger: #fda29b;
    --shadow: 0 24px 60px -28px rgba(0, 0, 0, .8);
  }
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background:
    radial-gradient(900px 400px at 12% -8%, rgba(79, 70, 229, .10), transparent 60%),
    radial-gradient(800px 360px at 92% 0%, rgba(8, 145, 178, .08), transparent 55%),
    var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
    "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  line-height: 1.65;
  -webkit-font-smoothing: antialiased;
}
a { color: inherit; }
.site-header {
  position: sticky; top: 0; z-index: 10;
  background: color-mix(in srgb, var(--bg) 82%, transparent);
  backdrop-filter: blur(14px);
  border-bottom: 1px solid color-mix(in srgb, var(--line) 70%, transparent);
}
.header-inner {
  max-width: 1080px; margin: 0 auto; padding: 16px 24px;
  display: flex; align-items: center; justify-content: space-between; gap: 18px;
}
.brand { display: flex; align-items: center; gap: 10px; text-decoration: none; }
.brand-mark {
  width: 34px; height: 34px; border-radius: 10px; display: grid; place-items: center;
  background: linear-gradient(135deg, #4f46e5, #0891b2); color: #fff;
  box-shadow: 0 8px 20px -9px rgba(79, 70, 229, .9);
}
.brand-mark svg { width: 27px; height: 27px; display: block; }
.brand-text { font-weight: 700; letter-spacing: -.02em; font-size: 15px; }
.brand-text small { display: block; color: var(--muted); font-size: 10.5px; font-weight: 500; letter-spacing: .02em; }
.nav { display: flex; align-items: center; gap: 5px; }
.nav a {
  padding: 7px 11px; border-radius: 8px; text-decoration: none;
  color: var(--muted); font-size: 13.5px; font-weight: 550;
  transition: background .15s, color .15s;
}
.nav a:hover { color: var(--text); background: var(--panel-soft); }
.nav a.active { color: var(--accent); background: var(--accent-soft); }
.wrap { max-width: 1080px; margin: 0 auto; padding: 0 24px; }
.hero { padding: 76px 0 46px; max-width: 760px; }
.eyebrow {
  display: inline-flex; align-items: center; gap: 7px;
  padding: 5px 10px; border-radius: 999px;
  background: var(--accent-soft); color: var(--accent);
  font-size: 11.5px; font-weight: 700; letter-spacing: .02em;
}
.hero h1 {
  margin: 18px 0 14px; font-size: clamp(34px, 6vw, 54px);
  line-height: 1.12; letter-spacing: -.04em;
}
.hero h1 em {
  font-style: normal;
  background: linear-gradient(110deg, #4f46e5 10%, #0891b2 70%);
  -webkit-background-clip: text; background-clip: text; color: transparent;
}
.hero p { margin: 0; max-width: 620px; color: var(--muted); font-size: 16.5px; }
.post-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(270px, 1fr));
  gap: 18px; padding: 10px 0 72px;
}
.post-card {
  display: flex; flex-direction: column; gap: 12px;
  padding: 22px; border-radius: 16px; background: var(--panel);
  border: 1px solid var(--line); box-shadow: var(--shadow);
  text-decoration: none; transition: transform .18s, border-color .18s;
}
.post-card:hover { transform: translateY(-3px); border-color: color-mix(in srgb, var(--accent) 45%, var(--line)); }
.meta { display: flex; align-items: center; gap: 9px; color: var(--muted); font-size: 12px; }
.tag {
  display: inline-flex; padding: 3px 8px; border-radius: 999px;
  background: var(--accent-soft); color: var(--accent);
  font-size: 11px; font-weight: 700;
}
.post-card h2 { margin: 0; font-size: 19px; line-height: 1.35; letter-spacing: -.02em; }
.post-card p { margin: 0; color: var(--muted); font-size: 13.5px; }
.read-more { margin-top: auto; color: var(--accent); font-size: 13px; font-weight: 650; }
.post-page { max-width: 740px; margin: 0 auto; padding: 64px 24px 90px; }
.back { display: inline-flex; align-items: center; gap: 7px; margin-bottom: 26px; color: var(--muted); text-decoration: none; font-size: 13px; }
.back:hover { color: var(--accent); }
.post-page h1 { margin: 14px 0 16px; font-size: clamp(30px, 5vw, 44px); line-height: 1.2; letter-spacing: -.035em; }
.prose { margin-top: 30px; }
.prose p { margin: 0 0 20px; font-size: 16.5px; line-height: 1.95; }
.prose p:first-child::first-letter { font-size: 1.05em; font-weight: 700; }
.about { max-width: 720px; padding: 66px 24px 90px; margin: 0 auto; }
.about h1 { font-size: clamp(30px, 5vw, 44px); letter-spacing: -.035em; margin: 0 0 18px; }
.about p { color: var(--muted); font-size: 16.5px; line-height: 1.9; }
.admin { max-width: 980px; margin: 0 auto; padding: 54px 24px 90px; }
.admin-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 20px; flex-wrap: wrap; margin-bottom: 26px; }
.admin-head h1 { margin: 8px 0 6px; font-size: clamp(28px, 4vw, 38px); letter-spacing: -.03em; }
.admin-head p { margin: 0; color: var(--muted); font-size: 14px; }
.panel {
  background: var(--panel); border: 1px solid var(--line); border-radius: 16px;
  padding: 22px; box-shadow: var(--shadow);
}
.panel + .panel { margin-top: 18px; }
.panel h2 { margin: 0 0 14px; font-size: 14px; letter-spacing: .02em; }
.identity { display: flex; align-items: center; gap: 14px; margin-bottom: 18px; }
.avatar {
  width: 48px; height: 48px; border-radius: 999px; display: grid; place-items: center;
  object-fit: cover; background: var(--panel-soft); flex: none;
}
.identity-name { font-weight: 700; font-size: 16px; }
.identity-email { color: var(--muted); font-size: 13px; }
.kv { display: grid; gap: 9px; margin-top: 4px; }
.kv-row { display: grid; grid-template-columns: 110px 1fr; gap: 12px; font-size: 12.5px; }
.kv-key { color: var(--muted); }
.kv-val { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
.pills { display: flex; flex-wrap: wrap; gap: 7px; margin-top: 16px; }
.pill {
  display: inline-flex; padding: 4px 9px; border-radius: 999px;
  background: var(--panel-soft); border: 1px solid var(--line);
  color: var(--muted); font-size: 11.5px; font-weight: 600;
}
.pill.ok { color: var(--ok); background: var(--ok-bg); border-color: transparent; }
.btn {
  display: inline-flex; align-items: center; justify-content: center;
  height: 40px; padding: 0 16px; border-radius: 10px;
  border: 1px solid var(--line); background: var(--panel); color: var(--text);
  font: inherit; font-size: 13.5px; font-weight: 650; text-decoration: none;
  cursor: pointer; transition: background .15s, border-color .15s;
}
.btn:hover { background: var(--panel-soft); }
.btn-primary {
  color: #fff; border: 0;
  background: linear-gradient(135deg, #4f46e5, #0891b2);
}
.btn-danger { color: var(--danger); }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
th, td { text-align: left; padding: 11px 8px; border-bottom: 1px solid var(--line); }
th { color: var(--muted); font-size: 11.5px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; }
tr:last-child td { border-bottom: 0; }
td.title { font-weight: 600; }
.status { color: var(--ok); font-size: 12px; font-weight: 650; }
.note {
  margin-top: 16px; padding: 13px 14px; border-radius: 11px;
  background: var(--panel-soft); border: 1px dashed var(--line);
  color: var(--muted); font-size: 12.5px;
}
.message-wrap { min-height: 70vh; display: grid; place-items: center; padding: 40px 20px; }
.message-card {
  width: 100%; max-width: 480px; background: var(--panel);
  border: 1px solid var(--line); border-radius: 18px; padding: 32px;
  box-shadow: var(--shadow);
}
.message-card h1 { margin: 12px 0 10px; font-size: 25px; letter-spacing: -.03em; }
.message-card p { color: var(--muted); font-size: 14px; margin: 0 0 22px; }
.code {
  margin: 16px 0; padding: 12px 14px; border-radius: 10px;
  background: var(--panel-soft); border: 1px solid var(--line);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere;
}
.footer {
  max-width: 1080px; margin: 0 auto; padding: 30px 24px 44px;
  border-top: 1px solid var(--line); color: var(--muted);
  display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  font-size: 12px;
}
.footer a { text-decoration: none; color: var(--muted); }
.footer a:hover { color: var(--accent); }
@media (max-width: 600px) {
  .header-inner { padding: 13px 16px; }
  .wrap, .post-page, .about, .admin { padding-left: 16px; padding-right: 16px; }
  .hero { padding-top: 48px; }
  .nav a { padding: 7px 8px; font-size: 12.5px; }
  .brand-text small { display: none; }
  .admin-head { flex-direction: column; }
  .kv-row { grid-template-columns: 86px 1fr; }
}
`;

export interface BlogUser {
  sub: string;
  email?: string;
  name?: string;
  scope: string;
}

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function layout(options: {
  title: string;
  description?: string;
  active?: "home" | "about" | "admin";
  body: string;
}): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="${escapeHtml(options.description || "OhtoAi 的博客与 SSO 演示站点")}">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<title>${escapeHtml(options.title)} · OhtoAi</title>
<style>${STYLE}</style>
</head>
<body>
<header class="site-header">
  <div class="header-inner">
    <a class="brand" href="/">
      <span class="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
          <path d="M31.2 11.2C26.7 6.8 19.1 5.7 12.5 9.1 6.4 12.2 4.5 18.3 7 23.2" stroke="white" stroke-width="1.7" stroke-linecap="round" stroke-opacity=".72"/>
          <path d="M8.8 28.8c4.5 4.4 12.1 5.5 18.7 2.1 6.1-3.1 8-9.2 5.5-14.1" stroke="white" stroke-width="1.7" stroke-linecap="round" stroke-opacity=".72"/>
          <path d="M20 11.7a8.3 8.3 0 1 0 7.3 12.2" stroke="white" stroke-width="2.4" stroke-linecap="round"/>
          <path d="m20 14.5 1.8 3.7 3.7 1.8-3.7 1.8-1.8 3.7-1.8-3.7-3.7-1.8 3.7-1.8 1.8-3.7Z" fill="white"/>
          <circle cx="32.5" cy="11.5" r="2.1" fill="#A5F3FC"/>
          <circle cx="7.5" cy="28.5" r="2.1" fill="#C7D2FE"/>
        </svg>
      </span>
      <span class="brand-text">OhtoAi<small>写点东西 · 做点工具</small></span>
    </a>
    <nav class="nav" aria-label="主导航">
      <a href="/" class="${options.active === "home" ? "active" : ""}">首页</a>
      <a href="/about" class="${options.active === "about" ? "active" : ""}">关于</a>
      <a href="/admin" class="${options.active === "admin" ? "active" : ""}">管理后台</a>
    </nav>
  </div>
</header>
${options.body}
<footer class="footer">
  <span>© 2026 OhtoAi · 由 Cloudflare Workers 驱动</span>
  <span>受保护页面由 ohtoai SSO 提供身份认证</span>
</footer>
</body>
</html>`;
}

function avatar(user: BlogUser): string {
  const url = gravatarUrl(user.email, 96);
  const label = escapeHtml(user.name || user.email || "已认证用户");
  return url
    ? `<img class="avatar" src="${escapeHtml(url)}" alt="${label}" width="48" height="48" referrerpolicy="no-referrer">`
    : `<div class="avatar" aria-label="${label}"></div>`;
}

function formatTime(value: number): string {
  try {
    return new Date(value * 1000).toLocaleString("zh-CN", {
      timeZone: "Asia/Shanghai",
      hour12: false,
    });
  } catch {
    return new Date(value * 1000).toISOString();
  }
}

export function homePage(allPosts: Post[]): string {
  const cards = allPosts
    .map(
      (post) => `<a class="post-card" href="/posts/${encodeURIComponent(post.slug)}">
  <div class="meta"><span class="tag">${escapeHtml(post.tag)}</span><time>${escapeHtml(post.date)}</time></div>
  <h2>${escapeHtml(post.title)}</h2>
  <p>${escapeHtml(post.excerpt)}</p>
  <span class="read-more">阅读全文 →</span>
</a>`,
    )
    .join("\n");

  return layout({
    title: "首页",
    description: "OhtoAi 的博客：Cloudflare Workers、OAuth 与一些工程笔记。",
    active: "home",
    body: `<main class="wrap">
  <section class="hero">
    <span class="eyebrow">Cloudflare Workers · 自托管 SSO</span>
    <h1>写点东西，<br><em>留点痕迹。</em></h1>
    <p>记录在边缘网络上搭东西的过程——身份认证、Serverless、以及那些值得写下来的小决定。</p>
  </section>
  <section class="post-grid" aria-label="文章列表">
    ${cards}
  </section>
</main>`,
  });
}

export function postPage(post: Post): string {
  const paragraphs = post.body
    .map((paragraph) => `<p>${escapeHtml(paragraph)}</p>`)
    .join("\n");
  return layout({
    title: post.title,
    description: post.excerpt,
    active: "home",
    body: `<article class="post-page">
  <a class="back" href="/">← 返回文章列表</a>
  <div class="meta"><span class="tag">${escapeHtml(post.tag)}</span><time>${escapeHtml(post.date)}</time></div>
  <h1>${escapeHtml(post.title)}</h1>
  <div class="prose">${paragraphs}</div>
</article>`,
  });
}

export function aboutPage(): string {
  return layout({
    title: "关于",
    description: "关于这个博客与自托管 SSO 演示。",
    active: "about",
    body: `<main class="about">
  <span class="eyebrow">关于</span>
  <h1>一个跑在 Workers 上的个人站点。</h1>
  <p>这里是 OhtoAi 的博客示例，同时也是 <strong>ohtoai SSO</strong> 的资源服务器演示。公开文章不需要登录，管理后台则受 OAuth 2.1 授权保护。</p>
  <p>认证中心是独立的 Worker。博客通过 Service Binding 在平台内部调用令牌校验接口，不把用户身份暴露给前端，也不依赖第三方身份服务。所有用户数据保存在自己的 Cloudflare KV 中。</p>
  <p>如果你在阅读这段文字，说明公开页面工作正常；如果你能打开管理后台，说明整套 SSO 也已经跑通了。</p>
  <a class="btn" href="/">返回首页</a>
</main>`,
  });
}

export function adminPage(options: {
  user: BlogUser;
  expiresAt: number;
  posts: Post[];
}): string {
  const rows = options.posts
    .map(
      (post) => `<tr>
  <td class="title">${escapeHtml(post.title)}</td>
  <td>${escapeHtml(post.date)}</td>
  <td><span class="tag">${escapeHtml(post.tag)}</span></td>
  <td><span class="status">已发布</span></td>
</tr>`,
    )
    .join("\n");

  const scopes = options.user.scope
    .split(/\s+/)
    .filter(Boolean)
    .map((scope) => `<span class="pill">${escapeHtml(scope)}</span>`)
    .join("");

  return layout({
    title: "管理后台",
    description: "受 SSO 保护的管理后台。",
    active: "admin",
    body: `<main class="admin">
  <div class="admin-head">
    <div>
      <span class="eyebrow">受保护页面</span>
      <h1>管理后台</h1>
      <p>这个页面由 ohtoai SSO 保护。未登录访问会先跳转到认证中心。</p>
    </div>
    <a class="btn btn-danger" href="/auth/logout">退出博客</a>
  </div>

  <section class="panel">
    <h2>当前身份</h2>
    <div class="identity">
      ${avatar(options.user)}
      <div>
        <div class="identity-name">${escapeHtml(options.user.name || options.user.email || "已认证用户")}</div>
        <div class="identity-email">${escapeHtml(options.user.email || "")}</div>
      </div>
    </div>
    <div class="kv">
      <div class="kv-row"><span class="kv-key">Subject</span><span class="kv-val">${escapeHtml(options.user.sub)}</span></div>
      <div class="kv-row"><span class="kv-key">访问令牌到期</span><span class="kv-val">${escapeHtml(formatTime(options.expiresAt))}</span></div>
      <div class="kv-row"><span class="kv-key">校验方式</span><span class="kv-val">Service Binding → /internal/validate</span></div>
    </div>
    <div class="pills">${scopes}</div>
    <div class="note">退出博客只会清除本应用的会话。要同时退出整个 SSO 身份，请前往认证中心的 <strong>账户中心</strong>。</div>
  </section>

  <section class="panel">
    <h2>文章管理</h2>
    <table>
      <thead><tr><th>标题</th><th>日期</th><th>标签</th><th>状态</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
    <div class="note">这是接入 SSO 的示例后台，文章内容保存在代码中。你可以在此基础上接入 KV 或 D1 做真正的增删改查。</div>
  </section>
</main>`,
  });
}

export function messagePage(options: {
  title: string;
  message: string;
  code?: string;
  details?: string;
  backHref?: string;
  backLabel?: string;
}): string {
  const details = options.details
    ? `<div class="code">${escapeHtml(options.details)}</div>`
    : "";
  return layout({
    title: options.title,
    body: `<main class="message-wrap">
  <div class="message-card">
    <span class="eyebrow">${escapeHtml(options.code || "提示")}</span>
    <h1>${escapeHtml(options.title)}</h1>
    <p>${escapeHtml(options.message)}</p>
    ${details}
    <a class="btn btn-primary" href="${escapeHtml(options.backHref || "/")}">${escapeHtml(options.backLabel || "返回首页")}</a>
  </div>
</main>`,
  });
}

export function notFoundPage(): string {
  return messagePage({
    title: "页面不存在",
    message: "这个地址没有对应的内容。",
    code: "404",
    backHref: "/",
    backLabel: "返回首页",
  });
}