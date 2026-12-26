import { Hono } from "hono";
import {
  SsoClient,
  hasPermission,
  normalizeReturnTo,
  type KVNamespaceLike,
  type SsoUser,
} from "@ohtoai/sso-client";
import { findPost, posts } from "./posts";
import {
  aboutPage,
  adminPage,
  homePage,
  messagePage,
  notFoundPage,
  postPage,
} from "./ui";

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

const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40">
<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#4f46e5"/><stop offset="1" stop-color="#0891b2"/></linearGradient></defs>
<rect width="40" height="40" rx="11" fill="url(#bg)"/>
<path d="M31.2 11.2C26.7 6.8 19.1 5.7 12.5 9.1 6.4 12.2 4.5 18.3 7 23.2" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-opacity=".72"/>
<path d="M8.8 28.8c4.5 4.4 12.1 5.5 18.7 2.1 6.1-3.1 8-9.2 5.5-14.1" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-opacity=".72"/>
<path d="M20 11.7a8.3 8.3 0 1 0 7.3 12.2" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/>
<path d="m20 14.5 1.8 3.7 3.7 1.8-3.7 1.8-1.8 3.7-1.8-3.7-3.7-1.8 3.7-1.8 1.8-3.7Z" fill="#fff"/>
<circle cx="32.5" cy="11.5" r="2.1" fill="#a5f3fc"/>
<circle cx="7.5" cy="28.5" r="2.1" fill="#c7d2fe"/>
</svg>`;

/**
 * Add path patterns here to require authentication. Public article pages stay
 * outside this list; everything under /admin and the private API needs a
 * valid SSO session or Bearer token.
 */
const PROTECTED_PATHS: RegExp[] = [
  /^\/admin(?:\/|$)/,
  /^\/api\/me$/,
];

function isProtectedPath(path: string): boolean {
  return PROTECTED_PATHS.some((pattern) => pattern.test(path));
}

function ssoFor(c: {
  env: Bindings;
}): SsoClient {
  const scopes = (c.env.OAUTH_SCOPES || "openid profile email offline_access")
    .split(/\s+/)
    .filter(Boolean);

  return new SsoClient(
    {
      SESSIONS: c.env.SESSIONS as unknown as KVNamespaceLike,
      AUTH: c.env.AUTH
        ? {
            fetch: (request: Request) => c.env.AUTH!.fetch(request),
          }
        : undefined,
      INTERNAL_SECRET: c.env.INTERNAL_SECRET,
    },
    {
      issuer: c.env.AUTH_ORIGIN,
      clientId: c.env.OAUTH_CLIENT_ID,
      clientSecret: c.env.OAUTH_CLIENT_SECRET,
      redirectUri: c.env.OAUTH_REDIRECT_URI,
      scopes,
      sessionCookieName: "blog_session",
    },
  );
}

app.use("*", async (c, next) => {
  await next();
  applySecurityHeaders(c.res);
});

app.get("/favicon.svg", (c) =>
  c.body(FAVICON_SVG, 200, {
    "Content-Type": "image/svg+xml; charset=utf-8",
    "Cache-Control": "public, max-age=604800",
  }),
);

app.use("*", async (c, next) => {
  if (!isProtectedPath(c.req.path)) {
    return next();
  }

  try {
    const auth = await ssoFor(c).authenticate(c.req.raw);
    if (!auth) {
      if (c.req.path.startsWith("/api/")) {
        return c.json(
          { error: "unauthorized" },
          401,
          { "WWW-Authenticate": 'Bearer realm="blog"' },
        );
      }
      const returnTo = `${c.req.path}${new URL(c.req.url).search}`;
      return c.redirect(
        `/auth/login?return_to=${encodeURIComponent(returnTo)}`,
        302,
      );
    }

    if (auth.setCookie) {
      c.header("Set-Cookie", auth.setCookie, { append: true });
    }
    c.set("user", auth.user);
    c.set("expiresAt", auth.expiresAt);
    return next();
  } catch (error) {
    console.error("SSO authentication failed:", error);
    if (c.req.path.startsWith("/api/")) {
      return c.json({ error: "authentication_unavailable" }, 503);
    }
    return c.html(
      messagePage({
        title: "认证服务暂时不可用",
        message: "无法连接到 SSO 授权服务器，请稍后重试。",
        code: "503",
      }),
      503,
    );
  }
});

app.get("/", (c) => c.html(homePage(posts)));

app.get("/about", (c) => c.html(aboutPage()));

app.get("/posts/:slug", (c) => {
  const post = findPost(c.req.param("slug"));
  if (!post) {
    return c.html(notFoundPage(), 404);
  }
  return c.html(postPage(post));
});

app.get("/api/public/posts", (c) =>
  c.json({
    posts: posts.map(({ slug, title, excerpt, date, tag }) => ({
      slug,
      title,
      excerpt,
      date,
      tag,
    })),
  }),
);

app.get("/admin", (c) => {
  const required = `${c.env.OAUTH_CLIENT_ID}:admin:access`;
  if (!hasPermission(c.get("user"), required)) {
    return c.html(
      messagePage({
        title: "无权访问管理后台",
        message: "当前账户没有访问管理后台的权限，请联系管理员分配权限组。",
        code: "403",
        backHref: "/",
        backLabel: "返回首页",
      }),
      403,
    );
  }
  return c.html(
    adminPage({
      user: c.get("user"),
      expiresAt: c.get("expiresAt"),
      posts,
    }),
  );
});

app.get("/api/me", (c) =>
  c.json({
    authenticated: true,
    user: c.get("user"),
    expires_at: c.get("expiresAt"),
    auth_server: c.env.AUTH_ORIGIN,
  }),
);

app.get("/auth/login", async (c) => {
  const returnTo = normalizeReturnTo(c.req.query("return_to"), "/admin");
  return ssoFor(c).beginLogin(returnTo);
});

app.get("/auth/callback", async (c) => {
  const sso = ssoFor(c);
  const result = await sso.completeLogin(c.req.raw);

  if (!result.ok) {
    const response = c.html(
      messagePage({
        title: "登录失败",
        message: "授权服务器没有完成这次登录，请重新尝试。",
        code: result.error,
        details: result.description,
        backHref: "/",
        backLabel: "返回首页",
      }),
      400,
    );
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

app.get("/auth/logout", async (c) => {
  const cookie = await ssoFor(c).logout(c.req.raw);
  const response = c.redirect("/", 303);
  response.headers.append("Set-Cookie", cookie);
  return response;
});

app.notFound((c) => c.html(notFoundPage(), 404));

app.onError((error, c) => {
  console.error("Unhandled blog error:", error);
  if (c.req.path.startsWith("/api/")) {
    const response = c.json({ error: "server_error" }, 500);
    applySecurityHeaders(response);
    return response;
  }
  const response = c.html(
    messagePage({
      title: "服务器错误",
      message: "处理请求时发生错误，请稍后重试。",
      code: "500",
    }),
    500,
  );
  applySecurityHeaders(response);
  return response;
});

function applySecurityHeaders(response: Response): void {
  const headers = response.headers;
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; img-src https://ohtoai.top https://*.ohtoai.top; font-src 'none'; connect-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'",
  );
  if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
}

export default app;