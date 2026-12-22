import { Hono } from "hono";
import {
  SsoClient,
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

app.get("/admin", (c) =>
  c.html(
    adminPage({
      user: c.get("user"),
      expiresAt: c.get("expiresAt"),
      posts,
    }),
  ),
);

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