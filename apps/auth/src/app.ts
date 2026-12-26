import { Hono } from "hono";
import { getIssuer } from "./config";
import type { AppEnv } from "./env";
import { jsonResponse } from "./oauth";
import { errorPage } from "./pages";
import { adminRoutes } from "./routes/admin";
import { authorizeRoutes } from "./routes/authorize";
import { consoleRoutes } from "./routes/console";
import { metaRoutes } from "./routes/meta";
import { providerRoutes } from "./routes/providers";
import { tokenRoutes } from "./routes/token";

const CSP = [
  "default-src 'none'",
  "style-src 'unsafe-inline'",
  "img-src https://ohtoai.top https://*.ohtoai.top",
  "font-src 'none'",
  "connect-src 'none'",
  "form-action 'self' https: http://localhost:* http://127.0.0.1:*",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "object-src 'none'",
].join("; ");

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

export const app = new Hono<AppEnv>();

app.use("*", async (c, next) => {
  const requestId = crypto.randomUUID();
  c.set("requestId", requestId);
  await next();
  applySecurityHeaders(c.res, c.env, requestId);
});

app.get("/favicon.svg", (c) =>
  c.body(FAVICON_SVG, 200, {
    "Content-Type": "image/svg+xml; charset=utf-8",
    "Cache-Control": "public, max-age=604800",
  }),
);

app.route("/", metaRoutes);
app.route("/", authorizeRoutes);
app.route("/", providerRoutes);
app.route("/", tokenRoutes);
app.route("/admin", adminRoutes);
app.route("/console", consoleRoutes);

app.notFound((c) => {
  const path = c.req.path;
  if (
    path.startsWith("/.well-known/") ||
    path === "/token" ||
    path === "/userinfo" ||
    path === "/jwks" ||
    path.startsWith("/internal/") ||
    path.startsWith("/admin")
  ) {
    return jsonResponse({ error: "not_found" }, 404, {
      "Cache-Control": "no-store",
    });
  }
  let issuer = "";
  try {
    issuer = getIssuer(c.env);
  } catch {
    // Keep the error page renderable even when configuration is incomplete.
  }
  return c.html(
    errorPage({
      title: "页面不存在",
      message: "你访问的地址不存在。",
      code: "not_found",
      issuer,
    }),
    404,
  );
});

app.onError((error, c) => {
  const requestId = c.get("requestId") || "unknown";
  console.error(`[sso:${requestId}]`, error);

  const path = c.req.path;
  if (
    path === "/token" ||
    path === "/revoke" ||
    path === "/userinfo" ||
    path.startsWith("/internal/") ||
    path.startsWith("/admin") ||
    path.startsWith("/.well-known/")
  ) {
    const response = jsonResponse(
      { error: "server_error" },
      500,
      { "Cache-Control": "no-store" },
    );
    applySecurityHeaders(response, c.env, requestId);
    return response;
  }

  let issuer = "";
  try {
    issuer = getIssuer(c.env);
  } catch {
    // Configuration error page.
  }
  const response = c.html(
    errorPage({
      title: "服务器错误",
      message: "处理请求时发生错误，请稍后重试。",
      code: "server_error",
      details: `请求编号：${requestId}`,
      issuer,
    }),
    500,
  );
  applySecurityHeaders(response, c.env, requestId);
  return response;
});

function applySecurityHeaders(
  response: Response,
  env: AppEnv["Bindings"],
  requestId: string,
): void {
  const headers = response.headers;
  headers.set("X-Request-Id", requestId);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "interest-cohort=()");

  const contentType = headers.get("Content-Type") || "";
  if (contentType.includes("text/html")) {
    headers.set("Content-Security-Policy", CSP);
    if (!headers.has("Cache-Control")) {
      headers.set("Cache-Control", "no-store");
    }
  }

  let issuer = "";
  try {
    issuer = getIssuer(env);
  } catch {
    return;
  }
  if (issuer.startsWith("https://")) {
    headers.set(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains",
    );
  }
}