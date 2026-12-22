import { Hono } from "hono";
import { getIssuer } from "./config";
import type { AppEnv } from "./env";
import { jsonResponse } from "./oauth";
import { errorPage } from "./pages";
import { adminRoutes } from "./routes/admin";
import { authorizeRoutes } from "./routes/authorize";
import { metaRoutes } from "./routes/meta";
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

export const app = new Hono<AppEnv>();

app.use("*", async (c, next) => {
  const requestId = crypto.randomUUID();
  c.set("requestId", requestId);
  await next();
  applySecurityHeaders(c.res, c.env, requestId);
});

app.route("/", metaRoutes);
app.route("/", authorizeRoutes);
app.route("/", tokenRoutes);
app.route("/admin", adminRoutes);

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