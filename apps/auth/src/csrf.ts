import type { Context } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import { CSRF_COOKIE_NAME, getIssuer, issuerIsSecure } from "./config";
import { randomToken, timingSafeEqual } from "./crypto";
import type { AppEnv } from "./env";

const CSRF_MAX_AGE_SECONDS = 60 * 60;

export function ensureCsrfToken(c: Context<AppEnv>): string {
  const existing = getCookie(c, CSRF_COOKIE_NAME);
  if (existing && /^[A-Za-z0-9_-]{30,64}$/.test(existing)) {
    return existing;
  }

  const token = randomToken(24);
  setCookie(c, CSRF_COOKIE_NAME, token, {
    httpOnly: true,
    secure: issuerIsSecure(getIssuer(c.env)),
    sameSite: "Lax",
    path: "/",
    maxAge: CSRF_MAX_AGE_SECONDS,
  });
  return token;
}

export function verifyCsrfToken(
  c: Context<AppEnv>,
  submitted: string | undefined,
): boolean {
  const cookie = getCookie(c, CSRF_COOKIE_NAME);
  if (!cookie || !submitted) return false;
  if (!timingSafeEqual(cookie, submitted)) return false;

  // Browser submissions include Origin. It must be this auth server.
  const origin = c.req.header("Origin");
  if (origin) {
    try {
      if (new URL(origin).origin !== new URL(getIssuer(c.env)).origin) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}