import type { Context } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import {
  CSRF_COOKIE_NAME,
  getIssuer,
  issuerIsSecure,
} from "./config";
import { randomToken, timingSafeEqual } from "./crypto";
import type { AppEnv } from "./env";

const CSRF_MAX_AGE_SECONDS = 24 * 60 * 60;
const CSRF_TTL_MS = CSRF_MAX_AGE_SECONDS * 1000;

interface CsrfPayload {
  v: 1;
  exp: number;
  nonce: string;
}

/**
 * Issue a signed CSRF token, and mirror it into an HttpOnly cookie.
 *
 * Browsers with a normal Origin header are validated by the signature +
 * same-origin check. The cookie remains as a fallback for clients that do
 * not send Origin, and as the historical double-submit defense.
 */
export async function ensureCsrfToken(c: Context<AppEnv>): Promise<string> {
  const token = await signCsrfToken(c.env);
  setCookie(c, CSRF_COOKIE_NAME, token, {
    httpOnly: true,
    secure: issuerIsSecure(getIssuer(c.env)),
    sameSite: "Lax",
    path: "/",
    maxAge: CSRF_MAX_AGE_SECONDS,
  });
  return token;
}

export async function verifyCsrfToken(
  c: Context<AppEnv>,
  submitted: string | undefined,
): Promise<boolean> {
  if (!submitted || submitted.length > 512) return false;

  const cookie = getCookie(c, CSRF_COOKIE_NAME);
  const cookieMatches = Boolean(
    cookie && timingSafeEqual(cookie, submitted),
  );
  const signed = await verifySignedCsrfToken(c.env, submitted);
  const origin = c.req.header("Origin");
  const sameOriginFetch = c.req.header("Sec-Fetch-Site") === "same-origin";

  // An old login tab may still carry a pre-signing token. Keep accepting it
  // when the double-submit cookie proves it was issued by this server.
  if (!signed && !cookieMatches) {
    logRejection(signed, cookieMatches, origin, sameOriginFetch);
    return false;
  }

  if (origin) {
    // Browser form submission. A matching Origin is the normal path; Chrome
    // privacy tooling/extensions occasionally rewrite it, while Sec-Fetch-Site
    // is browser-controlled and cannot be forged by a cross-site page.
    let originMatches = false;
    try {
      originMatches = new URL(origin).origin === new URL(c.req.url).origin;
    } catch {
      originMatches = false;
    }
    if (originMatches || (signed && sameOriginFetch)) return true;
    logRejection(signed, cookieMatches, origin, sameOriginFetch);
    return false;
  }

  // Non-browser clients and old browsers may omit Origin.
  if (cookieMatches) return true;
  if (signed && sameOriginFetch) return true;
  logRejection(signed, cookieMatches, origin, sameOriginFetch);
  return false;
}

function logRejection(
  signed: boolean,
  cookieMatches: boolean,
  origin: string | undefined,
  sameOriginFetch: boolean,
): void {
  console.warn("[csrf] rejected", {
    signed,
    cookieMatches,
    origin: origin || null,
    sameOriginFetch,
  });
}

async function signCsrfToken(env: AppEnv["Bindings"]): Promise<string> {
  const body = base64UrlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        v: 1,
        exp: Date.now() + CSRF_TTL_MS,
        nonce: randomToken(18),
      } satisfies CsrfPayload),
    ),
  );
  const signature = await hmacBase64Url(csrfSecret(env), `csrf1:${body}`);
  return `${body}.${signature}`;
}

async function verifySignedCsrfToken(
  env: AppEnv["Bindings"],
  token: string,
): Promise<boolean> {
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return false;
  const body = token.slice(0, dot);
  const signature = token.slice(dot + 1);
  let expected: string;
  try {
    expected = await hmacBase64Url(csrfSecret(env), `csrf1:${body}`);
  } catch {
    return false;
  }
  if (!timingSafeEqual(signature, expected)) return false;

  try {
    const payload = JSON.parse(
      base64UrlDecodeToText(body),
    ) as Partial<CsrfPayload>;
    return (
      payload.v === 1 &&
      typeof payload.exp === "number" &&
      payload.exp > Date.now()
    );
  } catch {
    return false;
  }
}

function csrfSecret(env: AppEnv["Bindings"]): string {
  const secret = env.INTERNAL_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error("INTERNAL_SECRET is required for CSRF signing");
  }
  return secret;
}

async function hmacBase64Url(secret: string, value: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(value),
  );
  return base64UrlEncode(new Uint8Array(signature));
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlDecodeToText(value: string): string {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(
    normalized.length + ((4 - (normalized.length % 4)) % 4),
    "=",
  );
  return new TextDecoder().decode(
    Uint8Array.from(atob(padded), (char) => char.charCodeAt(0)),
  );
}