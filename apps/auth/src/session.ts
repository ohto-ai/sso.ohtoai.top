import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  getIssuer,
  issuerIsSecure,
} from "./config";
import { randomToken } from "./crypto";
import type { AppEnv } from "./env";
import {
  createSession,
  deleteSession,
  getSession,
  type SessionRecord,
  type UserRecord,
} from "./store";

export interface ActiveSession {
  token: string;
  record: SessionRecord;
}

export function sessionCookieName(): string {
  return SESSION_COOKIE_NAME;
}

export async function loadSession(
  c: Context<AppEnv>,
): Promise<ActiveSession | null> {
  const token = getCookie(c, SESSION_COOKIE_NAME);
  if (!token || token.length > 200) return null;
  const record = await getSession(c.env, token);
  if (!record) return null;
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = record.expiresAt ?? record.authTime + SESSION_TTL_SECONDS;
  if (expiresAt <= now) {
    // The KV key was written with the same absolute TTL, so Cloudflare will
    // remove it. Avoid spending a delete operation on an already-dead session.
    return null;
  }
  return { token, record: { ...record, expiresAt } };
}

export async function startSession(
  c: Context<AppEnv>,
  user: UserRecord,
): Promise<ActivityStartedSession> {
  const existing = getCookie(c, SESSION_COOKIE_NAME);
  if (existing) {
    await deleteSession(c.env, existing);
  }

  const now = Math.floor(Date.now() / 1000);
  const token = randomToken(32);
  const record: SessionRecord = {
    userId: user.id,
    email: user.email,
    name: user.name || user.email || "用户",
    authTime: now,
    expiresAt: now + SESSION_TTL_SECONDS,
    createdAt: now,
  };
  await createSession(c.env, token, record);

  setCookie(c, SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: issuerIsSecure(getIssuer(c.env)),
    sameSite: "Lax",
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });

  return { token, record };
}

export async function endSession(c: Context<AppEnv>): Promise<void> {
  const token = getCookie(c, SESSION_COOKIE_NAME);
  if (token) {
    await deleteSession(c.env, token);
  }
  deleteCookie(c, SESSION_COOKIE_NAME, { path: "/" });
}

interface ActivityStartedSession {
  token: string;
  record: SessionRecord;
}