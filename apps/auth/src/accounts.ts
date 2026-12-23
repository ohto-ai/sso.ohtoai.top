import { PROVIDER_NAMES, type ProviderId } from "./config";
import { randomToken } from "./crypto";
import type { Env } from "./env";
import type { ProviderProfile } from "./providers";
import {
  getIdentity,
  getUserByEmail,
  getUserById,
  putIdentity,
  putUser,
  type IdentityRecord,
  type UserRecord,
} from "./store";

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function providerLabel(provider: ProviderId): string {
  return PROVIDER_NAMES[provider] || provider;
}

export interface ResolvedLogin {
  user: UserRecord;
  identity: IdentityRecord;
  outcome: "existing" | "linked" | "created";
}

/**
 * Fill in fields the account is missing, without ever overwriting existing
 * account data. Only a provider-verified email is allowed to become the
 * account's primary email.
 */
async function syncAccountFromProfile(
  env: Env,
  user: UserRecord,
  profile: ProviderProfile,
  now: number,
): Promise<UserRecord> {
  const next: UserRecord = { ...user };
  let changed = false;

  if (!next.email && profile.email && profile.emailVerified) {
    const email = profile.email.trim().toLowerCase();
    const owner = await getUserByEmail(env, email);
    if (!owner || owner.id === next.id) {
      next.email = email;
      next.emailVerified = true;
      changed = true;
    }
  }
  if (!next.name && profile.name) {
    next.name = profile.name;
    changed = true;
  }

  if (!changed) return user;
  next.updatedAt = now;
  return putUser(env, next, user.email);
}

/**
 * Resolve a third-party login to an account:
 *   1. existing identity for (provider, subject)
 *   2. existing account matching a *verified* email
 *   3. create a new account (login-as-registration)
 */
export async function resolveLoginAccount(
  env: Env,
  profile: ProviderProfile,
): Promise<ResolvedLogin> {
  const now = nowSeconds();

  const existingIdentity = await getIdentity(
    env,
    profile.provider,
    profile.subject,
  );
  if (existingIdentity) {
    const existingUser = await getUserById(env, existingIdentity.userId);
    if (existingUser) {
      const email =
        profile.email !== undefined ? profile.email : existingIdentity.email;
      const emailVerified =
        profile.email !== undefined
          ? profile.emailVerified
          : existingIdentity.emailVerified === true;
      const identity: IdentityRecord = {
        ...existingIdentity,
        email,
        emailVerified,
        name: profile.name || existingIdentity.name,
        avatarUrl: profile.avatarUrl || existingIdentity.avatarUrl,
        lastLoginAt: now,
      };
      await putIdentity(env, identity);
      const user = await syncAccountFromProfile(
        env,
        existingUser,
        profile,
        now,
      );
      return { user, identity, outcome: "existing" };
    }
  }

  if (profile.email && profile.emailVerified) {
    const email = profile.email.trim().toLowerCase();
    const matched = await getUserByEmail(env, email);
    if (matched) {
      const identity: IdentityRecord = {
        provider: profile.provider,
        subject: profile.subject,
        userId: matched.id,
        email,
        emailVerified: true,
        name: profile.name,
        avatarUrl: profile.avatarUrl,
        linkedAt: now,
        lastLoginAt: now,
        linkedBy: "email",
      };
      await putIdentity(env, identity);
      const user = await syncAccountFromProfile(env, matched, profile, now);
      return { user, identity, outcome: "linked" };
    }
  }

  const id = `u_${randomToken(18)}`;
  const email =
    profile.email && profile.emailVerified
      ? profile.email.trim().toLowerCase()
      : undefined;
  const name =
    profile.name ||
    (email ? email.split("@")[0] : undefined) ||
    `${providerLabel(profile.provider)} 用户`;

  const user: UserRecord = {
    id,
    email,
    emailVerified: Boolean(email),
    name,
    createdAt: now,
    updatedAt: now,
  };
  const saved = await putUser(env, user);

  const identity: IdentityRecord = {
    provider: profile.provider,
    subject: profile.subject,
    userId: id,
    email: profile.email,
    emailVerified: profile.emailVerified,
    name: profile.name,
    avatarUrl: profile.avatarUrl,
    linkedAt: now,
    lastLoginAt: now,
    linkedBy: "registration",
  };
  await putIdentity(env, identity);

  return { user: saved, identity, outcome: "created" };
}

export type LinkOutcome =
  | { status: "linked" | "already"; identity: IdentityRecord; user: UserRecord }
  | { status: "conflict"; identity: IdentityRecord; conflictUser: UserRecord }
  | { status: "missing_user" };

/**
 * Bind an authenticated provider identity to the currently logged-in account.
 * Never merges accounts implicitly: if the identity already belongs to another
 * account, return the conflict so the caller can ask for explicit confirmation.
 */
export async function linkProfileToUser(
  env: Env,
  userId: string,
  profile: ProviderProfile,
): Promise<LinkOutcome> {
  const now = nowSeconds();
  const existing = await getIdentity(env, profile.provider, profile.subject);

  if (existing) {
    if (existing.userId === userId) {
      const email =
        profile.email !== undefined ? profile.email : existing.email;
      const emailVerified =
        profile.email !== undefined
          ? profile.emailVerified
          : existing.emailVerified === true;
      const identity: IdentityRecord = {
        ...existing,
        email,
        emailVerified,
        name: profile.name || existing.name,
        avatarUrl: profile.avatarUrl || existing.avatarUrl,
        lastLoginAt: now,
      };
      await putIdentity(env, identity);
      const user = await getUserById(env, userId);
      if (!user) return { status: "missing_user" };
      return { status: "already", identity, user };
    }

    const conflictUser = await getUserById(env, existing.userId);
    if (conflictUser) {
      return { status: "conflict", identity: existing, conflictUser };
    }

    // Dangling identity whose account no longer exists: claim it.
    const claimed: IdentityRecord = { ...existing, userId, lastLoginAt: now };
    await putIdentity(env, claimed);
    const user = await getUserById(env, userId);
    if (!user) return { status: "missing_user" };
    return { status: "linked", identity: claimed, user };
  }

  const user = await getUserById(env, userId);
  if (!user) return { status: "missing_user" };

  const identity: IdentityRecord = {
    provider: profile.provider,
    subject: profile.subject,
    userId,
    email: profile.email,
    emailVerified: profile.emailVerified,
    name: profile.name,
    avatarUrl: profile.avatarUrl,
    linkedAt: now,
    lastLoginAt: now,
    linkedBy: "manual",
  };
  await putIdentity(env, identity);
  const updatedUser = await syncAccountFromProfile(env, user, profile, now);
  return { status: "linked", identity, user: updatedUser };
}
