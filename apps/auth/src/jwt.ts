import { SignJWT, importJWK, jwtVerify, type JWK } from "jose";
import {
  ACCESS_TOKEN_TTL_SECONDS,
  ID_TOKEN_TTL_SECONDS,
  getIssuer,
} from "./config";
import type { Env } from "./env";
import { randomToken } from "./crypto";

export interface AccessTokenInput {
  sub: string;
  clientId: string;
  scope: string;
  email?: string;
  name?: string;
  /** Concrete full permission keys granted for this client (`site:resource:action`). */
  permissions?: string[];
  /** Absolute SSO browser-session expiry (epoch seconds). */
  sessionExpiresAt?: number;
}

export interface AccessTokenResult {
  token: string;
  jti: string;
  issuedAt: number;
  expiresAt: number;
}

export interface IdTokenInput {
  sub: string;
  clientId: string;
  email?: string;
  name?: string;
  nonce?: string;
  authTime: number;
}

export interface AccessTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  clientId: string;
  scope: string;
  email?: string;
  name?: string;
  permissions: string[];
  sessionExpiresAt?: number;
  jti: string;
  iat: number;
  exp: number;
}

interface SigningMaterial {
  fingerprint: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: JWK;
  kid: string;
}

let cachedMaterial: SigningMaterial | null = null;

async function loadSigningMaterial(env: Env): Promise<SigningMaterial> {
  const raw = env.SIGNING_KEY_JWK;
  if (!raw) {
    throw new Error("SIGNING_KEY_JWK is not configured");
  }
  if (cachedMaterial && cachedMaterial.fingerprint === raw) {
    return cachedMaterial;
  }

  let jwk: JWK;
  try {
    jwk = JSON.parse(raw) as JWK;
  } catch {
    throw new Error("SIGNING_KEY_JWK is not valid JSON");
  }

  if (
    jwk.kty !== "EC" ||
    jwk.crv !== "P-256" ||
    typeof jwk.d !== "string" ||
    typeof jwk.x !== "string" ||
    typeof jwk.y !== "string"
  ) {
    throw new Error("SIGNING_KEY_JWK must be an ES256 (P-256) private JWK");
  }
  if (typeof jwk.kid !== "string" || !jwk.kid) {
    throw new Error("SIGNING_KEY_JWK must contain a non-empty kid");
  }

  const publicJwk: JWK = {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
    kid: jwk.kid,
    alg: "ES256",
    use: "sig",
  };

  const privateKey = (await importJWK(jwk, "ES256")) as unknown as CryptoKey;
  const publicKey = (await importJWK(publicJwk, "ES256")) as unknown as CryptoKey;

  cachedMaterial = {
    fingerprint: raw,
    privateKey,
    publicKey,
    publicJwk,
    kid: jwk.kid,
  };
  return cachedMaterial;
}

export async function signAccessToken(
  env: Env,
  input: AccessTokenInput,
): Promise<AccessTokenResult> {
  const material = await loadSigningMaterial(env);
  const issuer = getIssuer(env);
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + ACCESS_TOKEN_TTL_SECONDS;
  const jti = randomToken(18);

  const payload: Record<string, unknown> = {
    token_use: "access",
    client_id: input.clientId,
    scope: input.scope,
    permissions: input.permissions ?? [],
  };
  if (input.email) payload.email = input.email;
  if (input.name) payload.name = input.name;
  if (input.sessionExpiresAt) {
    payload.sso_session_exp = input.sessionExpiresAt;
  }

  const token = await new SignJWT(payload)
    .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: material.kid })
    .setIssuer(issuer)
    .setSubject(input.sub)
    .setAudience(input.clientId)
    .setIssuedAt(now)
    .setExpirationTime(expiresAt)
    .setJti(jti)
    .sign(material.privateKey);

  return { token, jti, issuedAt: now, expiresAt };
}

export async function signIdToken(
  env: Env,
  input: IdTokenInput,
): Promise<string> {
  const material = await loadSigningMaterial(env);
  const issuer = getIssuer(env);
  const now = Math.floor(Date.now() / 1000);

  const payload: Record<string, unknown> = {
    auth_time: input.authTime,
  };
  if (input.email) {
    payload.email = input.email;
    payload.email_verified = true;
  }
  if (input.name) payload.name = input.name;
  if (input.nonce) payload.nonce = input.nonce;

  return new SignJWT(payload)
    .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: material.kid })
    .setIssuer(issuer)
    .setSubject(input.sub)
    .setAudience(input.clientId)
    .setIssuedAt(now)
    .setExpirationTime(now + ID_TOKEN_TTL_SECONDS)
    .sign(material.privateKey);
}

export async function verifyAccessToken(
  env: Env,
  token: string,
): Promise<AccessTokenClaims> {
  const material = await loadSigningMaterial(env);
  const issuer = getIssuer(env);

  const { payload } = await jwtVerify(token, material.publicKey, {
    issuer,
    algorithms: ["ES256"],
  });

  if (payload.token_use !== "access") {
    throw new Error("Token is not an access token");
  }
  if (
    typeof payload.sub !== "string" ||
    typeof payload.aud !== "string" ||
    typeof payload.scope !== "string" ||
    typeof payload.jti !== "string" ||
    typeof payload.iat !== "number" ||
    typeof payload.exp !== "number"
  ) {
    throw new Error("Access token is missing required claims");
  }

  return {
    iss: issuer,
    sub: payload.sub,
    aud: payload.aud,
    clientId:
      typeof payload.client_id === "string" ? payload.client_id : payload.aud,
    scope: payload.scope,
    email: typeof payload.email === "string" ? payload.email : undefined,
    name: typeof payload.name === "string" ? payload.name : undefined,
    permissions: Array.isArray(payload.permissions)
      ? payload.permissions.filter(
          (item): item is string => typeof item === "string",
        )
      : [],
    sessionExpiresAt:
      typeof payload.sso_session_exp === "number"
        ? payload.sso_session_exp
        : undefined,
    jti: payload.jti,
    iat: payload.iat,
    exp: payload.exp,
  };
}

export async function getJwks(
  env: Env,
): Promise<{ keys: JWK[] }> {
  const material = await loadSigningMaterial(env);
  return { keys: [material.publicJwk] };
}
