import type { UserRecord } from "./store";

export interface Env {
  /** KV used for users, clients, sessions, codes, refresh tokens and consents. */
  OAUTH_KV: KVNamespace;
  /** Public origin of this Worker, e.g. https://sso.ohtoai.top */
  ISSUER: string;
  /** ES256 private key as a JSON-encoded JWK. Set with `wrangler secret put`. */
  SIGNING_KEY_JWK: string;
  /** Shared secret for the internal token-validation endpoint. */
  INTERNAL_SECRET: string;
  /** Bearer token for /admin/*. */
  ADMIN_TOKEN: string;
  ENVIRONMENT?: string;

  /** Optional third-party login providers. A provider is enabled when both
   *  its id and secret are configured. */
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  QQ_APP_ID?: string;
  QQ_APP_KEY?: string;
}

export type AppEnv = {
  Bindings: Env;
  Variables: {
    requestId: string;
    consoleUser?: UserRecord;
  };
};