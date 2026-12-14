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
}

export type AppEnv = {
  Bindings: Env;
  Variables: {
    requestId: string;
  };
};