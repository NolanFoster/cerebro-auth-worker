import type { EmailMessage } from 'cloudflare:email';

export interface SendEmailBinding {
  send(message: EmailMessage): Promise<void>;
}

export interface Env {
  OTP_KV: KVNamespace;

  ENVIRONMENT: 'development' | 'preview' | 'staging' | 'production';

  /** If set, post-verify hooks call this worker (user CRUD + login history). Omit for standalone OTP+JWT. */
  USER_MANAGEMENT_WORKER_URL?: string;

  send_email: SendEmailBinding;
  FROM_EMAIL?: string;

  /** Shown in verification email subject and body */
  APP_NAME?: string;
  SUPPORT_EMAIL?: string;

  /** Comma-separated origins for CORS; omit or empty = reflect request origin (permissive). */
  CORS_ORIGINS?: string;

  /** Service binding to the Flaggly worker (production). */
  FLAGGLY_SERVICE?: Fetcher;
  /** Base URL for Flaggly API — set in Cloudflare dashboard. */
  FLAGGLY_URL?: string;
  /** API key / JWT for Flaggly — set in Cloudflare dashboard or via `wrangler secret put FLAGGLY_API_KEY`. */
  FLAGGLY_API_KEY?: string;

  JWT_SECRET: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
  /** Optional. JWT signing algorithm: "HS512" (default) or "HS256" for legacy verifiers. */
  JWT_SIGNING_ALG?: string;
  /** Optional. Set to "false" to stop accepting HS256 tokens once legacy tokens have expired. */
  JWT_ACCEPT_HS256?: string;

  /** WebAuthn Relying Party ID — must be the apex of every origin in RP_ORIGINS (e.g. "cerebro.work"). */
  RP_ID: string;
  /** Human-readable Relying Party name shown by authenticators (e.g. "Cerebro"). */
  RP_NAME: string;
  /** Comma-separated list of allowed origins for WebAuthn ceremonies (e.g. "https://app.cerebro.work,https://cerebro.work"). */
  RP_ORIGINS: string;
}