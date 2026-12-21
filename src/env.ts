// Bindings + secrets (replaces Rust state.rs Config/AppState).
//
// Every piece of shared state the old server kept in AppState now
// lives in exactly one place:
//   * config / secrets  → env (wrangler.jsonc vars + secrets)
//   * SQLite connection  → D1 binding `DB`
//   * media directory    → MediaStore Durable Objects (no R2:
//     R2 needs a payment method even on its free tier)
//   * peers HashMap etc. → per-user Inbox Durable Object
//   * rate limiter       → RateLimit Durable Object
//   * relay rooms        → ShareHub / ShareRoom Durable Objects
//   * tokio background   → Cron Triggers + Durable Object Alarms

import type { Inbox } from './durable/inbox';
import type { ShareHub, ShareRoom } from './durable/share-room';
import type { RateLimit } from './ratelimit';
import type { MediaStore } from './durable/media-store';

export const VERSION = '2.3.0';

export interface Env {
  // D1 — the whole database (was data/tabut.db).
  DB: D1Database;
  // MediaStore Durable Objects — encrypted blobs, avatars, group
  // photos, story media, chunk staging, backups (was the
  // data/media folder, then R2; see durable/media-store.ts).
  MEDIA_STORE: DurableObjectNamespace<MediaStore>;
  // Durable Objects.
  INBOX: DurableObjectNamespace<Inbox>;
  RELAY_HUB: DurableObjectNamespace<ShareHub>;
  SHARE_ROOM: DurableObjectNamespace<ShareRoom>;
  RATE_LIMIT: DurableObjectNamespace<RateLimit>;
  // Secrets / config.
  /** HMAC secret for the 30-day session tokens (required). */
  TOKEN_SECRET: string;
  /** Cloudflare Realtime TURN key id (Dashboard → Realtime → TURN). */
  TURN_KEY_ID?: string;
  /** Matching TURN API token (secret, server-side only). */
  TURN_KEY_API_TOKEN?: string;
  /** Firebase project id for FCM HTTP v1 push. */
  FCM_PROJECT_ID?: string;
  /** Firebase service-account JSON (whole file contents). */
  FCM_SERVICE_ACCOUNT_JSON?: string;
  /** GitHub repo reported by GET /app/latest. */
  GITHUB_RELEASE_REPO?: string;
  /** Comma-separated browser origins allowed by CORS (empty = any). */
  ALLOWED_ORIGINS?: string;
  /** 64-hex AES-256 key for the daily D1 → MediaStore backup (optional —
   * backups are skipped while it is unset). openssl rand -hex 32 */
  BACKUP_KEY?: string;
}
