// Hourly janitor (Cron Trigger `0 * * * *`) — port of the Rust
// tokio loop in main.rs:
//
//   1. cleanup_stale: missed calls older than 7 days + orphaned
//      media rows → their stored objects (zero-storage: no messages).
//   2. delete_inactive_users: accounts silent for 30+ days,
//      cascading to everything they own → media + avatar objects.
//   3. delete_expired_stories: stories past expires_at (rows +
//      views + audience) → stories/<id>.bin + _thumb.bin objects.
//   4. cleanup_expired_shares: share sessions past expires_at or
//      whose host account is gone (+ their share_viewers rows).
//
// The Rust loop also wrote an encrypted GitHub backup every hour;
// the Workers port has no ephemeral disk to back up (D1 + MediaStore are
// already durable), so that step is intentionally absent.

import type { Env } from './env';
import * as db from './db';
import { storeDelete } from './durable/media-store';

async function safeDelete(env: Env, key: string): Promise<void> {
  try {
    await storeDelete(env, key);
  } catch {
    /* best effort — a missing object is already gone */
  }
}

export async function runJanitor(env: Env): Promise<void> {
  // 1. Stale missed calls + orphaned media rows (7-day TTL).
  //    Zero-storage: there are no message rows to clean.
  const stale = await db.cleanupStale(env.DB);
  for (const id of stale.mediaIds) await safeDelete(env, `media/${id}.bin`);
  if (stale.missed > 0 || stale.mediaIds.length > 0) {
    console.log(
      `janitor cleaned stale rows (missed=${stale.missed}, media=${stale.mediaIds.length})`,
    );
  }

  // 2. Inactive accounts (30-day rule).
  const inactive = await db.deleteInactiveUsers(env.DB);
  if (inactive.userIds.length > 0) {
    for (const id of inactive.mediaIds) await safeDelete(env, `media/${id}.bin`);
    for (const rel of inactive.avatarPaths) await safeDelete(env, rel);
    console.log(
      `janitor deleted ${inactive.userIds.length} inactive account(s) (30+ days)`,
    );
  }

  // 3. Expired stories (24h clock) — rows first, files after.
  const storyIds = await db.deleteExpiredStories(env.DB);
  for (const id of storyIds) {
    await safeDelete(env, `stories/${id}.bin`);
    await safeDelete(env, `stories/${id}_thumb.bin`);
  }

  // 4. Dead share sessions (10-year TTL, or host account gone).
  const shareIds = await db.cleanupExpiredShares(env.DB);
  if (shareIds.length > 0) {
    console.log(`janitor cleaned ${shareIds.length} expired share session(s)`);
  }
}
