// Recovery-words recovery (port of Rust recovery.rs): the ONE
// recovery credential. The user chooses 1-3 words at registration
// (or later, in Settings); the SAME words reset the account
// password AND prove the Black Hole "Forgot PIN".
//
//   POST /recovery/secret/set      (authed) — set/change my words
//   POST /recovery/secret/confirm  (public) — words + new password,
//                                  takes effect 24h AFTER confirm
//   GET  /recovery/words/status    (authed) — {"set": bool}
//   GET  /recovery/status          (authed) — open-recovery state
//   POST /account/delete           (public) — words are the ONLY
//                                  credential (no password, no token)
//
// Migration: old accounts have recovery_secret_hash NULL — no
// words set. Every forgot flow says plainly to set the words in
// Settings first; there is no fallback credential.

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import {
  hashSecret,
  normalizeRecoveryWords,
  validatePassword,
  validateRecoveryWords,
  verifySecret,
} from '../auth';
import { rateLimit } from '../ratelimit';
import { storeDelete } from '../durable/media-store';
import { json, requireAuth, scheduleRecoveryAlarm, cancelRecoveryAlarm } from './handlers';

/**
 * Login/user-form settle step: apply a confirmed recovery whose
 * 24h delay has passed, expire a stale unconfirmed request, else
 * report pending so the app can warn. Returns recovery_pending.
 */
export async function settleLoginRecovery(
  d1: D1Database,
  userId: string,
): Promise<boolean> {
  const notice = await db.settleOpenRecovery(d1, userId);
  return notice.kind === 'pending';
}

interface SetSecretReq {
  recovery_words: string;
  /** The account password, as confirmation that the owner — not
   * just a stolen token — is setting the words. */
  password: string;
}

export async function setSecret(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  await rateLimit(c.env, `recovery-words-set:${userId}`, 5, 3600, 'recovery-words changes');
  const req = await json<SetSecretReq>(c);
  const words = normalizeRecoveryWords(req.recovery_words);
  validateRecoveryWords(words);
  const user = await db.getUserById(c.env.DB, userId);
  if (!user) throw ApiError.unauthorized('unknown user — log in again');
  if (!(await verifySecret(req.password, user.password_hash))) {
    throw ApiError.unauthorized('wrong password');
  }
  const hash = await hashSecret(words);
  const changed = await db.setRecoverySecretHash(c.env.DB, userId, hash);
  if (!changed) throw ApiError.unauthorized('unknown user — log in again');
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ status: 'saved' });
}

interface ConfirmSecretReq {
  username: string;
  recovery_words: string;
  new_password: string;
}

export async function confirmSecret(c: Context): Promise<Response> {
  const usernameKey = (await peekUsername(c)) ?? '';
  await rateLimit(c.env, `recovery-secret:${usernameKey}`, 5, 3600, 'recovery attempts');
  const req = await json<ConfirmSecretReq>(c);
  validatePassword(req.new_password);
  const user = await db.getUserByUsername(c.env.DB, req.username.trim());
  if (!user) throw ApiError.notFound('no recovery words set for this account');
  const stored = await db.getRecoveryWordsHash(c.env.DB, user.id);
  if (!stored) {
    throw ApiError.notFound(
      'no recovery words set for this account — set your recovery words in Settings first',
    );
  }
  const words = normalizeRecoveryWords(req.recovery_words);
  if (!(await verifySecret(words, stored))) {
    throw ApiError.unauthorized('wrong recovery words');
  }
  // Reuse the open request if one exists, else start one — then
  // confirm it with the same 24h delay.
  const existing = await db.getOpenRecovery(c.env.DB, user.id);
  let recId: string;
  if (existing) {
    if (existing.status !== 'pending') {
      throw ApiError.badRequest('a recovery is already confirmed for this account');
    }
    recId = existing.id;
  } else {
    recId = crypto.randomUUID();
    await db.createRecoveryRequest(c.env.DB, recId, user.id);
  }
  const effectiveAt = db.now() + db.RECOVERY_DELAY_SECS;
  const newHash = await hashSecret(req.new_password);
  await db.confirmRecovery(c.env.DB, recId, newHash, effectiveAt);
  // The delay waits on the account's inbox DO Alarm.
  await scheduleRecoveryAlarm(c, user.id);
  console.log(
    `words recovery confirmed for ${user.username} — new password effective in 24h`,
  );
  return Response.json({
    status: 'confirmed',
    username: user.username,
    effective_at: effectiveAt,
    message:
      'Recovery words correct. The new password takes effect 24 hours from now. Your old password still works until then, and you can cancel this recovery from a logged-in device.',
  });
}

/** Rate-limit key needs the username before the body is parsed —
 * peek cheaply (the limit is per-username like Rust). */
async function peekUsername(c: Context): Promise<string | null> {
  try {
    // Hono caches the body, so the later json() parse still works.
    const body = JSON.parse(await c.req.text()) as { username?: string };
    return (body.username ?? '').trim().toLowerCase() || null;
  } catch {
    return null;
  }
}

export async function wordsStatus(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const hash = await db.getRecoveryWordsHash(c.env.DB, userId);
  return Response.json({ set: hash !== null });
}

/** GET /recovery/status — settle first, then report (Settings
 * shows Cancel from this). */
export async function recoveryStatus(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const notice = await db.settleOpenRecovery(c.env.DB, userId);
  if (notice.kind === 'pending') {
    return Response.json({
      pending: true,
      status: 'pending',
      effective_at: notice.effective_at,
    });
  }
  if (notice.kind === 'applied') {
    return Response.json({ pending: false, status: 'applied', effective_at: 0 });
  }
  return Response.json({ pending: false, status: 'none', effective_at: 0 });
}

interface DeleteAccountReq {
  username: string;
  recovery_words: string;
}

/**
 * Settings → Delete account: the 1-3 recovery words are the ONLY
 * credential. Rows first (one atomic batch), stored files after.
 */
export async function deleteAccount(c: Context): Promise<Response> {
  const usernameKey = (await peekUsername(c)) ?? '';
  await rateLimit(c.env, `account-delete:${usernameKey}`, 5, 3600, 'delete attempts');
  const req = await json<DeleteAccountReq>(c);
  const user = await db.getUserByUsername(c.env.DB, req.username.trim());
  if (!user) throw ApiError.notFound('account not found');
  const stored = await db.getRecoveryWordsHash(c.env.DB, user.id);
  if (!stored) {
    // No words on this account — there is no fallback credential.
    throw ApiError.notFound(
      'no recovery words set for this account — set your recovery words in Settings first',
    );
  }
  const words = normalizeRecoveryWords(req.recovery_words);
  if (!(await verifySecret(words, stored))) {
    throw ApiError.unauthorized('Wrong recovery words, try again.');
  }
  const userId = user.id;
  const username = user.username;
  const { files, storyIds } = await db.deleteAccountCascade(c.env.DB, userId, username);
  // Files, best-effort (a missing file is already gone).
  for (const rel of files) {
    try {
      await storeDelete(c.env, rel);
    } catch {
      /* best effort */
    }
  }
  for (const id of storyIds) {
    for (const rel of [`stories/${id}.bin`, `stories/${id}_thumb.bin`]) {
      try {
        await storeDelete(c.env, rel);
      } catch {
        /* best effort */
      }
    }
  }
  for (const ext of ['jpg', 'png', 'webp', 'tpe']) {
    try {
      await storeDelete(c.env, `avatars/${userId}.${ext}`);
    } catch {
      /* best effort */
    }
  }
  await cancelRecoveryAlarm(c, userId);
  console.log(`account deleted ${username}`);
  return Response.json({
    status: 'deleted',
    username,
    message: 'Account deleted.',
  });
}
