// Core HTTP handlers (port of Rust handlers.rs): health/info,
// register/login, directory, profile, presence, avatar, the
// DOB+words recovery starters, and everything groups (messages,
// meta events, photos, invites, invite pages).
//
// Response bodies are byte-identical to the Rust server — the
// Android/web apps must not need changes for these routes.

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import {
  hashSecret,
  issueToken,
  normalizeRecoveryWords,
  randomInviteCode,
  validatePassword,
  validateUsername,
  verifySecret,
  verifyToken,
} from '../auth';
import { clientIp, rateLimit } from '../ratelimit';
import { isConfigured } from '../fcm';
import { VERSION } from '../env';
import type { Env } from '../env';
import { storeDelete, storeGet, storePut } from '../durable/media-store';
import { settleLoginRecovery } from './recovery';

const RELEASE_CACHE_TTL_MS = 300 * 1000;
let releaseCache: { at: number; value: unknown } | null = null;

// ---------------------------------------------------------------------------
// Health / info
// ---------------------------------------------------------------------------

export function root(): Response {
  return Response.json({
    name: 'tabut',
    phase: 1,
    status: 'ok',
    description:
      'Axum relay only — it delivers encrypted envelopes, it never reads messages.',
    endpoints: [
      '/health', '/app/latest', '/link/start', '/link/status', '/link/approve',
      '/register', '/login', '/users/:username/exists',
      '/users/:username/public-key', '/users/:username/profile',
      '/users/:username/avatar', '/users/me/display-name',
      '/users/me/avatar', '/groups', '/groups/mine',
      '/groups/:id/messages', '/recovery/start',
      '/recovery/verify-phrase', '/recovery/cancel', '/calls/turn',
      '/ws', '/media/upload', '/media/:id',
    ],
  });
}

export function health(c: Context): Response {
  return Response.json({
    status: 'ok',
    version: VERSION,
    phase: 1,
    fcm: isConfigured(c.env),
  });
}

// ---------------------------------------------------------------------------
// GET /app/latest — newest release via github.com web routes (no
// API rate limit), falling back to the API. 5-minute cache.
// ---------------------------------------------------------------------------

async function fetchLatestReleaseWeb(repo: string): Promise<unknown> {
  const noRedirect = await fetch(`https://github.com/${repo}/releases/latest`, {
    redirect: 'manual',
    headers: { 'user-agent': 'tabut-server' },
  });
  const location = noRedirect.headers.get('location') ?? '';
  const tag =
    location
      .split('/releases/tag/')
      .pop()
      ?.replace(/\/+$/, '') ?? '';
  if (tag === '' || tag.includes('/')) {
    throw new Error(`github latest redirect: ${noRedirect.status}`);
  }
  const res = await fetch(`https://github.com/${repo}/releases/expanded_assets/${tag}`, {
    headers: { 'user-agent': 'tabut-server' },
  });
  if (!res.ok) throw new Error(`github expanded assets: ${res.status}`);
  const html = await res.text();
  const needle = `/${repo}/releases/download/${tag}/`;
  const names: string[] = [];
  const parts = html.split(needle);
  for (let i = 1; i < parts.length; i++) {
    const name = parts[i].split(/["<]/)[0].trim();
    if (name.endsWith('.apk') && !names.includes(name)) names.push(name);
  }
  if (names.length === 0) throw new Error('github release has no APK assets');
  const assets: unknown[] = [];
  for (const name of names) {
    const url = `https://github.com/${repo}/releases/download/${tag}/${name}`;
    let size = 0;
    try {
      const r = await fetch(url, {
        headers: { 'user-agent': 'tabut-server', range: 'bytes=0-0' },
      });
      const contentRange = r.headers.get('content-range') ?? '';
      const total = contentRange.split('/').pop();
      size = total && /^\d+$/.test(total) ? parseInt(total, 10) : 0;
      if (r.body) void r.body.cancel();
    } catch {
      size = 0;
    }
    assets.push({ name, size, browser_download_url: url });
  }
  return { tag_name: tag, assets };
}

async function fetchLatestReleaseApi(repo: string): Promise<unknown> {
  const res = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
    headers: { 'user-agent': 'tabut-server', accept: 'application/vnd.github+json' },
  });
  if (!res.ok) throw new Error(`github releases: ${res.status}`);
  const data = (await res.json()) as {
    tag_name?: string;
    assets?: { name?: string; size?: number; browser_download_url?: string }[];
  };
  const tag = data.tag_name ?? '';
  const assets = (data.assets ?? [])
    .filter((a) => (a.name ?? '').endsWith('.apk'))
    .map((a) => ({
      name: a.name ?? '',
      size: a.size ?? 0,
      browser_download_url: a.browser_download_url ?? '',
    }));
  if (tag === '' || assets.length === 0) throw new Error('github release has no APK assets');
  return { tag_name: tag, assets };
}

export async function appLatest(c: Context): Promise<Response> {
  const now = Date.now();
  if (releaseCache && now - releaseCache.at < RELEASE_CACHE_TTL_MS) {
    return Response.json(releaseCache.value);
  }
  const repo = (c.env.GITHUB_RELEASE_REPO ?? '').trim() || 'masudibnbelat/tabut';
  try {
    let value: unknown;
    try {
      value = await fetchLatestReleaseWeb(repo);
    } catch (webErr) {
      try {
        value = await fetchLatestReleaseApi(repo);
      } catch (apiErr) {
        throw new Error(`web: ${String(webErr)}; api: ${String(apiErr)}`);
      }
    }
    releaseCache = { at: Date.now(), value };
    return Response.json(value);
  } catch (e) {
    // GitHub unreachable or rate-limited: a stale answer still
    // points at a real release, which beats an error card.
    if (releaseCache) return Response.json(releaseCache.value);
    // Rust answers 502 here (StatusCode::BAD_GATEWAY).
    return Response.json({ error: `release lookup failed: ${String(e)}` }, { status: 502 });
  }
}

// ---------------------------------------------------------------------------
// Register / login
// ---------------------------------------------------------------------------

interface RegisterReq {
  username: string;
  password: string;
  public_key: string;
  dob?: string;
}

export async function register(c: Context): Promise<Response> {
  const headers = c.req.raw.headers;
  await rateLimit(
    c.env,
    `${clientIp(headers)}:register`,
    5,
    3600,
    'registration',
  );
  const req = await json<RegisterReq>(c);
  validateUsername(req.username);
  validatePassword(req.password);
  if (!req.public_key || req.public_key.trim() === '' || req.public_key.length > 8192) {
    throw ApiError.badRequest('public_key is required (max 8192 chars)');
  }
  const dobHash =
    req.dob && req.dob.trim() !== '' ? await hashSecret(req.dob.trim()) : null;

  if (await db.getUserByUsername(c.env.DB, req.username)) {
    throw ApiError.badRequest('username is already taken');
  }
  const user = {
    id: crypto.randomUUID(),
    username: req.username,
    password_hash: await hashSecret(req.password),
    dob_hash: dobHash,
    public_key: req.public_key,
    // v1.0.3: no recovery phrase is generated any more — a
    // placeholder hash nobody can ever present (never verified).
    recovery_phrase_hash: await hashSecret(crypto.randomUUID()),
    display_name: null as string | null,
    avatar_path: null as string | null,
  };
  await db.createUser(c.env.DB, user);
  const [token, expiresAt] = await issueToken(c.env.TOKEN_SECRET, user.id);
  console.log(`registered new user ${user.username}`);
  return Response.json(
    { user_id: user.id, username: user.username, token, expires_at: expiresAt },
    { status: 201 },
  );
}

interface LoginReq {
  username: string;
  password: string;
}

export async function login(c: Context): Promise<Response> {
  const headers = c.req.raw.headers;
  const req = await json<LoginReq>(c);
  await rateLimit(
    c.env,
    `${clientIp(headers)}:login:${req.username}`,
    10,
    600,
    'login',
  );
  const user = await db.getUserByUsername(c.env.DB, req.username);
  if (!user) throw ApiError.unauthorized('wrong username or password');

  // Settle an open recovery first (apply / expire / report), then
  // re-read the possibly-rotated password hash.
  const recoveryPending = await settleLoginRecovery(c.env.DB, user.id);
  const fresh = await db.getUserByUsername(c.env.DB, req.username);
  if (!fresh) throw ApiError.unauthorized('wrong username or password');
  if (!(await verifySecret(req.password, fresh.password_hash))) {
    throw ApiError.unauthorized('wrong username or password');
  }
  // A successful login is activity — it resets the 30-day clock.
  await db.touchLastActive(c.env.DB, fresh.id);
  const [token, expiresAt] = await issueToken(c.env.TOKEN_SECRET, fresh.id);
  return Response.json({
    user_id: fresh.id,
    username: fresh.username,
    token,
    expires_at: expiresAt,
    recovery_pending: recoveryPending,
  });
}

// ---------------------------------------------------------------------------
// Directory: exact-username lookup only (no prefix search, no
// user listing, so nobody can enumerate usernames).
// ---------------------------------------------------------------------------

export async function userExists(c: Context): Promise<Response> {
  await requireAuth(c); // v2.2.1: no username probing without an account
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:exists`,
    30,
    60,
    'username lookups',
  );
  const username = param(c, 'username');
  const exists = (await db.getUserByUsername(c.env.DB, username)) !== null;
  return Response.json({ username, exists });
}

export async function publicKey(c: Context): Promise<Response> {
  await requireAuth(c);
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:pubkey`,
    30,
    60,
    'username lookups',
  );
  const username = param(c, 'username');
  const user = await db.getUserByUsername(c.env.DB, username);
  if (!user) throw ApiError.notFound('no such username');
  return Response.json({
    username: user.username,
    user_id: user.id,
    public_key: user.public_key,
  });
}

// ---------------------------------------------------------------------------
// Profile: display name + has_avatar. Logged-in users only
// (v2.2.1); only the owner can change their own.
// ---------------------------------------------------------------------------

export async function getProfile(c: Context): Promise<Response> {
  await requireAuth(c);
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:profile`,
    30,
    60,
    'profile lookups',
  );
  const username = param(c, 'username');
  const user = await db.getUserByUsername(c.env.DB, username);
  if (!user) throw ApiError.notFound('no such username');
  return Response.json({
    username: user.username,
    display_name: user.display_name,
    has_avatar: user.avatar_path !== null,
  });
}

/** Presence: online + last-seen, logged-in users only (v2.2.1 —
 * was public, so anyone who knew a username could watch when
 * that person is online). */
export async function getPresence(c: Context): Promise<Response> {
  await requireAuth(c);
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:presence`,
    30,
    60,
    'presence lookups',
  );
  const username = param(c, 'username');
  const rows = await db.getPresenceRows(c.env.DB, [username.toLowerCase()]);
  const user = rows.get(username.toLowerCase());
  if (!user) throw ApiError.notFound('no such username');
  const online = await inboxRpc(c, user.id, '/isOnline', {});
  return Response.json({
    username,
    online: online !== null && online.online === true,
    last_seen_at: user.last_seen_at,
  });
}

interface PresenceBatchReq {
  usernames?: unknown;
}

/** Presence for many users in one request (v2.3.3): the app
 * used to ask once per buddy every 20-30 seconds. Same
 * login-only rule as the single lookup; a missing account
 * comes back exists:false instead of failing the batch. */
export async function postPresenceBatch(c: Context): Promise<Response> {
  await requireAuth(c);
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:presence`,
    30,
    60,
    'presence lookups',
  );
  const req = await json<PresenceBatchReq>(c);
  const raw = Array.isArray(req.usernames) ? req.usernames : [];
  const usernames = [
    ...new Set(
      raw
        .filter((u): u is string => typeof u === 'string')
        .map((u) => u.trim().toLowerCase())
        .filter((u) => u !== ''),
    ),
  ].slice(0, 100);
  // One D1 query for everyone (v2.3.4); only the online
  // check still goes to each user's inbox, in parallel.
  const rows = await db.getPresenceRows(c.env.DB, usernames);
  const results = await Promise.all(
    usernames.map(async (username) => {
      const user = rows.get(username);
      if (!user) {
        return { username, exists: false, online: false, last_seen_at: null };
      }
      const online = await inboxRpc(c, user.id, '/isOnline', {});
      return {
        username,
        exists: true,
        online: online !== null && online.online === true,
        last_seen_at: user.last_seen_at,
      };
    }),
  );
  return Response.json({ results });
}

interface DisplayNameReq {
  display_name: string;
}

export async function setDisplayName(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<DisplayNameReq>(c);
  const name = req.display_name.trim();
  if (name === '' || [...name].length > 32) {
    throw ApiError.badRequest('display_name must be 1..=32 characters');
  }
  // require_auth only verifies the token — a wiped DB leaves a
  // valid token with no user row; the UPDATE would silently
  // affect 0 rows while returning 200 (v0.4.1 false-success fix).
  if (!(await db.getUserById(c.env.DB, userId))) {
    throw ApiError.unauthorized('unknown user — log in again');
  }
  await db.setDisplayName(c.env.DB, userId, name);
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ display_name: name });
}

interface UsernameReq {
  username: string;
}

/** Change my own username. The token carries the user id, so it
 * stays valid after the change — no re-login. */
export async function setUsername(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<UsernameReq>(c);
  const newUsername = req.username.trim().toLowerCase();
  validateUsername(newUsername);
  const me = await db.getUserById(c.env.DB, userId);
  if (!me) throw ApiError.unauthorized('unknown user — log in again');
  if (me.username === newUsername) {
    return Response.json({ username: me.username });
  }
  const other = await db.getUserByUsername(c.env.DB, newUsername);
  if (other && other.id !== userId) {
    throw ApiError.conflict('that username is already taken');
  }
  const changed = await db.setUsername(c.env.DB, userId, newUsername);
  if (!changed) throw ApiError.unauthorized('unknown user — log in again');
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ username: newUsername });
}

// ---------------------------------------------------------------------------
// Avatars — encrypted only (v2.2.1, fail closed): the app sends
// application/octet-stream with the "TPE1" magic, stored as
// avatars/<user_id>.tpe, and the key travels over the E2EE
// message path — the server never sees the photo. Plaintext
// JPEG/PNG/WebP uploads are REFUSED, and reading an avatar needs
// a login, so only Tabut users can fetch even the ciphertext.
// ---------------------------------------------------------------------------

export const AVATAR_MAX_BYTES = 512 * 1024;

export function imageExtForUpload(contentType: string, body: Uint8Array): string {
  // Encrypted photos only (TPE1 magic). A plaintext image here
  // would be readable by the server and by anyone who fetched
  // it, so it is refused rather than stored.
  const isEncrypted =
    contentType === 'application/octet-stream' &&
    body.length >= 4 &&
    body[0] === 0x54 &&
    body[1] === 0x50 &&
    body[2] === 0x45 &&
    body[3] === 0x31; // TPE1
  if (!isEncrypted) {
    throw ApiError.badRequest(
      'photo must be end-to-end encrypted (TPE1) — plaintext photos are not stored',
    );
  }
  if (body.length > AVATAR_MAX_BYTES) {
    throw ApiError.badRequest('photo too large (max 512 KB)');
  }
  return 'tpe';
}

function contentTypeBase(headers: Headers): string {
  return (headers.get('content-type') ?? '').split(';')[0].trim();
}

async function deleteOtherAvatarExts(env: Env, userId: string, keep: string) {
  for (const oldExt of ['jpg', 'png', 'webp', 'tpe']) {
    if (oldExt !== keep) {
      try {
        await storeDelete(env, `avatars/${userId}.${oldExt}`);
      } catch {
        /* missing is fine */
      }
    }
  }
}

export async function uploadAvatar(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  // False-success guard (v0.4.1): check the row exists BEFORE
  // writing any file, so no orphan avatar is left behind.
  if (!(await db.getUserById(c.env.DB, userId))) {
    throw ApiError.unauthorized('unknown user — log in again');
  }
  const contentType = contentTypeBase(c.req.raw.headers);
  const body = new Uint8Array(await c.req.arrayBuffer());
  const isEncrypted =
    contentType === 'application/octet-stream' &&
    body.length >= 4 &&
    body[0] === 0x54 &&
    body[1] === 0x50 &&
    body[2] === 0x45 &&
    body[3] === 0x31;
  if (!isEncrypted) {
    throw ApiError.badRequest(
      'avatar must be end-to-end encrypted (TPE1) — plaintext photos are not stored',
    );
  }
  const ext = imageExtForUpload(contentType, body);
  if (body.length > AVATAR_MAX_BYTES) {
    throw ApiError.badRequest('avatar too large (max 512 KB)');
  }
  await storePut(c.env, `avatars/${userId}.${ext}`, body);
  await deleteOtherAvatarExts(c.env, userId, ext);
  await db.setAvatarPath(c.env.DB, userId, `avatars/${userId}.${ext}`);
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ has_avatar: true });
}

export async function deleteAvatar(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const user = await db.getUserById(c.env.DB, userId);
  if (!user) throw ApiError.unauthorized('unknown user — log in again');
  const rel = user.avatar_path;
  if (rel) {
    // A missing file is not an error — the DB flag is what matters.
    try {
      await storeDelete(c.env, rel);
    } catch {
      /* already gone */
    }
    await db.clearAvatarPath(c.env.DB, userId);
    await db.touchLastActive(c.env.DB, userId);
  }
  return Response.json({ has_avatar: false });
}

export async function getAvatar(c: Context): Promise<Response> {
  await requireAuth(c); // ciphertext, but still users-only (v2.2.1)
  const username = param(c, 'username');
  const user = await db.getUserByUsername(c.env.DB, username);
  if (!user) throw ApiError.notFound('no such username');
  const rel = user.avatar_path;
  if (!rel) throw ApiError.notFound('no avatar');
  const obj = await storeGet(c.env, rel);
  if (!obj) {
    // The file is gone but the DB still claims an avatar — clear
    // the stale flag so has_avatar stops lying, then 404 (v0.4.0).
    await db.clearAvatarPath(c.env.DB, user.id);
    throw ApiError.notFound('no avatar');
  }
  const contentType = rel.endsWith('.webp')
    ? 'image/webp'
    : rel.endsWith('.png')
      ? 'image/png'
      : rel.endsWith('.tpe')
        ? 'application/octet-stream'
        : 'image/jpeg';
  return new Response(obj, {
    headers: { 'content-type': contentType, 'cache-control': 'no-store' },
  });
}

// ---------------------------------------------------------------------------
// Recovery starters — DOB only identifies, the 1-3 recovery
// words are the only proof. New password takes effect 24h AFTER
// the words are confirmed (the delay itself waits on the user's
// inbox DO Alarm).
// ---------------------------------------------------------------------------

interface RecoveryStartReq {
  username: string;
  dob?: string;
  dob_hash?: string;
}

export async function recoveryStart(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:recovery-start`,
    5,
    3600,
    'recovery',
  );
  const req = await json<RecoveryStartReq>(c);
  const user = await db.getUserByUsername(c.env.DB, req.username);
  if (!user) {
    // Generic answer — do not confirm or deny the account here.
    throw ApiError.notFound('account not found or identification failed');
  }
  // If the account stored a DOB, the supplied one must match it.
  // If no DOB was stored, identification proceeds on username
  // alone and the recovery words still have to be proven next.
  if (user.dob_hash) {
    const supplied = req.dob ?? req.dob_hash;
    if (!supplied || !(await verifySecret(supplied.trim(), user.dob_hash))) {
      throw ApiError.notFound('account not found or identification failed');
    }
  }
  // One open request at a time — reuse the existing one if present.
  const existing = await db.getOpenRecovery(c.env.DB, user.id);
  if (!existing) {
    const id = crypto.randomUUID();
    await db.createRecoveryRequest(c.env.DB, id, user.id);
    // The 24h delay runs on this account's inbox DO Alarm.
    await scheduleRecoveryAlarm(c, user.id);
  }
  console.log(`recovery started for ${user.username} (identification only)`);
  return Response.json({
    status: 'pending',
    username: user.username,
    message:
      'Account identified. Enter your recovery words and a new password. The new password takes effect 24 hours AFTER confirmation, and the old device can cancel until then.',
  });
}

interface RecoveryVerifyReq {
  username: string;
  recovery_words: string;
}

/** Verify-only words check (Black Hole "Forgot PIN") — proves the
 * words WITHOUT starting a password recovery. */
export async function recoveryVerifyWords(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:recovery-verify`,
    5,
    3600,
    'recovery',
  );
  const req = await json<RecoveryVerifyReq>(c);
  const user = await db.getUserByUsername(c.env.DB, req.username);
  if (!user) throw ApiError.notFound('account not found');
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
  console.log(`recovery words verified for ${user.username} (no recovery started)`);
  return Response.json({
    ok: true,
    username: user.username,
    message: 'Recovery words correct.',
  });
}

export async function recoveryCancel(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const rec = await db.getOpenRecovery(c.env.DB, userId);
  if (!rec) throw ApiError.notFound('no pending recovery to cancel');
  await db.cancelRecovery(c.env.DB, rec.id);
  await db.touchLastActive(c.env.DB, userId);
  await cancelRecoveryAlarm(c, userId);
  console.log(`recovery cancelled by account owner ${userId}`);
  return Response.json({ status: 'cancelled' });
}

/** Arm the inbox DO Alarm that settles the open recovery. */
export async function scheduleRecoveryAlarm(c: Context, userId: string): Promise<void> {
  const rec = await db.getOpenRecovery(c.env.DB, userId);
  if (!rec) return;
  const fireAt =
    rec.status === 'confirmed' && rec.effective_at
      ? rec.effective_at * 1000
      : (rec.requested_at + db.RECOVERY_DELAY_SECS) * 1000;
  const stub = c.env.INBOX.get(c.env.INBOX.idFromName(userId));
  await stub
    .fetch(
      new Request('https://inbox/scheduleJob', {
        method: 'POST',
        body: JSON.stringify({ jobId: 'recovery', fireAt }),
      }),
    )
    .catch((e: unknown) => console.error('scheduleRecoveryAlarm failed', e));
}

export async function cancelRecoveryAlarm(c: Context, userId: string): Promise<void> {
  const stub = c.env.INBOX.get(c.env.INBOX.idFromName(userId));
  await stub
    .fetch(
      new Request('https://inbox/cancelJob', {
        method: 'POST',
        body: JSON.stringify({ jobId: 'recovery' }),
      }),
    )
    .catch((e: unknown) => console.error('cancelRecoveryAlarm failed', e));
}

// ---------------------------------------------------------------------------
// Groups — a group is only a named member list. A group message
// is one envelope per OTHER member (plus the sender's own slots,
// v1.5.2), relayed exactly like a 1-1 envelope.
// ---------------------------------------------------------------------------

export interface GroupInfoJson {
  group_id: string;
  name: string;
  members: string[];
  created_at: number;
  has_photo: boolean;
  photo_version: number;
  creator: string;
  nicknames: Record<string, string>;
}

export function groupJson(g: db.GroupInfo): GroupInfoJson {
  const nicknames: Record<string, string> = {};
  for (const [u, n] of g.nicknames) nicknames[u] = n;
  return {
    group_id: g.group_id,
    name: g.name,
    members: g.members,
    created_at: g.created_at,
    has_photo: g.photo_path !== null,
    photo_version: g.photo_version,
    creator: g.creator,
    nicknames,
  };
}

/** Require membership (404 unknown group, 403 non-member). */
async function requireGroupMember(
  c: Context,
  groupId: string,
  userId: string,
): Promise<{ group: db.GroupInfo; actor: string }> {
  const group = await db.getGroup(c.env.DB, groupId);
  if (!group) throw ApiError.notFound('no such group');
  if (!(await db.isGroupMember(c.env.DB, groupId, userId))) {
    throw ApiError.forbidden('you are not a member of this group');
  }
  const actor = await db.getUserById(c.env.DB, userId);
  if (!actor) throw ApiError.unauthorized('account not found');
  return { group, actor: actor.username };
}

/**
 * Fan an envelope out to `recipients` through each member's
 * inbox DO (live socket per slot, stored copy otherwise — Rust
 * deliver_group_envelope). The actor is skipped for kind
 * "group-meta" (the actor never gets their own event back) but
 * included for "group-event" (their phone needs the row).
 */
/** Live-only fan-out (zero-storage): forwards to each member's
 * live slots and returns how many members actually took it.
 * Offline members are NOT stored anywhere — the sender's outbox
 * retries the whole send until `pending` reaches 0. The frame id
 * is the envelope's `mid` when present, so a retry produces the
 * exact same id and the recipient deduplicates on it. */
async function fanOutGroupEnvelope(
  c: Context,
  recipients: string[],
  actorId: string,
  actorUsername: string,
  envelopeInner: Record<string, unknown>,
  includeActor: boolean,
): Promise<number> {
  const envelope = b64(JSON.stringify(envelopeInner));
  const mid = typeof envelopeInner.mid === 'string' ? envelopeInner.mid : '';
  let liveMembers = 0;
  for (const memberId of recipients) {
    if (!includeActor && memberId === actorId) continue;
    const envelopeId = mid !== '' ? mid : crypto.randomUUID();
    const frame = JSON.stringify({
      type: 'message',
      from: actorId,
      envelope,
      id: envelopeId,
    });
    const stub = c.env.INBOX.get(c.env.INBOX.idFromName(memberId));
    const res = await stub
      .fetch(
        new Request('https://inbox/deliverGroup', {
          method: 'POST',
          body: JSON.stringify({ frame, fromUserId: actorId }),
        }),
      )
      .then((r: Response) => r.json() as Promise<{ live?: number }>)
      .catch((e: unknown) => {
        console.error('deliverGroup failed', e);
        return null;
      });
    if (res && typeof res.live === 'number' && res.live > 0) liveMembers += 1;
  }
  return liveMembers;
}

function b64(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

interface CreateGroupReq {
  name: string;
  members: string[];
}

export async function createGroup(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<CreateGroupReq>(c);
  const name = req.name.trim();
  if (name === '' || [...name].length > 32) {
    throw ApiError.badRequest('group name must be 1..=32 characters');
  }
  if (req.members.length > 49) {
    throw ApiError.badRequest('a group can have at most 50 members');
  }
  // Resolve each username (exact match, deduped); unknown names
  // fail the whole request so the creator knows which was wrong.
  const ids: string[] = [];
  const usernames: string[] = [];
  for (const uname of req.members) {
    const trimmed = uname.trim();
    if (trimmed === '') continue;
    const user = await db.getUserByUsername(c.env.DB, trimmed);
    if (!user) throw ApiError.badRequest(`unknown username: ${trimmed}`);
    if (!ids.includes(user.id)) {
      ids.push(user.id);
      usernames.push(user.username);
    }
  }
  const creator = await db.getUserById(c.env.DB, userId);
  if (!creator) throw ApiError.unauthorized('account not found');
  if (!ids.includes(creator.id)) {
    ids.unshift(creator.id);
    usernames.unshift(creator.username);
  }
  if (ids.length > 50) {
    throw ApiError.badRequest('a group can have at most 50 members');
  }
  const groupId = crypto.randomUUID();
  await db.createGroup(c.env.DB, groupId, name, userId, ids);
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ group_id: groupId, name, members: usernames }, { status: 201 });
}

export async function listMyGroups(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groups = await db.getGroupsForUser(c.env.DB, userId);
  return Response.json({ groups: groups.map(groupJson) });
}

interface GroupMessageReq {
  text: string;
  reply_to?: string;
  reply_sender?: string;
  reply_mine?: boolean;
  reply_kind?: string;
  reply_id?: string;
  mid?: string;
  media_kind?: string;
  media_id?: string;
  file_name?: string;
  duration_sec?: number;
  waveform?: string;
}

export async function sendGroupMessage(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<GroupMessageReq>(c);
  const text = req.text.trim();
  if (text === '' || [...text].length > 100000) {
    throw ApiError.badRequest('text must be 1..=100000 characters');
  }
  const groupId = param(c, 'id');
  if (!(await db.isGroupMember(c.env.DB, groupId, userId))) {
    throw ApiError.forbidden('you are not a member of this group');
  }
  const sender = await db.getUserById(c.env.DB, userId);
  if (!sender) throw ApiError.unauthorized('account not found');
  const others = (await db.getGroupMemberIds(c.env.DB, groupId)).filter(
    (id) => id !== userId,
  );

  // Same envelope shape the client decodes for 1-1 messages.
  const envelopeJson: Record<string, unknown> = {
    from: sender.username,
    kind: 'group',
    group_id: groupId,
    text,
  };
  if (req.reply_to !== undefined) envelopeJson.reply_to = req.reply_to;
  if (req.reply_sender !== undefined) envelopeJson.reply_sender = req.reply_sender;
  if (req.reply_mine === true) envelopeJson.reply_mine = true;
  if (req.reply_kind !== undefined) envelopeJson.reply_kind = req.reply_kind;
  if (req.reply_id !== undefined) envelopeJson.reply_id = req.reply_id;
  if (req.media_kind !== undefined) envelopeJson.media_kind = req.media_kind;
  if (req.media_id !== undefined) envelopeJson.media_id = req.media_id;
  if (req.file_name !== undefined) envelopeJson.file_name = req.file_name;
  if (req.duration_sec !== undefined) envelopeJson.duration_sec = req.duration_sec;
  if (req.waveform !== undefined) {
    const clean = req.waveform.replace(/[^0-9]/g, '').slice(0, 64);
    if (clean !== '') envelopeJson.waveform = clean;
  }
  if (req.mid !== undefined) {
    const clean = [...req.mid].slice(0, 128).join('');
    if (clean !== '') envelopeJson.mid = clean;
  }

  // Zero-storage: only members with a live socket receive it NOW.
  // `sent_to` = members reached live; `pending` = the rest (the
  // sender's outbox retries until pending is 0 — recipient app
  // dedups on the envelope `mid`, which also becomes the frame id).
  let sentTo = 0;
  for (const memberId of others) {
    const live = await fanOutGroupEnvelope(
      c, [memberId], userId, sender.username, envelopeJson, true,
    );
    if (live > 0) sentTo += 1;
  }
  // v1.5.2: the sender's own slots get the envelope too, so a
  // group message sent from the web shows on the sender's phone.
  await fanOutGroupEnvelope(c, [userId], userId, sender.username, envelopeJson, true);
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ sent_to: sentTo, pending: others.length - sentTo });
}

async function fanOutGroupMeta(
  c: Context,
  groupId: string,
  actorId: string,
  actorUsername: string,
  recipients: string[],
): Promise<void> {
  await fanOutGroupEnvelope(
    c,
    recipients,
    actorId,
    actorUsername,
    { from: actorUsername, kind: 'group-meta', group_id: groupId, text: '' },
    false, // the actor never gets their own meta event back
  );
}

async function fanOutGroupEvent(
  c: Context,
  groupId: string,
  actorId: string,
  actorUsername: string,
  recipients: string[],
  eventText: string,
): Promise<void> {
  await fanOutGroupEnvelope(
    c,
    recipients,
    actorId,
    actorUsername,
    { from: actorUsername, kind: 'group-event', group_id: groupId, text: eventText },
    true, // the actor's phone needs the system row too
  );
}

interface RenameGroupReq {
  name: string;
}

export async function renameGroup(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<RenameGroupReq>(c);
  const name = req.name.trim();
  if (name === '' || [...name].length > 32) {
    throw ApiError.badRequest('group name must be 1..=32 characters');
  }
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  await db.renameGroup(c.env.DB, groupId, name);
  await db.touchLastActive(c.env.DB, userId);
  const fresh = await db.getGroup(c.env.DB, groupId);
  if (!fresh) throw ApiError.notFound('no such group');
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor, memberIds);
  await fanOutGroupEvent(
    c,
    groupId,
    userId,
    actor,
    memberIds,
    `@${actor} changed the group name to ${name}`,
  );
  return Response.json(groupJson(fresh));
}

interface UsernameBody {
  username: string;
}

export async function addGroupMember(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<UsernameBody>(c);
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  const uname = req.username.trim();
  if (uname === '') throw ApiError.badRequest('username is required');
  const target = await db.getUserByUsername(c.env.DB, uname);
  if (!target) throw ApiError.badRequest(`unknown username: ${uname}`);
  // Same 50-member ceiling as create (free-plan fan-out budget).
  const beforeIds = await db.getGroupMemberIds(c.env.DB, groupId);
  if (beforeIds.length >= 50) {
    throw ApiError.badRequest('a group can have at most 50 members');
  }
  await db.addGroupMember(c.env.DB, groupId, target.id);
  await db.touchLastActive(c.env.DB, userId);
  const fresh = await db.getGroup(c.env.DB, groupId);
  if (!fresh) throw ApiError.notFound('no such group');
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor, memberIds);
  await fanOutGroupEvent(c, groupId, userId, actor, memberIds, `@${actor} added @${uname}`);
  return Response.json(groupJson(fresh));
}

export async function removeGroupMember(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<UsernameBody>(c);
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  const uname = req.username.trim();
  if (uname === '') throw ApiError.badRequest('username is required');
  if (uname === actor) {
    throw ApiError.badRequest('you cannot remove yourself — leave the group instead');
  }
  const target = await db.getUserByUsername(c.env.DB, uname);
  if (!target) throw ApiError.badRequest(`unknown username: ${uname}`);
  if (!(await db.isGroupMember(c.env.DB, groupId, target.id))) {
    throw ApiError.badRequest('that user is not a member of this group');
  }
  await db.removeGroupMember(c.env.DB, groupId, target.id);
  await db.touchLastActive(c.env.DB, userId);
  const fresh = await db.getGroup(c.env.DB, groupId);
  if (!fresh) throw ApiError.notFound('no such group');
  const recipients = await db.getGroupMemberIds(c.env.DB, groupId);
  // The removed member is told too — their list drops the group.
  recipients.push(target.id);
  await fanOutGroupMeta(c, groupId, userId, actor, recipients);
  await fanOutGroupEvent(
    c,
    groupId,
    userId,
    actor,
    recipients,
    `@${actor} removed @${uname}`,
  );
  return Response.json(groupJson(fresh));
}

export async function leaveGroup(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  await db.removeGroupMember(c.env.DB, groupId, userId);
  await db.touchLastActive(c.env.DB, userId);
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor, memberIds);
  await fanOutGroupEvent(c, groupId, userId, actor, memberIds, `@${actor} left the group`);
  return Response.json({ group_id: groupId, left: true });
}

interface NicknameReq {
  username: string;
  nickname: string;
}

export async function setGroupNickname(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<NicknameReq>(c);
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  const uname = req.username.trim();
  const nickname = req.nickname.trim();
  if (uname === '') throw ApiError.badRequest('username is required');
  if ([...nickname].length > 32) {
    throw ApiError.badRequest('nickname must be at most 32 characters');
  }
  const target = await db.getUserByUsername(c.env.DB, uname);
  if (!target) throw ApiError.badRequest(`unknown username: ${uname}`);
  if (!(await db.isGroupMember(c.env.DB, groupId, target.id))) {
    throw ApiError.badRequest('that user is not a member of this group');
  }
  await db.setGroupNickname(c.env.DB, groupId, target.id, nickname);
  await db.touchLastActive(c.env.DB, userId);
  const fresh = await db.getGroup(c.env.DB, groupId);
  if (!fresh) throw ApiError.notFound('no such group');
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor, memberIds);
  const eventText =
    nickname === ''
      ? `@${actor} removed @${uname}'s nickname`
      : `@${actor} set @${uname}'s nickname to ${nickname}`;
  await fanOutGroupEvent(c, groupId, userId, actor, memberIds, eventText);
  return Response.json(groupJson(fresh));
}

export async function getGroup(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groupId = param(c, 'id');
  const { group } = await requireGroupMember(c, groupId, userId);
  return Response.json(groupJson(group));
}

export async function uploadGroupPhoto(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  const contentType = contentTypeBase(c.req.raw.headers);
  const body = new Uint8Array(await c.req.arrayBuffer());
  const ext = imageExtForUpload(contentType, body);
  await storePut(c.env, `group-avatars/${groupId}.${ext}`, body);
  for (const oldExt of ['jpg', 'png', 'webp', 'tpe']) {
    if (oldExt !== ext) {
      try {
        await storeDelete(c.env, `group-avatars/${groupId}.${oldExt}`);
      } catch {
        /* missing is fine */
      }
    }
  }
  const version = await db.setGroupPhoto(c.env.DB, groupId, `group-avatars/${groupId}.${ext}`);
  await db.touchLastActive(c.env.DB, userId);
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor, memberIds);
  await fanOutGroupEvent(c, groupId, userId, actor, memberIds, `@${actor} changed the group photo`);
  return Response.json({ has_photo: true, photo_version: version });
}

export async function deleteGroupPhoto(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groupId = param(c, 'id');
  const { actor } = await requireGroupMember(c, groupId, userId);
  const oldPath = await db.clearGroupPhoto(c.env.DB, groupId);
  await db.touchLastActive(c.env.DB, userId);
  if (oldPath) {
    try {
      await storeDelete(c.env, oldPath);
    } catch {
      /* already gone */
    }
  }
  const fresh = await db.getGroup(c.env.DB, groupId);
  const version = fresh?.photo_version ?? 0;
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor, memberIds);
  await fanOutGroupEvent(
    c,
    groupId,
    userId,
    actor,
    memberIds,
    `@${actor} removed the group photo`,
  );
  return Response.json({ has_photo: false, photo_version: version });
}

export async function getGroupPhoto(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groupId = param(c, 'id');
  await requireGroupMember(c, groupId, userId); // members only (v2.2.1)
  const photo = await db.getGroupPhoto(c.env.DB, groupId);
  if (!photo) throw ApiError.notFound('no group photo');
  const obj = await storeGet(c.env, photo.path);
  if (!obj) {
    // The file is gone but the DB still claims a photo — clear
    // the stale flag, then 404 honestly (same as get_avatar).
    await db.clearGroupPhoto(c.env.DB, groupId);
    throw ApiError.notFound('no group photo');
  }
  const rel = photo.path;
  const contentType = rel.endsWith('.webp')
    ? 'image/webp'
    : rel.endsWith('.png')
      ? 'image/png'
      : rel.endsWith('.tpe')
        ? 'application/octet-stream'
        : 'image/jpeg';
  return new Response(obj, {
    headers: { 'content-type': contentType, 'cache-control': 'no-store' },
  });
}

// ---- Group invites (v1.0.4) ------------------------------------------------

export async function createGroupInvite(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const groupId = param(c, 'id');
  await requireGroupMember(c, groupId, userId);
  // One stable invite code per group; retry once on the
  // (vanishingly unlikely) collision with another group's code.
  let code: string;
  try {
    code = await db.getOrCreateGroupInvite(c.env.DB, groupId, userId, randomInviteCode());
  } catch {
    code = await db.getOrCreateGroupInvite(c.env.DB, groupId, userId, randomInviteCode());
  }
  return Response.json({ group_id: groupId, invite_code: code });
}

export async function previewGroupInvite(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const code = param(c, 'code');
  const groupId = await db.getGroupIdByInviteCode(c.env.DB, code);
  if (!groupId) throw ApiError.notFound('unknown invite code');
  const group = await db.getGroup(c.env.DB, groupId);
  if (!group) throw ApiError.notFound('unknown invite code');
  const isMember = await db.isGroupMember(c.env.DB, groupId, userId);
  return Response.json({
    group_id: group.group_id,
    name: group.name,
    member_count: group.members.length,
    has_photo: group.photo_path !== null,
    photo_version: group.photo_version,
    is_member: isMember,
  });
}

export async function joinGroupViaInvite(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const code = param(c, 'code');
  const actor = await db.getUserById(c.env.DB, userId);
  if (!actor) throw ApiError.unauthorized('account not found');
  const groupId = await db.getGroupIdByInviteCode(c.env.DB, code);
  if (!groupId) throw ApiError.notFound('unknown invite code');
  // Free-plan fan-out is capped at 50 subrequests per invocation —
  // a bigger group would silently drop recipients on message send.
  const beforeIds = await db.getGroupMemberIds(c.env.DB, groupId);
  if (beforeIds.length >= 50) {
    throw ApiError.badRequest('a group can have at most 50 members');
  }
  await db.addGroupMember(c.env.DB, groupId, userId);
  await db.touchLastActive(c.env.DB, userId);
  const fresh = await db.getGroup(c.env.DB, groupId);
  if (!fresh) throw ApiError.notFound('unknown invite code');
  const memberIds = await db.getGroupMemberIds(c.env.DB, groupId);
  await fanOutGroupMeta(c, groupId, userId, actor.username, memberIds);
  await fanOutGroupEvent(
    c,
    groupId,
    userId,
    actor.username,
    memberIds,
    `@${actor.username} joined the group`,
  );
  return Response.json(groupJson(fresh));
}

function htmlEscape(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const INVALID_GROUP_PAGE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Invalid invite</title>
<style>body{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}main{text-align:center;padding:24px;max-width:420px}h1{font-size:22px}p{color:#aaa;line-height:1.5}</style>
</head><body><main><h1>This invite link is invalid or expired</h1>
<p>Ask a group member for a fresh invite link, or scan the group's QR code in the Tabut app.</p></main></body></html>`;

/** Public join page: GET /invite-group/<code> (no login — the
 * code is the credential; tabut:// deep link button). */
export async function groupInvitePage(c: Context): Promise<Response> {
  const code = param(c, 'code');
  const groupId = await db.getGroupIdByInviteCode(c.env.DB, code).catch(() => null);
  const group = groupId ? await db.getGroup(c.env.DB, groupId).catch(() => null) : null;
  if (!group) {
    return htmlResponse(INVALID_GROUP_PAGE);
  }
  const name = htmlEscape(group.name);
  const count = group.members.length;
  const members = count === 1 ? '1 member' : `${count} members`;
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Join ${name}</title>
<style>body{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}main{text-align:center;padding:24px;max-width:420px}h1{font-size:24px;margin:8px 0 4px}p{color:#aaa;line-height:1.5}a.btn{display:inline-block;margin-top:20px;padding:14px 28px;border-radius:999px;background:#2D36EF;color:#fff;text-decoration:none;font-weight:700;font-size:17px}small{display:block;margin-top:16px;color:#777}</style>
</head><body><main><div style="font-size:13px;letter-spacing:2px;color:#888">TABUT GROUP INVITE</div>
<h1>${name}</h1><p>${members}</p>
<a class="btn" href="tabut://group-invite/${htmlEscape(code)}">Open in Tabut to join</a>
<small>Tap the button above — Tabut opens and joins you to the group.<br>Or open Tabut and scan the group's QR code instead.</small></main></body></html>`;
  return htmlResponse(page);
}

/** Profile invite page: GET /invite/:username (public). */
export async function userInvitePage(c: Context): Promise<Response> {
  const username = param(c, 'username').toLowerCase();
  const user = await db.getUserByUsername(c.env.DB, username).catch(() => null);
  if (!user) {
    return htmlResponse(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Invalid invite</title>
<style>body{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}main{text-align:center;padding:24px;max-width:420px}h1{font-size:22px}p{color:#aaa;line-height:1.5}</style>
</head><body><main><h1>This invite link is invalid</h1>
<p>No Tabut user with that name exists. Ask them for a fresh invite link, or scan their QR code in the Tabut app.</p></main></body></html>`);
  }
  const name = htmlEscape((user.display_name ?? '').trim());
  const shown = name === '' ? htmlEscape(user.username) : name;
  const uname = htmlEscape(user.username);
  const page = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Chat with ${shown}</title>
<style>body{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}main{text-align:center;padding:24px;max-width:420px}h1{font-size:24px;margin:8px 0 4px}p{color:#aaa;line-height:1.5}a.btn{display:inline-block;margin-top:20px;padding:14px 28px;border-radius:999px;background:#0079FF;color:#fff;text-decoration:none;font-weight:700;font-size:17px}small{display:block;margin-top:16px;color:#777}</style>
</head><body><main><div style="font-size:13px;letter-spacing:2px;color:#888">TABUT PROFILE INVITE</div>
<h1>${shown}</h1><p>@${uname}</p>
<a class="btn" href="tabut://user/${uname}">Open in Tabut</a>
<small>Tap the button above — Tabut opens their profile.<br>Or open Tabut and scan their QR code instead.</small></main></body></html>`;
  return htmlResponse(page);
}

function htmlResponse(page: string): Response {
  return new Response(page, { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

// ---------------------------------------------------------------------------
// Shared helpers (used by the other route modules too)
// ---------------------------------------------------------------------------

/** Parse a JSON body → 400 on anything malformed. */
export async function json<T>(c: Context): Promise<T> {
  try {
    return (await c.req.json()) as T;
  } catch {
    throw ApiError.badRequest('invalid JSON body');
  }
}

/** Auth from Authorization: Bearer or ?token= → user_id. */
export async function requireAuth(c: Context): Promise<string> {
  const headers = c.req.raw.headers;
  const auth = headers.get('authorization');
  const bearer =
    auth && auth.startsWith('Bearer ') ? auth.slice('Bearer '.length).trim() : null;
  // ?token= is accepted ONLY for media downloads (video players
  // cannot set headers). Everywhere else the token must ride the
  // Authorization header, so it stays out of URLs and logs.
  const url = new URL(c.req.url);
  const queryToken = url.pathname.startsWith('/media/')
    ? url.searchParams.get('token')
    : null;
  const token = bearer ?? queryToken;
  if (!token) throw ApiError.unauthorized('missing token — log in first');
  return verifyToken(c.env.TOKEN_SECRET, token);
}

/** Route parameter — Hono's untyped `req.param()` is
 * `string | undefined`; a missing param is a bad request. */
export function param(c: Context, name: string): string {
  const v = c.req.param(name);
  if (v === undefined) throw ApiError.badRequest(`missing path parameter: ${name}`);
  return v;
}

/** Fire a JSON-RPC at a user's inbox DO. */
export async function inboxRpc(
  c: Context,
  userId: string,
  path: string,
  body: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  try {
    const stub = c.env.INBOX.get(c.env.INBOX.idFromName(userId));
    const res = await stub.fetch(
      new Request(`https://inbox${path}`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    );
    if (!res.ok) return null;
    return (await res.json()) as Record<string, unknown>;
  } catch (e) {
    console.error(`inbox rpc ${path} failed`, e);
    return null;
  }
}
