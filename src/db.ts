// D1 queries (replaces Rust db.rs + the table helpers that lived
// in delivery.rs / stories.rs / share.rs / recovery.rs).
//
// The schema stores ONLY what the plan allows — never plaintext
// messages, never a private key:
//
//   users:    id, username (unique), password_hash (PBKDF2),
//             dob_hash (identification only), public_key,
//             recovery_phrase_hash (legacy placeholder, never
//             verified), recovery_secret_hash (the 1-3 recovery
//             words' hash), created_at, display_name, avatar_path,
//             last_active_at (30-day inactivity rule),
//             last_username_change, last_seen_at
//   envelopes: opaque base64 ciphertext while the recipient is
//             offline — deleted on delivery/ack, max 7 days
//   media:    MediaStore object metadata, re-downloadable for 7 days
//   + groups, stories, devices/prekeys, share sessions, receipts…
//
// SQL is unchanged from the SQLite original — D1 is SQLite.

import { ApiError, dbError } from './errors';

export const RECOVERY_DELAY_SECS = 24 * 60 * 60; // 24 hours
export const ENVELOPE_TTL_SECS = 7 * 24 * 60 * 60; // undelivered: 7 days
export const MEDIA_TTL_SECS = 60 * 60; // story staging only: unclaimed uploads die in 1 h (v2.3.0 zero-storage chat media)
export const INACTIVITY_TTL_SECS = 30 * 24 * 60 * 60; // 30-day inactivity rule
export const STORY_TTL_SECS = 24 * 60 * 60; // stories live 24 hours
export const STORY_TEXT_MAX_CHARS = 200;

export const now = (): number => Math.floor(Date.now() / 1000);

// ---------------------------------------------------------------------------
// Row types
// ---------------------------------------------------------------------------

export interface User {
  id: string;
  username: string;
  password_hash: string;
  dob_hash: string | null;
  public_key: string;
  recovery_phrase_hash: string;
  display_name: string | null;
  avatar_path: string | null;
}

interface UserRow {
  id: string;
  username: string;
  password_hash: string;
  dob_hash: string | null;
  public_key: string;
  recovery_phrase_hash: string;
  display_name: string | null;
  avatar_path: string | null;
}

function rowToUser(r: UserRow): User {
  return {
    id: r.id,
    username: r.username,
    password_hash: r.password_hash,
    dob_hash: r.dob_hash ?? null,
    public_key: r.public_key,
    recovery_phrase_hash: r.recovery_phrase_hash,
    display_name: r.display_name ?? null,
    avatar_path: r.avatar_path ?? null,
  };
}

export interface Device {
  device_id: string;
  user_id: string;
  name: string | null;
  platform: string | null;
  public_key: string;
  approved: boolean;
  created_at: number;
  last_seen_at: number | null;
}

interface DeviceRow {
  device_id: string;
  user_id: string;
  name: string | null;
  platform: string | null;
  public_key: string;
  approved: number;
  created_at: number;
  last_seen_at: number | null;
}

function rowToDevice(r: DeviceRow): Device {
  return {
    device_id: r.device_id,
    user_id: r.user_id,
    name: r.name ?? null,
    platform: r.platform ?? null,
    public_key: r.public_key,
    approved: r.approved !== 0,
    created_at: r.created_at,
    last_seen_at: r.last_seen_at ?? null,
  };
}

export interface PendingLink {
  code: string;
  device_id: string;
  name: string | null;
  platform: string | null;
  public_key: string;
  created_at: number;
  expires_at: number;
  approved_user_id: string | null;
  approved_username: string | null;
  token: string | null;
  token_expires_at: number | null;
  approved_at: number | null;
}

export interface GroupInfo {
  group_id: string;
  name: string;
  members: string[];
  created_at: number;
  photo_path: string | null;
  photo_version: number;
  nicknames: [string, string][];
  creator: string;
}

export interface Envelope {
  id: string;
  from_user_id: string;
  envelope: string;
  created_at: number;
}

export interface RecoveryRequest {
  id: string;
  user_id: string;
  requested_at: number;
  status: string;
  new_password_hash: string | null;
  effective_at: number | null;
}

export interface StoryRow {
  id: string;
  author_user_id: string;
  kind: string;
  text: string;
  media_path: string | null;
  visibility: string;
  created_at: number;
  expires_at: number;
  key_envelope: string | null;
}

export interface ShareSession {
  room_id: string;
  host_user_id: string;
  viewer_username: string;
  password_hash: string;
  kind: string;
  created_at: number;
  expires_at: number;
  revoked: number;
}

// ---------------------------------------------------------------------------
// Activity / presence
// ---------------------------------------------------------------------------

export async function touchLastActive(db: D1Database, userId: string): Promise<void> {
  // Throttled in SQL (v2.3.4): this ran a D1 write on
  // nearly every request, but the 30-day inactivity rule
  // only needs day accuracy — write at most hourly.
  const t = now();
  await db
    .prepare(
      'UPDATE users SET last_active_at = ? WHERE id = ? ' +
        'AND (last_active_at IS NULL OR last_active_at < ?)',
    )
    .bind(t, userId, t - 3600)
    .run();
}

/** Presence rows for many usernames in ONE query (v2.3.4):
 * the batch endpoint used to run two D1 queries per buddy. */
export async function getPresenceRows(
  db: D1Database,
  usernames: string[],
): Promise<Map<string, { id: string; last_seen_at: number | null }>> {
  const out = new Map<string, { id: string; last_seen_at: number | null }>();
  if (usernames.length === 0) return out;
  const marks = usernames.map(() => '?').join(', ');
  const { results } = await db
    .prepare(`SELECT id, username, last_seen_at FROM users WHERE username IN (${marks})`)
    .bind(...usernames)
    .all<{ id: string; username: string; last_seen_at: number | null }>();
  for (const row of results) {
    out.set(row.username, { id: row.id, last_seen_at: row.last_seen_at });
  }
  return out;
}

export async function touchLastSeen(db: D1Database, userId: string, at = now()): Promise<void> {
  await db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').bind(at, userId).run();
}

export async function getLastSeen(db: D1Database, userId: string): Promise<number | null> {
  const row = await db
    .prepare('SELECT last_seen_at FROM users WHERE id = ?')
    .bind(userId)
    .first<{ last_seen_at: number | null }>();
  return row?.last_seen_at ?? null;
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

export async function createUser(
  db: D1Database,
  user: Pick<
    User,
    'id' | 'username' | 'password_hash' | 'dob_hash' | 'public_key' | 'recovery_phrase_hash'
  >,
): Promise<void> {
  const t = now();
  await db
    .prepare(
      `INSERT INTO users (id, username, password_hash, dob_hash, public_key, recovery_phrase_hash, created_at, last_active_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(user.id, user.username, user.password_hash, user.dob_hash, user.public_key, user.recovery_phrase_hash, t, t)
    .run();
}

const USER_COLS =
  'id, username, password_hash, dob_hash, public_key, recovery_phrase_hash, display_name, avatar_path';

export async function getUserByUsername(
  db: D1Database,
  username: string,
): Promise<User | null> {
  const row = await db
    .prepare(`SELECT ${USER_COLS} FROM users WHERE username = ?`)
    .bind(username)
    .first<UserRow>();
  return row ? rowToUser(row) : null;
}

export async function getUserById(db: D1Database, id: string): Promise<User | null> {
  const row = await db
    .prepare(`SELECT ${USER_COLS} FROM users WHERE id = ?`)
    .bind(id)
    .first<UserRow>();
  return row ? rowToUser(row) : null;
}

export async function setDisplayName(
  db: D1Database,
  userId: string,
  name: string | null,
): Promise<void> {
  await db.prepare('UPDATE users SET display_name = ? WHERE id = ?').bind(name, userId).run();
}

export async function setUsername(
  db: D1Database,
  userId: string,
  newUsername: string,
): Promise<boolean> {
  const res = await db
    .prepare('UPDATE users SET username = ?, last_username_change = ? WHERE id = ?')
    .bind(newUsername, now(), userId)
    .run();
  return res.meta.changes > 0;
}

export async function setAvatarPath(
  db: D1Database,
  userId: string,
  path: string | null,
): Promise<void> {
  await db.prepare('UPDATE users SET avatar_path = ? WHERE id = ?').bind(path, userId).run();
}

export async function setPassword(
  db: D1Database,
  userId: string,
  newHash: string,
): Promise<void> {
  await db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(newHash, userId).run();
}

export async function clearAvatarPath(db: D1Database, userId: string): Promise<void> {
  await db.prepare('UPDATE users SET avatar_path = NULL WHERE id = ?').bind(userId).run();
}

// ---------------------------------------------------------------------------
// Recovery settling (recovery.rs::settle_open_recovery) — shared by
// login, user-form, the WS connect path, REST status and the DO
// Alarm that waits out the 24h delay.
// ---------------------------------------------------------------------------

export type RecoveryNotice =
  | { kind: 'none' }
  | { kind: 'pending'; effective_at: number }
  | { kind: 'applied' };

/**
 * Settle the account's open recovery, if any: apply a confirmed
 * recovery whose delay has passed, expire an unconfirmed request
 * older than the delay, else report it pending.
 */
export async function settleOpenRecovery(
  db: D1Database,
  userId: string,
): Promise<RecoveryNotice> {
  const rec = await getOpenRecovery(db, userId);
  if (!rec) return { kind: 'none' };
  const t = now();
  if (rec.status === 'confirmed') {
    if (rec.new_password_hash && rec.effective_at != null) {
      if (t >= rec.effective_at) {
        await setPassword(db, userId, rec.new_password_hash);
        await applyRecovery(db, rec.id);
        console.log(`recovery applied after 24h delay (user ${userId})`);
        return { kind: 'applied' };
      }
      return { kind: 'pending', effective_at: rec.effective_at };
    }
    return { kind: 'pending', effective_at: 0 };
  }
  // Unconfirmed ("pending"): past the delay window it is stale —
  // expire it instead of warning forever.
  if (t - rec.requested_at > RECOVERY_DELAY_SECS) {
    await cancelRecovery(db, rec.id);
    console.log(`stale unconfirmed recovery expired (user ${userId})`);
    return { kind: 'none' };
  }
  return { kind: 'pending', effective_at: 0 };
}

export async function setRecoverySecretHash(
  db: D1Database,
  userId: string,
  hash: string,
): Promise<boolean> {
  const res = await db
    .prepare('UPDATE users SET recovery_secret_hash = ? WHERE id = ?')
    .bind(hash, userId)
    .run();
  return res.meta.changes > 0;
}

export async function getRecoveryWordsHash(
  db: D1Database,
  userId: string,
): Promise<string | null> {
  const row = await db
    .prepare('SELECT recovery_secret_hash FROM users WHERE id = ?')
    .bind(userId)
    .first<{ recovery_secret_hash: string | null }>();
  return row?.recovery_secret_hash ?? null;
}

// ---------------------------------------------------------------------------
// Identity keys (E2EE directory — public keys only)
// ---------------------------------------------------------------------------

export async function upsertIdentityKey(
  db: D1Database,
  userId: string,
  publicKey: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO identity_keys (user_id, public_key, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         public_key = excluded.public_key,
         updated_at = excluded.updated_at`,
    )
    .bind(userId, publicKey, now())
    .run();
}

export async function getIdentityKey(
  db: D1Database,
  userId: string,
): Promise<string | null> {
  const row = await db
    .prepare('SELECT public_key FROM identity_keys WHERE user_id = ?')
    .bind(userId)
    .first<{ public_key: string }>();
  return row?.public_key ?? null;
}

// ---------------------------------------------------------------------------
// X3DH prekeys (legacy single-device)
// ---------------------------------------------------------------------------

export async function deletePrekeys(db: D1Database, userId: string): Promise<void> {
  await db.prepare('DELETE FROM prekeys WHERE user_id = ?').bind(userId).run();
}

export async function upsertPrekey(
  db: D1Database,
  userId: string,
  kind: string,
  keyId: number,
  publicKey: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO prekeys (user_id, kind, key_id, public_key, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id, kind, key_id) DO UPDATE SET
         public_key = excluded.public_key,
         created_at = excluded.created_at`,
    )
    .bind(userId, kind, keyId, publicKey, now())
    .run();
}

export async function getSignedPrekey(
  db: D1Database,
  userId: string,
): Promise<{ id: number; public_key: string } | null> {
  const row = await db
    .prepare("SELECT key_id, public_key FROM prekeys WHERE user_id = ? AND kind = 'signed' LIMIT 1")
    .bind(userId)
    .first<{ key_id: number; public_key: string }>();
  return row ? { id: row.key_id, public_key: row.public_key } : null;
}

export async function countOnetimePrekeys(db: D1Database, userId: string): Promise<number> {
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM prekeys WHERE user_id = ? AND kind = 'onetime'")
    .bind(userId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

/**
 * Take (and delete) the OLDEST one-time prekey in one atomic
 * statement, so two senders can never be handed the same one.
 */
export async function takeOnetimePrekey(
  db: D1Database,
  userId: string,
): Promise<{ id: number; public_key: string } | null> {
  const row = await db
    .prepare(
      `DELETE FROM prekeys
       WHERE user_id = ? AND kind = 'onetime'
         AND key_id = (SELECT MIN(key_id) FROM prekeys WHERE user_id = ? AND kind = 'onetime')
       RETURNING key_id, public_key`,
    )
    .bind(userId, userId)
    .first<{ key_id: number; public_key: string }>();
  return row ? { id: row.key_id, public_key: row.public_key } : null;
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

export async function createGroup(
  db: D1Database,
  id: string,
  name: string,
  creatorId: string,
  memberIds: string[],
): Promise<void> {
  const t = now();
  const stmts = [
    db
      .prepare('INSERT INTO groups (id, name, creator_user_id, created_at) VALUES (?, ?, ?, ?)')
      .bind(id, name, creatorId, t),
    ...memberIds.map((uid) =>
      db
        .prepare('INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)')
        .bind(id, uid),
    ),
  ];
  await db.batch(stmts);
}

async function groupNicknames(db: D1Database, groupId: string): Promise<[string, string][]> {
  const res = await db
    .prepare(
      `SELECT u.username, n.nickname FROM group_nicknames n
       JOIN users u ON u.id = n.user_id
       WHERE n.group_id = ? ORDER BY u.username ASC`,
    )
    .bind(groupId)
    .all<{ username: string; nickname: string }>();
  return res.results.map((r) => [r.username, r.nickname]);
}

interface GroupBaseRow {
  id: string;
  name: string;
  created_at: number;
  photo_path: string | null;
  photo_version: number;
  creator: string;
}

async function groupInfoFor(db: D1Database, g: GroupBaseRow): Promise<GroupInfo> {
  const mem = await db
    .prepare(
      `SELECT u.username FROM group_members gm
       JOIN users u ON u.id = gm.user_id
       WHERE gm.group_id = ? ORDER BY u.username ASC`,
    )
    .bind(g.id)
    .all<{ username: string }>();
  return {
    group_id: g.id,
    name: g.name,
    members: mem.results.map((r) => r.username),
    created_at: g.created_at,
    photo_path: g.photo_path ?? null,
    photo_version: g.photo_version,
    nicknames: await groupNicknames(db, g.id),
    creator: g.creator,
  };
}

const GROUP_COLS =
  'g.id, g.name, g.created_at, g.photo_path, g.photo_version, cu.username AS creator';

export async function getGroupsForUser(db: D1Database, userId: string): Promise<GroupInfo[]> {
  const res = await db
    .prepare(
      `SELECT ${GROUP_COLS} FROM groups g
       JOIN group_members gm ON gm.group_id = g.id
       JOIN users cu ON cu.id = g.creator_user_id
       WHERE gm.user_id = ? ORDER BY g.created_at DESC`,
    )
    .bind(userId)
    .all<GroupBaseRow>();
  const out: GroupInfo[] = [];
  for (const g of res.results) out.push(await groupInfoFor(db, g));
  return out;
}

export async function getGroup(db: D1Database, groupId: string): Promise<GroupInfo | null> {
  const g = await db
    .prepare(
      `SELECT ${GROUP_COLS} FROM groups g
       JOIN users cu ON cu.id = g.creator_user_id WHERE g.id = ?`,
    )
    .bind(groupId)
    .first<GroupBaseRow>();
  return g ? groupInfoFor(db, g) : null;
}

export async function renameGroup(
  db: D1Database,
  groupId: string,
  name: string,
): Promise<void> {
  await db.prepare('UPDATE groups SET name = ? WHERE id = ?').bind(name, groupId).run();
}

export async function addGroupMember(
  db: D1Database,
  groupId: string,
  userId: string,
): Promise<void> {
  await db
    .prepare('INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)')
    .bind(groupId, userId)
    .run();
}

export async function removeGroupMember(
  db: D1Database,
  groupId: string,
  userId: string,
): Promise<void> {
  await db
    .prepare('DELETE FROM group_members WHERE group_id = ? AND user_id = ?')
    .bind(groupId, userId)
    .run();
}

export async function isGroupMember(
  db: D1Database,
  groupId: string,
  userId: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      'SELECT COUNT(*) AS n FROM group_members WHERE group_id = ? AND user_id = ?',
    )
    .bind(groupId, userId)
    .first<{ n: number }>();
  return (row?.n ?? 0) > 0;
}

export async function getGroupMemberIds(db: D1Database, groupId: string): Promise<string[]> {
  const res = await db
    .prepare('SELECT user_id FROM group_members WHERE group_id = ?')
    .bind(groupId)
    .all<{ user_id: string }>();
  return res.results.map((r) => r.user_id);
}

export async function setGroupNickname(
  db: D1Database,
  groupId: string,
  userId: string,
  nickname: string,
): Promise<void> {
  if (nickname === '') {
    await db
      .prepare('DELETE FROM group_nicknames WHERE group_id = ? AND user_id = ?')
      .bind(groupId, userId)
      .run();
  } else {
    await db
      .prepare(
        `INSERT INTO group_nicknames (group_id, user_id, nickname) VALUES (?, ?, ?)
         ON CONFLICT(group_id, user_id) DO UPDATE SET nickname = excluded.nickname`,
      )
      .bind(groupId, userId, nickname)
      .run();
  }
}

/** One stable invite code per group: first ask creates, later asks reuse. */
export async function getOrCreateGroupInvite(
  db: D1Database,
  groupId: string,
  createdBy: string,
  code: string,
): Promise<string> {
  const existing = await db
    .prepare('SELECT code FROM group_invites WHERE group_id = ?')
    .bind(groupId)
    .first<{ code: string }>();
  if (existing) return existing.code;
  await db
    .prepare(
      'INSERT INTO group_invites (code, group_id, created_by, created_at) VALUES (?, ?, ?, ?)',
    )
    .bind(code, groupId, createdBy, now())
    .run();
  return code;
}

export async function getGroupIdByInviteCode(
  db: D1Database,
  code: string,
): Promise<string | null> {
  const row = await db
    .prepare('SELECT group_id FROM group_invites WHERE code = ?')
    .bind(code)
    .first<{ group_id: string }>();
  return row?.group_id ?? null;
}

/** Set a group photo path and bump the version; returns the new version. */
export async function setGroupPhoto(
  db: D1Database,
  groupId: string,
  relPath: string,
): Promise<number> {
  await db
    .prepare(
      'UPDATE groups SET photo_path = ?, photo_version = photo_version + 1 WHERE id = ?',
    )
    .bind(relPath, groupId)
    .run();
  const row = await db
    .prepare('SELECT photo_version FROM groups WHERE id = ?')
    .bind(groupId)
    .first<{ photo_version: number }>();
  return row?.photo_version ?? 0;
}

/** Clear a group photo; returns the old relative path (for MediaStore delete). */
export async function clearGroupPhoto(
  db: D1Database,
  groupId: string,
): Promise<string | null> {
  const old = await db
    .prepare('SELECT photo_path FROM groups WHERE id = ?')
    .bind(groupId)
    .first<{ photo_path: string | null }>();
  await db
    .prepare(
      'UPDATE groups SET photo_path = NULL, photo_version = photo_version + 1 WHERE id = ?',
    )
    .bind(groupId)
    .run();
  return old?.photo_path ?? null;
}

export async function getGroupPhoto(
  db: D1Database,
  groupId: string,
): Promise<{ path: string; version: number } | null> {
  const row = await db
    .prepare('SELECT photo_path, photo_version FROM groups WHERE id = ? AND photo_path IS NOT NULL')
    .bind(groupId)
    .first<{ photo_path: string; photo_version: number }>();
  return row ? { path: row.photo_path, version: row.photo_version } : null;
}

// ---------------------------------------------------------------------------
// Envelopes (offline relay)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Media (MediaStore holds the bytes; this table is the index)
// ---------------------------------------------------------------------------

export async function storeMedia(
  db: D1Database,
  id: string,
  ownerUserId: string,
  kind: string,
  sizeBytes: number,
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO media (id, owner_user_id, kind, size_bytes, created_at, downloaded) VALUES (?, ?, ?, ?, ?, 0)',
    )
    .bind(id, ownerUserId, kind, sizeBytes, now())
    .run();
}

export async function getMedia(
  db: D1Database,
  id: string,
): Promise<{ owner: string; kind: string; size: number } | null> {
  const row = await db
    .prepare('SELECT owner_user_id, kind, size_bytes FROM media WHERE id = ?')
    .bind(id)
    .first<{ owner_user_id: string; kind: string; size_bytes: number }>();
  return row ? { owner: row.owner_user_id, kind: row.kind, size: row.size_bytes } : null;
}

export async function markMediaDownloaded(db: D1Database, id: string): Promise<void> {
  await db.prepare('UPDATE media SET downloaded = 1 WHERE id = ?').bind(id).run();
}

export async function deleteMedia(db: D1Database, id: string): Promise<void> {
  await db.prepare('DELETE FROM media WHERE id = ?').bind(id).run();
}

// ---------------------------------------------------------------------------
// Recovery requests (24h delay — the wait itself is a DO Alarm)
// ---------------------------------------------------------------------------

interface RecoveryRow {
  id: string;
  user_id: string;
  requested_at: number;
  status: string;
  new_password_hash: string | null;
  effective_at: number | null;
}

function rowToRecovery(r: RecoveryRow): RecoveryRequest {
  return {
    id: r.id,
    user_id: r.user_id,
    requested_at: r.requested_at,
    status: r.status,
    new_password_hash: r.new_password_hash ?? null,
    effective_at: r.effective_at ?? null,
  };
}

const RECOVERY_COLS = 'id, user_id, requested_at, status, new_password_hash, effective_at';

export async function createRecoveryRequest(
  db: D1Database,
  id: string,
  userId: string,
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO recovery_requests (id, user_id, requested_at, status, attempts) VALUES (?, ?, ?, 'pending', 0)",
    )
    .bind(id, userId, now())
    .run();
}

export async function getOpenRecovery(
  db: D1Database,
  userId: string,
): Promise<RecoveryRequest | null> {
  const row = await db
    .prepare(
      `SELECT ${RECOVERY_COLS} FROM recovery_requests
       WHERE user_id = ? AND status IN ('pending', 'confirmed')
       ORDER BY requested_at DESC LIMIT 1`,
    )
    .bind(userId)
    .first<RecoveryRow>();
  return row ? rowToRecovery(row) : null;
}

export async function getRecoveryById(
  db: D1Database,
  id: string,
): Promise<RecoveryRequest | null> {
  const row = await db
    .prepare(`SELECT ${RECOVERY_COLS} FROM recovery_requests WHERE id = ?`)
    .bind(id)
    .first<RecoveryRow>();
  return row ? rowToRecovery(row) : null;
}

export async function confirmRecovery(
  db: D1Database,
  id: string,
  newPasswordHash: string,
  effectiveAt: number,
): Promise<void> {
  await db
    .prepare(
      "UPDATE recovery_requests SET status = 'confirmed', new_password_hash = ?, effective_at = ? WHERE id = ?",
    )
    .bind(newPasswordHash, effectiveAt, id)
    .run();
}

export async function applyRecovery(db: D1Database, id: string): Promise<void> {
  await db.prepare("UPDATE recovery_requests SET status = 'applied' WHERE id = ?").bind(id).run();
}

export async function cancelRecovery(db: D1Database, id: string): Promise<void> {
  await db
    .prepare("UPDATE recovery_requests SET status = 'cancelled' WHERE id = ?")
    .bind(id)
    .run();
}

// ---------------------------------------------------------------------------
// FCM tokens + missed calls
// ---------------------------------------------------------------------------

/** Server-generated missed-call rows (0002). The wire frame is
 * rebuilt at flush time — see inbox legacy flush. */
export async function insertMissedCall(
  db: D1Database,
  id: string,
  toUserId: string,
  fromUserId: string,
  fromUsername: string,
  isVideo: boolean,
  createdAt: number,
): Promise<void> {
  await db
    .prepare(
      'INSERT INTO missed_calls (id, to_user_id, from_user_id, from_username, is_video, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
    .bind(id, toUserId, fromUserId, fromUsername, isVideo ? 1 : 0, createdAt)
    .run();
}

export interface MissedCallRow {
  id: string;
  from_user_id: string;
  from_username: string;
  is_video: number;
  created_at: number;
}

/** Pending missed calls for the legacy (phone) slot, oldest first. */
export async function listMissedCalls(
  db: D1Database,
  toUserId: string,
  limit = 50,
): Promise<MissedCallRow[]> {
  const rows = await db
    .prepare(
      'SELECT id, from_user_id, from_username, is_video, created_at FROM missed_calls WHERE to_user_id = ? ORDER BY created_at ASC LIMIT ?',
    )
    .bind(toUserId, limit)
    .all<MissedCallRow>();
  return rows.results;
}

export async function deleteMissedCalls(
  db: D1Database,
  ids: string[],
): Promise<void> {
  if (ids.length === 0) return;
  await db.batch(
    ids.map((id) => db.prepare('DELETE FROM missed_calls WHERE id = ?').bind(id)),
  );
}

export async function setFcmToken(
  db: D1Database,
  userId: string,
  token: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO fcm_tokens (user_id, token, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET token = excluded.token, updated_at = excluded.updated_at`,
    )
    .bind(userId, token, now())
    .run();
}

export async function getFcmToken(db: D1Database, userId: string): Promise<string | null> {
  const row = await db
    .prepare('SELECT token FROM fcm_tokens WHERE user_id = ?')
    .bind(userId)
    .first<{ token: string }>();
  return row?.token ?? null;
}

export async function deleteFcmToken(db: D1Database, userId: string): Promise<void> {
  await db.prepare('DELETE FROM fcm_tokens WHERE user_id = ?').bind(userId).run();
}

// ---------------------------------------------------------------------------
// Devices (multi-device registry — see MULTIDEVICE.md)
// ---------------------------------------------------------------------------

const DEVICE_COLS =
  'device_id, user_id, name, platform, public_key, approved, created_at, last_seen_at';

export async function createDevice(
  db: D1Database,
  device: Omit<Device, 'approved'> & { approved: boolean },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO devices (device_id, user_id, name, platform, public_key, approved, created_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      device.device_id,
      device.user_id,
      device.name,
      device.platform,
      device.public_key,
      device.approved ? 1 : 0,
      device.created_at,
      device.last_seen_at,
    )
    .run();
}

export async function getDevice(
  db: D1Database,
  deviceId: string,
): Promise<Device | null> {
  const row = await db
    .prepare(`SELECT ${DEVICE_COLS} FROM devices WHERE device_id = ?`)
    .bind(deviceId)
    .first<DeviceRow>();
  return row ? rowToDevice(row) : null;
}

export async function listDevices(db: D1Database, userId: string): Promise<Device[]> {
  const res = await db
    .prepare(`SELECT ${DEVICE_COLS} FROM devices WHERE user_id = ? ORDER BY created_at ASC`)
    .bind(userId)
    .all<DeviceRow>();
  return res.results.map(rowToDevice);
}

/** Only APPROVED devices — what senders may encrypt for. */
export async function listApprovedDevices(
  db: D1Database,
  userId: string,
): Promise<Device[]> {
  const res = await db
    .prepare(
      `SELECT ${DEVICE_COLS} FROM devices WHERE user_id = ? AND approved != 0 ORDER BY created_at ASC`,
    )
    .bind(userId)
    .all<DeviceRow>();
  return res.results.map(rowToDevice);
}

export async function countDevices(db: D1Database, userId: string): Promise<number> {
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM devices WHERE user_id = ?')
    .bind(userId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

export async function approveDevice(db: D1Database, deviceId: string): Promise<boolean> {
  const res = await db
    .prepare('UPDATE devices SET approved = 1 WHERE device_id = ?')
    .bind(deviceId)
    .run();
  return res.meta.changes > 0;
}

export async function touchDeviceSeen(
  db: D1Database,
  deviceId: string,
  at = now(),
): Promise<void> {
  await db
    .prepare('UPDATE devices SET last_seen_at = ? WHERE device_id = ?')
    .bind(at, deviceId)
    .run();
}

/** Write at most once per `minIntervalSecs` (per-frame heartbeat path). */
export async function touchDeviceSeenThrottled(
  db: D1Database,
  deviceId: string,
  at: number,
  minIntervalSecs: number,
): Promise<void> {
  await db
    .prepare(
      `UPDATE devices SET last_seen_at = ?
       WHERE device_id = ? AND (last_seen_at IS NULL OR last_seen_at <= ?)`,
    )
    .bind(at, deviceId, at - minIntervalSecs)
    .run();
}

/** Delete a device + its prekeys + its pending envelopes. */
export async function deleteDevice(db: D1Database, deviceId: string): Promise<boolean> {
  const rows = await db.batch([
    db.prepare('DELETE FROM device_prekeys WHERE device_id = ?').bind(deviceId),
    db.prepare('DELETE FROM pending_device_envelopes WHERE device_id = ?').bind(deviceId),
    db.prepare('DELETE FROM devices WHERE device_id = ?').bind(deviceId),
  ]);
  return (rows[2]?.meta.changes ?? 0) > 0;
}

// ---- QR-first pending links ------------------------------------------------

const LINK_COLS =
  'code, device_id, name, platform, public_key, created_at, expires_at, approved_user_id, approved_username, token, token_expires_at, approved_at';

function rowToLink(r: Record<string, unknown>): PendingLink {
  return {
    code: r.code as string,
    device_id: r.device_id as string,
    name: (r.name as string | null) ?? null,
    platform: (r.platform as string | null) ?? null,
    public_key: r.public_key as string,
    created_at: r.created_at as number,
    expires_at: r.expires_at as number,
    approved_user_id: (r.approved_user_id as string | null) ?? null,
    approved_username: (r.approved_username as string | null) ?? null,
    token: (r.token as string | null) ?? null,
    token_expires_at: (r.token_expires_at as number | null) ?? null,
    approved_at: (r.approved_at as number | null) ?? null,
  };
}

export async function createPendingLink(
  db: D1Database,
  link: PendingLink,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO pending_links (${LINK_COLS})
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL)`,
    )
    .bind(
      link.code,
      link.device_id,
      link.name,
      link.platform,
      link.public_key,
      link.created_at,
      link.expires_at,
    )
    .run();
}

export async function getPendingLink(
  db: D1Database,
  code: string,
): Promise<PendingLink | null> {
  const row = await db
    .prepare(`SELECT ${LINK_COLS} FROM pending_links WHERE code = ?`)
    .bind(code)
    .first<Record<string, unknown>>();
  return row ? rowToLink(row) : null;
}

export async function approvePendingLink(
  db: D1Database,
  code: string,
  userId: string,
  username: string,
  token: string,
  tokenExpiresAt: number,
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE pending_links SET approved_user_id = ?, approved_username = ?, token = ?,
       token_expires_at = ?, approved_at = ? WHERE code = ? AND approved_user_id IS NULL`,
    )
    .bind(userId, username, token, tokenExpiresAt, now(), code)
    .run();
  return res.meta.changes > 0;
}

export async function deletePendingLink(db: D1Database, code: string): Promise<void> {
  await db.prepare('DELETE FROM pending_links WHERE code = ?').bind(code).run();
}

export async function deletePendingLinksForDevice(
  db: D1Database,
  deviceId: string,
): Promise<void> {
  await db.prepare('DELETE FROM pending_links WHERE device_id = ?').bind(deviceId).run();
}

/** Expired links, plus approved links whose token was never collected. */
export async function cleanupPendingLinks(db: D1Database, at = now()): Promise<void> {
  await db
    .prepare(
      'DELETE FROM pending_links WHERE expires_at < ? OR (approved_at IS NOT NULL AND approved_at < ? - 600)',
    )
    .bind(at, at)
    .run();
}

// ---- Per-device prekeys + offline store -----------------------------------

export async function deleteDevicePrekeys(db: D1Database, deviceId: string): Promise<void> {
  await db.prepare('DELETE FROM device_prekeys WHERE device_id = ?').bind(deviceId).run();
}

export async function upsertDevicePrekey(
  db: D1Database,
  deviceId: string,
  kind: string,
  keyId: number,
  publicKey: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO device_prekeys (device_id, kind, key_id, public_key, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(device_id, kind, key_id) DO UPDATE SET
         public_key = excluded.public_key,
         created_at = excluded.created_at`,
    )
    .bind(deviceId, kind, keyId, publicKey, now())
    .run();
}

export async function getDeviceSignedPrekey(
  db: D1Database,
  deviceId: string,
): Promise<{ id: number; public_key: string } | null> {
  const row = await db
    .prepare(
      "SELECT key_id, public_key FROM device_prekeys WHERE device_id = ? AND kind = 'signed' LIMIT 1",
    )
    .bind(deviceId)
    .first<{ key_id: number; public_key: string }>();
  return row ? { id: row.key_id, public_key: row.public_key } : null;
}

export async function countDeviceOnetimePrekeys(
  db: D1Database,
  deviceId: string,
): Promise<number> {
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM device_prekeys WHERE device_id = ? AND kind = 'onetime'")
    .bind(deviceId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

/** Atomic FIFO consume of the oldest one-time prekey (same rule as legacy). */
export async function takeDeviceOnetimePrekey(
  db: D1Database,
  deviceId: string,
): Promise<{ id: number; public_key: string } | null> {
  const row = await db
    .prepare(
      `DELETE FROM device_prekeys
       WHERE device_id = ? AND kind = 'onetime'
         AND key_id = (SELECT MIN(key_id) FROM device_prekeys WHERE device_id = ? AND kind = 'onetime')
       RETURNING key_id, public_key`,
    )
    .bind(deviceId, deviceId)
    .first<{ key_id: number; public_key: string }>();
  return row ? { id: row.key_id, public_key: row.public_key } : null;
}

// ---------------------------------------------------------------------------
// Stories
// ---------------------------------------------------------------------------

const STORY_COLS =
  'id, author_user_id, kind, text, media_path, visibility, created_at, expires_at, key_envelope';

function rowToStory(r: Record<string, unknown>): StoryRow {
  return {
    id: r.id as string,
    author_user_id: r.author_user_id as string,
    kind: r.kind as string,
    text: (r.text as string) ?? '',
    media_path: (r.media_path as string | null) ?? null,
    visibility: r.visibility as string,
    created_at: r.created_at as number,
    expires_at: r.expires_at as number,
    key_envelope: (r.key_envelope as string | null) ?? null,
  };
}

export async function getStory(db: D1Database, id: string): Promise<StoryRow | null> {
  const row = await db
    .prepare(`SELECT ${STORY_COLS} FROM stories WHERE id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return row ? rowToStory(row) : null;
}

export async function listStoriesForFeed(db: D1Database, at = now()): Promise<StoryRow[]> {
  const res = await db
    .prepare(
      `SELECT ${STORY_COLS} FROM stories WHERE expires_at > ? ORDER BY created_at DESC LIMIT 200`,
    )
    .bind(at)
    .all<Record<string, unknown>>();
  return res.results.map(rowToStory);
}

export async function viewCount(db: D1Database, storyId: string): Promise<number> {
  const row = await db
    .prepare('SELECT COUNT(*) AS n FROM story_views WHERE story_id = ?')
    .bind(storyId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

export async function viewedBy(
  db: D1Database,
  storyId: string,
  userId: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      'SELECT COUNT(*) AS n FROM story_views WHERE story_id = ? AND viewer_user_id = ?',
    )
    .bind(storyId, userId)
    .first<{ n: number }>();
  return (row?.n ?? 0) > 0;
}

/** Author always; friends/specific = membership in story_visible_to. */
export async function canViewStory(
  db: D1Database,
  story: StoryRow,
  viewerId: string,
): Promise<boolean> {
  if (story.author_user_id === viewerId) return true;
  const row = await db
    .prepare(
      'SELECT COUNT(*) AS n FROM story_visible_to WHERE story_id = ? AND user_id = ?',
    )
    .bind(story.id, viewerId)
    .first<{ n: number }>();
  return (row?.n ?? 0) > 0;
}

export async function recordStoryView(
  db: D1Database,
  storyId: string,
  userId: string,
): Promise<void> {
  await db
    .prepare(
      'INSERT OR IGNORE INTO story_views (story_id, viewer_user_id, viewed_at) VALUES (?, ?, ?)',
    )
    .bind(storyId, userId, now())
    .run();
}

export async function listStoryViewers(
  db: D1Database,
  storyId: string,
): Promise<{ viewer_user_id: string; viewed_at: number }[]> {
  const res = await db
    .prepare(
      'SELECT viewer_user_id, viewed_at FROM story_views WHERE story_id = ? ORDER BY viewed_at ASC',
    )
    .bind(storyId)
    .all<{ viewer_user_id: string; viewed_at: number }>();
  return res.results;
}

export async function listStoryAudience(
  db: D1Database,
  storyId: string,
): Promise<string[]> {
  const res = await db
    .prepare('SELECT user_id FROM story_visible_to WHERE story_id = ?')
    .bind(storyId)
    .all<{ user_id: string }>();
  return res.results.map((r) => r.user_id);
}

export async function insertStory(
  db: D1Database,
  story: {
    id: string;
    author_user_id: string;
    kind: string;
    text: string;
    media_path: string | null;
    visibility: string;
    created_at: number;
    expires_at: number;
    key_envelope: string | null;
  },
  audienceIds: string[],
): Promise<void> {
  const stmts = [
    db
      .prepare(
        `INSERT INTO stories (id, author_user_id, kind, text, media_path, visibility, created_at, expires_at, key_envelope)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        story.id,
        story.author_user_id,
        story.kind,
        story.text,
        story.media_path,
        story.visibility,
        story.created_at,
        story.expires_at,
        story.key_envelope,
      ),
    ...audienceIds.map((uid) =>
      db
        .prepare('INSERT OR IGNORE INTO story_visible_to (story_id, user_id) VALUES (?, ?)')
        .bind(story.id, uid),
    ),
  ];
  await db.batch(stmts);
}

export async function deleteStoryRows(db: D1Database, storyId: string): Promise<string | null> {
  const story = await getStory(db, storyId);
  if (!story) return null;
  await db.batch([
    db.prepare('DELETE FROM story_views WHERE story_id = ?').bind(storyId),
    db.prepare('DELETE FROM story_visible_to WHERE story_id = ?').bind(storyId),
    db.prepare('DELETE FROM stories WHERE id = ?').bind(storyId),
  ]);
  return story.media_path;
}

/** Hourly janitor: expired stories + their audience/view rows →
 * the ids whose stored objects the caller must delete (Rust
 * delete_expired_stories cleans all three tables). */
export async function deleteExpiredStories(db: D1Database): Promise<string[]> {
  const ids = await db
    .prepare('SELECT id FROM stories WHERE expires_at <= ?')
    .bind(now())
    .all<{ id: string }>();
  const list = ids.results.map((r) => r.id);
  if (list.length > 0) {
    await db.batch([
      ...list.map((id) => db.prepare('DELETE FROM story_views WHERE story_id = ?').bind(id)),
      ...list.map((id) => db.prepare('DELETE FROM story_visible_to WHERE story_id = ?').bind(id)),
      ...list.map((id) => db.prepare('DELETE FROM stories WHERE id = ?').bind(id)),
    ]);
  }
  return list;
}

/** Friends-only policy purge (was a boot task in Rust). */
export async function deletePublicStories(db: D1Database): Promise<string[]> {
  const ids = await db
    .prepare("SELECT id FROM stories WHERE visibility = 'public'")
    .all<{ id: string }>();
  const list = ids.results.map((r) => r.id);
  if (list.length > 0) {
    await db.batch([
      ...list.map((id) => db.prepare('DELETE FROM story_views WHERE story_id = ?').bind(id)),
      ...list.map((id) => db.prepare('DELETE FROM story_visible_to WHERE story_id = ?').bind(id)),
      ...list.map((id) => db.prepare('DELETE FROM stories WHERE id = ?').bind(id)),
    ]);
  }
  return list;
}

// ---------------------------------------------------------------------------
// Share sessions + app-viewer registry
// ---------------------------------------------------------------------------

const SHARE_COLS =
  'room_id, host_user_id, viewer_username, password_hash, kind, created_at, expires_at, revoked';

function rowToShare(r: Record<string, unknown>): ShareSession {
  return {
    room_id: r.room_id as string,
    host_user_id: r.host_user_id as string,
    viewer_username: r.viewer_username as string,
    password_hash: r.password_hash as string,
    kind: r.kind as string,
    created_at: r.created_at as number,
    expires_at: r.expires_at as number,
    revoked: r.revoked as number,
  };
}

export async function getShareSession(
  db: D1Database,
  roomId: string,
): Promise<ShareSession | null> {
  const row = await db
    .prepare(`SELECT ${SHARE_COLS} FROM share_sessions WHERE room_id = ?`)
    .bind(roomId)
    .first<Record<string, unknown>>();
  return row ? rowToShare(row) : null;
}

export async function insertShareSession(
  db: D1Database,
  session: Omit<ShareSession, 'revoked'>,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO share_sessions (${SHARE_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
    )
    .bind(
      session.room_id,
      session.host_user_id,
      session.viewer_username,
      session.password_hash,
      session.kind,
      session.created_at,
      session.expires_at,
    )
    .run();
}

export async function deleteShareSession(
  db: D1Database,
  roomId: string,
  hostUserId?: string,
): Promise<number> {
  const res = hostUserId
    ? await db
        .prepare('DELETE FROM share_sessions WHERE room_id = ? AND host_user_id = ?')
        .bind(roomId, hostUserId)
        .run()
    : await db.prepare('DELETE FROM share_sessions WHERE room_id = ?').bind(roomId).run();
  return res.meta.changes;
}

export async function listHostShareRooms(db: D1Database, hostUserId: string): Promise<string[]> {
  const res = await db
    .prepare('SELECT room_id FROM share_sessions WHERE host_user_id = ?')
    .bind(hostUserId)
    .all<{ room_id: string }>();
  return res.results.map((r) => r.room_id);
}

export async function isShareHost(
  db: D1Database,
  roomId: string,
  userId: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      'SELECT COUNT(*) AS n FROM share_sessions WHERE room_id = ? AND host_user_id = ?',
    )
    .bind(roomId, userId)
    .first<{ n: number }>();
  return (row?.n ?? 0) > 0;
}

/** Janitor: expired sessions + sessions whose host account is gone. */
export async function cleanupExpiredShares(db: D1Database): Promise<string[]> {
  const res = await db
    .prepare(
      `DELETE FROM share_sessions WHERE expires_at < ?
        OR host_user_id NOT IN (SELECT id FROM users)
       RETURNING room_id`,
    )
    .bind(now())
    .all<{ room_id: string }>();
  const rooms = res.results.map((r) => r.room_id);
  if (rooms.length > 0) {
    await db.batch(
      rooms.map((room) =>
        db.prepare('DELETE FROM share_viewers WHERE room_id = ?').bind(room),
      ),
    );
  }
  return rooms;
}

/** Remember who is watching a room (was the in-memory share_app_viewers map). */
export async function addShareViewer(
  db: D1Database,
  roomId: string,
  userId: string,
): Promise<void> {
  await db
    .prepare(
      'INSERT OR IGNORE INTO share_viewers (room_id, user_id, added_at) VALUES (?, ?, ?)',
    )
    .bind(roomId, userId, now())
    .run();
}

export async function getShareViewers(db: D1Database, roomId: string): Promise<string[]> {
  const res = await db
    .prepare('SELECT user_id FROM share_viewers WHERE room_id = ?')
    .bind(roomId)
    .all<{ user_id: string }>();
  return res.results.map((r) => r.user_id);
}

export async function deleteShareViewers(db: D1Database, roomId: string): Promise<void> {
  await db.prepare('DELETE FROM share_viewers WHERE room_id = ?').bind(roomId).run();
}

// ---------------------------------------------------------------------------
// Presence registry (online_users — infra table)
// ---------------------------------------------------------------------------

/** Insert on first socket; returns true when the user was NOT already listed. */
export async function presenceInsert(
  db: D1Database,
  userId: string,
  username: string,
): Promise<boolean> {
  const res = await db
    .prepare(
      'INSERT OR IGNORE INTO online_users (user_id, username, since) VALUES (?, ?, ?)',
    )
    .bind(userId, username, now())
    .run();
  return res.meta.changes > 0;
}

/** Delete on last socket; returns true when a row was actually removed. */
export async function presenceDelete(db: D1Database, userId: string): Promise<boolean> {
  const res = await db
    .prepare('DELETE FROM online_users WHERE user_id = ?')
    .bind(userId)
    .run();
  return res.meta.changes > 0;
}

export async function presenceList(db: D1Database): Promise<{ user_id: string }[]> {
  const res = await db.prepare('SELECT user_id FROM online_users').all<{ user_id: string }>();
  return res.results;
}

/** Replace a watcher's contact list (presence privacy, 0004). */
export async function setPresenceWatchers(
  db: D1Database,
  watcherId: string,
  targetIds: string[],
): Promise<void> {
  const stmts = [
    db.prepare('DELETE FROM presence_watchers WHERE watcher_id = ?').bind(watcherId),
    ...targetIds.map((t) =>
      db
        .prepare(
          'INSERT OR IGNORE INTO presence_watchers (watcher_id, target_id) VALUES (?, ?)',
        )
        .bind(watcherId, t),
    ),
  ];
  await db.batch(stmts);
}

/** Who may see this user's presence: their watchers. */
export async function presenceWatchersOf(
  db: D1Database,
  targetId: string,
): Promise<string[]> {
  const res = await db
    .prepare('SELECT watcher_id FROM presence_watchers WHERE target_id = ?')
    .bind(targetId)
    .all<{ watcher_id: string }>();
  return res.results.map((r) => r.watcher_id);
}

// ---------------------------------------------------------------------------
// Janitor (cron.ts)
// ---------------------------------------------------------------------------

export interface StaleCleanup {
  missed: number;
  mediaIds: string[];
}

/** Zero-storage: no message or chat-media rows exist. Only
 * missed calls (7 d) and unclaimed story staging (1 h) age out. */
export async function cleanupStale(db: D1Database): Promise<StaleCleanup> {
  const t = now();
  const missedRes = await db
    .prepare('DELETE FROM missed_calls WHERE created_at < ?')
    .bind(t - ENVELOPE_TTL_SECS)
    .run();
  const stale = await db
    .prepare('DELETE FROM media WHERE created_at < ? RETURNING id')
    .bind(t - MEDIA_TTL_SECS)
    .all<{ id: string }>();
  return {
    missed: missedRes.meta.changes,
    mediaIds: stale.results.map((r) => r.id),
  };
}

export interface InactiveCleanup {
  userIds: string[];
  mediaIds: string[];
  avatarPaths: string[];
}

/**
 * Delete users inactive for 30+ days, cascading to everything
 * they own (set-based; the Rust version looped per user).
 * Returns the ids/paths the caller must delete from MediaStore.
 */
export async function deleteInactiveUsers(db: D1Database): Promise<InactiveCleanup> {
  const cutoff = now() - INACTIVITY_TTL_SECS;
  const users = await db
    .prepare(
      'SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?',
    )
    .bind(cutoff)
    .all<{ id: string }>();
  const userIds = users.results.map((r) => r.id);
  if (userIds.length === 0) return { userIds: [], mediaIds: [], avatarPaths: [] };

  const media = await db
    .prepare(
      `SELECT id FROM media WHERE owner_user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)`,
    )
    .bind(cutoff)
    .all<{ id: string }>();
  const avatars = await db
    .prepare(
      `SELECT avatar_path FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ? AND avatar_path IS NOT NULL`,
    )
    .bind(cutoff)
    .all<{ avatar_path: string }>();

  // One atomic batch: a failure anywhere rolls the whole delete back.
  await db.batch([
    db.prepare('DELETE FROM recovery_requests WHERE user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff),
    db.prepare('DELETE FROM missed_calls WHERE to_user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?) OR from_user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff, cutoff),
    db.prepare('DELETE FROM device_prekeys WHERE device_id IN (SELECT device_id FROM devices WHERE user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?))').bind(cutoff),
    db.prepare('DELETE FROM devices WHERE user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff),
    db.prepare('DELETE FROM media WHERE owner_user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff),
    db.prepare('DELETE FROM group_members WHERE user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff),
    db.prepare('DELETE FROM fcm_tokens WHERE user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff),
    db.prepare('DELETE FROM online_users WHERE user_id IN (SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?)').bind(cutoff),
    db.prepare('DELETE FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?').bind(cutoff),
    // Groups that lost their last member die with them.
    db.prepare('DELETE FROM group_invites WHERE group_id NOT IN (SELECT group_id FROM group_members)'),
    db.prepare('DELETE FROM group_nicknames WHERE group_id NOT IN (SELECT group_id FROM group_members)'),
    db.prepare('DELETE FROM groups WHERE id NOT IN (SELECT group_id FROM group_members)'),
  ]);

  return {
    userIds,
    mediaIds: media.results.map((r) => r.id),
    avatarPaths: avatars.results.map((r) => r.avatar_path),
  };
}

/**
 * Full account deletion (recovery words proven) — rows first in
 * one atomic batch, stored objects after (best-effort).
 */
export async function deleteAccountCascade(
  db: D1Database,
  userId: string,
  username: string,
): Promise<{ files: string[]; storyIds: string[] }> {
  const files: string[] = [];
  const storyIds: string[] = [];

  const storyMedia = await db
    .prepare('SELECT id, media_path FROM stories WHERE author_user_id = ?')
    .bind(userId)
    .all<{ id: string; media_path: string | null }>();
  for (const s of storyMedia.results) {
    storyIds.push(s.id);
    if (s.media_path) files.push(s.media_path);
  }
  const mediaIds = await db
    .prepare('SELECT id FROM media WHERE owner_user_id = ?')
    .bind(userId)
    .all<{ id: string }>();
  for (const m of mediaIds.results) files.push(`media/${m.id}.bin`);
  // Groups this user belonged to that end up empty after the
  // cascade below die with them — collect their photo files first.
  const myGroups = await db
    .prepare('SELECT DISTINCT group_id FROM group_members WHERE user_id = ?')
    .bind(userId)
    .all<{ group_id: string }>();
  if (myGroups.results.length > 0) {
    const nowEmpty = await db
      .prepare(
        `SELECT id, photo_path FROM groups WHERE id IN (${
          myGroups.results.map(() => '?').join(',')
        }) AND id NOT IN (SELECT group_id FROM group_members)`,
      )
      .bind(...myGroups.results.map((r) => r.group_id))
      .all<{ id: string; photo_path: string | null }>();
    for (const g of nowEmpty.results) {
      if (g.photo_path) files.push(g.photo_path);
    }
  }

  await db.batch([
    // Stories by this author (rows; stored files deleted after).
    db.prepare('DELETE FROM story_views WHERE story_id IN (SELECT id FROM stories WHERE author_user_id = ?)').bind(userId),
    db.prepare('DELETE FROM story_visible_to WHERE story_id IN (SELECT id FROM stories WHERE author_user_id = ?)').bind(userId),
    db.prepare('DELETE FROM stories WHERE author_user_id = ?').bind(userId),
    // Rows where this user is only a viewer / audience member.
    db.prepare('DELETE FROM story_visible_to WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM story_views WHERE viewer_user_id = ?').bind(userId),
    // Missed calls (the only message-adjacent rows that exist).
    db.prepare('DELETE FROM missed_calls WHERE to_user_id = ? OR from_user_id = ?').bind(userId, userId),
    db.prepare('DELETE FROM media WHERE owner_user_id = ?').bind(userId),
    db.prepare('DELETE FROM recovery_requests WHERE user_id = ?').bind(userId),
    // Devices + prekeys (+ their uncollected QR link codes — the
    // pending_links subquery must run BEFORE the devices rows go).
    db.prepare('DELETE FROM pending_links WHERE device_id IN (SELECT device_id FROM devices WHERE user_id = ?)').bind(userId),
    db.prepare('DELETE FROM device_prekeys WHERE device_id IN (SELECT device_id FROM devices WHERE user_id = ?)').bind(userId),
    db.prepare('DELETE FROM devices WHERE user_id = ?').bind(userId),
    // Groups: leave every group, then drop the empty ones with
    // their invites / nicknames / photo.
    db.prepare('DELETE FROM group_members WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM group_invites WHERE group_id NOT IN (SELECT group_id FROM group_members)'),
    db.prepare('DELETE FROM group_nicknames WHERE group_id NOT IN (SELECT group_id FROM group_members)'),
    db.prepare('DELETE FROM groups WHERE id NOT IN (SELECT group_id FROM group_members)'),
    db.prepare('DELETE FROM group_invites WHERE created_by = ?').bind(userId),
    db.prepare('DELETE FROM group_nicknames WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM fcm_tokens WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM online_users WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM share_sessions WHERE host_user_id = ? OR viewer_username = ?').bind(userId, username),
    db.prepare('DELETE FROM identity_keys WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM prekeys WHERE user_id = ?').bind(userId),
    db.prepare('DELETE FROM users WHERE id = ?').bind(userId),
  ]);

  // Drop viewer rows of any share rooms the user watched.
  await db
    .prepare('DELETE FROM share_viewers WHERE user_id = ?')
    .bind(userId)
    .run();

  return { files, storyIds };
}

export { dbError, ApiError };
