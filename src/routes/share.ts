// Share sessions (port of Rust share.rs): short-lived Screen /
// Camera / Microphone Share rooms. The server only mints and
// validates the room; the media itself rides the frame relay
// (durable/share-room.ts) as AES-GCM ciphertext, opaque here.
//
//   POST /share/create  (authed) — host creates a session.
//     viewer_username: an invited peer, or "" / "*" for an OPEN
//     LINK session (anyone logged in with the link may join).
//     Blind auth: new clients send password_hash = SHA-256 hex
//     of the on-device password and the server stores
//     Argon2(token); old clients omit it and get a generated
//     8-char password returned once. NO time expiry (v1.1.14):
//     expires_at is 10 years out — the link lives until revoke.
//     Returns {room_id, password, kind, viewer_username, expires_at}.
//   POST /share/join    (authed) — viewer proves the password;
//     records the app viewer (share_viewers) so a Stop can end
//     their screen; returns {room_id, kind, host_username, expires_at}.
//   POST /share/revoke  (authed, host only) — share-bye to app
//     viewers FIRST, then delete the row, then close the relay
//     room so viewers end at once (v1.3.0).
//
// Also exported: notifyShareEnded (the share-bye push used by
// revoke, the inbox hostShares job, and the relay grace).

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import {
  hashSecret,
  randomToken,
  shareAuthToken,
  validateUsername,
  verifyShare,
} from '../auth';
import { rateLimit } from '../ratelimit';
import { json, requireAuth, inboxRpc } from './handlers';
import type { Env } from '../env';

/// No time expiry (v1.1.14): a share link must work until the
/// host stops sharing. The row still dies with the host account
/// (janitor) and with revoke.
const SHARE_TTL_SECS = 10 * 365 * 24 * 60 * 60; // 10 years
const ROOM_ID_LEN = 12;
const PASSWORD_LEN = 8;

interface CreateShareReq {
  viewer_username: string;
  kind: string;
  /** Blind auth token: SHA-256 hex of the client password. */
  password_hash?: string;
}

export async function createShare(c: Context): Promise<Response> {
  const hostUserId = await requireAuth(c);
  await rateLimit(c.env, `share-create:${hostUserId}`, 10, 3600, 'share sessions');
  const req = await json<CreateShareReq>(c);

  const kind = (req.kind ?? '').trim().toLowerCase();
  if (kind !== 'screen' && kind !== 'camera' && kind !== 'microphone') {
    throw ApiError.badRequest('kind must be "screen", "camera" or "microphone"');
  }
  const viewerRaw = (req.viewer_username ?? '').trim().toLowerCase();
  // Open link session: empty or "*" means anyone with the link
  // can join — no invited peer to validate. Stored as "*".
  const openLink = viewerRaw === '' || viewerRaw === '*';
  const viewerUsername = openLink ? '*' : viewerRaw;
  if (!openLink) {
    validateUsername(viewerUsername);
    const viewer = await db.getUserByUsername(c.env.DB, viewerUsername);
    if (!viewer) throw ApiError.notFound('no such username');
    if (viewer.id === hostUserId) {
      throw ApiError.badRequest('you cannot share with yourself');
    }
  }

  // Blind auth: new clients send only the SHA-256 token; the
  // server stores Argon2(token) and can neither recover the
  // password nor derive the E2E key. Old clients omit the token:
  // the server generates a password (returned once) and stores
  // Argon2(sha256(password)) the same way — both verify through
  // verifyShare.
  const token = (req.password_hash ?? '').trim();
  let password = '';
  let passwordHash: string;
  if (token !== '') {
    if (token.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(token)) {
      throw ApiError.badRequest('password_hash must be a SHA-256 hex token');
    }
    passwordHash = await hashSecret(token);
  } else {
    password = randomToken(PASSWORD_LEN);
    passwordHash = await hashSecret(await shareAuthToken(password));
  }

  const roomId = randomToken(ROOM_ID_LEN);
  const now = db.now();
  const expiresAt = now + SHARE_TTL_SECS;
  await db.insertShareSession(c.env.DB, {
    room_id: roomId,
    host_user_id: hostUserId,
    viewer_username: viewerUsername,
    password_hash: passwordHash,
    kind,
    created_at: now,
    expires_at: expiresAt,
  });
  await db.touchLastActive(c.env.DB, hostUserId);
  console.log(`share session created ${roomId} kind=${kind}`);
  return Response.json({
    room_id: roomId,
    password,
    kind,
    viewer_username: viewerUsername,
    expires_at: expiresAt,
  });
}

interface JoinShareReq {
  room_id: string;
  password?: string;
  password_hash?: string;
}

export async function joinShare(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<JoinShareReq>(c);
  const roomId = (req.room_id ?? '').trim();
  await rateLimit(c.env, `share-join:${roomId}`, 10, 600, 'join attempts');

  const row = await db.getShareSession(c.env.DB, roomId);
  if (!row) {
    // Generic answer — do not confirm or deny the room.
    throw ApiError.notFound('share link is invalid or expired');
  }
  const me = await db.getUserById(c.env.DB, userId);
  if (!me) throw ApiError.unauthorized('unknown user — log in again');
  const now = db.now();
  // Open link session ("*"): any logged-in user may join — except
  // the host themself, who has nothing to watch. One-peer
  // sessions still require the invited username.
  const allowed =
    row.viewer_username === '*' ? userId !== row.host_user_id : me.username === row.viewer_username;
  if (row.revoked !== 0 || now >= row.expires_at || !allowed) {
    throw ApiError.notFound('share link is invalid or expired');
  }
  if (!(await verifyShare(req.password_hash, req.password, row.password_hash))) {
    throw ApiError.unauthorized('wrong share password');
  }
  const host = await db.getUserById(c.env.DB, row.host_user_id);
  if (!host) throw ApiError.notFound('share link is invalid or expired');
  await db.touchLastActive(c.env.DB, userId);
  // v0.6.6: remember WHO is watching this room, so a Stop
  // (revoke) or a dead host can END their screen.
  await db.addShareViewer(c.env.DB, roomId, userId);
  return Response.json({
    room_id: roomId,
    kind: row.kind,
    host_username: host.username,
    expires_at: row.expires_at,
  });
}

interface RevokeShareReq {
  room_id: string;
}

export async function revokeShare(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<RevokeShareReq>(c);
  const roomId = (req.room_id ?? '').trim();
  // Ownership first: only the host may kill a share (checked
  // before the notify — otherwise anyone holding a link could
  // end the viewers' screens).
  if (!(await db.isShareHost(c.env.DB, roomId, userId))) {
    throw ApiError.notFound('no such share session');
  }
  const hostUsername = (await db.getUserById(c.env.DB, userId))?.username ?? '';
  // v0.6.6: END the viewers FIRST — the old code only deleted
  // the row, so a viewer whose host-sent share-bye was lost kept
  // watching a frozen last frame.
  await notifyShareEnded(c.env, roomId, userId, hostUsername);
  const changed = await db.deleteShareSession(c.env.DB, roomId, userId);
  if (changed === 0) throw ApiError.notFound('no such share session');
  // v1.3.0: close the live relay room too — viewers get `ended`
  // and their sockets close instead of freezing on the last frame.
  await hubRpc(c.env, '/endRoom', { roomId });
  console.log(`share session revoked ${roomId}`);
  return Response.json({ status: 'revoked' });
}

/**
 * Push `share-bye` to every APP viewer of a room (recorded by
 * /share/join, reached over their normal /ws) — the frame shape
 * the app's ShareService `_onSignal` 'share-bye' case already
 * handles. Browser viewers are ended by the relay itself (it
 * sends them `ended`); they have no /ws socket to push to.
 * Best-effort per viewer: a dead channel is skipped.
 */
export async function notifyShareEnded(
  env: Env,
  roomId: string,
  hostUserId: string,
  hostUsername: string,
): Promise<void> {
  const frame = JSON.stringify({
    type: 'signal',
    from: hostUserId,
    from_username: hostUsername,
    payload: { kind: 'share-bye', room_id: roomId, from: hostUsername },
  });
  const viewerIds = await db.getShareViewers(env.DB, roomId);
  for (const viewerId of viewerIds) {
    // App viewers are phone apps on the legacy slot — their inbox
    // pushes to every live slot of that user.
    const stub = env.INBOX.get(env.INBOX.idFromName(viewerId));
    await stub
      .fetch(
        new Request('https://inbox/pushFrame', {
          method: 'POST',
          body: JSON.stringify({ frame }),
        }),
      )
      .catch(() => undefined); // dead channel — best effort
  }
  await db.deleteShareViewers(env.DB, roomId);
}

/** Fire a JSON-RPC at the relay hub singleton. */
export async function hubRpc(
  env: Env,
  path: string,
  body: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  try {
    const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName('share-hub'));
    const res = await stub.fetch(
      new Request(`https://hub${path}`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    );
    if (!res.ok) return null;
    return (await res.json()) as Record<string, unknown>;
  } catch (e) {
    console.error(`hub rpc ${path} failed`, e);
    return null;
  }
}
