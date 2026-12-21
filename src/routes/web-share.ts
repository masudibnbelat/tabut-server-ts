// Browser share viewer (port of Rust web_share.rs) — watch a
// screen/camera share in ANY browser, no Tabut install.
//
//   GET /share/:roomId   the self-contained viewer page
//                        (src/share_viewer.html, inlined — no
//                        external assets, no build step)
//   GET /share/info      validate the link: ?room=…&pwd=… with
//                        the X-Share-Token: SHA-256 hex header
//                        (blind auth — the password never
//                        reaches the server); legacy ?p= links
//                        still work
//
// /share/info never returns the password, only kind + host name
// + expiry. A wrong password gets the same generic "invalid or
// expired" 404 as a missing room, so the page cannot probe which
// rooms exist.

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import { verifyShare } from '../auth';
import { rateLimit } from '../ratelimit';
import { param } from './handlers';

// The viewer page ships with the server (was include_str! in Rust).
import viewerHtml from '../share_viewer.html';

export async function sharePage(c: Context): Promise<Response> {
  const roomId = param(c, 'roomId');
  // The old /share/ws signalling socket is gone (v1.3.0);
  // without this guard the path would serve a viewer page for a
  // room named "ws" that can only fail. Answer a clean 404.
  if (roomId === 'ws') {
    return Response.json({ error: 'not found' }, { status: 404 });
  }
  return new Response(viewerHtml, {
    headers: { 'content-type': 'text/html; charset=utf-8' },
  });
}

interface ShareInfo {
  room_id: string;
  host_user_id: string;
  kind: string;
  expires_at: number;
}

/** Validate room + password against the stored hash. Same checks
 * as join_share with the same generic answer. */
async function lookupShare(
  c: Context,
  room: string,
  token: string | null,
  password: string,
): Promise<ShareInfo> {
  const row = await db.getShareSession(c.env.DB, room.trim());
  if (!row) throw ApiError.notFound('share link is invalid or expired');
  const now = db.now();
  if (row.revoked !== 0 || now >= row.expires_at) {
    throw ApiError.notFound('share link is invalid or expired');
  }
  if (!(await verifyShare(token, password, row.password_hash))) {
    throw ApiError.unauthorized('wrong share password');
  }
  // An old "microphone" session is a camera share with audio.
  const kind = row.kind === 'microphone' ? 'camera' : row.kind;
  return {
    room_id: room.trim(),
    host_user_id: row.host_user_id,
    kind,
    expires_at: row.expires_at,
  };
}

export async function shareInfo(c: Context): Promise<Response> {
  const url = new URL(c.req.url);
  const room = url.searchParams.get('room') ?? '';
  // Blind auth: the viewer sends SHA-256(password) in a header
  // so the password itself never appears in a URL or server log.
  const token = c.req.raw.headers.get('x-share-token');
  // Blind token only (v2.2.1): legacy ?pwd=/?p= raw passwords in
  // the URL are no longer accepted — the password stays in the
  // link fragment and in the viewer's browser, never on the wire.
  const password = '';
  await rateLimit(c.env, `share-info:${room}`, 30, 600, 'share-link checks');

  const info = await lookupShare(c, room, token, password);
  const hostUsername =
    (await db.getUserById(c.env.DB, info.host_user_id))?.username ?? '';
  return Response.json({
    room_id: info.room_id,
    kind: info.kind,
    host_username: hostUsername,
    expires_at: info.expires_at,
  });
}
