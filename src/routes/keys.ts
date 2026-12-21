// E2EE identity-key directory (port of Rust keys.rs). ONLY a
// directory: the base64 X25519 public key a user uploads is
// stored and served — the server never does crypto here.
//
//   POST /keys            upload/replace my public key (authed)
//   GET  /keys/:username  fetch a user's public key (authed)

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import { param, requireAuth, json } from './handlers';
import { validPublicKey } from './devices';

interface UploadKeyReq {
  public_key: string;
}

export async function uploadKey(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<UploadKeyReq>(c);
  validPublicKey(req.public_key);
  await db.upsertIdentityKey(c.env.DB, userId, req.public_key.trim());
  return Response.json({ ok: true });
}

/** 404 when the username does not exist OR the user has no key —
 * deliberately the same answer, so this does not reveal which
 * usernames exist. */
export async function fetchKey(c: Context): Promise<Response> {
  await requireAuth(c);
  const username = param(c, 'username').trim().toLowerCase();
  const user = await db.getUserByUsername(c.env.DB, username);
  if (!user) throw ApiError.notFound('no key for this user');
  const key = await db.getIdentityKey(c.env.DB, user.id);
  if (!key) throw ApiError.notFound('no key for this user');
  return Response.json({ username, public_key: key });
}
