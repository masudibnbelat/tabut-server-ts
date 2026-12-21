// X3DH one-time prekeys (port of Rust prekeys.rs). ONLY a
// directory: public keys in, bundles out — the one-time prekey's
// PRIVATE half never leaves the owner's phone.
//
//   POST /prekeys            upload signed prekey + OPKs (authed)
//   GET  /prekeys/me         my signed prekey + OPK count (authed)
//   GET  /prekeys/:username  fetch a bundle, CONSUMING one OPK

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import { param, requireAuth, json } from './handlers';
import { validPublicKey } from './devices';

interface PrekeyUpload {
  id: number;
  public_key: string;
}

interface UploadPrekeysReq {
  signed_prekey?: PrekeyUpload;
  one_time_prekeys?: PrekeyUpload[];
}

export async function uploadPrekeys(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<UploadPrekeysReq>(c);
  if (req.signed_prekey) {
    if (!(req.signed_prekey.id > 0)) {
      throw ApiError.badRequest('signed prekey id must be > 0');
    }
    validPublicKey(req.signed_prekey.public_key);
  }
  for (const opk of req.one_time_prekeys ?? []) {
    if (!(opk.id > 0)) throw ApiError.badRequest('one-time prekey id must be > 0');
    validPublicKey(opk.public_key);
  }
  if (!req.signed_prekey && (req.one_time_prekeys ?? []).length === 0) {
    throw ApiError.badRequest('nothing to upload');
  }
  if (req.signed_prekey) {
    // A new signed prekey means a new identity session — the
    // whole set is replaced (old OPKs died with the install).
    await db.deletePrekeys(c.env.DB, userId);
    await db.upsertPrekey(
      c.env.DB,
      userId,
      'signed',
      req.signed_prekey.id,
      req.signed_prekey.public_key.trim(),
    );
  }
  for (const opk of req.one_time_prekeys ?? []) {
    await db.upsertPrekey(c.env.DB, userId, 'onetime', opk.id, opk.public_key.trim());
  }
  const count = await db.countOnetimePrekeys(c.env.DB, userId);
  return Response.json({ ok: true, onetime_count: count });
}

export async function myPrekeys(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const spk = await db.getSignedPrekey(c.env.DB, userId);
  const count = await db.countOnetimePrekeys(c.env.DB, userId);
  return Response.json({
    signed_prekey: spk ? { id: spk.id, public_key: spk.public_key } : null,
    onetime_count: count,
  });
}

/** Fetch a bundle and consume ONE one-time prekey (atomic FIFO —
 * two senders can never be handed the same one). Same 404 for an
 * unknown user or no prekeys (no enumeration). */
export async function fetchBundle(c: Context): Promise<Response> {
  await requireAuth(c);
  const username = param(c, 'username');
  const user = await db.getUserByUsername(c.env.DB, username);
  if (!user) throw ApiError.notFound('no prekeys for this user');
  const spk = await db.getSignedPrekey(c.env.DB, user.id);
  if (!spk) throw ApiError.notFound('no prekeys for this user');
  const opk = await db.takeOnetimePrekey(c.env.DB, user.id);
  const remaining = await db.countOnetimePrekeys(c.env.DB, user.id);
  return Response.json({
    username: username.toLowerCase(),
    signed_prekey: { id: spk.id, public_key: spk.public_key },
    one_time_prekey: opk ? { id: opk.id, public_key: opk.public_key } : null,
    onetime_remaining: remaining,
  });
}
