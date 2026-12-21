// Delivery + push (port of Rust delivery.rs): live-only receipt
// relay + FCM device tokens (zero-storage: no receipt rows).
//
//   POST /receipts             deliverAll after recording {id,kind,to}
//   POST /users/me/fcm-token   store an FCM token (authed, upsert)
//
// receipt kind = "delivered" | "read".

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import { json, requireAuth, inboxRpc } from './handlers';

/** Relay receipts to the sender's live slots now (v0.4.0) and
 * still store them so an offline sender gets them on connect
 * (v0.6.9). Returns live=true if at least one slot took it. */
export async function deliverAll(c: Context, envelopeId: string, senderId: string, kind: string): Promise<boolean> {
  const user = await db.getUserById(c.env.DB, senderId);
  const username = user?.username ?? '';
  const frame = JSON.stringify({ type: kind, id: envelopeId, from: senderId, by: username });
  const result = await inboxRpc(c, senderId, '/sendToAll', { frame });
  if (result && typeof result.live === 'number') return result.live > 0;
  return false;
}

interface ReceiptReq {
  id: string;
  kind: string;
  to: string;
}

/** Relay a delivered/read receipt to the SENDER's live slots now
 * (zero-storage: no row is written; an offline sender simply
 * keeps retrying the message until they are back to receive the
 * receipt). */
export async function postReceipt(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<ReceiptReq>(c);
  if (req.id.trim() === '') throw ApiError.badRequest('id is required');
  if (req.kind !== 'delivered' && req.kind !== 'read') {
    throw ApiError.badRequest('kind must be delivered or read');
  }
  const sender = await db.getUserByUsername(c.env.DB, req.to.trim().toLowerCase());
  if (!sender) throw ApiError.notFound('no such username');
  // Zero-storage: receipts are relayed live only — nothing is
  // recorded. If the sender is offline the receipt is dropped.
  const live = await deliverAll(c, req.id.trim(), sender.id, req.kind);
  await db.touchLastActive(c.env.DB, userId);
  return Response.json({ ok: true, live });
}

interface FcmTokenReq {
  fcm_token: string;
}

export async function storeFcmToken(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<FcmTokenReq>(c);
  const token = req.fcm_token.trim();
  if (token === '') throw ApiError.badRequest('fcm_token is required');
  if (token.length > 4096) throw ApiError.badRequest('fcm_token too long');
  await db.setFcmToken(c.env.DB, userId, token);
  console.log(`stored FCM token for ${userId}`);
  return Response.json({ ok: true });
}
