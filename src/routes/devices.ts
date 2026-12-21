// Multi-device registry (port of Rust devices.rs) — Signal-style
// per-device keys. A second device generates its OWN X25519
// identity + prekeys, registers here, and (QR-first flow) is
// linked by scanning a landing-page QR. The server is still only
// a directory + postman: public keys and opaque envelopes only.
//
//   POST   /devices/register            register my device (authed)
//   GET    /devices                     list my devices (authed)
//   DELETE /devices/:device_id          unlink my device (authed)
//   POST   /devices/:device_id/approve  approve my device (authed)
//   POST   /devices/:device_id/prekeys  upload device prekeys (authed)
//   GET    /devices/:device_id/prekeys  fetch a device's bundle (authed)
//   GET    /users/:username/devices     approved devices (public)
//   POST   /link/start                  QR-first link, unauthenticated
//   GET    /link/status                 web polls this (unauth)
//   POST   /link/approve                the phone's half (authed)

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import type { Device, PendingLink } from '../db';
import { issueToken } from '../auth';
import { clientIp, rateLimit } from '../ratelimit';
import { param, json, requireAuth, inboxRpc } from './handlers';

/// Max devices per account — bounds the per-message fan-out.
export const MAX_DEVICES_PER_USER = 10;
/// QR link code life (v1.5.4).
export const LINK_TTL_SECS = 600;

/** A device id is also a QR link code: 4..=64 [A-Za-z0-9_-]. */
export function validDeviceId(id: string): boolean {
  return /^[A-Za-z0-9_-]{4,64}$/.test(id);
}

/** Fresh server-generated device id: 32 URL-safe characters. */
export function generateDeviceId(): string {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let out = '';
  for (let i = 0; i < 32; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

/** Exactly 32 bytes of base64 — an X25519 public key. */
export function validPublicKey(key: string): void {
  const k = key.trim();
  if (k === '') throw ApiError.badRequest('public_key is required');
  let decoded: Uint8Array;
  try {
    const bin = atob(k);
    decoded = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) decoded[i] = bin.charCodeAt(i);
  } catch {
    throw ApiError.badRequest('public_key is not valid base64');
  }
  if (decoded.length !== 32) {
    throw ApiError.badRequest('public_key must be a 32-byte X25519 public key');
  }
}

export function deviceJson(d: Device) {
  return {
    device_id: d.device_id,
    name: d.name,
    platform: d.platform,
    public_key: d.public_key,
    approved: d.approved,
    created_at: d.created_at,
    last_seen_at: d.last_seen_at,
  };
}

/** Load a device the caller owns: 404 unknown, 403 someone else's. */
async function ownDevice(c: Context, userId: string, deviceId: string): Promise<Device> {
  const device = await db.getDevice(c.env.DB, deviceId);
  if (!device) throw ApiError.notFound('no such device');
  if (device.user_id !== userId) {
    throw ApiError.forbidden('this device belongs to another user');
  }
  return device;
}

// ---------------------------------------------------------------------------
// Device registry
// ---------------------------------------------------------------------------

interface RegisterDeviceReq {
  device_id?: string;
  name?: string;
  platform?: string;
  public_key: string;
}

export async function registerDevice(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:devices:register`,
    10,
    3600,
    'device registrations',
  );
  const userId = await requireAuth(c);
  const req = await json<RegisterDeviceReq>(c);
  validPublicKey(req.public_key);

  let deviceId: string;
  const requested = req.device_id?.trim();
  if (requested) {
    if (!validDeviceId(requested)) {
      throw ApiError.badRequest('device_id must be 4..=64 [A-Za-z0-9_-] characters');
    }
    deviceId = requested;
  } else {
    deviceId = generateDeviceId();
  }
  const name = req.name?.trim() ? [...req.name.trim()].slice(0, 64).join('') : null;
  const platform = req.platform?.trim() ? [...req.platform.trim()].slice(0, 32).join('') : null;
  const now = db.now();

  const existing = await db.getDevice(c.env.DB, deviceId);
  if (existing) {
    // Heal path (v1.5.9): my own device re-registering while
    // still unapproved — the caller holds the account's own
    // token, so approve it instead of conflicting forever.
    if (existing.user_id === userId && !existing.approved) {
      await db.approveDevice(c.env.DB, deviceId);
      await db.touchLastActive(c.env.DB, userId);
      console.log(`approved own device on re-register ${deviceId}`);
      return Response.json({
        device_id: existing.device_id,
        name: existing.name,
        platform: existing.platform,
        approved: true,
        created_at: existing.created_at,
      });
    }
    throw ApiError.conflict('device_id is already registered');
  }
  if ((await db.countDevices(c.env.DB, userId)) >= MAX_DEVICES_PER_USER) {
    throw ApiError.conflict('too many devices (max 10) — unlink one first');
  }
  // Approved at once (v1.5.9): the caller's token already proves
  // account ownership (password login or QR link).
  await db.createDevice(c.env.DB, {
    device_id: deviceId,
    user_id: userId,
    name,
    platform,
    public_key: req.public_key.trim(),
    approved: true,
    created_at: now,
    last_seen_at: null,
  });
  await db.touchLastActive(c.env.DB, userId);
  console.log(`registered device ${deviceId} (approved) for ${userId}`);
  return Response.json({
    device_id: deviceId,
    name,
    platform,
    approved: true,
    created_at: now,
  });
}

export async function listDevices(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const devices = await db.listDevices(c.env.DB, userId);
  return Response.json({ devices: devices.map(deviceJson) });
}

export async function deleteDevice(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const deviceId = param(c, 'device_id');
  const device = await ownDevice(c, userId, deviceId);
  // Drop its live socket entry at once (if any): a deleted
  // device must stop receiving immediately, not on disconnect.
  await inboxRpc(c, userId, '/dropDevice', { deviceId: device.device_id });
  await db.deleteDevice(c.env.DB, device.device_id);
  await db.touchLastActive(c.env.DB, userId);
  console.log(`deleted device ${device.device_id} for ${userId}`);
  return Response.json({ deleted: true });
}

export async function approveDevice(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:devices:approve`,
    30,
    60,
    'device approvals',
  );
  const userId = await requireAuth(c);
  const deviceId = param(c, 'device_id');
  const device = await ownDevice(c, userId, deviceId);
  await db.approveDevice(c.env.DB, device.device_id);
  await db.touchLastActive(c.env.DB, userId);
  console.log(`approved device ${device.device_id}`);
  return Response.json({ device_id: device.device_id, approved: true });
}

// ---------------------------------------------------------------------------
// QR-first linking (v1.5.4): /link/start → QR → /link/approve →
// /link/status collects {username, token} exactly once.
// ---------------------------------------------------------------------------

interface LinkStartReq {
  device_id: string;
  name?: string;
  platform?: string;
  public_key: string;
}

export async function linkStart(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:link:start`,
    120,
    3600,
    'link attempts',
  );
  const req = await json<LinkStartReq>(c);
  const deviceId = req.device_id.trim();
  if (!validDeviceId(deviceId)) {
    throw ApiError.badRequest('device_id must be 4..=64 [A-Za-z0-9_-] characters');
  }
  validPublicKey(req.public_key);
  const name = req.name?.trim() ? [...req.name.trim()].slice(0, 64).join('') : null;
  const platform = req.platform?.trim() ? [...req.platform.trim()].slice(0, 32).join('') : null;
  const now = db.now();

  await db.cleanupPendingLinks(c.env.DB, now);
  if (await db.getDevice(c.env.DB, deviceId)) {
    // A 409 tells the web its stored device belongs to someone
    // else, so it resets its local identity and retries.
    throw ApiError.conflict('device_id is already registered');
  }
  // One live code per device: refreshing the QR replaces it.
  await db.deletePendingLinksForDevice(c.env.DB, deviceId);
  const code = generateDeviceId();
  const link: PendingLink = {
    code,
    device_id: deviceId,
    name,
    platform,
    public_key: req.public_key.trim(),
    created_at: now,
    expires_at: now + LINK_TTL_SECS,
    approved_user_id: null,
    approved_username: null,
    token: null,
    token_expires_at: null,
    approved_at: null,
  };
  await db.createPendingLink(c.env.DB, link);
  console.log(`link started for ${deviceId} (waiting for phone scan)`);
  return Response.json({ code, device_id: deviceId, expires_in: LINK_TTL_SECS });
}

export async function linkStatus(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:link:status`,
    600,
    60,
    'link status checks',
  );
  const code = new URL(c.req.url).searchParams.get('code')?.trim();
  if (!code) throw ApiError.badRequest('code is required');
  const now = db.now();
  await db.cleanupPendingLinks(c.env.DB, now);
  const link = await db.getPendingLink(c.env.DB, code);
  if (!link) throw ApiError.notFound('link code not found');
  if (!link.approved_user_id) {
    if (now > link.expires_at) {
      await db.deletePendingLink(c.env.DB, code);
      throw ApiError.gone('link code expired');
    }
    return Response.json({ status: 'waiting' });
  }
  // Approved: hand the session over once, then forget the row.
  const payload = {
    status: 'approved',
    username: link.approved_username,
    user_id: link.approved_user_id,
    token: link.token,
    expires_at: link.token_expires_at,
    device_id: link.device_id,
  };
  await db.deletePendingLink(c.env.DB, code);
  console.log(`link session collected by web (${link.device_id})`);
  return Response.json(payload);
}

interface LinkApproveReq {
  code: string;
  device_id: string;
}

export async function linkApprove(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:link:approve`,
    30,
    60,
    'device approvals',
  );
  const userId = await requireAuth(c);
  const req = await json<LinkApproveReq>(c);
  const code = req.code.trim();
  const deviceId = req.device_id.trim();
  const now = db.now();
  await db.cleanupPendingLinks(c.env.DB, now);
  const link = await db.getPendingLink(c.env.DB, code);
  if (!link) throw ApiError.notFound('link code not found');
  if (link.device_id !== deviceId) {
    throw ApiError.badRequest('device_id does not match this link code');
  }
  if (link.approved_user_id) {
    if (link.approved_user_id === userId) {
      return Response.json({ device_id: deviceId, approved: true }); // re-scan no-op
    }
    throw ApiError.forbidden('this link code was already used');
  }
  if (now > link.expires_at) {
    await db.deletePendingLink(c.env.DB, code);
    throw ApiError.gone('link code expired — scan the fresh code');
  }
  const existing = await db.getDevice(c.env.DB, deviceId);
  if (existing && existing.user_id !== userId) {
    throw ApiError.forbidden('this device belongs to another user');
  }
  if (existing) {
    await db.approveDevice(c.env.DB, deviceId);
  } else {
    if ((await db.countDevices(c.env.DB, userId)) >= MAX_DEVICES_PER_USER) {
      throw ApiError.conflict('too many devices (max 10) — unlink one first');
    }
    await db.createDevice(c.env.DB, {
      device_id: deviceId,
      user_id: userId,
      name: link.name,
      platform: link.platform,
      public_key: link.public_key,
      approved: true,
      created_at: now,
      last_seen_at: null,
    });
  }
  const user = await db.getUserById(c.env.DB, userId);
  if (!user) throw ApiError.notFound('no such user');
  const [token, tokenExpiresAt] = await issueToken(c.env.TOKEN_SECRET, userId);
  const approved = await db.approvePendingLink(
    c.env.DB,
    code,
    userId,
    user.username,
    token,
    tokenExpiresAt,
  );
  if (!approved) throw ApiError.forbidden('this link code was already used');
  await db.touchLastActive(c.env.DB, userId);
  console.log(`approved device ${deviceId} via QR-first link for ${userId}`);
  return Response.json({ device_id: deviceId, approved: true });
}

// ---------------------------------------------------------------------------
// Per-device prekeys (mirror of routes/prekeys.ts)
// ---------------------------------------------------------------------------

interface PrekeyUpload {
  id: number;
  public_key: string;
}

interface UploadDevicePrekeysReq {
  signed_prekey?: PrekeyUpload;
  one_time_prekeys?: PrekeyUpload[];
}

function validatePrekeyBatch(req: UploadDevicePrekeysReq): void {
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
}

export async function uploadDevicePrekeys(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<UploadDevicePrekeysReq>(c);
  validatePrekeyBatch(req);
  const deviceId = param(c, 'device_id');
  const device = await ownDevice(c, userId, deviceId);
  const now = db.now();
  if (req.signed_prekey) {
    // A new signed prekey means a new identity session — the old
    // one-time keys are dead with the old install.
    await db.deleteDevicePrekeys(c.env.DB, device.device_id);
    await db.upsertDevicePrekey(
      c.env.DB,
      device.device_id,
      'signed',
      req.signed_prekey.id,
      req.signed_prekey.public_key.trim(),
    );
  }
  for (const opk of req.one_time_prekeys ?? []) {
    await db.upsertDevicePrekey(
      c.env.DB,
      device.device_id,
      'onetime',
      opk.id,
      opk.public_key.trim(),
    );
  }
  void now;
  const count = await db.countDeviceOnetimePrekeys(c.env.DB, device.device_id);
  return Response.json({ ok: true, onetime_count: count });
}

export async function fetchDeviceBundle(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:devices:prekeys`,
    30,
    60,
    'device prekey lookups',
  );
  await requireAuth(c);
  const deviceId = param(c, 'device_id');
  const device = await db.getDevice(c.env.DB, deviceId);
  // Same 404 for unknown / unapproved / no-prekeys — a sender
  // must never learn which, and must never burn the one-time
  // keys of an unapproved device.
  if (!device || !device.approved) {
    throw ApiError.notFound('no prekeys for this device');
  }
  const spk = await db.getDeviceSignedPrekey(c.env.DB, device.device_id);
  if (!spk) throw ApiError.notFound('no prekeys for this device');
  const opk = await db.takeDeviceOnetimePrekey(c.env.DB, device.device_id);
  const remaining = await db.countDeviceOnetimePrekeys(c.env.DB, device.device_id);
  return Response.json({
    device_id: device.device_id,
    signed_prekey: { id: spk.id, public_key: spk.public_key },
    one_time_prekey: opk ? { id: opk.id, public_key: opk.public_key } : null,
    onetime_remaining: remaining,
  });
}

export async function listUserDevices(c: Context): Promise<Response> {
  await rateLimit(
    c.env,
    `${clientIp(c.req.raw.headers)}:devices:user`,
    30,
    60,
    'device lookups',
  );
  const username = param(c, 'username').trim().toLowerCase();
  const user = await db.getUserByUsername(c.env.DB, username);
  if (!user) throw ApiError.notFound('no such username');
  const devices = await db.listApprovedDevices(c.env.DB, user.id);
  return Response.json({
    username,
    devices: devices.map((d) => ({
      device_id: d.device_id,
      public_key: d.public_key,
      platform: d.platform,
      approved: true,
    })),
  });
}
