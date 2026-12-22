// Inbox Durable Object — one per user (port of Rust ws.rs).
//
// GET /ws?token=...[&device_id=...] in the Worker verifies the
// token and proxies the upgrade here as GET /connect. The server
// is a postman, never a reader — and (zero-storage, 0003) it is a
// LIVE postman only: frames are forwarded verbatim while both
// sockets are up, and no message content is ever written to D1.
// The sender keeps an outbox and retries until a `delivered`
// receipt comes back; nothing is ever decrypted.
//
// What lives where (vs the Rust in-process state):
//   peers HashMap        → this.sockets (in memory, rebuilt from
//                          WebSocket attachments after hibernation)
//   pending_calls HashMap→ DO storage `pendingCall` (callee-side,
//                          survives eviction; 45s ring via Alarm)
//   tokio spawn timers   → DO Alarm jobs (single alarm, earliest
//                          job wins — ring45s, recovery 24h,
//                          host-shares grace 600s)
//   FCM                  → only from the RECIPIENT's inbox
//   presence registry    → D1 online_users + pushFrame fan-out
//
// Liveness: the Cloudflare edge auto-answers protocol ping
// frames (invisible here) and closes dead sockets, so a slot in
// the registry IS a live slot — the Rust 60-second staleness
// probe (needed behind Render's proxy) has no equivalent and is
// deliberately not ported. Delivery backstop = the sender's own
// outbox retrying until a `delivered` receipt arrives.
//
// Concurrency: connect / message / close run through a per-DO
// promise queue (Rust's per-connection recv loop, now covering
// every socket of this user). Cross-DO RPCs (sendToSlot,
// handleOffer, …) deliberately do NOT enqueue — a queued RPC
// would deadlock two inboxes that signal each other.

import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../env';
import {
  ApiError,
  isApiError,
} from '../errors';
import * as db from '../db';
import {
  b64encodeString,
  verifyToken,
} from '../auth';
import {
  callPush,
  messagePush,
  missedCallPush,
  sendPush,
} from '../fcm';
import { notifyShareEnded } from '../routes/share';

const LEGACY_DEVICE_ID = '';
const STALE_DEVICE_TOUCH_SECS = 60; // throttle device last_seen writes
const MAX_MEDIA_CHUNK = 1_048_576; // live media relay: 1 MB per binary frame
const RING_MS = 45_000; // pending call hold
const HOST_SHARES_GRACE_MS = 600_000; // account-socket death → end shares
const MESSAGE_PUSH_CLAIM_MS = 4_000; // one message push per 4s per recipient

interface OutMedia {
  toUserId: string;
  toDeviceId: string;
  mid: string;
  kind: string;
  /** Declared ciphertext size; relay aborts past the kind limit. */
  size: number;
  sentBytes: number;
}

/** Zero-storage chat-media size caps (ciphertext bytes). */
const MEDIA_KIND_LIMITS: Record<string, number> = {
  image: 16 * 1024 * 1024,
  voice: 16 * 1024 * 1024,
  audio: 16 * 1024 * 1024,
  video: 100 * 1024 * 1024,
  document: 100 * 1024 * 1024,
  file: 100 * 1024 * 1024,
};

interface SocketEntry {
  connId: string;
  deviceId: string;
  ws: WebSocket;
  removed?: boolean; // device unlinked — socket lives, receives nothing
  /** Active outgoing live-file relay on this socket (binary
   *  frames are routed by it; mirrored into the WebSocket
   *  attachment so it survives hibernation). */
  outMedia?: OutMedia;
}

interface SocketAttachment {
  connId: string;
  deviceId: string;
  removed?: boolean;
  superseded?: boolean; // replaced by a newer socket of the same slot
  outMedia?: OutMedia;
}

interface PendingCall {
  fromUserId: string;
  fromUsername: string;
  isVideo: boolean;
  offerPayload: unknown;
  callId: string;
  createdAt: number; // ms
}

interface Job {
  fireAt: number; // ms
  data?: Record<string, unknown>;
}

type Jobs = Record<string, Job>;

export class Inbox extends DurableObject<Env> {
  private userId: string;
  private sockets: Map<string, SocketEntry> | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  // Loaded once, then mutated synchronously (see ensurePending).
  private pending: PendingCall | null | undefined = undefined;
  private jobs: Jobs | null = null;

  private lastMessagePushAt = 0; // claim_message_push (4s, in-memory)
  private lastDeviceSeenAt = new Map<string, number>(); // throttled D1 writes

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.userId = ctx.id.name ?? '';
  }

  // -------------------------------------------------------------------------
  // Socket registry (rebuilt after hibernation)
  // -------------------------------------------------------------------------

  private ensureRegistry(): Map<string, SocketEntry> {
    if (this.sockets !== null) return this.sockets;
    this.sockets = new Map();
    for (const ws of this.ctx.getWebSockets()) {
      let att: SocketAttachment | null = null;
      try {
        att = ws.deserializeAttachment() as SocketAttachment | null;
      } catch {
        att = null;
      }
      if (!att || att.superseded) continue;
      this.sockets.set(att.deviceId, {
        connId: att.connId,
        deviceId: att.deviceId,
        ws,
        removed: att.removed,
        outMedia: att.outMedia,
      });
    }
    return this.sockets;
  }

  private attach(ws: WebSocket, att: SocketAttachment) {
    ws.serializeAttachment(att as unknown as Record<string, unknown>);
  }

  // -------------------------------------------------------------------------
  // Per-DO operation queue (connect / message / close only)
  // -------------------------------------------------------------------------

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  // -------------------------------------------------------------------------
  // Jobs (single DO Alarm, earliest deadline wins)
  // -------------------------------------------------------------------------

  private async ensureJobs(): Promise<Jobs> {
    if (this.jobs === null) {
      this.jobs = (await this.ctx.storage.get<Jobs>('jobs')) ?? {};
    }
    return this.jobs;
  }

  private async putJobs(): Promise<void> {
    await this.ctx.storage.put('jobs', this.jobs as Jobs);
    await this.syncAlarm();
  }

  private async syncAlarm(): Promise<void> {
    const jobs = await this.ensureJobs();
    let earliest: number | null = null;
    for (const j of Object.values(jobs)) {
      if (earliest === null || j.fireAt < earliest) earliest = j.fireAt;
    }
    if (earliest !== null) await this.ctx.storage.setAlarm(earliest);
    else await this.ctx.storage.deleteAlarm();
  }

  /** Schedule (or reschedule) a job. Worker- or alarm-context safe. */
  private async scheduleJob(jobId: string, fireAt: number, data?: Record<string, unknown>): Promise<void> {
    const jobs = await this.ensureJobs();
    jobs[jobId] = { fireAt, data };
    await this.putJobs();
  }

  /**
   * Schedule only when it would not push an existing deadline
   * later (Rust spawned an independent task per disconnect —
   * the earliest one wins).
   */
  private async scheduleJobEarliest(jobId: string, fireAt: number): Promise<void> {
    const jobs = await this.ensureJobs();
    const existing = jobs[jobId];
    if (existing && existing.fireAt <= fireAt) return;
    jobs[jobId] = { fireAt };
    await this.putJobs();
  }

  private async cancelJob(jobId: string): Promise<void> {
    const jobs = await this.ensureJobs();
    if (!(jobId in jobs)) return;
    delete jobs[jobId];
    await this.putJobs();
  }

  async alarm(): Promise<void> {
    await this.enqueue(() => this.runJobs());
  }

  private async runJobs(): Promise<void> {
    const jobs = await this.ensureJobs();
    const nowMs = Date.now();
    const due: [string, Job][] = [];
    for (const [id, j] of Object.entries(jobs)) {
      if (j.fireAt <= nowMs) due.push([id, j]);
    }
    for (const [id, j] of due) delete jobs[id];
    if (due.length > 0) await this.putJobs();
    for (const [id, j] of due) {
      try {
        if (id === 'ring') await this.ringExpired(j.data ?? {});
        else if (id === 'recovery') await this.recoveryJob();
        else if (id === 'hostShares') await this.hostSharesJob();
      } catch (e) {
        console.error(`inbox job ${id} failed`, e);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Pending call (callee-side; loaded once, mutated synchronously)
  // -------------------------------------------------------------------------

  private async ensurePending(): Promise<PendingCall | null> {
    if (this.pending === undefined) {
      this.pending =
        (await this.ctx.storage.get<PendingCall>('pendingCall')) ?? null;
    }
    return this.pending;
  }

  private async setPending(pc: PendingCall | null): Promise<void> {
    this.pending = pc;
    if (pc === null) await this.ctx.storage.delete('pendingCall');
    else await this.ctx.storage.put('pendingCall', pc);
  }

  // -------------------------------------------------------------------------
  // fetch — cross-DO RPC + the WebSocket upgrade
  // -------------------------------------------------------------------------

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // The Worker forwards the original /ws request (keeps the
    // Upgrade headers); /connect is the explicit form.
    if ((path === '/connect' || path === '/ws') && request.method === 'GET') {
      return this.onUpgrade(url, request);
    }
    if (request.method !== 'POST') {
      return new Response('not found', { status: 404 });
    }
    // Live media chunk (zero-storage file relay): raw binary
    // body — must be read BEFORE the JSON parse below.
    if (path === '/sendToSlotBin') {
      const deviceId = url.searchParams.get('deviceId') ?? '';
      const bytes = new Uint8Array(await request.arrayBuffer());
      return Response.json({ live: this.sendBytesToSlot(deviceId, bytes) });
    }

    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;

    switch (path) {
      case '/sendToSlot': {
        const live = this.sendToSlotSync(
          String(body.deviceId ?? ''),
          String(body.frame ?? ''),
        );
        return Response.json({ live });
      }
      case '/sendToAll': {
        return Response.json({ count: this.sendToAllSync(String(body.frame ?? '')) });
      }
      case '/pushFrame': {
        return Response.json({
          count: this.pushFrameSync(
            String(body.frame ?? ''),
            body.deviceId === undefined ? undefined : String(body.deviceId),
          ),
        });
      }
      case '/handleOffer':
        return Response.json(await this.handleOffer(body));
      case '/removePendingIfFrom': {
        await this.ensurePending();
        let removed = false;
        if (this.pending && this.pending.fromUserId === String(body.fromUserId)) {
          await this.setPending(null);
          removed = true;
        }
        return Response.json({ removed });
      }
      case '/cancelPendingCall':
        return Response.json(await this.cancelPendingCall(String(body.fromUserId)));
      case '/isOnline':
        return Response.json({ online: this.isOnlineSync() });
      case '/dropDevice': {
        const deviceId = String(body.deviceId);
        const sockets = this.ensureRegistry();
        const entry = sockets.get(deviceId);
        if (entry) {
          entry.removed = true;
          this.attach(entry.ws, {
            connId: entry.connId,
            deviceId,
            removed: true,
          });
        }
        return Response.json({ ok: true });
      }
      case '/deliverGroup':
        return Response.json(await this.deliverGroup(body));
      case '/scheduleJob':
        await this.scheduleJob(
          String(body.jobId),
          Number(body.fireAt),
          body.data as Record<string, unknown> | undefined,
        );
        return Response.json({ ok: true });
      case '/cancelJob':
        await this.cancelJob(String(body.jobId));
        return Response.json({ ok: true });
      default:
        return new Response('not found', { status: 404 });
    }
  }

  // -------------------------------------------------------------------------
  // Upgrade — GET /connect?device_id=... (token already verified)
  // -------------------------------------------------------------------------

  /** Verify the token carried in the upgrade URL's query. */
  private async userFromQuery(url: URL): Promise<string | null> {
    const token = url.searchParams.get('token');
    if (!token) return null;
    try {
      return await verifyToken(this.env.TOKEN_SECRET, token);
    } catch {
      return null;
    }
  }

  private async onUpgrade(url: URL, request: Request): Promise<Response> {
    // The Worker already verified the token to ROUTE here (401
    // before the upgrade); re-verify it from the verbatim
    // request's query so the socket is bound to this account.
    const userId = request.headers.get(USER_ID_HEADER) ?? (await this.userFromQuery(url));
    if (userId === null || userId !== this.userId) {
      return new Response('forbidden', { status: 403 });
    }
    const deviceId = (url.searchParams.get('device_id') ?? '').trim();

    // Device validation mirrors ws.rs: an explicit device_id must
    // exist, belong to this user and be approved — otherwise the
    // upgrade is answered with an immediate close (4401/4403).
    if (deviceId !== '') {
      let problem: [number, string] | null = null;
      if (!validDeviceId(deviceId)) {
        problem = [4401, 'unknown device'];
      } else {
        try {
          const device = await db.getDevice(this.env.DB, deviceId);
          if (!device) problem = [4401, 'unknown device'];
          else if (device.user_id !== this.userId) problem = [4403, 'device belongs to another user'];
          else if (!device.approved) problem = [4403, 'device not approved'];
        } catch {
          problem = [4401, 'unknown device'];
        }
      }
      if (problem) {
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        (server as WebSocket).accept();
        (server as WebSocket).close(problem[0], problem[1]);
        return new Response(null, { status: 101, webSocket: client });
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const connId = crypto.randomUUID();
    this.ctx.acceptWebSocket(server as WebSocket);
    this.attach(server as WebSocket, { connId, deviceId });

    // Register synchronously so a delivery racing this upgrade
    // finds the slot; the heavier connect work is queued behind
    // (and ahead of) any early frames.
    const sockets = this.ensureRegistry();
    const existing = sockets.get(deviceId);
    // The rebuild above can return THIS socket (it was accepted
    // and attached before the registry was built) — superseding
    // it would mark/close the brand-new connection. Only an
    // older connId may be replaced.
    if (existing && existing.connId !== connId) {
      // A newer socket of the same slot supersedes the old one
      // (v1.1.2 conn-ownership rule): mark + close the old entry
      // so its close event cannot unregister the new socket.
      this.attach(existing.ws, {
        connId: existing.connId,
        deviceId,
        superseded: true,
      });
      try {
        existing.ws.close(4409, 'superseded');
      } catch {
        /* already gone */
      }
    }
    const entry: SocketEntry = { connId, deviceId, ws: server as WebSocket };
    sockets.set(deviceId, entry);
    this.enqueue(() => this.onConnect(entry)).catch((e) =>
      console.error('inbox connect flow failed', e),
    );

    return new Response(null, { status: 101, webSocket: client });
  }

  // -------------------------------------------------------------------------
  // Connect flow (ws.rs::handle_socket, first half)
  // -------------------------------------------------------------------------

  private async onConnect(entry: SocketEntry): Promise<void> {
    const { deviceId } = entry;

    // Connecting proves liveness + resets the 30-day clock.
    await db.touchLastActive(this.env.DB, this.userId);
    if (deviceId !== '') {
      await db.touchDeviceSeen(this.env.DB, deviceId, db.now());
    }

    // Presence: tell every connected socket this user came online.
    const username = await this.usernameOf(this.userId);
    if (username) {
      await db.presenceInsert(this.env.DB, this.userId, username);
      await this.broadcastPresence(username, true, null);
    }

    // 1b) Server-generated missed calls (0002) — rebuilt into the
    //     exact wire shape of a stored message so the app sees no
    //     difference; legacy slot only, like the rows they replaced.
    if (deviceId === LEGACY_DEVICE_ID) {
      try {
        const missed = await db.listMissedCalls(this.env.DB, this.userId);
        const delivered: string[] = [];
        for (const m of missed) {
          const inner = JSON.stringify({
            from: m.from_username,
            kind: 'missed-call',
            text: m.is_video ? 'Missed video call' : 'Missed voice call',
            is_video: m.is_video === 1,
          });
          try {
            entry.ws.send(
              JSON.stringify({
                type: 'message',
                from: m.from_user_id,
                envelope: b64encodeString(inner),
                id: m.id,
              }),
            );
            delivered.push(m.id);
          } catch {
            break;
          }
        }
        if (delivered.length > 0) await db.deleteMissedCalls(this.env.DB, delivered);
      } catch (e) {
        console.error('failed to flush missed calls', e);
      }
    }

    // 2) Pending call — consumed ONLY by the legacy slot (the
    //    phone is what rings). Fresh → forward the held offer;
    //    expired → missed call instead of vanishing.
    if (deviceId === LEGACY_DEVICE_ID) {
      await this.ensurePending();
      const pc = this.pending;
      if (pc) {
        if (Date.now() - pc.createdAt < RING_MS) {
          try {
            entry.ws.send(
              JSON.stringify({
                type: 'signal',
                from: pc.fromUserId,
                from_username: pc.fromUsername,
                payload: pc.offerPayload,
              }),
            );
            await this.setPending(null);
          } catch {
            /* socket died mid-delivery — keep the call */
          }
        } else {
          await this.setPending(null);
          await this.storeMissedCall(
            this.userId,
            pc.fromUserId,
            pc.fromUsername,
            pc.isVideo,
          );
          console.log(`pending call expired on connect — stored as missed call (user ${this.userId})`);
        }
      }
    }

    // 4) Pending-recovery warning (old-device warning).
    try {
      const notice = await db.settleOpenRecovery(this.env.DB, this.userId);
      let frame: Record<string, unknown> | null = null;
      if (notice.kind === 'pending') {
        frame = {
          type: 'recovery_warning',
          status: 'pending',
          message:
            'A password recovery is pending on this account. If that was not you, cancel it from Settings.',
        };
      } else if (notice.kind === 'applied') {
        frame = {
          type: 'recovery_warning',
          status: 'applied',
          message: 'Your password recovery has taken effect. Your new password is now active.',
        };
      }
      if (frame) entry.ws.send(JSON.stringify(frame));
    } catch (e) {
      console.error('recovery settle on connect failed', e);
    }
  }

  // -------------------------------------------------------------------------
  // Socket events
  // -------------------------------------------------------------------------

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    let att: SocketAttachment | null = null;
    try {
      att = ws.deserializeAttachment() as SocketAttachment | null;
    } catch {
      att = null;
    }
    if (!att || att.superseded) return;
    if (typeof message !== 'string') {
      // Live media-relay chunk (zero-storage): routed by the
      // sender socket's active outMedia session, never stored.
      // Queued like every other frame so chunks cannot overtake
      // the media_start that opened the session.
      const bytes = new Uint8Array(message as ArrayBuffer);
      const deviceId = att.deviceId;
      await this.enqueue(async () => {
        await this.markAlive(att as SocketAttachment);
        await this.onBinaryChunk(deviceId, bytes);
      });
      return;
    }
    await this.enqueue(async () => {
      await this.markAlive(att as SocketAttachment);
      await this.handleFrame((att as SocketAttachment).deviceId, message);
    });
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string, wasClean: boolean): Promise<void> {
    void code;
    void reason;
    void wasClean;
    let att: SocketAttachment | null = null;
    try {
      att = ws.deserializeAttachment() as SocketAttachment | null;
    } catch {
      att = null;
    }
    if (!att || att.superseded) return;
    await this.enqueue(() => this.onClose(att as SocketAttachment));
  }

  async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    console.error('inbox socket error', error);
    await this.webSocketClose(ws, 1006, 'error', false);
  }

  private async onClose(att: SocketAttachment): Promise<void> {
    const sockets = this.ensureRegistry();
    const entry = sockets.get(att.deviceId);
    // Only the socket that still owns the slot may unregister —
    // a newer socket for the same device keeps working (v1.1.2).
    if (!entry || entry.connId !== att.connId) return;
    sockets.delete(att.deviceId);
    if (att.deviceId !== '') {
      try {
        await db.touchDeviceSeen(this.env.DB, att.deviceId, db.now());
      } catch {
        /* device may be gone */
      }
    }
    if (sockets.size === 0) await this.userWentOffline();
  }

  private async userWentOffline(): Promise<void> {
    const lastSeen = db.now();
    await db.touchLastSeen(this.env.DB, this.userId, lastSeen);
    await db.presenceDelete(this.env.DB, this.userId);
    const username = await this.usernameOf(this.userId);
    if (username) await this.broadcastPresence(username, false, lastSeen);
    // The host's account socket is gone: if it does not come back
    // within the grace, its live shares end (v1.3.9 — 600 s).
    await this.scheduleJobEarliest('hostShares', Date.now() + HOST_SHARES_GRACE_MS);
  }

  private async markAlive(att: SocketAttachment): Promise<void> {
    if (att.deviceId === '') return;
    const nowMs = Date.now();
    const last = this.lastDeviceSeenAt.get(att.deviceId) ?? 0;
    if (nowMs - last >= STALE_DEVICE_TOUCH_SECS * 1000) {
      this.lastDeviceSeenAt.set(att.deviceId, nowMs);
      try {
        await db.touchDeviceSeenThrottled(
          this.env.DB,
          att.deviceId,
          db.now(),
          STALE_DEVICE_TOUCH_SECS,
        );
      } catch {
        /* device may be gone */
      }
    }
  }

  // -------------------------------------------------------------------------
  // Client frames (ws.rs::handle_frame)
  // -------------------------------------------------------------------------

  private async handleFrame(deviceId: string, text: string): Promise<void> {
    let value: Record<string, unknown>;
    try {
      value = JSON.parse(text) as Record<string, unknown>;
    } catch {
      console.warn('bad websocket frame: not valid JSON');
      return;
    }
    const msgType = typeof value.type === 'string' ? value.type : '';
    const clientId = typeof value.id === 'string' ? value.id : '';
    try {
      switch (msgType) {
        case 'ping':
          this.replyTo(deviceId, { type: 'pong' });
          break;
        case 'send':
          await this.onSend(deviceId, value, clientId);
          break;
        case 'delivered':
        case 'read':
          await this.onReceipt(deviceId, value, clientId, msgType);
          break;
        case 'ack':
          await this.onAck(deviceId, clientId);
          break;
        case 'typing':
          await this.onTyping(deviceId, value);
          break;
        case 'watch':
          await this.onWatch(value);
          break;
        case 'signal':
          await this.onSignal(deviceId, value);
          break;
        case 'media_start':
          await this.onMediaStart(deviceId, value);
          break;
        case 'media_end':
          await this.onMediaEnd(deviceId, value);
          break;
        case 'media_ack':
        case 'media_nack':
          await this.onMediaAck(value, msgType);
          break;
        default:
          this.replyTo(deviceId, { type: 'error', message: 'unknown frame type' });
      }
    } catch (e) {
      // Rust logs bad frames and stays silent on the wire.
      if (isApiError(e)) console.warn(`bad websocket frame: ${e.message}`);
      else console.warn('bad websocket frame', e);
    }
  }

  /**
   * `watch` frame: {usernames: [...]} — the client's contact
   * list. Replaces the stored watcher list and answers with a
   * presence snapshot for those contacts who are online now.
   * Capped so one client cannot watch the whole directory.
   */
  private async onWatch(value: Record<string, unknown>): Promise<void> {
    const names = Array.isArray(value.usernames)
      ? value.usernames.filter((n): n is string => typeof n === 'string').slice(0, 500)
      : [];
    const targetIds: string[] = [];
    for (const name of names) {
      const user = await db.getUserByUsername(this.env.DB, name.trim().toLowerCase());
      if (user && user.id !== this.userId && !targetIds.includes(user.id)) {
        targetIds.push(user.id);
      }
    }
    await db.setPresenceWatchers(this.env.DB, this.userId, targetIds);
    const online = new Set((await db.presenceList(this.env.DB)).map((r) => r.user_id));
    for (const targetId of targetIds) {
      if (!online.has(targetId)) continue;
      const username = await this.usernameOf(targetId);
      if (!username) continue;
      this.sendToAllSync(
        JSON.stringify({
          type: 'presence',
          from: targetId,
          username,
          online: true,
          last_seen_at: null,
        }),
      );
    }
  }

  private async onSend(
    deviceId: string,
    value: Record<string, unknown>,
    clientId: string,
  ): Promise<void> {
    const toUsername = typeof value.to === 'string' ? value.to : '';
    const envelope = typeof value.envelope === 'string' ? value.envelope : '';
    if (!toUsername) throw ApiError.badRequest('send needs "to"');
    if (!envelope) throw ApiError.badRequest('send needs "envelope"');
    if (envelope.length > 1024 * 1024) {
      throw ApiError.badRequest('envelope too large (max 1 MB)');
    }
    // Zero-storage (0003): the server holds NO copy of the message.
    // `id` is the client's client_msg_id — the SENDER keeps the
    // message in its local outbox and retries with the same id
    // until a `delivered` receipt comes back; the recipient
    // deduplicates on this id. The server only forwards.
    const envelopeId = clientId === '' ? crypto.randomUUID() : clientId;

    const toUser = await db.getUserByUsername(this.env.DB, toUsername);
    if (!toUser) throw ApiError.notFound('no such username');
    const toUserId = toUser.id;

    const isSync = value.sync === true;
    const toDeviceId =
      typeof value.to_device === 'string' ? value.to_device.trim() : '';
    if (toDeviceId !== '') {
      const device = await db.getDevice(this.env.DB, toDeviceId);
      if (!device || device.user_id !== toUserId || !device.approved) {
        throw ApiError.notFound('no such device');
      }
    }
    const isDeviceSend = toDeviceId !== '';

    const frame: Record<string, unknown> = {
      type: 'message',
      from: this.userId,
      envelope,
      id: envelopeId,
    };
    if (isSync) frame.sync = true;

    const live = await this.deliverTo(toUserId, toDeviceId, frame);
    if (live) {
      // A socket the server believes live may belong to a
      // backgrounded/killed app that never reads the frame.
      // Nudge with FCM anyway (throttled): the phone wakes,
      // and the sender's outbox retry lands while it is up.
      if (!isSync && this.claimMessagePush()) {
        const fromUsername = await this.usernameOf(this.userId);
        const token = await db.getFcmToken(this.env.DB, toUserId);
        await this.pushFcm(toUserId, token, messagePush(fromUsername ?? ''));
      }
      this.replyTo(deviceId, { type: 'sent', id: envelopeId });
      return;
    }
    if (isSync) {
      // Own-device sync copy: nothing stored — the sending
      // device's outbox retries it like any other message.
      this.replyTo(deviceId, { type: 'queued', id: envelopeId });
      return;
    }
    // Recipient offline: no server copy exists. Nudge them to
    // open the app (content-free FCM) and tell the sender to hold
    // the message locally (`queued`) until a retry lands live.
    const fromUsername = await this.usernameOf(this.userId);
    const token = await db.getFcmToken(this.env.DB, toUserId);
    if (this.claimMessagePush()) {
      await this.pushFcm(toUserId, token, messagePush(fromUsername ?? ''));
    }
    this.replyTo(deviceId, { type: 'queued', id: envelopeId });
  }

  private async onReceipt(
    deviceId: string,
    value: Record<string, unknown>,
    clientId: string,
    kind: string,
  ): Promise<void> {
    const toUsername = typeof value.to === 'string' ? value.to : '';
    if (!toUsername) throw ApiError.badRequest('receipt needs "to"');
    if (clientId === '') throw ApiError.badRequest('receipt needs "id"');
    const toUser = await db.getUserByUsername(this.env.DB, toUsername);
    if (!toUser) throw ApiError.notFound('no such username');
    const byUsername = (await this.usernameOf(this.userId)) ?? '';
    // Zero-storage: receipts are live-only. If the original sender
    // is offline the receipt is dropped — their outbox simply keeps
    // retrying the message until they are back to receive it.
    // Forward to ALL live slots of the original sender — their
    // sockets live on THEIR inbox, so this is a cross-DO RPC.
    await this.rpc(toUser.id, '/sendToAll', {
      frame: JSON.stringify({ type: kind, id: clientId, from: this.userId, by: byUsername }),
    });
  }

  private async onAck(deviceId: string, clientId: string): Promise<void> {
    // Zero-storage: there is nothing to delete. Kept so older
    // clients' ack frames remain valid on the wire.
    void deviceId;
    void clientId;
  }

  private async onTyping(deviceId: string, value: Record<string, unknown>): Promise<void> {
    const toUsername = typeof value.to === 'string' ? value.to : '';
    if (!toUsername) throw ApiError.badRequest('frame needs "to"');
    const toUser = await db.getUserByUsername(this.env.DB, toUsername);
    if (!toUser) throw ApiError.notFound('no such username');
    const toDeviceId =
      typeof value.to_device === 'string' ? value.to_device.trim() : '';
    if (toDeviceId !== '') {
      const device = await db.getDevice(this.env.DB, toDeviceId);
      if (!device || device.user_id !== toUser.id || !device.approved) {
        throw ApiError.notFound('no such device');
      }
      // Live only — an offline device simply drops typing.
      await this.deliverTo(toUser.id, toDeviceId, {
        type: 'typing',
        from: this.userId,
      });
      return;
    }
    // Live relay to the recipient's legacy slot, never stored.
    await this.deliverTo(toUser.id, LEGACY_DEVICE_ID, {
      type: 'typing',
      from: this.userId,
    });
    void deviceId;
  }

  private async onSignal(deviceId: string, value: Record<string, unknown>): Promise<void> {
    const toUsername = typeof value.to === 'string' ? value.to : '';
    if (!toUsername) throw ApiError.badRequest('frame needs "to"');
    const fromUsername = (await this.usernameOf(this.userId)) ?? '';
    const toUser = await db.getUserByUsername(this.env.DB, toUsername);
    if (!toUser) throw ApiError.notFound('no such username');
    const toUserId = toUser.id;

    // Optional per-device targeting: calls are phone-only, so an
    // offer to an offline device is answered with an error.
    const toDeviceId =
      typeof value.to_device === 'string' ? value.to_device.trim() : '';
    if (toDeviceId !== '') {
      const device = await db.getDevice(this.env.DB, toDeviceId);
      if (!device || device.user_id !== toUserId || !device.approved) {
        throw ApiError.notFound('no such device');
      }
      const frame: Record<string, unknown> = {
        type: 'signal',
        from: this.userId,
        from_username: fromUsername,
      };
      if ('payload' in value) frame.payload = value.payload;
      const live = await this.deliverTo(toUserId, toDeviceId, frame);
      if (!live) {
        this.replyTo(deviceId, { type: 'error', message: 'device offline' });
      }
      return;
    }

    // Normalise call kinds for the pending-call logic; the
    // forwarded payload keeps its ORIGINAL kind (the app owns the
    // wire vocabulary — livekit-* today, call-* after the call
    // rework; both are accepted).
    const payload = (value.payload ?? {}) as Record<string, unknown>;
    const rawKind = typeof payload.kind === 'string' ? payload.kind : '';
    const kind = normalizeCallKind(rawKind);
    const isVideo = payload.isVideo === undefined ? true : payload.isVideo === true;
    const room = typeof payload.room === 'string' ? payload.room : '';

    // cancel / hangup from the CALLER: a matching pending call on
    // the callee converts to a missed call and the frame is NOT
    // forwarded (the callee never got the offer live).
    if (kind === 'cancel' || kind === 'hangup') {
      const res = await this.rpc(this.userId === toUserId ? null : toUserId, '/cancelPendingCall', {
        fromUserId: this.userId,
      });
      if (res && res.converted === true) return;
    }
    // decline comes from the CALLEE: drop the callee-side pending
    // (this DO owns it when the callee is the sender) — the frame
    // still forwards so the caller stops ringing.
    if (kind === 'decline') {
      await this.ensurePending();
      if (this.pending && this.pending.fromUserId === toUserId) {
        await this.setPending(null);
      }
    }

    const frame: Record<string, unknown> = {
      type: 'signal',
      from: this.userId,
      from_username: fromUsername,
    };
    if ('payload' in value) frame.payload = value.payload;
    const frameStr = JSON.stringify(frame);

    const live = await this.rpc(toUserId, '/sendToSlot', {
      deviceId: LEGACY_DEVICE_ID,
      frame: frameStr,
    });
    const isLive = live !== null && live.live === true;

    if (isLive && kind === 'offer') {
      // A live offer supersedes any stored pending call for this
      // callee from this caller (connect race).
      await this.rpc(toUserId, '/removePendingIfFrom', { fromUserId: this.userId });
      return;
    }
    if (!isLive && kind === 'offer') {
      // v0.6.0 push-to-ring: hold the offer ≤45 s on the CALLEE's
      // inbox and wake the closed phone with a real call push.
      const res = await this.rpc(toUserId, '/handleOffer', {
        fromUserId: this.userId,
        fromUsername,
        payload,
        isVideo,
        room,
      });
      if (res && res.live === false) {
        this.replyTo(deviceId, { type: 'signal_ringing', to: toUsername });
      }
      return;
    }
    // Pure relay (typing-like): offline signals store nothing.
  }

  // -------------------------------------------------------------------------
  // Call logic (callee side)
  // -------------------------------------------------------------------------

  private async handleOffer(body: Record<string, unknown>): Promise<{ live: boolean }> {
    const fromUserId = String(body.fromUserId);
    const fromUsername = String(body.fromUsername ?? '');
    const payload = (body.payload ?? {}) as Record<string, unknown>;
    const isVideo = body.isVideo === true;
    const room = String(body.room ?? '');

    await this.ensurePending();
    const frame = JSON.stringify({
      type: 'signal',
      from: fromUserId,
      from_username: fromUsername,
      payload,
    });
    const live = this.sendToSlotSync(LEGACY_DEVICE_ID, frame);
    if (live) {
      // Live offer supersedes a stored pending from this caller.
      if (this.pending && this.pending.fromUserId === fromUserId) {
        await this.setPending(null);
      }
      return { live: true };
    }

    // Offline: hold the call. A DIFFERENT caller's pending call is
    // converted to a missed call first so it is not silently lost.
    const old = this.pending;
    if (old && old.fromUserId !== fromUserId) {
      await this.storeMissedCall(this.userId, old.fromUserId, old.fromUsername, old.isVideo);
    }
    const callId = crypto.randomUUID();
    await this.setPending({
      fromUserId,
      fromUsername,
      isVideo,
      offerPayload: payload,
      callId,
      createdAt: Date.now(),
    });
    // Server-side no-answer bound (v0.6.3): the job removes the
    // pending call ONLY when it is still this exact call.
    await this.scheduleJob('ring', Date.now() + RING_MS, { callId });
    // The LiveKit room rides the push too, so the callee's app can
    // ring from the push alone while its socket reconnects.
    const token = await db.getFcmToken(this.env.DB, this.userId);
    await this.pushFcm(this.userId, token, callPush(fromUsername, isVideo, callId, room), true);
    console.log(`stored pending call for offline peer (push-to-ring, user ${this.userId})`);
    return { live: false };
  }

  private async cancelPendingCall(fromUserId: string): Promise<{ converted: boolean }> {
    await this.ensurePending();
    const pc = this.pending;
    if (!pc || pc.fromUserId !== fromUserId) return { converted: false };
    await this.setPending(null);
    await this.storeMissedCall(this.userId, pc.fromUserId, pc.fromUsername, pc.isVideo);
    return { converted: true };
  }

  private async ringExpired(data: Record<string, unknown>): Promise<void> {
    await this.ensurePending();
    const pc = this.pending;
    if (!pc || pc.callId !== String(data.callId)) return; // a newer path won
    await this.setPending(null);
    await this.storeMissedCall(this.userId, pc.fromUserId, pc.fromUsername, pc.isVideo);
    console.log(`pending call expired (45s, no answer) — stored as missed call (user ${this.userId})`);
  }

  /** Missed-call row + push (ws.rs::store_missed_call). The wire
   * frame is rebuilt at connect-flush from this typed row — the
   * base64 envelope never touches `envelopes` anymore. */
  private async storeMissedCall(
    toUserId: string,
    fromUserId: string,
    callerUsername: string,
    isVideo: boolean,
  ): Promise<void> {
    await db.insertMissedCall(
      this.env.DB,
      crypto.randomUUID(),
      toUserId,
      fromUserId,
      callerUsername,
      isVideo,
      db.now(),
    );
    const token = await db.getFcmToken(this.env.DB, toUserId);
    await this.pushFcm(toUserId, token, missedCallPush(callerUsername, isVideo));
  }

  // -------------------------------------------------------------------------
  // Group fan-out target (handlers.rs::deliver_group_envelope)
  // -------------------------------------------------------------------------

  /** Live-only group fan-out (zero-storage): forward the frame to
   *  every live slot, store nothing, report how many slots took
   *  it. The caller answers {sent_to, pending} and the sender's
   *  outbox retries until pending hits 0 (recipient dedups on the
   *  envelope's `mid`). */
  private async deliverGroup(body: Record<string, unknown>): Promise<{ live: number }> {
    const frame = String(body.frame ?? '');
    const devices = await db.listApprovedDevices(this.env.DB, this.userId);
    const slots = [LEGACY_DEVICE_ID, ...devices.map((d) => d.device_id)];
    let live = 0;
    for (const slot of slots) {
      if (this.sendToSlotSync(slot, frame)) live += 1;
    }
    return { live };
  }

  // -------------------------------------------------------------------------
  // Live media relay (zero-storage file transfer) + recovery/host-shares jobs
  // -------------------------------------------------------------------------

  /** Begin an outgoing file relay to an online peer: subsequent
   *  binary frames on THIS socket are forwarded chunk-by-chunk
   *  until media_end. Offline peer → media_pending (the sender
   *  keeps the file locally and retries, like a queued message). */
  private async onMediaStart(deviceId: string, value: Record<string, unknown>): Promise<void> {
    const toUsername = typeof value.to === 'string' ? value.to : '';
    const mid = typeof value.mid === 'string' ? value.mid : '';
    if (!toUsername) throw ApiError.badRequest('media_start needs "to"');
    if (!mid) throw ApiError.badRequest('media_start needs "mid"');
    const toUser = await db.getUserByUsername(this.env.DB, toUsername);
    if (!toUser) throw ApiError.notFound('no such username');
    const toDeviceId =
      typeof value.to_device === 'string' ? value.to_device.trim() : '';
    if (toDeviceId !== '') {
      const device = await db.getDevice(this.env.DB, toDeviceId);
      if (!device || device.user_id !== toUser.id || !device.approved) {
        throw ApiError.notFound('no such device');
      }
    }
    const kind = typeof value.kind === 'string' ? value.kind : '';
    const size = typeof value.size === 'number' && value.size > 0 ? value.size : 0;
    const limit = MEDIA_KIND_LIMITS[kind];
    if (limit === undefined || size === 0 || size > limit) {
      this.replyTo(deviceId, { type: 'media_error', mid, message: 'invalid media kind or size' });
      return;
    }
    const name = typeof value.name === 'string' ? value.name.slice(0, 256) : '';
    const fromUsername = (await this.usernameOf(this.userId)) ?? '';
    const frame: Record<string, unknown> = {
      type: 'media_start',
      from: this.userId,
      from_username: fromUsername,
      mid,
      kind,
      size,
    };
    if (name) frame.name = name;

    const live = await this.deliverTo(toUser.id, toDeviceId, frame);
    const entry = this.ensureRegistry().get(deviceId);
    if (live && entry && !entry.removed) {
      const session: OutMedia = { toUserId: toUser.id, toDeviceId, mid, kind, size, sentBytes: 0 };
      entry.outMedia = session;
      // Mirror into the attachment so a hibernation mid-transfer
      // rebuilds the routing state (survives DO eviction).
      this.attach(entry.ws, {
        connId: entry.connId,
        deviceId,
        removed: entry.removed,
        outMedia: session,
      });
      this.replyTo(deviceId, { type: 'media_started', mid });
    } else {
      this.replyTo(deviceId, { type: 'media_pending', mid });
    }
  }

  /** Close the active relay: media_end reaches the recipient only
   *  when their socket is still live; otherwise media_pending. */
  private async onMediaEnd(deviceId: string, value: Record<string, unknown>): Promise<void> {
    const mid = typeof value.mid === 'string' ? value.mid : '';
    const entry = this.ensureRegistry().get(deviceId);
    const session = entry && !entry.removed ? entry.outMedia : undefined;
    if (!session || (mid !== '' && session.mid !== mid)) {
      this.replyTo(deviceId, { type: 'media_pending', mid });
      return;
    }
    const live = await this.deliverTo(session.toUserId, session.toDeviceId, {
      type: 'media_end',
      mid: session.mid,
    });
    this.clearOutMedia(entry as SocketEntry);
    if (live) this.replyTo(deviceId, { type: 'media_ended', mid: session.mid });
    else this.replyTo(deviceId, { type: 'media_pending', mid: session.mid });
  }

  /**
   * Recipient confirmation: media_ack {to, mid} means "the file
   * is saved on my device" — forwarded live to the sender, whose
   * outbox may now drop its copy. media_nack means "send again".
   * Nothing is recorded server-side.
   */
  private async onMediaAck(value: Record<string, unknown>, kind: string): Promise<void> {
    const toUsername = typeof value.to === 'string' ? value.to : '';
    const mid = typeof value.mid === 'string' ? value.mid : '';
    if (!toUsername || !mid) return;
    const toUser = await db.getUserByUsername(this.env.DB, toUsername);
    if (!toUser) return;
    const byUsername = (await this.usernameOf(this.userId)) ?? '';
    await this.rpc(toUser.id, '/sendToAll', {
      frame: JSON.stringify({ type: kind, mid, from: this.userId, by: byUsername }),
    });
  }

  /** One incoming binary frame while a relay session is open:
   *  forward it, never store it. Recipient death mid-transfer →
   *  media_pending so the sender restarts the whole file. */
  private async onBinaryChunk(deviceId: string, bytes: Uint8Array): Promise<void> {
    const entry = this.ensureRegistry().get(deviceId);
    if (!entry || entry.removed || !entry.outMedia) return; // no session → drop
    if (bytes.byteLength > MAX_MEDIA_CHUNK) {
      console.warn(`media chunk too large (${bytes.byteLength} B) — dropped`);
      return;
    }
    const session = entry.outMedia;
    session.sentBytes += bytes.byteLength;
    if (session.sentBytes > session.size) {
      this.clearOutMedia(entry);
      this.replyTo(deviceId, { type: 'media_error', mid: session.mid, message: 'media larger than declared size' });
      return;
    }
    const live = await this.deliverBinary(session.toUserId, session.toDeviceId, bytes);
    if (!live) {
      this.clearOutMedia(entry);
      this.replyTo(deviceId, { type: 'media_pending', mid: session.mid });
    }
  }

  private clearOutMedia(entry: SocketEntry): void {
    entry.outMedia = undefined;
    this.attach(entry.ws, {
      connId: entry.connId,
      deviceId: entry.deviceId,
      removed: entry.removed,
    });
  }

  /** Cross-DO (or same-DO) binary forward for the live relay. */
  private async deliverBinary(
    toUserId: string,
    toDeviceId: string,
    bytes: Uint8Array,
  ): Promise<boolean> {
    if (toUserId === this.userId) {
      return this.sendBytesToSlot(toDeviceId, bytes);
    }
    const stub = this.env.INBOX.get(this.env.INBOX.idFromName(toUserId));
    try {
      const res = await stub.fetch(
        new Request(
          `https://inbox/sendToSlotBin?deviceId=${encodeURIComponent(toDeviceId)}`,
          { method: 'POST', body: bytes as unknown as BodyInit },
        ),
      );
      const json = (await res.json()) as { live?: boolean };
      return json.live === true;
    } catch {
      return false;
    }
  }

  /** RPC target of deliverBinary: raw bytes straight to a slot. */
  private sendBytesToSlot(deviceId: string, bytes: Uint8Array): boolean {
    const entry = this.ensureRegistry().get(deviceId);
    if (!entry || entry.removed) return false;
    try {
      entry.ws.send(bytes);
      return true;
    } catch {
      return false;
    }
  }

  private async recoveryJob(): Promise<void> {
    const notice = await db.settleOpenRecovery(this.env.DB, this.userId);
    if (notice.kind !== 'applied') return;
    this.sendToAllSync(
      JSON.stringify({
        type: 'recovery_warning',
        status: 'applied',
        message: 'Your password recovery has taken effect. Your new password is now active.',
      }),
    );
    console.log(`recovery applied by alarm (user ${this.userId})`);
  }

  private async hostSharesJob(): Promise<void> {
    if (this.isOnlineSync()) return; // came back during the grace
    const rooms = await db.listHostShareRooms(this.env.DB, this.userId);
    if (rooms.length === 0) return;
    const hostUsername = (await this.usernameOf(this.userId)) ?? '';
    let ended = 0;
    for (const roomId of rooms) {
      // A room whose relay host is still connected is governed by
      // the relay grace, not by the account socket (v1.3.9).
      const hub = await this.rpcHub('/hostConnected', { roomId });
      if (hub && hub.connected === true) continue;
      ended += 1;
      await notifyShareEnded(this.env, roomId, this.userId, hostUsername);
      await this.rpcHub('/endRoom', { roomId });
      await db.deleteShareSession(this.env.DB, roomId);
      await db.deleteShareViewers(this.env.DB, roomId);
    }
    if (ended > 0) {
      console.log(`ended ${ended} share(s) of disconnected host ${this.userId}`);
    }
  }

  // -------------------------------------------------------------------------
  // Presence fan-out
  // -------------------------------------------------------------------------

  private async broadcastPresence(
    username: string,
    online: boolean,
    lastSeenAt: number | null,
  ): Promise<void> {
    const frame = JSON.stringify({
      type: 'presence',
      from: this.userId,
      username,
      online,
      last_seen_at: lastSeenAt,
    });
    // Presence privacy (v2.2.1): only watchers who named this
    // user as a contact (plus the user themself) — never every
    // online account.
    const watcherIds = await db.presenceWatchersOf(this.env.DB, this.userId);
    const rows = [...new Set([this.userId, ...watcherIds])].map((user_id) => ({
      user_id,
    }));
    // Awaited (so a connect/disconnect pair reaches peers in
    // order) but PARALLEL per peer: one slow or dead peer must
    // never delay this connection's own flush — each rpc already
    // swallows its errors.
    await Promise.all(
      rows.map(async (row) => {
        if (row.user_id === this.userId) {
          this.sendToAllSync(frame);
        } else {
          // Best effort — a dead channel is skipped, never an error.
          await this.rpc(row.user_id, '/pushFrame', { frame });
        }
      }),
    );
  }

  // -------------------------------------------------------------------------
  // Low-level send helpers (synchronous — registry access + ws.send)
  // -------------------------------------------------------------------------

  /**
   * Deliver `frame` to (user, device): local when it is our own
   * account (sync copies / typing to self), cross-DO RPC otherwise.
   * `deviceId` '' = the legacy phone slot on that account.
   */
  private async deliverTo(
    toUserId: string,
    toDeviceId: string,
    frame: Record<string, unknown>,
  ): Promise<boolean> {
    const frameStr = JSON.stringify(frame);
    if (toUserId === this.userId) {
      return this.sendToSlotSync(toDeviceId, frameStr);
    }
    const res = await this.rpc(toUserId, '/sendToSlot', {
      deviceId: toDeviceId,
      frame: frameStr,
    });
    return res !== null && res.live === true;
  }

  private sendToSlotSync(deviceId: string, frame: string): boolean {
    const sockets = this.ensureRegistry();
    const entry = sockets.get(deviceId);
    if (!entry || entry.removed) return false;
    try {
      entry.ws.send(frame);
      return true;
    } catch {
      // Dead socket: the close event will clean the slot up;
      // store-first already guaranteed the copy exists.
      return false;
    }
  }

  private sendToAllSync(frame: string): number {
    const sockets = this.ensureRegistry();
    let delivered = 0;
    for (const entry of sockets.values()) {
      if (entry.removed) continue;
      try {
        entry.ws.send(frame);
        delivered += 1;
      } catch {
        /* dead socket — close event cleans up */
      }
    }
    return delivered;
  }

  private pushFrameSync(frame: string, deviceId?: string): number {
    const sockets = this.ensureRegistry();
    if (deviceId !== undefined) {
      const entry = sockets.get(deviceId);
      if (!entry || entry.removed) return 0;
      try {
        entry.ws.send(frame);
        return 1;
      } catch {
        return 0;
      }
    }
    return this.sendToAllSync(frame);
  }

  private replyTo(deviceId: string, frame: Record<string, unknown>): void {
    const sockets = this.ensureRegistry();
    const entry = sockets.get(deviceId);
    if (!entry || entry.removed) return;
    try {
      entry.ws.send(JSON.stringify(frame));
    } catch {
      /* best effort, like Rust's reply_to */
    }
  }

  private isOnlineSync(): boolean {
    const sockets = this.ensureRegistry();
    for (const entry of sockets.values()) {
      if (!entry.removed) return true;
    }
    return false;
  }

  // -------------------------------------------------------------------------
  // FCM
  // -------------------------------------------------------------------------

  /** Claim the right to send one message push per 4 s (v1.5.11). */
  private claimMessagePush(): boolean {
    const now = Date.now();
    if (now - this.lastMessagePushAt < MESSAGE_PUSH_CLAIM_MS) return false;
    this.lastMessagePushAt = now;
    return true;
  }

  private async pushFcm(
    toUserId: string,
    token: string | null,
    data: Record<string, string>,
    isCall = false,
  ): Promise<void> {
    if (!token || token.trim() === '') {
      console.warn(
        `FCM: no token stored for user ${toUserId} — push NOT sent (app must open once after login to register its token)`,
      );
      return;
    }
    // Push is best-effort (Rust delivery.rs): an unconfigured or
    // failing FCM must never break the message that is already
    // stored / forwarded.
    try {
      const res = await sendPush(this.env, token, { data, ttlSecs: isCall ? 45 : undefined });
      if (res.status === 'invalid-token') {
        console.warn(`FCM token is dead (UNREGISTERED) — deleting stored token (${toUserId})`);
        await db.deleteFcmToken(this.env.DB, toUserId);
      }
    } catch (e) {
      console.warn(`FCM push skipped (${toUserId}):`, e instanceof Error ? e.message : e);
    }
  }

  // -------------------------------------------------------------------------
  // Small helpers
  // -------------------------------------------------------------------------

  private async usernameOf(userId: string): Promise<string | null> {
    const user = await db.getUserById(this.env.DB, userId);
    return user?.username ?? null;
  }

  private async rpc(
    userId: string | null,
    path: string,
    body: Record<string, unknown>,
  ): Promise<Record<string, unknown> | null> {
    if (userId === null) return null;
    try {
      const stub = this.env.INBOX.get(this.env.INBOX.idFromName(userId));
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

  private async rpcHub(
    path: string,
    body: Record<string, unknown>,
  ): Promise<Record<string, unknown> | null> {
    try {
      const stub = this.env.RELAY_HUB.get(this.env.RELAY_HUB.idFromName('share-hub'));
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
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/** The one header the Worker uses to pass the verified user id. */
export const USER_ID_HEADER = 'x-user-id';

function validDeviceId(id: string): boolean {
  return /^[A-Za-z0-9_-]{4,64}$/.test(id);
}

/** livekit-* and call-* both normalise into the pending-call keys. */
export function normalizeCallKind(kind: string): string {
  switch (kind) {
    case 'livekit-invite':
    case 'call-invite':
      return 'offer';
    case 'livekit-ended':
    case 'call-hangup':
      return 'hangup';
    case 'livekit-decline':
    case 'livekit-busy':
    case 'call-decline':
      return 'decline';
    case 'call-cancel':
      return 'cancel';
    default:
      return kind;
  }
}
