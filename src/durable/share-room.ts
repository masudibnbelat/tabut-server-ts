// Share relay (port of Rust relay.rs) — CalNyx-style frame relay
// for screen / camera share. Two Durable Objects, one file:
//
//   ShareHub  (idFromName("share-hub")) — ONE singleton that owns
//             every /relay/share WebSocket. The hub is the Rust
//             relay_rooms map: connection registry + in-memory
//             frame forwarding (host → all viewers, viewer →
//             host only). Sockets ride the hibernation API; each
//             socket's attachment carries the conn identity so
//             the registry rebuilds after eviction.
//   ShareRoom (idFromName(roomId)) — per-room durable state +
//             the 600 s host-grace Alarm (the Rust tokio spawn in
//             on_disconnect). When the grace expires it asks the
//             hub to end the room (viewers get `ended`) and
//             deletes the share session so the link dies too.
//
// Protocol (README "Share relay") — unchanged:
//   GET /relay/share?token=…      app clients (token verified by
//                                 the Worker before the upgrade)
//   GET /relay/share              browser viewer (no token; only
//                                 join-web is accepted)
//   first text frame ≤10 s: {type:"host"|"join"|"join-web",
//   room_id, password[, password_hash]} →
//     {type:"ready", role, kind, host_username} | {type:"error",
//     message:"…"} then close.
//   later text: {type:"media-state", video, mic} → forwarded as
//   {type:"peer-media", …, username}; {type:"rx-stats",
//   gap_ms, frames, bytes} (receiver health, metadata only)
//   → forwarded to the other side(s) so a sender can step
//   its quality down when the receiver is starving;
//   {type:"leave"} ends the
//   socket; the host also gets {type:"viewers", count, app_count,
//   web_count}, {type:"peer-joined"|"peer-left", username}.
//   Binary frames are OPAQUE: [kind u8:1=video,2=audio][seq u32
//   BE][nonce 12][ciphertext]; the server prepends the sender-
//   role byte (0=host, 1=viewer) and forwards. Oversize dropped
//   (video >512 KiB, audio >64 KiB).
//
// Handshake note: hibernation-API sockets do NOT emit addEvent-
// Listener events, so the 10s first-frame window is driven from
// webSocketMessage with a per-socket timer armed at accept (and
// re-armed after a hibernation wake).
//
// Backpressure: Rust dropped-on-full queues (32) and a latest-
// frame slot for video. The Workers runtime buffers sends with no
// drop API, so forwarding is direct — a slow viewer's socket
// buffers rather than dropping (documented deviation; the E2E
// payload stays identical).

import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../env';
import { verifyShare, verifyToken } from '../auth';
import * as db from '../db';

const FIRST_FRAME_TIMEOUT_MS = 10_000;
const MAX_TEXT_FRAME = 8 * 1024;
const FRAME_VIDEO = 1;
const FRAME_AUDIO = 2;
const ROLE_BYTE_HOST = 0;
const ROLE_BYTE_VIEWER = 1;
const MAX_VIDEO_FRAME = 512 * 1024;
const MAX_AUDIO_FRAME = 64 * 1024;
const MIN_FRAME = 1 + 4 + 12 + 16; // kind + seq + nonce + GCM tag
const HOST_GRACE_MS = 600_000;

type Role = 'host' | 'viewer' | 'web';

/** Attachment of a socket still waiting for its first text frame. */
interface HandshakeAttachment {
  phase: 'handshake';
  connId: string;
  userId: string; // '' when the browser viewer connected without a token
  startedAt: number; // ms
}

/** Attachment of a socket registered in a room. */
interface RoomAttachment {
  phase: 'room';
  connId: string;
  roomId: string;
  role: Role;
  username: string;
  userId: string; // '' for web viewers
  kind: string;
  hostUsername: string;
}

type HubAttachment = HandshakeAttachment | RoomAttachment;

function isRoomAttachment(a: unknown): a is RoomAttachment {
  return (
    typeof a === 'object' && a !== null && (a as HubAttachment).phase === 'room'
  );
}

interface Validated {
  role: Role;
  roomId: string;
  userId: string | null;
  username: string;
  kind: string;
  hostUserId: string;
  hostUsername: string;
}

// ---------------------------------------------------------------------------
// ShareHub — all relay sockets + in-memory forwarding
// ---------------------------------------------------------------------------

export class ShareHub extends DurableObject<Env> {
  private registry: Map<string, Map<string, WebSocket>> | null = null; // roomId → connId → ws
  private byConn: Map<string, RoomAttachment> | null = null;
  private handshakeTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private hostShells = new Map<string, { userId: string; username: string }>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  /** Rebuild in-memory registries from attached sockets (post-hibernation). */
  private ensureRegistry(): void {
    if (this.registry !== null) return;
    this.registry = new Map();
    this.byConn = new Map();
    for (const ws of this.ctx.getWebSockets()) {
      let att: unknown = null;
      try {
        att = ws.deserializeAttachment();
      } catch {
        att = null;
      }
      if (isRoomAttachment(att)) {
        this.byConn.set(att.connId, att);
        let room = this.registry.get(att.roomId);
        if (!room) {
          room = new Map();
          this.registry.set(att.roomId, room);
        }
        room.set(att.connId, ws);
      } else if (
        typeof att === 'object' &&
        att !== null &&
        (att as HandshakeAttachment).phase === 'handshake'
      ) {
        // Re-arm the 10 s window for a handshake interrupted by
        // hibernation (an expired window closes at once).
        const h = att as HandshakeAttachment;
        const remaining = h.startedAt + FIRST_FRAME_TIMEOUT_MS - Date.now();
        if (remaining <= 0) {
          this.rejectHandshake(ws, h.connId, 'relay handshake timed out');
        } else {
          this.armHandshakeTimer(ws, h.connId, remaining);
        }
      }
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    // The Worker forwards the original /relay/share request (keeps
    // the Upgrade headers); /connect is the explicit form.
    if ((url.pathname === '/connect' || url.pathname === '/relay/share') && request.method === 'GET') {
      return this.onUpgrade(request);
    }
    if (request.method !== 'POST') return new Response('not found', { status: 404 });
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    switch (url.pathname) {
      case '/hostConnected':
        return Response.json({ connected: this.hostConnected(String(body.roomId ?? '')) });
      case '/endRoom':
        this.endRoom(String(body.roomId ?? ''));
        return Response.json({ ok: true });
      default:
        return new Response('not found', { status: 404 });
    }
  }

  // ---- upgrade + handshake --------------------------------------------------

  private async onUpgrade(request: Request): Promise<Response> {
    // The Worker verified a PRESENT token before proxying (401
    // before the upgrade); re-verify it here from the verbatim
    // request's query. No token at all = browser viewer.
    const url = new URL(request.url);
    const token = url.searchParams.get('token');
    let userId = '';
    if (token) {
      try {
        userId = await verifyToken(this.env.TOKEN_SECRET, token);
      } catch {
        return new Response('forbidden', { status: 403 });
      }
    } else {
      const headerUser = request.headers.get('x-user-id');
      userId = headerUser ?? '';
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const ws = server as WebSocket;
    this.ctx.acceptWebSocket(ws);

    const connId = crypto.randomUUID();
    const att: HandshakeAttachment = {
      phase: 'handshake',
      connId,
      userId,
      startedAt: Date.now(),
    };
    ws.serializeAttachment(att as unknown as Record<string, unknown>);
    this.armHandshakeTimer(ws, connId, FIRST_FRAME_TIMEOUT_MS);

    // Upgrade completes now; the first text frame (within 10 s)
    // finishes the handshake from webSocketMessage — same
    // wire timing as Rust's on-upgrade loop.
    return new Response(null, { status: 101, webSocket: client });
  }

  private armHandshakeTimer(ws: WebSocket, connId: string, ms: number): void {
    const existing = this.handshakeTimers.get(connId);
    if (existing) clearTimeout(existing);
    const timer = setTimeout(() => {
      this.handshakeTimers.delete(connId);
      let att: unknown = null;
      try {
        att = ws.deserializeAttachment();
      } catch {
        att = null;
      }
      if (
        typeof att === 'object' &&
        att !== null &&
        (att as HandshakeAttachment).phase === 'handshake' &&
        (att as HandshakeAttachment).connId === connId
      ) {
        this.rejectHandshake(ws, connId, 'relay handshake timed out');
      }
    }, ms);
    this.handshakeTimers.set(connId, timer);
  }

  private rejectHandshake(ws: WebSocket, connId: string, message: string): void {
    this.safeSend(ws, { type: 'error', message });
    try {
      ws.close(1000, message.slice(0, 60));
    } catch {
      /* already closed */
    }
    void connId;
  }

  /** First text frame → validate → register → ready frames. */
  private async completeHandshake(ws: WebSocket, att: HandshakeAttachment, text: string): Promise<void> {
    const timer = this.handshakeTimers.get(att.connId);
    if (timer) {
      clearTimeout(timer);
      this.handshakeTimers.delete(att.connId);
    }
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = {};
    }
    const result = await this.validate(att.userId === '' ? null : att.userId, parsed);
    if ('error' in result) {
      this.rejectHandshake(ws, att.connId, result.error);
      return;
    }
    const v = result;
    const connId = att.connId;
    const roomAtt: RoomAttachment = {
      phase: 'room',
      connId,
      roomId: v.roomId,
      role: v.role,
      username: v.username,
      userId: v.userId ?? '',
      kind: v.kind,
      hostUsername: v.hostUsername,
    };

    this.ensureRegistry();
    const roomConns = this.roomConns(v.roomId);

    // One host per room: a second host is refused — unless it is
    // the same host reconnecting over a half-open old socket.
    if (v.role === 'host') {
      const existingHost = this.findHost(v.roomId);
      if (existingHost && existingHost.userId !== (v.userId ?? '')) {
        this.rejectHandshake(ws, connId, 'share already live');
        return;
      }
      if (existingHost) {
        this.detach(existingHost.connId);
        try {
          existingHost.ws.close(4409, 'superseded');
        } catch {
          /* already gone */
        }
      }
    } else if (v.role === 'viewer') {
      // A reconnecting viewer replaces its stale connection
      // instead of double-counting.
      for (const [cid, other] of [...roomConns]) {
        const a = this.byConn?.get(cid);
        if (a && a.role === 'viewer' && a.userId === (v.userId ?? '')) {
          this.detach(cid);
          try {
            other.close(4409, 'superseded');
          } catch {
            /* already gone */
          }
        }
      }
    }

    // Register.
    ws.serializeAttachment(roomAtt as unknown as Record<string, unknown>);
    roomConns.set(connId, ws);
    this.byConn?.set(connId, roomAtt);

    const wasHostAway = v.role === 'host' && this.hostShell(v.roomId) !== null;
    if (v.role === 'host') this.hostShells.set(v.roomId, { userId: v.userId ?? '', username: v.username });

    this.safeSend(ws, {
      type: 'ready',
      role: v.role,
      kind: v.kind,
      host_username: v.hostUsername,
    });

    if (v.role === 'host') {
      if (wasHostAway) {
        // The host rejoined inside the grace: viewers leave their
        // reconnecting state and frames flow again.
        for (const cid of this.roomConnIds(v.roomId)) {
          if (cid === connId) continue;
          this.safeSendWs(this.wsOf(v.roomId, cid), { type: 'host-back' });
        }
      }
      // Viewers who joined before the host connected are announced now.
      for (const cid of this.roomConnIds(v.roomId)) {
        if (cid === connId) continue;
        const a = this.byConn?.get(cid);
        if (a && a.role === 'viewer') {
          this.safeSend(ws, { type: 'peer-joined', username: a.username });
        }
      }
      this.safeSend(ws, this.viewersFrame(v.roomId));
      // Host relay live → the room DO cancels its grace alarm.
      await this.roomRpc(v.roomId, '/hostState', { connected: true });
    } else {
      if (this.hostShell(v.roomId) && !this.findHost(v.roomId)) {
        this.safeSend(ws, { type: 'host-reconnecting' });
      }
      const host = this.findHost(v.roomId);
      if (host) {
        if (v.role === 'viewer') {
          this.safeSendWs(host.ws, { type: 'peer-joined', username: v.username });
        }
        this.safeSendWs(host.ws, this.viewersFrame(v.roomId));
      }
    }

    console.log(`relay connected room=${v.roomId} role=${v.role} username=${v.username}`);
  }

  private async validate(
    userId: string | null,
    first: Record<string, unknown>,
  ): Promise<{ error: string } | Validated> {
    const type = typeof first.type === 'string' ? first.type : '';
    const role: Role | null =
      type === 'host' ? 'host' : type === 'join' ? 'viewer' : type === 'join-web' ? 'web' : null;
    if (!role) return { error: 'unknown relay message' };
    if (role !== 'web' && userId === null) {
      return { error: 'login required — log in again' };
    }
    const roomId = String(first.room_id ?? '').trim();
    const password = String(first.password ?? '');
    const passwordHash =
      typeof first.password_hash === 'string' ? first.password_hash : undefined;
    if (roomId === '') return { error: 'share link is invalid or expired' };

    // Bound password guessing per room before the (deliberately
    // expensive) verify — reconnects count too (Rust: 60/10 min).
    const stub = this.env.RATE_LIMIT.get(this.env.RATE_LIMIT.idFromName('ratelimit'));
    const rlRes = await stub.fetch(
      new Request('https://rl/allow', {
        method: 'POST',
        body: JSON.stringify({ key: `relay-join:${roomId}`, max: 60, windowSec: 600 }),
      }),
    );
    const { ok } = (await rlRes.json()) as { ok: boolean };
    if (!ok) return { error: 'too many attempts — try again later' };

    const row = await db.getShareSession(this.env.DB, roomId);
    if (!row) return { error: 'share link is invalid or expired' };
    const now = db.now();
    if (row.revoked !== 0 || now >= row.expires_at) {
      return { error: 'share link is invalid or expired' };
    }
    const passwordOk = await verifyShare(passwordHash, password.trim(), row.password_hash);
    if (!passwordOk) return { error: 'wrong share password' };

    // The session kind on the wire is screen|camera; an old
    // "microphone" session is a camera share with audio.
    const kind = row.kind === 'camera' || row.kind === 'microphone' ? 'camera' : 'screen';
    const host = await db.getUserById(this.env.DB, row.host_user_id);
    const hostUsername = host?.username ?? '';
    const me = userId ? await db.getUserById(this.env.DB, userId) : null;
    const meUsername = me?.username ?? '';

    const allowed =
      role === 'host'
        ? userId === row.host_user_id
        : role === 'viewer'
          ? userId !== row.host_user_id &&
            (row.viewer_username === '*' || meUsername === row.viewer_username)
          : true;
    if (!allowed) return { error: 'share link is invalid or expired' };

    return {
      role,
      roomId,
      userId,
      username: role === 'web' ? 'web-viewer' : meUsername,
      kind,
      hostUserId: row.host_user_id,
      hostUsername,
    };
  }

  // ---- socket events --------------------------------------------------------

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    let att: unknown = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (typeof att !== 'object' || att === null) return;

    if ((att as HubAttachment).phase === 'handshake') {
      const h = att as HandshakeAttachment;
      if (typeof message !== 'string') {
        // Rust: binary before the handshake ends the wait with
        // the timeout answer.
        this.rejectHandshake(ws, h.connId, 'relay handshake timed out');
        return;
      }
      await this.completeHandshake(ws, h, message);
      return;
    }

    const roomAtt = att as RoomAttachment;
    if (typeof message === 'string') {
      if (message.length > MAX_TEXT_FRAME) return;
      const leave = await this.handleText(roomAtt, message);
      if (leave) {
        // {"type":"leave"} ends this socket (with bookkeeping).
        try {
          ws.close(1000, 'leave');
        } catch {
          /* already closed */
        }
        await this.onDisconnect(roomAtt);
      }
    } else {
      this.forwardBinary(roomAtt, new Uint8Array(message));
    }
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string, wasClean: boolean): Promise<void> {
    void code;
    void reason;
    void wasClean;
    let att: unknown = null;
    try {
      att = ws.deserializeAttachment();
    } catch {
      att = null;
    }
    if (typeof att !== 'object' || att === null) return;
    if ((att as HubAttachment).phase === 'handshake') {
      const timer = this.handshakeTimers.get((att as HandshakeAttachment).connId);
      if (timer) {
        clearTimeout(timer);
        this.handshakeTimers.delete((att as HandshakeAttachment).connId);
      }
      return;
    }
    await this.onDisconnect(att as RoomAttachment);
  }

  async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    console.error('relay socket error', error);
    await this.webSocketClose(ws, 1006, 'error', false);
  }

  private async handleText(att: RoomAttachment, text: string): Promise<boolean> {
    let value: Record<string, unknown>;
    try {
      value = JSON.parse(text) as Record<string, unknown>;
    } catch {
      return false;
    }
    const type = typeof value.type === 'string' ? value.type : '';
    if (type === 'leave') return true;
    if (type === 'media-state') {
      // Host state goes to every viewer; a viewer state goes to
      // the host only (so the host learns a link viewer's
      // camera/mic toggles exactly like an app viewer's).
      const frame = JSON.stringify({
        type: 'peer-media',
        video: value.video === true,
        mic: value.mic === true,
        username: att.username,
      });
      if (att.role === 'host') {
        for (const cid of this.roomConnIds(att.roomId)) {
          const a = this.byConn?.get(cid);
          if (a && a.role !== 'host') this.safeSendWs(this.wsOf(att.roomId, cid), frame);
        }
      } else {
        const host = this.findHost(att.roomId);
        if (host) this.safeSendWs(host.ws, frame);
      }
    }
    if (type === 'rx-stats') {
      // Receiver feedback (v2.3.5): a viewer reporting a big
      // received-video gap tells the host to step down; the
      // host reporting one tells publishing viewers the same.
      // Numbers are clamped; the payload is metadata only and
      // the media stays end-to-end encrypted. Old clients
      // ignore the unknown text type.
      const clamp = (v: unknown, max: number): number => {
        const n = typeof v === 'number' && Number.isFinite(v) ? Math.floor(v) : 0;
        return Math.min(max, Math.max(0, n));
      };
      const frame = JSON.stringify({
        type: 'rx-stats',
        gap_ms: clamp(value.gap_ms, 600_000),
        frames: clamp(value.frames, 100_000),
        bytes: clamp(value.bytes, 1_000_000_000),
        username: att.username,
      });
      if (att.role === 'host') {
        for (const cid of this.roomConnIds(att.roomId)) {
          const a = this.byConn?.get(cid);
          if (a && a.role !== 'host') this.safeSendWs(this.wsOf(att.roomId, cid), frame);
        }
      } else {
        const host = this.findHost(att.roomId);
        if (host) this.safeSendWs(host.ws, frame);
      }
    }
    return false;
  }

  /** Forward one opaque binary frame with the sender-role byte. */
  private forwardBinary(att: RoomAttachment, data: Uint8Array): void {
    if (data.length < MIN_FRAME) return;
    const withinCap =
      data[0] === FRAME_VIDEO
        ? data.length <= MAX_VIDEO_FRAME
        : data[0] === FRAME_AUDIO
          ? data.length <= MAX_AUDIO_FRAME
          : false;
    if (!withinCap) return;
    const framed = new Uint8Array(data.length + 1);
    framed[0] = att.role === 'host' ? ROLE_BYTE_HOST : ROLE_BYTE_VIEWER;
    framed.set(data, 1);

    const targets: string[] = [];
    if (att.role === 'host') {
      // Host → every app + web viewer.
      for (const cid of this.roomConnIds(att.roomId)) {
        const a = this.byConn?.get(cid);
        if (a && a.role !== 'host') targets.push(cid);
      }
    } else {
      // App/web viewer → host only (never other viewers).
      const host = this.findHost(att.roomId);
      if (host) targets.push(host.connId);
    }
    for (const cid of targets) {
      const ws = this.wsOf(att.roomId, cid);
      if (!ws) continue;
      try {
        ws.send(framed as unknown as ArrayBuffer);
      } catch {
        /* dead socket — close event cleans up */
      }
    }
  }

  private async onDisconnect(att: RoomAttachment): Promise<void> {
    this.ensureRegistry();
    // A connection that was already replaced notifies nobody.
    if (!this.byConn?.has(att.connId)) return;
    const wasHost = att.role === 'host';
    this.detach(att.connId);

    if (wasHost) {
      const remaining = this.roomConnIds(att.roomId);
      if (remaining.length === 0) {
        // Nobody is waiting: the room can go now; a host that
        // returns recreates it on join.
        this.clearRoom(att.roomId);
        await this.roomRpc(att.roomId, '/reset', {});
      } else {
        for (const cid of remaining) {
          this.safeSendWs(this.wsOf(att.roomId, cid), { type: 'host-reconnecting' });
        }
        // The host app retries with backoff as long as the share
        // is live — only a host still gone when the grace runs
        // out ends the room (v1.3.9: 600 s).
        await this.roomRpc(att.roomId, '/hostState', { connected: false });
      }
    } else if (att.role === 'viewer') {
      const host = this.findHost(att.roomId);
      if (host) {
        this.safeSendWs(host.ws, { type: 'peer-left', username: att.username });
        this.safeSendWs(host.ws, this.viewersFrame(att.roomId));
      }
      if (this.roomConnIds(att.roomId).length === 0) {
        this.clearRoom(att.roomId);
        await this.roomRpc(att.roomId, '/reset', {});
      }
    } else {
      // Web viewer left: tell the host (it may have been
      // publishing to the link viewer — treat like peer-left).
      const host = this.findHost(att.roomId);
      if (host) {
        this.safeSendWs(host.ws, {
          type: 'peer-media',
          video: false,
          mic: false,
          username: att.username,
        });
        this.safeSendWs(host.ws, this.viewersFrame(att.roomId));
      }
      if (this.roomConnIds(att.roomId).length === 0) {
        this.clearRoom(att.roomId);
        await this.roomRpc(att.roomId, '/reset', {});
      }
    }
    console.log(`relay disconnected room=${att.roomId} role=${att.role} username=${att.username}`);
  }

  // ---- external controls (share routes / inbox grace) ------------------------

  /** Close every socket of a room with `ended` (revoke / grace). */
  private endRoom(roomId: string): void {
    this.ensureRegistry();
    const room = this.registry?.get(roomId);
    if (room) {
      const ended = JSON.stringify({ type: 'ended', message: 'Share ended.' });
      for (const [connId, ws] of [...room]) {
        this.safeSendWs(ws, ended);
        this.detach(connId);
        try {
          ws.close(1000, 'ended');
        } catch {
          /* already closed */
        }
      }
    }
    this.clearRoom(roomId);
    console.log(`relay room closed ${roomId}`);
  }

  private hostConnected(roomId: string): boolean {
    return this.findHost(roomId) !== null;
  }

  // ---- registry internals ---------------------------------------------------

  private roomConns(roomId: string): Map<string, WebSocket> {
    this.ensureRegistry();
    let room = this.registry!.get(roomId);
    if (!room) {
      room = new Map();
      this.registry!.set(roomId, room);
    }
    return room;
  }

  private roomConnIds(roomId: string): string[] {
    this.ensureRegistry();
    return [...(this.registry?.get(roomId)?.keys() ?? [])];
  }

  private wsOf(roomId: string, connId: string): WebSocket | null {
    this.ensureRegistry();
    return this.registry?.get(roomId)?.get(connId) ?? null;
  }

  private detach(connId: string): void {
    const a = this.byConn?.get(connId);
    if (!a) return;
    this.registry?.get(a.roomId)?.delete(connId);
    this.byConn?.delete(connId);
  }

  private findHost(roomId: string): { connId: string; userId: string; ws: WebSocket } | null {
    this.ensureRegistry();
    const room = this.registry?.get(roomId);
    if (!room) return null;
    for (const [connId, ws] of room) {
      const a = this.byConn?.get(connId);
      if (a && a.role === 'host') return { connId, userId: a.userId, ws };
    }
    return null;
  }

  private hostShell(roomId: string) {
    return this.hostShells.get(roomId) ?? null;
  }

  private clearRoom(roomId: string): void {
    this.registry?.delete(roomId);
    this.hostShells.delete(roomId);
  }

  private viewersFrame(roomId: string): string {
    let app = 0;
    let web = 0;
    for (const cid of this.roomConnIds(roomId)) {
      const a = this.byConn?.get(cid);
      if (a?.role === 'viewer') app += 1;
      else if (a?.role === 'web') web += 1;
    }
    return JSON.stringify({ type: 'viewers', count: app + web, app_count: app, web_count: web });
  }

  private safeSend(ws: WebSocket | null, frame: string | Record<string, unknown>): void {
    this.safeSendWs(ws, frame);
  }

  private safeSendWs(
    ws: WebSocket | null,
    data: string | Record<string, unknown>,
  ): void {
    if (!ws) return;
    try {
      ws.send(typeof data === 'string' ? data : JSON.stringify(data));
    } catch {
      /* best effort */
    }
  }

  private async roomRpc(roomId: string, path: string, body: Record<string, unknown>): Promise<void> {
    try {
      const stub = this.env.SHARE_ROOM.get(this.env.SHARE_ROOM.idFromName(roomId));
      await stub.fetch(
        new Request(`https://room${path}`, {
          method: 'POST',
          body: JSON.stringify(body),
        }),
      );
    } catch (e) {
      console.error(`room rpc ${path} failed`, e);
    }
  }
}

// ---------------------------------------------------------------------------
// ShareRoom — durable per-room state + the host-grace Alarm
// ---------------------------------------------------------------------------

interface RoomState {
  hostLeftAt: number | null; // ms, null while the host is live
}

export class ShareRoom extends DurableObject<Env> {
  private state: RoomState | null | undefined = undefined;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  private async ensureState(): Promise<RoomState | null> {
    if (this.state === undefined) {
      this.state = (await this.ctx.storage.get<RoomState>('state')) ?? null;
    }
    return this.state;
  }

  private async putState(): Promise<void> {
    if (this.state === null) await this.ctx.storage.delete('state');
    else await this.ctx.storage.put('state', this.state as RoomState);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== 'POST') return new Response('not found', { status: 404 });
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    switch (url.pathname) {
      case '/hostState': {
        const connected = body.connected === true;
        const s = await this.ensureState();
        if (connected) {
          // Host relay (re)joined inside the grace — cancel it.
          if (s) {
            s.hostLeftAt = null;
            await this.putState();
          }
          await this.ctx.storage.deleteAlarm();
        } else {
          const now = Date.now();
          const next: RoomState = s ?? { hostLeftAt: null };
          next.hostLeftAt = now;
          this.state = next;
          await this.putState();
          // Independent task per disconnect (Rust): the earliest
          // deadline wins — do not push an existing one later.
          const current = await this.ctx.storage.getAlarm();
          if (current === null || current > now + HOST_GRACE_MS) {
            await this.ctx.storage.setAlarm(now + HOST_GRACE_MS);
          }
        }
        return Response.json({ ok: true });
      }
      case '/reset': {
        this.state = null;
        await this.putState();
        await this.ctx.storage.deleteAlarm();
        return Response.json({ ok: true });
      }
      default:
        return new Response('not found', { status: 404 });
    }
  }

  async alarm(): Promise<void> {
    const s = await this.ensureState();
    if (!s || s.hostLeftAt === null) return;
    const roomId = this.ctx.id.name ?? '';
    // Only end when the host is STILL gone: a reconnect inside
    // the grace clears hostLeftAt (and would have cancelled the
    // alarm — this check covers the race).
    const hub = this.env.RELAY_HUB.get(this.env.RELAY_HUB.idFromName('share-hub'));
    try {
      const res = await hub.fetch(
        new Request('https://hub/hostConnected', {
          method: 'POST',
          body: JSON.stringify({ roomId }),
        }),
      );
      const data = (await res.json()) as { connected: boolean };
      if (data.connected) {
        s.hostLeftAt = null;
        this.state = s;
        await this.putState();
        return;
      }
    } catch (e) {
      console.error('hostConnected check failed', e);
      return; // transient — do not kill a live share on a failed check
    }

    // Grace expired: viewers get `ended`, the session row dies
    // with the room so a saved link cannot resurrect it.
    try {
      await hub.fetch(
        new Request('https://hub/endRoom', {
          method: 'POST',
          body: JSON.stringify({ roomId }),
        }),
      );
    } catch (e) {
      console.error('endRoom failed', e);
    }
    try {
      await db.deleteShareSession(this.env.DB, roomId);
      await db.deleteShareViewers(this.env.DB, roomId);
    } catch (e) {
      console.error('share session delete failed', e);
    }
    this.state = null;
    await this.putState();
    await this.ctx.storage.deleteAlarm();
    console.log(`relay host grace expired; share ended ${roomId}`);
  }
}
