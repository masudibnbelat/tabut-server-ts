// Tabut server — Cloudflare Workers port of the Rust/axum server
// (github.com/masudibnbelat/tabut-server). Same protocol, same
// response bodies; Durable Objects replace the in-process maps.
//
// Route table mirrors main.rs 1:1 (see the handlers' doc
// comments). WebSocket: the Worker verifies the token (401
// before the upgrade, like axum's extractor) and proxies the
// upgrade to the caller's Inbox Durable Object, which owns the
// device checks (4401/4403/4409 closes), the presence registry,
// queued flushes, and every frame.
//
// Hourly janitor rides a Cron Trigger (see cron.ts); per-user
// delays (unacked push 20s, call ring 45s, recovery 24h, host
// shares 600s) ride Durable Object Alarms.

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import type { Context } from 'hono';
import type { Env } from './env';
import { ApiError } from './errors';
import { verifyToken } from './auth';
import * as h from './routes/handlers';
import * as recovery from './routes/recovery';
import * as userform from './routes/userform';
import * as delivery from './routes/delivery';
import * as stories from './routes/stories';
import * as keys from './routes/keys';
import * as prekeys from './routes/prekeys';
import * as devices from './routes/devices';
import * as share from './routes/share';
import * as webShare from './routes/web-share';
import * as media from './routes/media';
import * as calls from './routes/calls';
import { runJanitor } from './cron';
import { runBackup } from './backup';

const app = new Hono<{ Bindings: Env }>();

/** Upgrades bypass Hono entirely — middleware must never touch
 * the 101 response (a reconstructed Response loses the socket). */
async function fastPath(request: Request, env: Env): Promise<Response | null> {
  const url = new URL(request.url);
  if (request.method !== 'GET') return null;
  const upgrade = request.headers.get('upgrade')?.toLowerCase();
  if (upgrade !== 'websocket') return null;
  if (url.pathname === '/ws') return upgradeWs(request, env);
  if (url.pathname === '/relay/share') return upgradeRelay(request, env);
  return null;
}

// Permissive CORS (Rust CorsLayer::permissive()) — Flutter Web
// runs in the browser.
app.use(
  '*',
  cors({
    // Bearer-token API (no cookies), so '*' is not a credential
    // leak; set ALLOWED_ORIGINS in wrangler.jsonc vars to pin
    // browser access to your web client's origin(s).
    origin: (origin, c) => {
      const allowed = (c.env.ALLOWED_ORIGINS ?? '')
        .split(',')
        .map((o: string) => o.trim())
        .filter(Boolean);
      if (allowed.length === 0) return '*';
      return allowed.includes(origin) ? origin : allowed[0];
    },
    allowMethods: ['GET', 'POST', 'DELETE', 'PUT', 'PATCH', 'OPTIONS'],
    allowHeaders: ['*'],
    exposeHeaders: ['*'],
  }),
);

// Nothing this server returns should be sniffed, framed, or
// cached by intermediaries.
app.use('*', async (c, next) => {
  await next();
  c.header('x-content-type-options', 'nosniff');
  c.header('referrer-policy', 'no-referrer');
  c.header('x-frame-options', 'DENY');
});

app.onError((err, c) => {
  if (err instanceof ApiError) return err.json();
  console.error('unhandled error:', err);
  return Response.json({ error: 'internal server error' }, { status: 500 });
});
app.notFound(() => Response.json({ error: 'not found' }, { status: 404 }));

// ---- Info / releases --------------------------------------------------------

app.get('/', () => h.root());
app.get('/health', (c) => h.health(c));
app.get('/app/latest', (c) => h.appLatest(c));

// ---- Auth / directory / profile --------------------------------------------

app.post('/register', (c) => h.register(c));
app.post('/login', (c) => h.login(c));
app.get('/users/:username/exists', (c) => h.userExists(c));
app.get('/users/:username/public-key', (c) => h.publicKey(c));
app.get('/users/:username/profile', (c) => h.getProfile(c));
app.get('/users/:username/presence', (c) => h.getPresence(c));
app.post('/presence/batch', (c) => h.postPresenceBatch(c));
app.get('/users/:username/avatar', (c) => h.getAvatar(c));
app.post('/users/me/display-name', (c) => h.setDisplayName(c));
app.post('/users/me/username', (c) => h.setUsername(c));
app.post('/users/me/avatar', (c) => h.uploadAvatar(c));
app.delete('/users/me/avatar', (c) => h.deleteAvatar(c));
app.post('/auth/user-form', (c) => userform.userForm(c));
app.post('/users/me/fcm-token', (c) => delivery.storeFcmToken(c));
app.post('/receipts', (c) => delivery.postReceipt(c));

// ---- Groups -----------------------------------------------------------------

app.post('/groups', (c) => h.createGroup(c));
app.get('/groups/mine', (c) => h.listMyGroups(c));
app.get('/groups/:id', (c) => h.getGroup(c));
app.post('/groups/:id/messages', (c) => h.sendGroupMessage(c));
// Group management (v1.0.4): every member may rename, add/remove
// members, leave, nickname, change the photo and create an
// invite — no admin gate on any of these.
app.post('/groups/:id/rename', (c) => h.renameGroup(c));
app.post('/groups/:id/members', (c) => h.addGroupMember(c));
app.post('/groups/:id/members/remove', (c) => h.removeGroupMember(c));
app.post('/groups/:id/leave', (c) => h.leaveGroup(c));
app.post('/groups/:id/nickname', (c) => h.setGroupNickname(c));
app.get('/groups/:id/photo', (c) => h.getGroupPhoto(c));
app.post('/groups/:id/photo', (c) => h.uploadGroupPhoto(c));
app.delete('/groups/:id/photo', (c) => h.deleteGroupPhoto(c));
app.post('/groups/:id/invite', (c) => h.createGroupInvite(c));
app.get('/group-invite/:code', (c) => h.previewGroupInvite(c));
app.post('/group-invite/:code/join', (c) => h.joinGroupViaInvite(c));
// Public join pages (the code in the link is the credential).
app.get('/invite-group/:code', (c) => h.groupInvitePage(c));
app.get('/invite/:username', (c) => h.userInvitePage(c));

// ---- Recovery (24h-delayed password reset, 1-3 words) -----------------------

app.post('/recovery/start', (c) => h.recoveryStart(c));
app.post('/recovery/verify-phrase', (c) => h.recoveryVerifyWords(c));
app.post('/recovery/cancel', (c) => h.recoveryCancel(c));
app.get('/recovery/status', (c) => recovery.recoveryStatus(c));
app.post('/recovery/secret/set', (c) => recovery.setSecret(c));
app.post('/recovery/secret/confirm', (c) => recovery.confirmSecret(c));
app.get('/recovery/words/status', (c) => recovery.wordsStatus(c));
app.post('/account/delete', (c) => recovery.deleteAccount(c));

// ---- E2EE key directories ---------------------------------------------------

app.post('/keys', (c) => keys.uploadKey(c));
app.get('/keys/:username', (c) => keys.fetchKey(c));
app.post('/prekeys', (c) => prekeys.uploadPrekeys(c));
// The static route must win over :username (Hono prefers static
// segments, same as the axum ordering comment in main.rs).
app.get('/prekeys/me', (c) => prekeys.myPrekeys(c));
app.get('/prekeys/:username', (c) => prekeys.fetchBundle(c));

// ---- Multi-device registry + QR-first linking (v1.5.x) ----------------------

app.post('/devices/register', (c) => devices.registerDevice(c));
app.get('/devices', (c) => devices.listDevices(c));
app.delete('/devices/:device_id', (c) => devices.deleteDevice(c));
app.post('/devices/:device_id/approve', (c) => devices.approveDevice(c));
app.post('/devices/:device_id/prekeys', (c) => devices.uploadDevicePrekeys(c));
app.get('/devices/:device_id/prekeys', (c) => devices.fetchDeviceBundle(c));
app.get('/users/:username/devices', (c) => devices.listUserDevices(c));
app.post('/link/start', (c) => devices.linkStart(c));
app.get('/link/status', (c) => devices.linkStatus(c));
app.post('/link/approve', (c) => devices.linkApprove(c));

// ---- Stories ----------------------------------------------------------------

app.post('/stories', (c) => stories.createStory(c));
app.get('/stories/feed', (c) => stories.listFeed(c));
app.post('/stories/:id/view', (c) => stories.viewStory(c));
app.get('/stories/:id/viewers', (c) => stories.listStoryViewers(c));
app.get('/stories/:id/media', (c) => stories.getStoryMedia(c));
app.get('/stories/:id/thumb', (c) => stories.getStoryThumb(c));
app.delete('/stories/:id', (c) => stories.deleteStory(c));

// ---- Share sessions + relay + browser viewer --------------------------------

app.post('/share/create', (c) => share.createShare(c));
app.post('/share/join', (c) => share.joinShare(c));
app.post('/share/revoke', (c) => share.revokeShare(c));
// Share relay (v1.3.0): screen/camera share rides this server's
// own WebSocket frame relay — no SFU, no per-minute limit. App
// clients connect with their token and prove the share password
// in the first frame; the browser viewer connects without a
// token and is receive-only.
app.get('/relay/share', (c) => relayShare(c));
// Browser viewer: page + link validation (no login — the
// password in the link is the credential).
app.get('/share/info', (c) => webShare.shareInfo(c));
app.get('/share/:roomId', (c) => webShare.sharePage(c));

// ---- Calls (WebRTC ICE credentials) -------------------------------------

app.post('/calls/turn', (c) => calls.turnIce(c));

// ---- Media ------------------------------------------------------------------

app.post('/media/upload', (c) => media.uploadChunk(c));
// No GET /media/:id — chat media is zero-storage live relay (v2.3.0).

// ---- WebSocket --------------------------------------------------------------
//
// GET /ws?token=<token>[&device_id=<id>] — the Worker verifies
// the token (401 before the upgrade, like axum's extractor) and
// proxies to the caller's Inbox DO, which performs the device
// checks (immediate 4401/4403 closes), registers the socket,
// flushes stored envelopes / pending calls / receipts, and
// settles any open recovery — exactly ws.rs.

async function wsHandler(c: Context): Promise<Response> {
  return upgradeWs(c.req.raw, c.env);
}

/** Shared by the Hono route and the pre-Hono fast path. */
async function upgradeWs(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const token = url.searchParams.get('token');
  if (!token) {
    throw ApiError.unauthorized('missing token — pass ?token=<token>');
  }
  const userId = await verifyToken(env.TOKEN_SECRET, token);
  const stub = env.INBOX.get(env.INBOX.idFromName(userId));
  // VERBATIM passthrough — the original Request object must reach
  // the DO untouched: reconstructing it (even with identical
  // headers) severs workerd's WebSocket plumbing, so the DO's
  // accepted socket never receives a frame. The DO re-verifies
  // the token from the query itself.
  return stub.fetch(request);
}

app.get('/ws', (c) => wsHandler(c));

// ---- Relay share upgrade (token verified here, handshake in the DO) ---------

async function relayShare(c: Context): Promise<Response> {
  return upgradeRelay(c.req.raw, c.env);
}

/** Shared by the Hono route and the pre-Hono fast path. */
async function upgradeRelay(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const token = url.searchParams.get('token');
  if (token) {
    // A PRESENT but invalid token is refused before the upgrade
    // (Rust: 401 on the HTTP request). NO token = browser viewer.
    // The hub re-verifies from the verbatim request's query.
    await verifyToken(env.TOKEN_SECRET, token);
  }
  const stub = env.RELAY_HUB.get(env.RELAY_HUB.idFromName('share-hub'));
  // VERBATIM passthrough, same as /ws (see upgradeWs).
  return stub.fetch(request);
}

// ---- Cron -------------------------------------------------------------------

export default {
  fetch: async (request: Request, env: Env, ctx: ExecutionContext) => {
    const direct = await fastPath(request, env).catch((e: unknown) => {
      if (e instanceof ApiError) return e.json();
      console.error('upgrade error:', e);
      return Response.json({ error: 'internal server error' }, { status: 500 });
    });
    if (direct) return direct;
    return app.fetch(request, env, ctx);
  },
  scheduled: async (event: ScheduledController, env: Env, ctx: ExecutionContext) => {
    // Hourly janitor vs. the daily encrypted D1 → MediaStore snapshot
    // (separate cron entries in wrangler.jsonc → separate
    // invocations, so neither eats the other's Free-plan CPU).
    const job =
      event.cron === '0 3 * * *'
        ? runBackup(env)
        : runJanitor(env);
    ctx.waitUntil(job.catch((e) => console.error('scheduled job failed', e)));
  },
};

// Durable Object classes — wrangler resolves the bindings above
// against these named exports of the main module.
export { Inbox } from './durable/inbox';
export { ShareHub, ShareRoom } from './durable/share-room';
export { RateLimit } from './ratelimit';
export { MediaStore } from './durable/media-store';
