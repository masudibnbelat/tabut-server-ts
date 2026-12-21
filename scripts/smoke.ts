// Smoke test against `wrangler dev` (default http://localhost:8787).
// Run: npm run smoke   (tsx scripts/smoke.ts)
//
// Covers the wire protocol end to end: REST shapes, the /ws
// live relay (zero-storage messages + media, receipts, typing, presence), the
// pending-call handshake, group fan-out, stories, chunked media,
// the share relay (handshake, binary role byte, revoke), the
// recovery-words flow, QR linking, and the register rate limit.

import WebSocket from 'ws';

const BASE = process.env.SMOKE_BASE ?? 'http://localhost:8787';
const WS_BASE = BASE.replace('http', 'ws');

// Rate-limit buckets are keyed by client IP and (since P1) persist
// across restarts in the RateLimit DO — a fixed local IP would leak
// one run's register/login windows into the next. Give every run its
// own synthetic CF-Connecting-IP so runs are isolated exactly like
// separate real clients would be.
const runIp = `10.${(Math.random() * 200 + 1) | 0}.${(Math.random() * 200 + 1) | 0}.${(Math.random() * 200 + 1) | 0}`;

let pass = 0;
let fail = 0;
function ok(cond: boolean, name: string, extra?: unknown): void {
  if (cond) {
    pass += 1;
    console.log(`  ✓ ${name}`);
  } else {
    fail += 1;
    console.log(`  ✗ ${name}${extra !== undefined ? ` — ${JSON.stringify(extra)}` : ''}`);
  }
}

async function http(
  method: string,
  path: string,
  body?: unknown,
  token?: string,
): Promise<{ status: number; json: any; text: string }> {
  const headers: Record<string, string> = { 'cf-connecting-ip': runIp };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers['authorization'] = `Bearer ${token}`;
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not json */
  }
  return { status: res.status, json, text };
}

interface Client {
  ws: WebSocket;
  frames: any[];
  waitFor(pred: (f: any) => boolean, ms?: number): Promise<any | null>;
  send(obj: unknown): void;
  close(): void;
  closed: Promise<{ code: number; reason: string }>;
}

function openWs(url: string): Promise<Client> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers: { 'cf-connecting-ip': runIp } });
    const frames: any[] = [];
    const waiters: { pred: (f: any) => boolean; res: (f: any) => void }[] = [];
    ws.on('message', (data) => {
      let f: any;
      try {
        f = JSON.parse(data.toString());
      } catch {
        f = { _bin: true, data: Buffer.from(data as ArrayBuffer) };
      }
      const idx = waiters.findIndex((w) => w.pred(f));
      if (idx >= 0) {
        waiters.splice(idx, 1)[0].res(f);
      } else {
        frames.push(f);
      }
    });
    const client: Client = {
      ws,
      frames,
      waitFor(pred, ms = 4000) {
        const hit = frames.findIndex(pred);
        if (hit >= 0) return Promise.resolve(frames.splice(hit, 1)[0]);
        return new Promise((res) => {
          const entry = { pred, res };
          waiters.push(entry);
          setTimeout(() => {
            const i = waiters.indexOf(entry);
            if (i >= 0) {
              waiters.splice(i, 1);
              res(null);
            }
          }, ms);
        });
      },
      send(obj) {
        // Binary frames (live media relay) go through raw; JSON
        // frames are stringified like the real app's writer.
        if (Buffer.isBuffer(obj) || obj instanceof Uint8Array) ws.send(obj as never);
        else ws.send(JSON.stringify(obj));
      },
      close() {
        ws.close();
      },
      closed: new Promise((res) => {
        ws.on('close', (code, reason) => res({ code, reason: reason.toString() }));
      }),
    };
    ws.on('open', () => resolve(client));
    ws.on('error', reject);
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const rand = Math.random().toString(36).slice(2, 8);
  // Message ids must be unique per run — they are the recipient's
  // dedup key now that the server keeps no copy (zero-storage).
  const mid = (n: string) => `msg-${Date.now().toString(36)}-${rand}-${n}`;
  const alice = `alice.${rand}`;
  const bob = `bob.${rand}`;
  const charlie = `charlie.${rand}`;

  // ---- REST basics ----------------------------------------------------------
  console.log('REST basics');
  const health = await http('GET', '/health');
  ok(health.status === 200 && health.json?.status === 'ok', 'GET /health');
  const root = await http('GET', '/');
  ok(root.status === 200 && root.json?.name === 'tabut', 'GET /');

  const PK = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  const PK_B = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';
  const r1 = await http('POST', '/register', { username: alice, password: 'pass1234', public_key: PK });
  ok(r1.status === 201 && r1.json?.token, 'register alice', r1.json);
  const t1 = r1.json.token as string;
  const r2 = await http('POST', '/register', { username: bob, password: 'pass1234', public_key: PK_B });
  ok(r2.status === 201, 'register bob', r2.json);
  const t2 = r2.json.token as string;
  const r3 = await http('POST', '/register', { username: alice, password: 'pass1234', public_key: PK });
  ok(r3.status === 400 && r3.json?.error === 'username is already taken', 'duplicate register 400', r3.json);

  const login = await http('POST', '/login', { username: alice, password: 'pass1234' });
  ok(login.status === 200 && login.json?.recovery_pending === false, 'login', login.json);
  const badLogin = await http('POST', '/login', { username: alice, password: 'nope12345' });
  ok(badLogin.status === 401, 'bad login 401', badLogin.json);

  const dn = await http('POST', '/users/me/display-name', { display_name: 'Alice' }, t1);
  ok(dn.status === 200 && dn.json?.display_name === 'Alice', 'set display-name', dn.json);
  const prof = await http('GET', `/users/${alice}/profile`, undefined, t2);
  ok(prof.json?.display_name === 'Alice', 'profile shows display name', prof.json);
  const pres = await http('GET', `/users/${alice}/presence`, undefined, t2);
  ok(pres.status === 200 && pres.json?.online === false, 'presence offline', pres.json);

  const uf = await http('POST', '/auth/user-form', { username: charlie, password: 'pass1234', public_key: PK });
  ok(uf.status === 201 && uf.json?.created === true, 'user-form creates', uf.json);
  const t3 = uf.json.token as string;
  const uf2 = await http('POST', '/auth/user-form', { username: charlie, password: 'wronggg' });
  ok(uf2.status === 401 && uf2.json?.error === 'wrong password', 'user-form wrong password', uf2.json);

  // ---- keys / prekeys -------------------------------------------------------
  console.log('keys + prekeys');
  const k = await http('POST', '/keys', { public_key: PK }, t1);
  ok(k.status === 200 && k.json?.ok === true, 'upload identity key', k.json);
  const kf = await http('GET', `/keys/${alice}`, undefined, t2);
  ok(kf.status === 200 && kf.json?.public_key === PK, 'fetch identity key', kf.json);

  const spk = { id: 1, public_key: PK };
  const opks = [
    { id: 101, public_key: PK },
    { id: 102, public_key: PK },
  ];
  const pu = await http('POST', '/prekeys', { signed_prekey: spk, one_time_prekeys: opks }, t1);
  ok(pu.status === 200 && pu.json?.onetime_count === 2, 'upload prekeys', pu.json);
  const b1 = await http('GET', `/prekeys/${alice}`, undefined, t2);
  ok(
    b1.json?.signed_prekey?.id === 1 &&
      b1.json?.one_time_prekey?.id === 101 &&
      b1.json?.onetime_remaining === 1,
    'bundle has opk',
    b1.json,
  );
  const b2 = await http('GET', `/prekeys/${alice}`, undefined, t2);
  ok(
    b2.json?.one_time_prekey?.id === 102 && b2.json?.onetime_remaining === 0,
    'second opk consumed',
    b2.json,
  );
  const b3 = await http('GET', `/prekeys/${alice}`, undefined, t2);
  ok(
    b3.json?.one_time_prekey === null && b3.json?.onetime_remaining === 0,
    'opk store exhausted',
    b3.json,
  );

  // ---- devices + QR link ----------------------------------------------------
  console.log('devices + link');
  const devId = `dev${rand}`.slice(0, 16);
  const dr = await http('POST', '/devices/register', { device_id: devId, name: 'smoke', platform: 'test', public_key: PK }, t1);
  ok(dr.status === 200 && dr.json?.approved === true, 'register device (approved)', dr.json);
  const dl = await http('GET', '/devices', undefined, t1);
  ok(dl.json?.devices?.length === 1, 'list devices', dl.json);
  const dup = await http('POST', '/devices/register', { device_id: devId, public_key: PK }, t2);
  ok(dup.status === 403 || dup.status === 409, 'device belongs to other user', dup.json);

  const linkDev = `lnk${rand}`.slice(0, 16);
  const ls = await http('POST', '/link/start', { device_id: linkDev, name: 'web', platform: 'web', public_key: PK_B });
  ok(ls.status === 200 && ls.json?.code, 'link/start', ls.json);
  const la = await http('POST', '/link/approve', { code: ls.json.code, device_id: linkDev }, t1);
  ok(la.status === 200 && la.json?.approved === true, 'link/approve', la.json);
  const lst = await http('GET', `/link/status?code=${ls.json.code}`);
  ok(lst.status === 200 && lst.json?.status === 'approved' && lst.json?.username === alice, 'link/status collects session', lst.json);

  // ---- WebSocket relay ------------------------------------------------------
  console.log('websocket relay');
  const aliceWs = await openWs(`${WS_BASE}/ws?token=${encodeURIComponent(t1)}`);
  const pong = await aliceWs.waitFor((f) => f.type === 'pong' || f.type === 'error', 3000) as any;
  aliceWs.send({ type: 'ping' });
  const pong2 = await aliceWs.waitFor((f) => f.type === 'pong');
  ok(pong2?.type === 'pong', 'ping → pong');

  // Zero-storage: an offline recipient gets NO server copy — the
  // answer is `queued` and the SENDER must hold the message in
  // its own outbox until a retry lands live.
  const env1 = btoa('ciphertext-one');
  const id1 = mid('001');
  aliceWs.send({ type: 'send', to: bob, envelope: env1, id: id1 });
  const ack1 = await aliceWs.waitFor((f) => f.type === 'queued' || f.type === 'sent');
  ok(ack1?.id === id1 && ack1?.type === 'queued', 'offline send → queued (sender holds)', ack1);

  // Retry while still offline → queued again: no server dedup,
  // no server copy — every attempt is a pure forward attempt.
  aliceWs.send({ type: 'send', to: bob, envelope: env1, id: id1 });
  const ackDup = await aliceWs.waitFor((f) => f.type === 'queued' || f.type === 'sent');
  ok(ackDup?.id === id1 && ackDup?.type === 'queued', 'retry offline → queued again', ackDup);

  // Bob connects → NOTHING flushes (zero-storage: no rows exist).
  let bobWs = await openWs(`${WS_BASE}/ws?token=${encodeURIComponent(t2)}`);
  const noFlush = await bobWs.waitFor((f) => f.type === 'message', 1500);
  ok(noFlush === null, 'offline message NOT stored (no flush)', noFlush);

  // Presence privacy: bob watches alice → snapshot says she is online.
  bobWs.send({ type: 'watch', usernames: [alice] });
  const presFrame = await bobWs.waitFor(
    (f) => f.type === 'presence' && f.online === true && f.username === alice,
    3000,
  );
  ok(presFrame?.from !== undefined, 'presence snapshot for watcher', presFrame);

  // Sender retries while the recipient is live → forwarded now.
  aliceWs.send({ type: 'send', to: bob, envelope: env1, id: id1 });
  const ackLive = await aliceWs.waitFor((f) => f.type === 'queued' || f.type === 'sent');
  ok(ackLive?.id === id1 && ackLive?.type === 'sent', 'retry online → sent (live forward)', ackLive);
  const got = await bobWs.waitFor((f) => f.type === 'message');
  ok(got?.envelope === env1 && got?.id === id1, 'message delivered live on retry', got);

  // Receipt: bob delivered → forwarded to alice live (receipts are
  // live-only too — nothing is recorded anywhere).
  bobWs.send({ type: 'delivered', id: got.id, to: alice });
  const delivered = await aliceWs.waitFor((f) => f.type === 'delivered');
  ok(delivered?.id === got.id && delivered?.by === bob, 'delivered receipt relayed', delivered);

  // Typing: alice → bob.
  aliceWs.send({ type: 'typing', to: bob });
  const typing = await bobWs.waitFor((f) => f.type === 'typing');
  ok(typing?.from === r1.json.user_id, 'typing frame', typing);

  // ---- live media relay (zero-storage file transfer) ---------------
  const mediaMid = mid('media1');
  aliceWs.send({ type: 'media_start', to: bob, mid: mediaMid, kind: 'image', size: 2048, name: 'pic.bin' });
  const mAck = await aliceWs.waitFor((f) => f.type === 'media_started' || f.type === 'media_pending');
  ok(mAck?.type === 'media_started' && mAck?.mid === mediaMid, 'media start ack', mAck);
  const mStart = await bobWs.waitFor((f) => f.type === 'media_start');
  ok(mStart?.kind === 'image' && mStart?.mid === mediaMid && mStart?.from_username === alice, 'media_start forwarded', mStart);
  aliceWs.send(Buffer.alloc(1024, 7));
  aliceWs.send(Buffer.alloc(1024, 9));
  const bin1 = await bobWs.waitFor((f) => f._bin === true);
  const bin2 = await bobWs.waitFor((f) => f._bin === true);
  ok(
    bin1?.data?.length === 1024 && bin2?.data?.length === 1024,
    'binary chunks relayed',
    { a: bin1?.data?.length, b: bin2?.data?.length },
  );
  aliceWs.send({ type: 'media_end', mid: mediaMid });
  const mEnd = await bobWs.waitFor((f) => f.type === 'media_end');
  ok(mEnd?.mid === mediaMid, 'media_end forwarded', mEnd);
  const mEnded = await aliceWs.waitFor((f) => f.type === 'media_ended' || f.type === 'media_pending');
  ok(mEnded?.type === 'media_ended' && mEnded?.mid === mediaMid, 'media end ack', mEnded);

  // Pending call: offer to bob (he IS online now → forwarded live, no ringing).
  aliceWs.send({ type: 'signal', to: bob, payload: { kind: 'offer', sdp: 'x' } });
  const sig = await bobWs.waitFor((f) => f.type === 'signal');
  ok(sig?.payload?.kind === 'offer' && sig?.from_username === alice, 'signal offer live', sig);

  // Missed call: bob drops offline → alice's offer is held as a
  // pending ring → alice cancels → typed missed_calls row → bob's
  // reconnect flushes it as the usual base64 message frame.
  bobWs.close();
  await sleep(300);
  aliceWs.send({ type: 'signal', to: bob, payload: { kind: 'offer', sdp: 'x2' } });
  const ringing = await aliceWs.waitFor((f) => f.type === 'signal_ringing');
  ok(ringing?.to === bob, 'offline offer → signal_ringing', ringing);
  aliceWs.send({ type: 'signal', to: bob, payload: { kind: 'cancel' } });
  await sleep(400);
  bobWs = await openWs(`${WS_BASE}/ws?token=${encodeURIComponent(t2)}`);
  const missed = await bobWs.waitFor((f) => f.type === 'message');
  const missedInner = missed
    ? JSON.parse(Buffer.from(missed.envelope, 'base64').toString())
    : null;
  ok(
    missedInner?.kind === 'missed-call' && missedInner?.from === alice,
    'missed call flushed on reconnect',
    missedInner,
  );

  // ---- groups ---------------------------------------------------------------
  console.log('groups');
  // Member cap (create path): >49 requested members → 400 before
  // any username resolution — enforces the free-plan fan-out limit.
  const bigGroup = await http(
    'POST',
    '/groups',
    { name: `big${rand}`, members: Array.from({ length: 50 }, (_, i) => `nobody${i}.x`) },
    t1,
  );
  ok(bigGroup.status === 400, 'group member cap enforced', bigGroup.json);

  const g = await http('POST', '/groups', { name: `g${rand}`, members: [bob] }, t1);
  ok(g.status === 201 && g.json?.group_id, 'create group', g.json);
  const gid = g.json.group_id as string;
  const gm = await http('POST', `/groups/${gid}/messages`, { text: 'hello group' }, t1);
  ok(
    gm.status === 200 && gm.json?.sent_to === 1 && gm.json?.pending === 0,
    'send group message (live member)',
    gm.json,
  );
  const gFrame = await bobWs.waitFor((f) => f.type === 'message');
  ok(gFrame?.envelope !== undefined, 'group envelope delivered', gFrame);
  const decoded = JSON.parse(Buffer.from(gFrame.envelope, 'base64').toString());
  ok(decoded.kind === 'group' && decoded.text === 'hello group' && decoded.from === alice, 'group envelope shape', decoded);
  const gRename = await http('POST', `/groups/${gid}/rename`, { name: `g2${rand}` }, t1);
  ok(gRename.status === 200 && gRename.json?.name?.startsWith('g2'), 'rename group', gRename.json);
  const gMeta = await bobWs.waitFor((f) => f.type === 'message');
  const metaDecoded = JSON.parse(Buffer.from(gMeta.envelope, 'base64').toString());
  ok(metaDecoded.kind === 'group-meta', 'group meta fan-out', metaDecoded);
  const gEvent = await bobWs.waitFor((f) => f.type === 'message');
  const eventDecoded = JSON.parse(Buffer.from(gEvent.envelope, 'base64').toString());
  ok(eventDecoded.kind === 'group-event', 'group event fan-out', eventDecoded);

  // ---- stories --------------------------------------------------------------
  console.log('stories');
  const st = await http('POST', '/stories', { kind: 'text', text: '', visibility: 'friends', visible_to: [bob], key_envelope: 'e2eeg1.smoke-sealed' }, t1);
  ok(st.status === 201 && st.json?.story?.id, 'create text story', st.json);
  const storyId = st.json.story.id as string;
  const feed = await http('GET', '/stories/feed', undefined, t2);
  const inFeed = (feed.json?.stories ?? []).some((s: any) => s.id === storyId);
  ok(inFeed, 'story in feed', feed.json?.stories?.length);
  const view = await http('POST', `/stories/${storyId}/view`, {}, t2);
  ok(view.status === 200 && view.json?.view_count === 1, 'view story', view.json);
  const viewers = await http('GET', `/stories/${storyId}/viewers`, undefined, t1);
  ok(viewers.json?.viewers?.[0]?.username === bob, 'viewers (author only)', viewers.json);
  const viewersForbidden = await http('GET', `/stories/${storyId}/viewers`, undefined, t2);
  ok(viewersForbidden.status === 403, 'viewers non-author 403', viewersForbidden.json);
  const stDel = await http('DELETE', `/stories/${storyId}`, undefined, t1);
  ok(stDel.status === 200 && stDel.json?.deleted === true, 'delete story', stDel.json);

  // ---- chunked media --------------------------------------------------------
  console.log('media');
  const part1 = new Uint8Array([1, 2, 3, 4, 5]);
  const part2 = new Uint8Array([6, 7, 8]);
  const up = async (
    idx: number,
    total: number,
    data: Uint8Array,
  ): Promise<{ status: number; json: any }> => {
    const res = await fetch(`${BASE}/media/upload?kind=image`, {
      method: 'POST',
      headers: {
        'content-type': 'application/octet-stream',
        'x-upload-id': `upl${rand}`,
        'x-chunk-index': String(idx),
        'x-total-chunks': String(total),
        authorization: `Bearer ${t1}`,
      },
      body: data,
    });
    return { status: res.status, json: await res.json().catch(() => null) };
  };
  const c0 = await up(0, 2, part1);
  ok(c0.status === 200 && c0.json?.status === 'chunk_received', 'chunk 0', c0.json);
  const c1 = await up(1, 2, part2);
  ok(c1.status === 200 && c1.json?.media_id && c1.json?.size_bytes === 8, 'last chunk assembles', c1.json);
  // Zero-storage chat media (v2.3.0): no download endpoint exists.
  const dlRes = await fetch(`${BASE}/media/${c1.json.media_id}`, { headers: { authorization: `Bearer ${t2}` } });
  ok(dlRes.status === 404, 'no stored-media download', dlRes.status);

  // Live relay: alice streams ciphertext chunks, bob receives,
  // bob acks saved-locally, alice gets the ack. Nothing stored.
  const relayMid = mid('media1');
  aliceWs.send({ type: 'media_start', to: bob, mid: relayMid, kind: 'image', size: 8 });
  const started = await aliceWs.waitFor((f) => f.type === 'media_started' || f.type === 'media_pending');
  ok(started?.type === 'media_started', 'media relay started', started);
  const bobStart = await bobWs.waitFor((f) => f.type === 'media_start' && f.mid === relayMid);
  ok(bobStart?.kind === 'image' && bobStart?.size === 8, 'recipient sees media_start', bobStart);
  aliceWs.ws.send(Buffer.from([1, 2, 3, 4, 5]));
  aliceWs.ws.send(Buffer.from([6, 7, 8]));
  aliceWs.send({ type: 'media_end', mid: relayMid });
  const ended = await aliceWs.waitFor((f) => f.type === 'media_ended' || f.type === 'media_pending');
  ok(ended?.type === 'media_ended', 'media relay ended', ended);
  const bobEnd = await bobWs.waitFor((f) => f.type === 'media_end' && f.mid === relayMid);
  ok(bobEnd !== null, 'recipient sees media_end', bobEnd);
  bobWs.send({ type: 'media_ack', to: alice, mid: relayMid });
  const ack = await aliceWs.waitFor((f) => f.type === 'media_ack' && f.mid === relayMid);
  ok(ack?.by === bob, 'media_ack reaches sender', ack);

  // ---- share: create/join/info/relay/revoke ---------------------------------
  console.log('share relay');
  const shareHash = '418e936383325d6d02838307e31851400face437b80284ffe4da56868d159e61'; // SHA-256('smoke-share-pass') — blind token only
  const sh = await http('POST', '/share/create', { viewer_username: '', kind: 'screen', password_hash: shareHash }, t1);
  ok(sh.status === 200 && sh.json?.room_id && sh.json?.viewer_username === '*', 'share create (open link)', sh.json);
  const roomId = sh.json.room_id as string;
  const sj = await http('POST', '/share/join', { room_id: roomId, password_hash: shareHash }, t2);
  ok(sj.status === 200 && sj.json?.host_username === alice, 'share join', sj.json);

  const infoRes = await fetch(`${BASE}/share/info?room=${roomId}`, { headers: { 'x-share-token': shareHash } });
  const info = { status: infoRes.status, json: await infoRes.json() as any };
  ok(info.status === 200 && info.json?.kind === 'screen', 'share info (page link)', info.json);
  const infoBadRes = await fetch(`${BASE}/share/info?room=${roomId}`, { headers: { 'x-share-token': '0'.repeat(64) } });
  const infoBad = { status: infoBadRes.status, json: await infoBadRes.json().catch(() => null) as any };
  ok(infoBad.status === 404 || infoBad.status === 401, 'share info wrong password refused', infoBad.json);

  // Relay: host + viewer.
  const hostRelay = await openWs(`${WS_BASE}/relay/share?token=${encodeURIComponent(t1)}`);
  hostRelay.send({ type: 'host', room_id: roomId, password_hash: shareHash });
  const hostReady = await hostRelay.waitFor((f) => f.type === 'ready' || f.type === 'error');
  ok(hostReady?.type === 'ready' && hostReady?.role === 'host', 'relay host ready', hostReady);

  const viewerRelay = await openWs(`${WS_BASE}/relay/share?token=${encodeURIComponent(t2)}`);
  viewerRelay.send({ type: 'join', room_id: roomId, password_hash: shareHash });
  const viewerReady = await viewerRelay.waitFor((f) => f.type === 'ready' || f.type === 'error');
  ok(viewerReady?.type === 'ready' && viewerReady?.role === 'viewer', 'relay viewer ready', viewerReady);
  const peerJoined = await hostRelay.waitFor((f) => f.type === 'peer-joined');
  ok(peerJoined?.username === bob, 'host sees peer-joined', peerJoined);
  // The host also gets an initial viewers frame (count 0) at
  // handshake — wait for the one that counts the joined viewer.
  const viewersFrame = await hostRelay.waitFor(
    (f) => f.type === 'viewers' && f.app_count === 1,
  );
  ok(viewersFrame?.app_count === 1, 'viewers count', viewersFrame);

  // Binary: [kind=1][seq 4B][nonce 12][ct ≥16] → viewer receives role byte 0 prepended.
  const frame = new Uint8Array(1 + 4 + 12 + 16);
  frame[0] = 1; // video
  hostRelay.ws.send(frame);
  const binWait: Promise<ArrayBuffer | null> = new Promise((res) => {
    const timer = setTimeout(() => res(null), 4000);
    viewerRelay.ws.on('message', (d: ArrayBuffer) => {
      if (typeof d !== 'string' && !Buffer.isBuffer(d)) {
        // raw binary
      }
      const buf = Buffer.isBuffer(d) ? d : Buffer.from(d as any);
      if (buf.length === frame.length + 1 && buf[0] === 0) {
        clearTimeout(timer);
        res(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
      }
    });
  });
  const received = await binWait;
  ok(received !== null, 'binary frame forwarded with host role byte');

  // Viewer media-state → host peer-media.
  viewerRelay.send({ type: 'media-state', video: true, mic: false });
  const pm = await hostRelay.waitFor((f) => f.type === 'peer-media');
  ok(pm?.username === bob && pm?.video === true, 'peer-media to host', pm);

  // Revoke: app viewer (bob /ws) gets share-bye; relay sockets get ended.
  const rv = await http('POST', '/share/revoke', { room_id: roomId }, t1);
  ok(rv.status === 200 && rv.json?.status === 'revoked', 'revoke', rv.json);
  const bye = await bobWs.waitFor((f) => f.type === 'signal' && f.payload?.kind === 'share-bye', 4000);
  ok(bye?.payload?.room_id === roomId, 'share-bye pushed to app viewer', bye);
  const endedHost = await hostRelay.waitFor((f) => f.type === 'ended', 4000);
  ok(endedHost?.message === 'Share ended.', 'relay ended for host', endedHost);
  const endedViewer = await viewerRelay.waitFor((f) => f.type === 'ended', 4000);
  ok(endedViewer?.type === 'ended', 'relay ended for viewer', endedViewer);

  // ---- recovery words -------------------------------------------------------
  console.log('recovery');
  const rs = await http('POST', '/recovery/start', { username: alice });
  ok(rs.status === 200 && rs.json?.status === 'pending', 'recovery start', rs.json);
  const ss = await http('POST', '/recovery/secret/set', { recovery_words: 'moon river stone', password: 'pass1234' }, t1);
  ok(ss.status === 200 && ss.json?.status === 'saved', 'secret set', ss.json);
  const ws1 = await http('GET', '/recovery/words/status', undefined, t1);
  ok(ws1.json?.set === true, 'words status set', ws1.json);
  const sc = await http('POST', '/recovery/secret/confirm', { username: alice, recovery_words: 'moon river stone', new_password: 'newpass1234' });
  ok(sc.status === 200 && sc.json?.status === 'confirmed' && sc.json?.effective_at > Math.floor(Date.now() / 1000), 'secret confirm (24h)', sc.json);
  const badWords = await http('POST', '/recovery/secret/confirm', { username: alice, recovery_words: 'wrong words here', new_password: 'newpass1234' });
  ok(badWords.status === 401, 'wrong words refused', badWords.json);
  const rstat = await http('GET', '/recovery/status', undefined, t1);
  ok(rstat.json?.pending === true && rstat.json?.status === 'pending', 'recovery status pending', rstat.json);
  const rc = await http('POST', '/recovery/cancel', {}, t1);
  ok(rc.status === 200 && rc.json?.status === 'cancelled', 'recovery cancel', rc.json);

  // ---- calls / TURN ---------------------------------------------------------
  console.log('calls / turn');
  const turn = await http('POST', '/calls/turn', {}, t1);
  ok(
    turn.status === 200 &&
      Array.isArray(turn.json?.ice_servers) &&
      turn.json.ice_servers.length >= 1 &&
      typeof turn.json.turn_enabled === 'boolean',
    'calls/turn returns ice servers',
    turn.json,
  );
  ok(
    (turn.json?.ice_servers ?? []).some((s: any) =>
      String(Array.isArray(s.urls) ? s.urls[0] : s.urls).startsWith('stun:'),
    ),
    'ice servers include STUN',
    turn.json?.ice_servers,
  );

  // ---- receipts REST --------------------------------------------------------
  console.log('receipts');
  const rr = await http('POST', '/receipts', { id: id1, kind: 'read', to: bob }, t1);
  ok(rr.status === 200 && rr.json?.ok === true, 'POST /receipts', rr.json);
  const readFrame = await bobWs.waitFor((f) => f.type === 'read');
  ok(readFrame?.id === id1 && readFrame?.by === bob, 'read receipt relayed', readFrame);

  // ---- username change ------------------------------------------------------
  console.log('username change');
  const newAlice = `ali.${rand}`;
  const un = await http('POST', '/users/me/username', { username: newAlice }, t1);
  ok(un.status === 200 && un.json?.username === newAlice, 'change username', un.json);
  const stillWorks = await http('GET', '/devices', undefined, t1);
  ok(stillWorks.status === 200, 'old token still valid after rename', stillWorks.json);

  // ---- avatar ---------------------------------------------------------------
  console.log('avatar');
  // Encrypted avatar only (TPE1 magic + ciphertext bytes).
  const png = new Uint8Array([0x54, 0x50, 0x45, 0x31, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const av = await fetch(`${BASE}/users/me/avatar`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', authorization: `Bearer ${t1}` },
    body: png,
  });
  const avJson = (await av.json()) as any;
  ok(av.status === 200 && avJson?.has_avatar === true, 'upload avatar', avJson);
  const avGet = await fetch(`${BASE}/users/${newAlice}/avatar`, { headers: { authorization: `Bearer ${t2}` } });
  const avBytes = new Uint8Array(await avGet.arrayBuffer());
  ok(avGet.status === 200 && avBytes[0] === 0x54, 'fetch avatar (authed)', avGet.status);
  const avAnon = await fetch(`${BASE}/users/${newAlice}/avatar`);
  ok(avAnon.status === 401, 'avatar refused without login', avAnon.status);
  const avDel = await http('DELETE', '/users/me/avatar', undefined, t1);
  ok(avDel.json?.has_avatar === false, 'delete avatar', avDel.json);

  // ---- rate limit -----------------------------------------------------------
  console.log('rate limits');
  let limited = false;
  for (let i = 0; i < 6; i++) {
    const r = await http('POST', '/register', { username: `rl${i}${rand}`, password: 'pass1234', public_key: PK });
    if (r.status === 429) {
      limited = true;
      break;
    }
  }
  ok(limited, 'register 5/h IP limit kicks in');

  // ---- cleanup --------------------------------------------------------------
  aliceWs.close();
  bobWs.close();
  hostRelay.close();
  viewerRelay.close();

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) process.exitCode = 1;
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
