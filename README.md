# tabut-server (Cloudflare Workers port)

End-to-end encrypted messaging relay — a port of
[`masudibnbelat/tabut-server`](https://github.com/masudibnbelat/tabut-server)
(Rust / axum / Render) to **TypeScript / Hono / Cloudflare Workers**.

The wire protocol, REST surface, error strings and rate limits are
kept identical to the Rust server; only the runtime underneath
changed. See [Deviations](#deviations-from-the-rust-server) for the
few intentional differences.

| | Rust (original) | This port |
|---|---|---|
| HTTP | axum | Hono |
| Runtime | tokio on Render (Docker) | Cloudflare Workers |
| Database | SQLite file (`data/tabut.db`) | D1 (`migrations/0001..0003` — **no message tables**) |
| Media | `data/media/` folder | MediaStore Durable Objects (SQLite, ×16 shards) — **no R2**, so no payment method is needed to deploy |
| WebSockets | one actor per socket | Durable Objects (hibernation API) |
| Presence / offline queue | in-process `DashMap` | `INBOX` DO (one per user) |
| Share relay rooms | in-process registry | `ShareHub` + `ShareRoom` DOs |
| Rate limits | in-memory `DashMap` | `RateLimit` DO (fixed window) |
| Background tasks | tokio interval + delayed jobs | Cron Trigger + DO Alarms |

## Quick start (local)

```bash
npm install
cp .dev.vars.example .dev.vars   # or just: echo 'TOKEN_SECRET='$(openssl rand -hex 32) > .dev.vars
npm run db:local                 # apply migrations to local D1
npm run dev                      # wrangler dev → http://localhost:8787
```

Verification:

```bash
npm run typecheck    # tsc --noEmit
npm test             # vitest unit tests (auth, errors, fcm payloads)
npm run smoke        # E2E smoke against a running `npm run dev`
```

The smoke suite covers REST shapes, the `/ws` live relay
(zero-storage messages + media, receipts, typing, presence,
pending calls), groups, stories, chunked media, the share relay
(handshake, binary role byte, revoke → `share-bye`), recovery,
QR linking and the register rate limit.

## Deploy

```bash
npx wrangler login
npx wrangler d1 create tabut          # paste the id into wrangler.jsonc
npm run db:remote                     # apply migrations to production D1
# No R2 bucket: file bytes live in MediaStore Durable Objects,
# so a card-free Cloudflare account can deploy this as-is.

npx wrangler secret put TOKEN_SECRET            # openssl rand -hex 32  (required)
npx wrangler secret put TURN_KEY_API_TOKEN      # optional — Cloudflare Realtime TURN
# also set the non-secret TURN_KEY_ID var in wrangler.jsonc
npx wrangler secret put BACKUP_KEY              # optional — daily D1→MediaStore backup
# BACKUP_KEY = openssl rand -hex 32
npx wrangler secret put FCM_PROJECT_ID          # optional — push
npx wrangler secret put FCM_SERVICE_ACCOUNT_JSON

npm run deploy
```

Runs on the **Free plan** too — see [Running on the Free plan](#running-on-the-free-plan).

## Bindings & configuration

| Name | Kind | Purpose |
|---|---|---|
| `DB` | D1 | users, keys/devices, groups, stories, missed calls, presence, shares — **no message content** (0003) |
| `MEDIA_STORE` | DO (×16 shards) | file bytes: `media/` blobs, `avatars/`, `group-avatars/`, `stories/`, `tmp/` upload staging, `backups/` snapshots |
| `INBOX` | DO (per user) | `/ws` sockets, presence, live delivery + media relay, pending calls, alarm jobs |
| `RELAY_HUB` | DO (singleton) | `/relay/share` handshake + routing to rooms |
| `SHARE_ROOM` | DO (per room) | binary frame fan-out, host grace, revoke |
| `RATE_LIMIT` | DO (per key) | fixed-window counters |
| `TOKEN_SECRET` | secret | HMAC key for the 30-day session tokens (required) |
| `TURN_KEY_ID` / `TURN_KEY_API_TOKEN` | var + secret | Cloudflare Realtime TURN — `POST /calls/turn` mints short-lived ICE credentials |
| `BACKUP_KEY` | secret (optional) | AES-256 key for the daily encrypted D1 → MediaStore snapshot |
| `FCM_*` | secret | Firebase HTTP v1 data-only push (HIGH priority) |
| `GITHUB_RELEASE_REPO` | var | `GET /app/latest` release source (default `masudibnbelat/tabut`) |

## Architecture notes

* **Upgrades bypass Hono.** `fastPath()` in `src/index.ts` handles
  `GET /ws` and `GET /relay/share` before any middleware and forwards
  the **original `Request` verbatim** to the target Durable Object —
  reconstructing the request (even with identical headers) severs
  workerd's WebSocket plumbing. The DO re-verifies the token from the
  query, creates the `WebSocketPair`, calls
  `ctx.acceptWebSocket(server)` (hibernation API) and returns the
  `101` with the client half; the Worker passes that response through
  untouched.
* **Hibernation.** Sockets survive DO eviction; state lives in
  `ws.deserializeAttachment()` (`connId`, `deviceId`, role flags) and
  the per-user registry is rebuilt lazily from `getWebSockets()` on
  wake. Alarms re-arm on wake for the same reason.
* **Jobs.** Delayed work (45 s call ring, 24 h recovery expiry,
  600 s share-host grace) is a single earliest deadline alarm per DO.
* **Cron.** `0 * * * *` runs the janitor (expired missed calls and
  orphaned media, 30-day inactive accounts, expired stories and
  share sessions) — zero-storage means there are no message rows.
* **FCM.** OAuth RS256 JWT minted with WebCrypto from the service
  account; pushes are data-only and best-effort — a push failure never
  breaks message delivery.
* **Calls = peer-to-peer WebRTC + Cloudflare TURN** (no SFU, no
  service outside Cloudflare). `POST /calls/turn` mints short-lived
  STUN/TURN ICE credentials from Cloudflare Realtime
  (`rtc.live.cloudflare.com`); the app negotiates over the existing
  `/ws` `signal` frames and streams **peer-to-peer with DTLS-SRTP**
  — even relayed TURN packets are opaque to Cloudflare, so call
  audio/video/screen is end-to-end encrypted. Without a TURN key
  configured the endpoint answers STUN-only (`turn_enabled:false`).

## Rate limits

| Endpoint | Limit |
|---|---|
| `POST /register` | 5 / hour / IP |
| `POST /login`, `POST /auth/user-form` | 10 / 600 s |
| `POST /link/start` | 120 / hour |
| `GET /link/status` | 600 / min |
| `POST /link/approve`, `POST /devices/:id/approve` | 30 / min |
| `POST /devices/register` | 10 / hour |
| `POST /prekeys`, profile/exists/pubkey/presence reads | 30 / min |
| recovery start/verify, words set, secret set, account delete | 5 / hour |
| `POST /share/create` | 10 / hour |
| `POST /share/join` | 10 / 600 s |
| relay join | 60 / 600 s per room |
| `GET /share/info` | 30 / 600 s |
| `POST /calls/turn` | 30 / 600 s per user |

## Constants

Recovery window 24 h · stories 24 h (text ≤ 200 chars) · missed
calls & orphaned media TTL 7 days · **messages: never stored** ·
account inactivity 30 days · tokens 30 days ·
avatars ≤ 512 KB · images ≤ 16 MB, videos ≤ 100 MB, chunks ≤ 10 MB ·
link TTL 600 s · call ring 45 s · share host grace 600 s · delayed
push 20 s · max 10 devices · groups ≤ 50 members · PBKDF2
100 000 iterations (Workers runtime ceiling).

## Zero-storage relay (migration 0003)

The database **cannot hold a chat message**: `envelopes`,
`pending_device_envelopes`, `sent_envelopes` and
`delivery_receipts` were dropped in `0003_zero_storage.sql`. The
server is a live postman only.

| Still stored server-side | Why |
|---|---|
| accounts, identity keys, prekeys, devices | E2EE bootstrapping |
| group membership / invites / nicknames | routing metadata |
| **stories** (24 h, `key_envelope` E2EE) + avatars | the one content store (broadcasts) — public by design for avatars |
| `missed_calls` (7 d) | who called while you were offline |
| FCM tokens, presence, share-room metadata, recovery requests | wakeups + routing |
| daily encrypted D1→MediaStore snapshot | your own `BACKUP_KEY`, covers only the rows above |

**Wire contract (the app must follow):**

1. **Send to an offline user** → server answers `queued` and stores
   nothing (a content-free FCM nudge goes to the recipient). The
   sender keeps the envelope in a **local outbox** and retries the
   same frame (same `id`) until a `delivered` receipt arrives.
   `sent` = forwarded to a live socket right now.
2. **No server dedup** — the recipient dedups on the frame `id`
   (= the client's `client_msg_id`); retries reuse it.
3. **Receipts are live-only** — if the original sender is offline
   the receipt is dropped; their outbox retry will pick it up on a
   later attempt.
4. **Group sends** answer `{sent_to, pending}` — retry the POST
   with the same envelope `mid` until `pending` is 0; the `mid`
   becomes the frame id so recipients dedup retries.
5. **Chat files ride the WebSocket**, never stored:
   `media_start {to, mid, kind, size, name}` → `media_started`
   (or `media_pending` = recipient offline: keep the file and
   retry) → binary frames (≤ 1 MB each) → `media_end {mid}` →
   `media_ended` / `media_pending`. One active transfer per
   socket; if the peer dies mid-transfer the sender gets
   `media_pending` and restarts the whole file.
6. **Lost phone = lost messages** (there is no server copy), and
   a recipient who never opens the app never receives the message
   — that is the trade this mode makes.

## E2EE summary

The server is a postman, never a reader — what each feature
exposes:

| Feature | End-to-end encrypted? |
|---|---|
| Text messages | ✅ Signal-style per-device envelopes (`e2ee2.`/`e2ee3.`); **zero-storage**: not even ciphertext is kept — live relay only, sender's outbox retries; pushes carry no content |
| Chat photo / video / voice / document | ✅ **zero-storage (v2.3.0)**: encrypted chunks ride the live WebSocket relay (`media_start` → binary → `media_end` → recipient `media_ack` after saving locally); the sender's outbox holds the file and retries until acked. No download endpoint exists. MediaStore holds only story (24 h) and avatar ciphertext |
| Stories (text/photo/video) | ✅ sealed `e2eeg1.` `key_envelope` is mandatory (text + media key inside); a story without one is refused, stored text stays empty |
| Screen / camera / mic share | ✅ every relay frame is AES-GCM with a key derived from the share password (client side); the server only routes |
| Calls (audio/video/screen) | ✅ peer-to-peer DTLS-SRTP; even the TURN relay sees only encrypted packets |
| Call signaling metadata | ❌ necessarily visible: who calls whom, ring state, `kind`/`room`/`isVideo`. SDP can be encrypted by the app inside `payload` — the server never parses it |
| Avatars / group photos | ✅ `TPE1` encrypted upload is mandatory (plaintext refused); reading needs a login (group photo: members only), keys travel over E2EE control messages |
| Delivery metadata | ❌ who talks to whom and when — inherent to any relay |

## Zero-storage chat media (v2.3.0)

Chat files are never stored on the server. The sender encrypts
the file on-device, streams ciphertext chunks over the live
relay, and keeps the file in its local outbox until the
recipient's device sends `media_ack` (saved locally) — offline
recipients simply get it on the next retry when both are
online, exactly like zero-storage messages. The recipient
saves the decrypted file in local storage/SQLite, so it stays
viewable offline forever. Trade-off: if the sender's phone or
app data is lost before delivery, the file is lost with it;
group files are relayed per member.

Stored ciphertext remains only where live delivery cannot
work: stories (24 h, audience may be offline; unclaimed
staging dies in 1 h), avatars/group photos (fetched any time),
and the optional encrypted daily backup.

## Privacy hardening (v2.2.1)

Leak audit fixes, all fail-closed:

* Avatar/group-photo reads need a login (group: members only);
  plaintext photo uploads are refused — `TPE1` ciphertext only.
* Stories without a sealed `e2eeg1.` key envelope are refused;
  no readable story text is ever stored.
* Share passwords never reach the server in any form: create,
  join, info and the relay handshake accept only the SHA-256
  blind token. The old server-generated-password fallback and
  legacy `?pwd=` links are removed.
* Profile, presence, username-exists and public-key lookups
  need a login. Presence broadcasts go only to contacts who
  sent a `watch` frame naming you (migration 0004), never to
  every online account.
* `?token=` is accepted only for `/media/` downloads; every
  other route needs the Authorization header.
* `ALLOWED_ORIGINS` var pins browser CORS when set.

What the server still necessarily sees (metadata): who talks
to whom and when, group membership, presence of watched
contacts, missed-call records, file sizes/kinds, and FCM push
payloads carry the sender username (Google sees that; message
content never rides a push).

## Deviations from the Rust server

1. **Malformed JSON → `400 {"error":"invalid JSON body"}`** (axum
   answered `422`). Every other error keeps the Rust status + exact
   message.
2. **No `4408` close code.** The Workers runtime answers WebSocket
   protocol pings itself; liveness is registry membership and
   `device.last_seen_at` updates on connect / text frames.
3. **Passwords use PBKDF2-HMAC-SHA256** instead of Argon2id, at
   **100 000 iterations** — the Workers WebCrypto hard ceiling
   (the runtime refuses higher counts on every plan). `$argon2…`
   hashes are recognised but never verify — see below.
4. **Calls are peer-to-peer WebRTC + Cloudflare TURN**, not an SFU —
   the LiveKit dependency is gone (see architecture).
5. **Runs on the Free plan** (Durable Objects use the SQLite
   backend) — see "Running on the Free plan" for the limits that
   shape the code.

## Running on the Free plan

The port targets the **Workers Free plan** — every Cloudflare
product it touches has a free tier (Workers, D1, Durable
Objects, STUN, TURN up to the shared 1,000 GB/month Realtime
egress tier) — and none of them needs a payment method, which
is why file storage is MediaStore Durable Objects and not R2
(R2's free tier still requires a card on file to switch on).
Free-plan file storage is 5 GB total across all Durable
Objects; media expires after 7 days and stories after 24
hours, so personal-scale use stays well inside it. The limits that shape the code:

| Free-plan limit | How the code lives with it |
|---|---|
| 100 000 requests/day (Workers + DO + WS messages) | hibernating sockets (no idle billing), FCM pushes are best-effort, cron is hourly |
| 10 ms CPU per invocation | PBKDF2 pinned to the runtime ceiling (100 k ≈ 20 ms — occasional logins ride the isolate's flexibility; tokens last 30 days, so logins are rare). No hot loops on the request path |
| 50 subrequests per invocation | presence fan-out / group fan-out swallow per-target errors — a slow or missing peer degrades, never 500s |
| D1: 100 k rows written/day, 5 M read/day | zero-storage: chat writes no rows at all; only receipts/presence/keys/metadata |
| D1: 500 MB/database | no message tables + 7-day missed/media TTLs keep it tiny |
| DO: SQLite backend only | `wrangler.jsonc` already uses `new_sqlite_classes` |
| Bundle ≤ 3 MB compressed | this bundle is a few hundred KB |
| Cron: 10 ms CPU per run | the daily encrypted snapshot (03:00 UTC) is a separate invocation from the hourly janitor, so neither eats the other's budget |

Going over a Free limit **fails the operation** (error 1102 for
CPU, 1027 for requests) until 00:00 UTC — it is never billed.

## Backups (daily D1 → MediaStore snapshot)

The Rust server's hourly encrypted GitHub backup was dropped (no
service outside Cloudflare). In its place a **daily 03:00 UTC
cron** serialises every D1 table, encrypts it with AES-256-GCM
under `BACKUP_KEY` and stores `backups/d1-<timestamp>.enc` in MediaStore — newest 7
kept. Everything stays inside your Cloudflare account.

```bash
npx wrangler secret put BACKUP_KEY        # openssl rand -hex 32
```

Restore a snapshot:

```bash
BACKUP_KEY=<64 hex> npx tsx scripts/decrypt-backup.ts backups/d1-....enc > snapshot.json
# then import snapshot.json into a fresh D1 (wrangler d1 execute …)
```

Without `BACKUP_KEY` the cron logs a warning and skips — nothing
else breaks. For a true offsite copy, download a snapshot now and then —
MediaStore lives in the same account as the database it backs up.

## Migrating from the Rust server

* **Schema** — `migrations/0001_init.sql` matches the Rust DDL
  column-for-column; `wrangler d1 migrations apply` is enough for a
  fresh database.
* **Passwords** — Argon2id hashes cannot be verified on Workers.
  Copy the rows, then either force a password reset on first login or
  re-hash on the next successful login from another factor. Recovery
  words / DOB hashes are PBKDF2 in both versions if the Rust server
  was already on the current schema.
* **Tokens** — the wire format is unchanged
  (`b64url(uid).b64url(exp).b64url(HMAC-SHA256(secret,"uid.exp"))`),
  so keeping the old `TOKEN_SECRET` value keeps sessions valid.
* **Media** — re-upload `data/media/` files under the same keys
  (`media/…`, `avatars/…`, `group-avatars/…`, `stories/…`) through
  the MediaStore helpers in `src/durable/media-store.ts`.
* **Presence / sockets** — nothing to migrate: the Rust server's
  in-memory maps restart empty, and so do the DOs.
* **Calls** — the LiveKit room path is gone. The app must switch
  to raw peer-to-peer WebRTC: fetch ICE servers from
  `POST /calls/turn`, negotiate offer/answer/ICE over the existing
  `/ws` `signal` frames (the server forwards `payload` opaquely —
  only `kind`, `room` and `isVideo` are read for ring handling, so
  the SDP can ride inside an encrypted field), and stream with
  DTLS-SRTP. TURN credentials live 6 h; refresh with another
  `POST /calls/turn` on long sessions.

## Project layout

```
migrations/0001_init.sql   D1 schema (authoritative)
migrations/0002_missed_calls.sql  typed missed-call rows
migrations/0003_zero_storage.sql  drops all message tables
src/index.ts               Hono app + upgrade fastPath + cron
src/routes/                REST handlers (per Rust handler module)
src/durable/inbox.ts       per-user DO: /ws, presence, delivery, calls
src/durable/share-room.ts  ShareHub + ShareRoom DOs (share relay)
src/durable/media-store.ts MediaStore DOs — file bytes, no R2 (v2.2.0)
src/ratelimit.ts           RateLimit DO
src/auth.ts, db.ts, fcm.ts, cron.ts, env.ts, errors.ts
src/share_viewer.html      browser share viewer (GET /share/:roomId)
scripts/smoke.ts           E2E smoke (npm run smoke)
test/                      vitest unit tests (npm test)
MULTIDEVICE.md             device pairing / QR link protocol
```
