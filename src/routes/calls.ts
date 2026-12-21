// WebRTC ICE credentials (replaces the LiveKit path of Rust
// calls.rs — Cloudflare-only, no service outside Cloudflare).
//
// POST /calls/turn (authed) — returns STUN + Cloudflare Realtime
// TURN iceServers for peer-to-peer calls. The media plane NEVER
// touches this server or any SFU: the app negotiates over the
// existing /ws `signal` frames (offer/answer/ICE) and streams
// peer-to-peer with DTLS-SRTP — TURN only relays packets it
// cannot decrypt (Cloudflare documents exactly that), so call
// audio/video/screen is end-to-end encrypted even on the relay
// path. Cloudflare STUN is free & unlimited; TURN is free up to
// the shared 1,000 GB/month Realtime egress tier.
//
// Config (Cloudflare Dashboard → Realtime → TURN Server → Create):
//   TURN_KEY_ID          var — the TURN key id (not secret)
//   TURN_KEY_API_TOKEN   secret — the API token shown once
// Without both the endpoint still answers (STUN-only, direct
// connections still work on open NATs) with turn_enabled:false.

import type { Context } from 'hono';
import { ApiError } from '../errors';
import { requireAuth } from './handlers';
import { rateLimit } from '../ratelimit';

/** Cloudflare caps TURN credentials at 48 h; 6 h covers the
 * longest realistic call and limits abuse if a credential leaks.
 * The app refreshes via another POST before it expires. */
const TURN_TTL_SECS = 6 * 3600;

interface IceServer {
  urls: string[];
  username?: string;
  credential?: string;
}

interface TurnMintResponse {
  ice_servers: IceServer[];
  turn_enabled: boolean;
  expires_at: number;
}

/** STUN-only answer used when no TURN key is configured. */
function stunOnly(expiresAt: number): TurnMintResponse {
  return {
    ice_servers: [{ urls: ['stun:stun.cloudflare.com:3478'] }],
    turn_enabled: false,
    expires_at: expiresAt,
  };
}

export async function turnIce(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  // Each mint calls the Cloudflare Realtime API — keep a per-user
  // lid on it (the app needs one per call / refresh, not per frame).
  await rateLimit(c.env, `calls-turn:${userId}`, 30, 600, 'TURN credential');

  const expiresAt = Math.floor(Date.now() / 1000) + TURN_TTL_SECS;
  const keyId = c.env.TURN_KEY_ID ?? '';
  const apiToken = c.env.TURN_KEY_API_TOKEN ?? '';
  if (keyId === '' || apiToken === '') {
    // Not configured: same-LAN / open-NAT peers still connect
    // directly via STUN; the app sees turn_enabled:false.
    return Response.json(stunOnly(expiresAt));
  }

  const res = await fetch(
    `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`,
    {
      method: 'POST',
      headers: {
        authorization: `Bearer ${apiToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ ttl: TURN_TTL_SECS }),
    },
  );
  if (!res.ok) {
    console.error(`TURN credential API failed: ${res.status} ${res.statusText}`);
    throw ApiError.serviceUnavailable('TURN credentials are temporarily unavailable');
  }
  const data = (await res.json()) as { iceServers?: IceServer[] };
  const iceServers = data.iceServers;
  if (!Array.isArray(iceServers) || iceServers.length === 0) {
    console.error('TURN credential API returned no iceServers');
    throw ApiError.serviceUnavailable('TURN credentials are temporarily unavailable');
  }
  // Pass Cloudflare's RTCIceServer array straight through — the
  // app feeds it to new RTCPeerConnection({ iceServers }).
  return Response.json({
    ice_servers: iceServers,
    turn_enabled: true,
    expires_at: expiresAt,
  } satisfies TurnMintResponse);
}
