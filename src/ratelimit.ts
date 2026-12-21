// Per-key rate limiting (replaces Rust ratelimit.rs).
//
// The old server kept fixed windows in one process-wide HashMap —
// "a restart clears them". Counters now live in this Durable
// Object's SQLite storage, so they survive hibernation and
// evictions (the in-memory Map lost every window on a cold start).
// One row per key; the row is overwritten when its window rolls,
// and dead keys are tiny leftovers — bounded by unique keys ever
// seen, fine at this scale. No Redis, no KV, no paid service.

import { DurableObject } from 'cloudflare:workers';
import type { Env } from './env';
import { ApiError } from './errors';

interface Bucket {
  /** Hits inside the current window. */
  c: number;
  /** Window start (ms since epoch). */
  ws: number;
}

export class RateLimit extends DurableObject<Env> {
  constructor(state: DurableObjectState, env: Env) {
    super(state, env);
  }

  /** JSON RPC used by rateLimit() and the relay's relay-join gate. */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname === '/allow') {
      const body = (await request.json()) as {
        key: string;
        max: number;
        windowSec: number;
      };
      return Response.json({
        ok: await this.allow(body.key, body.max, body.windowSec),
      });
    }
    return new Response('not found', { status: 404 });
  }

  /** Returns true when the request is allowed, false when limited. */
  async allow(key: string, max: number, windowSec: number): Promise<boolean> {
    const now = Date.now();
    const rowKey = `b:${key}`;
    const entry = await this.ctx.storage.get<Bucket>(rowKey);
    if (!entry || now - entry.ws > windowSec * 1000) {
      await this.ctx.storage.put(rowKey, { c: 1, ws: now });
      return true;
    }
    if (entry.c < max) {
      entry.c += 1;
      await this.ctx.storage.put(rowKey, entry);
      return true;
    }
    return false;
  }
}

/**
 * Check a limit, throwing 429 with the same message style as the
 * Rust server: "too many {what} attempts — try again later".
 */
export async function rateLimit(
  env: Env,
  key: string,
  max: number,
  windowSec: number,
  what: string,
): Promise<void> {
  const stub = env.RATE_LIMIT.get(env.RATE_LIMIT.idFromName('ratelimit'));
  const res = await stub.fetch(
    new Request('https://rl/allow', {
      method: 'POST',
      body: JSON.stringify({ key, max, windowSec }),
    }),
  );
  const { ok } = (await res.json()) as { ok: boolean };
  if (!ok) {
    throw ApiError.tooManyRequests(`too many ${what} attempts — try again later`);
  }
}

/**
 * The real client IP for rate-limit keys.
 *
 * On Cloudflare the edge sets CF-Connecting-IP to the actual
 * client; earlier entries of X-Forwarded-For can be client-spoofed
 * and are only a fallback (the Rust server read the last XFF entry
 * behind Render's proxy — same idea, better header here).
 */
export function clientIp(headers: Headers): string {
  const cf = headers.get('cf-connecting-ip')?.trim();
  if (cf) return cf;
  const xff = headers.get('x-forwarded-for');
  if (xff) {
    const last = xff.split(',').pop()?.trim();
    if (last) return last;
  }
  return 'unknown';
}
