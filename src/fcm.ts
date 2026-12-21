// Firebase Cloud Messaging push (replaces Rust fcm.rs).
//
// The Rust server minted an RS256 JWT from the service account's
// RSA key with the `jsonwebtoken` crate. Here the JWT is minted
// with WebCrypto:
//
//   header  = {alg:"RS256", typ:"JWT"}
//   payload = {iss: client_email, scope: FCM scope, aud: OAuth
//              token URL, iat, exp: iat+3600}
//   sig     = RSA-SHA256 (WebCrypto "RSASSA-PKCS1-v1_5")
//
// Pushes stay *data-only with HIGH priority* — no notifications
// block. Call payloads carry ttl 45 s (the hold time). FCM is a
// best-effort nudge: message content stays E2EE and is fetched
// over WebSocket when the app comes up.
//
// A token FCM answers 404/410/UNREGISTERED for is deleted from
// fcm_tokens — the DO does that, this module only reports it.

import type { Env } from './env';

const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const OAUTH_URL = 'https://oauth2.googleapis.com/token';
const FCM_URL = 'https://fcm.googleapis.com/v1/projects';

/**
 * Reserved-key guard, exactly like the Rust `sanitize_fcm_data`:
 * `from` is RENAMED to `from_user` (FCM rejects a `from` data key
 * with 400 INVALID_ARGUMENT), and message_type / collapse_key /
 * google.* / gcm.* keys are dropped. Everything else passes.
 */
function sanitizeFcmData(data: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(data)) {
    if (k === 'from') {
      out.from_user = v;
    } else if (
      k === 'message_type' ||
      k === 'collapse_key' ||
      k.startsWith('google.') ||
      k.startsWith('gcm.') ||
      k.startsWith('google_') ||
      k.startsWith('gcm_')
    ) {
      console.warn(`FCM: dropping reserved data key '${k}'`);
    } else {
      out[k] = v;
    }
  }
  return out;
}

interface ServiceAccount {
  project_id?: string;
  client_email?: string;
  private_key?: string;
}

let oauthCache: { token: string; expiresAt: number } | null = null;
const keyCache = new WeakMap<object, CryptoKey>();

function serviceAccount(env: Env): ServiceAccount {
  if (!env.FCM_SERVICE_ACCOUNT_JSON || !env.FCM_PROJECT_ID) {
    // Parity with the old fcm.rs: pushes are best-effort and the
    // server runs without them; the endpoint still reports 503.
    throw new Error('push not configured');
  }
  try {
    return JSON.parse(env.FCM_SERVICE_ACCOUNT_JSON);
  } catch {
    throw new Error('FCM_SERVICE_ACCOUNT_JSON is not valid JSON');
  }
}

/** Whether pushes are configured (health endpoint + boot log). */
export function isConfigured(env: Env): boolean {
  if (!env.FCM_SERVICE_ACCOUNT_JSON || !env.FCM_PROJECT_ID) return false;
  try {
    const sa = JSON.parse(env.FCM_SERVICE_ACCOUNT_JSON) as ServiceAccount;
    return Boolean(sa.client_email && sa.private_key);
  } catch {
    return false;
  }
}

function b64url(s: string | Uint8Array): string {
  let raw: string;
  if (typeof s === 'string') {
    raw = btoa(unescape(encodeURIComponent(s)));
  } else {
    let bin = '';
    for (let i = 0; i < s.length; i++) bin += String.fromCharCode(s[i]);
    raw = btoa(bin);
  }
  return raw.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const PEM_HEADER = '-----BEGIN PRIVATE KEY-----';
const PEM_FOOTER = '-----END PRIVATE KEY-----';

async function privateKey(sa: ServiceAccount): Promise<CryptoKey> {
  const cached = keyCache.get(sa);
  if (cached) return cached;
  const pem = sa.private_key?.replace(/\\n/g, '\n');
  if (!pem || !pem.includes(PEM_HEADER)) {
    throw new Error('service account private_key missing');
  }
  const body = pem
    .replace(PEM_HEADER, '')
    .replace(PEM_FOOTER, '')
    .replace(/\s+/g, '');
  const der = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    'pkcs8',
    der as BufferSource,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  keyCache.set(sa, key);
  return key;
}

/** RS256 JWT assertion for the service account (1-hour lifetime). */
async function signedJwt(sa: ServiceAccount): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(
    JSON.stringify({
      iss: sa.client_email,
      scope: FCM_SCOPE,
      aud: OAUTH_URL,
      iat: nowSec,
      exp: nowSec + 3600,
    }),
  );
  const signingInput = `${header}.${claims}`;
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    await privateKey(sa),
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${b64url(new Uint8Array(sig))}`;
}

async function getAccessToken(env: Env): Promise<string> {
  if (oauthCache && oauthCache.expiresAt - 60 > Date.now()) return oauthCache.token;
  const sa = serviceAccount(env);
  const res = await fetch(OAUTH_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: await signedJwt(sa),
    }),
  });
  if (!res.ok) {
    throw new Error(`FCM OAuth failed: ${res.status}`);
  }
  const data = (await res.json()) as { access_token: string; expires_in?: number };
  oauthCache = {
    token: data.access_token,
    expiresAt: Date.now() + (data.expires_in ?? 3500) * 1000,
  };
  return oauthCache.token;
}

export interface PushData {
  /** Flat string→string map; reserved FCM keys are stripped. */
  data: Record<string, string>;
  /** FCM TTL in seconds (calls: 45). */
  ttlSecs?: number;
}

export interface PushResult {
  status: 'ok' | 'invalid-token' | 'error';
}

/** Send one data-only push. Never throws on network trouble. */
export async function sendPush(
  env: Env,
  fcmToken: string,
  push: PushData,
): Promise<PushResult> {
  try {
    const sa = serviceAccount(env);
    const token = await getAccessToken(env);
    const data = sanitizeFcmData(push.data);
    // A call push is worthless after the ring window: 45s TTL so
    // FCM drops it instead of ringing for a call that already
    // ended. Data-only + HIGH priority: no `notification` object,
    // so Android never shows a generic title/body the app cannot
    // replace or clear (v1.5.1 contract).
    const isCall = (push.data.type ?? '') === 'call';
    const body: Record<string, unknown> = {
      message: {
        token: fcmToken,
        data,
        android: isCall
          ? { priority: 'HIGH', ttl: '45s' }
          : { priority: 'HIGH' },
      },
    };
    const res = await fetch(`${FCM_URL}/${sa.project_id ?? env.FCM_PROJECT_ID}/messages:send`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    if (res.ok) return { status: 'ok' };
    const text = await res.text();
    // UNREGISTERED (or 404/410) = the token is dead: the app was
    // uninstalled or the token rotated. Never retry it forever.
    if (res.status === 404 || res.status === 410 || text.includes('UNREGISTERED')) {
      return { status: 'invalid-token' };
    }
    console.error(`FCM send failed: ${res.status} ${text.slice(0, 300)}`);
    return { status: 'error' };
  } catch (e) {
    console.error('FCM send error', e);
    return { status: 'error' };
  }
}

// ---------------------------------------------------------------------------
// Payload builders (contracts shared with the Android app)
// ---------------------------------------------------------------------------

export function messagePush(fromUsername: string, preview = 'New message'): Record<string, string> {
  return {
    type: 'message',
    chat_id: `live-${fromUsername}`,
    from_user: fromUsername,
    preview,
  };
}

export function callPush(
  fromUsername: string,
  isVideo: boolean,
  callId: string,
  room: string,
): Record<string, string> {
  return {
    type: 'call',
    from_user: fromUsername,
    is_video: isVideo ? 'true' : 'false',
    call_id: callId,
    room,
    chat_id: `live-${fromUsername}`,
  };
}

export function missedCallPush(fromUsername: string, isVideo: boolean): Record<string, string> {
  return {
    type: 'missed_call',
    from_user: fromUsername,
    is_video: isVideo ? 'true' : 'false',
    chat_id: `live-${fromUsername}`,
  };
}
