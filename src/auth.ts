// Auth helpers (replaces Rust auth.rs).
//
//   * Passwords / recovery words / DOB: PBKDF2-HMAC-SHA256 via
//     WebCrypto. The old server used Argon2id — Workers cannot run
//     Argon2 inside its CPU budget, and an Argon2 hash can be
//     recognised here but never verified (see verifySecret), so a
//     database migrated from the Rust server needs fresh password
//     hashes (see README → "Migrating from the Rust server").
//   * Tokens: hand-rolled HMAC-SHA256, same wire format as before:
//       base64url(user_id) "." base64url(expires_unix) "." base64url(hmac)
//     where hmac = HMAC-SHA256(secret, "user_id.expires"), 30-day
//     lifetime, constant-time comparison via crypto.subtle.verify.
//   * No paid auth service, no JWT provider — zero-cost rule.

import { ApiError } from './errors';

export const TOKEN_TTL_SECS = 30 * 24 * 60 * 60; // 30 days

// PBKDF2 iterations — 100,000 is the Workers runtime's HARD
// WebCrypto ceiling: workerd refuses higher counts outright
// ("iteration counts above 100000 are not supported"), on every
// plan, so anything above this fails in production even though
// local dev tolerates it. The count is stored inside every hash,
// so it can be lowered without breaking existing rows. On the
// Free plan each hash costs ~20 ms CPU against the 10 ms budget —
// occasional logins ride the isolate's flexibility; see README →
// "Running on the Free plan".
export const PBKDF2_ITERATIONS = 100_000;

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------------------------------------------------------------------------
// Base64 helpers (envelopes use STANDARD, tokens use URL-safe no-pad)
// ---------------------------------------------------------------------------

export function b64encode(bytes: Uint8Array | ArrayBuffer): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

export function b64decode(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64urlEncode(bytes: Uint8Array | ArrayBuffer | string): string {
  const raw =
    typeof bytes === 'string'
      ? btoa(unescape(encodeURIComponent(bytes)))
      : b64encode(bytes);
  return raw.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(s: string): Uint8Array {
  const std = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = std.length % 4 === 0 ? '' : '='.repeat(4 - (std.length % 4));
  return b64decode(std + pad);
}

/** base64 of a UTF-8 string, standard alphabet (envelope encoding). */
export function b64encodeString(s: string): string {
  return b64encode(enc.encode(s));
}

export function b64decodeString(s: string): string {
  return dec.decode(b64decode(s));
}

export function hexEncode(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

// ---------------------------------------------------------------------------
// Validation (username rules identical to the Rust server)
// ---------------------------------------------------------------------------

/** 4-32 chars, lowercase letters/digits/dot/underscore, no leading digit. */
export function validateUsername(username: string): void {
  if (username.length < 4 || username.length > 32) {
    throw ApiError.badRequest('username must be 4-32 characters long');
  }
  if (/^[0-9]/.test(username)) {
    throw ApiError.badRequest('username must not start with a digit');
  }
  if (!/^[a-z0-9._]+$/.test(username)) {
    throw ApiError.badRequest(
      'username may only contain lowercase letters, digits, dot and underscore',
    );
  }
}

export function validatePassword(password: string): void {
  const n = [...password].length;
  if (n < 4) {
    throw ApiError.badRequest('password must be at least 4 characters long');
  }
  if (n > 128) {
    throw ApiError.badRequest('password is too long');
  }
}

// ---------------------------------------------------------------------------
// PBKDF2 hashing — passwords, recovery words, DOB, share tokens
// ---------------------------------------------------------------------------

async function pbkdf2Bits(
  value: string,
  salt: Uint8Array,
  iterations: number,
): Promise<ArrayBuffer> {
  const key = await crypto.subtle.importKey('raw', enc.encode(value), 'PBKDF2', false, [
    'deriveBits',
  ]);
  return crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: salt as BufferSource, iterations, hash: 'SHA-256' },
    key,
    256,
  );
}

/** `pbkdf2-sha256$<iterations>$<b64url salt>$<b64url hash>`. */
export async function hashSecret(value: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await pbkdf2Bits(value, salt, PBKDF2_ITERATIONS);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${b64urlEncode(salt)}$${b64urlEncode(bits)}`;
}

/**
 * Constant-time verification against a stored hash. Returns false
 * (never throws) when the value simply does not match — including
 * for legacy Argon2id hashes, which Workers cannot compute: those
 * accounts must re-register (README → migration notes).
 */
export async function verifySecret(value: string, storedHash: string): Promise<boolean> {
  try {
    if (!storedHash.startsWith('pbkdf2-sha256$')) return false; // incl. $argon2…
    const parts = storedHash.split('$');
    if (parts.length !== 4) return false;
    const iterations = parseInt(parts[1], 10);
    if (!Number.isFinite(iterations) || iterations < 1) return false;
    const salt = b64urlDecode(parts[2]);
    const expected = b64urlDecode(parts[3]);
    const actual = new Uint8Array(
      await pbkdf2Bits(value, salt, iterations), // PBKDF2 has no subtle.verify
    );
    // Constant-time compare so a timing probe cannot brute-force
    // the hash byte by byte.
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
    return diff === 0;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Share (blind-auth) credentials
// ---------------------------------------------------------------------------

/** Auth token for a share password: SHA-256 hex of the password. */
export async function shareAuthToken(password: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(password.trim()));
  return hexEncode(new Uint8Array(digest));
}

/**
 * Verify a share credential against the stored hash. Accepts the
 * blind token (new clients) or the raw password (old clients).
 */
export async function verifyShare(
  token: string | null | undefined,
  password: string | null | undefined,
  storedHash: string,
): Promise<boolean> {
  const t = token?.trim();
  if (t) {
    if (await verifySecret(t, storedHash)) return true;
  }
  const pw = password?.trim();
  if (pw) {
    if (await verifySecret(await shareAuthToken(pw), storedHash)) return true;
    if (await verifySecret(pw, storedHash)) return true; // legacy sessions
  }
  return false;
}

// ---------------------------------------------------------------------------
// Recovery words (1-3 user-chosen words, normalised)
// ---------------------------------------------------------------------------

/** Lowercase, trim, collapse whitespace runs to one space. */
export function normalizeRecoveryWords(value: string): string {
  return value
    .split(/\s+/)
    .map((w) => w.toLowerCase())
    .filter((w) => w.length > 0)
    .join(' ');
}

export function validateRecoveryWords(normalized: string): void {
  const count = normalized.split(' ').filter((w) => w.length > 0).length;
  if (count < 1 || count > 3) {
    throw ApiError.badRequest('recovery words must be 1-3 words');
  }
  const n = [...normalized].length;
  if (n < 3 || n > 64) {
    throw ApiError.badRequest('recovery words must be 3-64 characters');
  }
}

// ---------------------------------------------------------------------------
// Session tokens (HMAC-SHA256, same format as the Rust server)
// ---------------------------------------------------------------------------

const hmacKeyCache = new Map<string, CryptoKey>();

async function hmacKey(secret: string): Promise<CryptoKey> {
  let key = hmacKeyCache.get(secret);
  if (!key) {
    key = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify'],
    );
    hmacKeyCache.set(secret, key);
  }
  return key;
}

export async function issueToken(
  secret: string,
  userId: string,
): Promise<[string, number]> {
  const expiresAt = Math.floor(Date.now() / 1000) + TOKEN_TTL_SECS;
  const payload = `${userId}.${expiresAt}`;
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(payload));
  const token = `${b64urlEncode(userId)}.${b64urlEncode(String(expiresAt))}.${b64urlEncode(sig)}`;
  return [token, expiresAt];
}

/** Verify a token. Returns the user_id or throws 401. */
export async function verifyToken(secret: string, token: string): Promise<string> {
  const parts = token.split('.');
  if (parts.length !== 3) throw ApiError.unauthorized('invalid token');
  let userId: string;
  let expiresAt: number;
  try {
    userId = dec.decode(b64urlDecode(parts[0]));
    expiresAt = parseInt(dec.decode(b64urlDecode(parts[1])), 10);
    if (!Number.isFinite(expiresAt)) throw new Error('bad expiry');
  } catch {
    throw ApiError.unauthorized('invalid token');
  }
  if (expiresAt < Math.floor(Date.now() / 1000)) {
    throw ApiError.unauthorized('token expired — log in again');
  }
  const payload = `${userId}.${expiresAt}`;
  let ok: boolean;
  try {
    ok = await crypto.subtle.verify(
      'HMAC',
      await hmacKey(secret),
      b64urlDecode(parts[2]) as BufferSource,
      enc.encode(payload),
    );
  } catch {
    ok = false;
  }
  if (!ok) throw ApiError.unauthorized('invalid token');
  return userId;
}

/**
 * Authenticate from `Authorization: Bearer <token>` or `?token=`.
 * Used by every protected endpoint (Rust handlers::require_auth).
 */
export async function requireAuth(
  secret: string,
  headers: Headers,
  query: URLSearchParams,
): Promise<string> {
  const auth = headers.get('authorization');
  const bearer =
    auth && auth.startsWith('Bearer ') ? auth.slice('Bearer '.length).trim() : null;
  const token = bearer || query.get('token');
  if (!token) throw ApiError.unauthorized('missing token — log in first');
  return verifyToken(secret, token);
}

// ---------------------------------------------------------------------------
// Random credential generators
// ---------------------------------------------------------------------------

const ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** URL-safe random string of `len` chars (device ids, room ids…). */
export function randomToken(len: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  let out = '';
  for (let i = 0; i < len; i++) out += ALPHABET[bytes[i] % ALPHABET.length];
  return out;
}

/** 16 alphanumeric chars (group invite codes). */
export function randomInviteCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < 16; i++) out += abc[bytes[i] % abc.length];
  return out;
}
