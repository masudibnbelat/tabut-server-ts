// Unit tests for src/auth.ts — tokens, password hashing,
// validation, recovery words, share credentials.
import { describe, expect, it } from 'vitest';
import {
  PBKDF2_ITERATIONS,
  TOKEN_TTL_SECS,
  b64decodeString,
  b64encodeString,
  b64urlDecode,
  b64urlEncode,
  hashSecret,
  issueToken,
  normalizeRecoveryWords,
  randomInviteCode,
  randomToken,
  requireAuth,
  shareAuthToken,
  validatePassword,
  validateRecoveryWords,
  validateUsername,
  verifySecret,
  verifyShare,
  verifyToken,
} from '../src/auth';
import { ApiError } from '../src/errors';

const SECRET = 'test-secret-at-least-16-chars';

describe('base64 helpers', () => {
  it('round-trips standard base64 (envelope encoding)', () => {
    const s = 'héllo — envelope ✓';
    expect(b64decodeString(b64encodeString(s))).toBe(s);
  });

  it('round-trips base64url without padding (tokens)', () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0x00, 0x10]);
    const enc = b64urlEncode(bytes);
    expect(enc).not.toMatch(/[+/=]/);
    expect(Array.from(b64urlDecode(enc))).toEqual([0xfb, 0xff, 0x00, 0x10]);
  });
});

describe('validateUsername', () => {
  it('accepts the documented shape (4-32, lowercase, dot/underscore)', () => {
    expect(() => validateUsername('alice.5x')).not.to.throw();
    expect(() => validateUsername('a_b.cd0')).not.to.throw();
  });

  it('rejects length, leading digit and case', () => {
    expect(() => validateUsername('abc')).toThrow(ApiError);
    expect(() => validateUsername('0name')).toThrow('must not start with a digit');
    expect(() => validateUsername('A'.repeat(33))).toThrow('4-32');
    expect(() => validateUsername('UPPER')).toThrow('lowercase');
    expect(() => validateUsername('has space')).toThrow('lowercase');
  });
});

describe('validatePassword', () => {
  it('enforces 4..128 characters (unicode-aware)', () => {
    expect(() => validatePassword('pass')).not.to.throw();
    expect(() => validatePassword('abc')).toThrow('at least 4');
    expect(() => validatePassword('x'.repeat(129))).toThrow('too long');
  });
});

describe('hashSecret / verifySecret', () => {
  it('produces the pbkdf2-sha256$iter$salt$hash format and verifies', async () => {
    const h = await hashSecret('hunter22');
    expect(h.startsWith(`pbkdf2-sha256$${PBKDF2_ITERATIONS}$`)).toBe(true);
    expect(await verifySecret('hunter22', h)).toBe(true);
    expect(await verifySecret('wrong-pass', h)).toBe(false);
  });

  it('never verifies legacy Argon2 hashes (Workers cannot compute them)', async () => {
    expect(await verifySecret('anything', '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA')).toBe(
      false,
    );
  });

  it('returns false for malformed stored hashes instead of throwing', async () => {
    expect(await verifySecret('x', 'pbkdf2-sha256$not-enough')).toBe(false);
    expect(await verifySecret('x', '')).toBe(false);
    expect(await verifySecret('x', 'pbkdf2-sha256$0$bad$bad')).toBe(false);
  });
});

describe('session tokens', () => {
  it('issues a 3-part token that verifies back to the user id', async () => {
    const [token, expiresAt] = await issueToken(SECRET, 'user-123');
    expect(token.split('.')).toHaveLength(3);
    expect(expiresAt).toBeGreaterThan(Math.floor(Date.now() / 1000));
    expect(expiresAt).toBeLessThanOrEqual(
      Math.floor(Date.now() / 1000) + TOKEN_TTL_SECS + 1,
    );
    await expect(verifyToken(SECRET, token)).resolves.toBe('user-123');
  });

  it('rejects a token signed with a different secret', async () => {
    const [token] = await issueToken(SECRET, 'user-123');
    await expect(verifyToken('other-secret-value', token)).rejects.toThrow('invalid token');
  });

  it('rejects a tampered payload', async () => {
    const [token] = await issueToken(SECRET, 'user-123');
    const parts = token.split('.');
    const forged = `${b64urlEncode('attacker')}.${parts[1]}.${parts[2]}`;
    await expect(verifyToken(SECRET, forged)).rejects.toThrow('invalid token');
  });

  it('rejects an expired token', async () => {
    const exp = Math.floor(Date.now() / 1000) - 5;
    const payload = `user-123.${exp}`;
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(SECRET),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sig = await crypto.subtle.sign(
      'HMAC',
      key,
      new TextEncoder().encode(payload),
    );
    const token = `${b64urlEncode('user-123')}.${b64urlEncode(String(exp))}.${b64urlEncode(
      new Uint8Array(sig),
    )}`;
    await expect(verifyToken(SECRET, token)).rejects.toThrow('token expired');
  });

  it('rejects garbage tokens', async () => {
    await expect(verifyToken(SECRET, 'not-a-token')).rejects.toThrow('invalid token');
    await expect(verifyToken(SECRET, 'a.b.c')).rejects.toThrow('invalid token');
  });

  it('requireAuth reads Bearer first, then ?token=, else 401', async () => {
    const [token] = await issueToken(SECRET, 'user-123');
    const headers = new Headers({ authorization: `Bearer ${token}` });
    await expect(requireAuth(SECRET, headers, new URLSearchParams())).resolves.toBe(
      'user-123',
    );

    const bare = new Headers();
    const q = new URLSearchParams({ token });
    await expect(requireAuth(SECRET, bare, q)).resolves.toBe('user-123');

    await expect(requireAuth(SECRET, new Headers(), new URLSearchParams())).rejects.toThrow(
      'missing token',
    );
  });
});

describe('recovery words', () => {
  it('normalises case and whitespace runs', () => {
    expect(normalizeRecoveryWords('  Moon   RIVER\tstone ')).toBe('moon river stone');
  });

  it('accepts 1-3 words of 3-64 chars total', () => {
    expect(() => validateRecoveryWords('moon river stone')).not.to.throw();
    expect(() => validateRecoveryWords('ab')).toThrow('3-64');
    expect(() => validateRecoveryWords('one two three four')).toThrow('1-3 words');
  });
});

describe('share credentials', () => {
  it('shareAuthToken is the SHA-256 hex of the trimmed password', async () => {
    const t = await shareAuthToken(' pw12 ');
    expect(t).toMatch(/^[0-9a-f]{64}$/);
    expect(await shareAuthToken('pw12')).toBe(t);
  });

  it('verifyShare accepts ONLY the blind token — raw password refused (v2.2.1)', async () => {
    const token = await shareAuthToken('hunter22');
    const stored = await hashSecret(token);
    expect(await verifyShare(token, null, stored)).toBe(true);
    // The password itself must never reach the server, so even
    // the correct one is refused as a credential.
    expect(await verifyShare(null, 'hunter22', stored)).toBe(false);
    expect(await verifyShare('0'.repeat(64), null, stored)).toBe(false);
    expect(await verifyShare(null, null, stored)).toBe(false);
  });
});

describe('random credential generators', () => {
  it('randomToken is URL-safe and the requested length', () => {
    const t = randomToken(12);
    expect(t).toHaveLength(12);
    expect(t).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(randomToken(12)).not.toBe(t);
  });

  it('randomInviteCode is 16 alphanumeric chars', () => {
    expect(randomInviteCode()).toMatch(/^[A-Za-z0-9]{16}$/);
  });
});
