// Unified user form (port of Rust userform.rs): ONE endpoint,
// username + password only — the server decides, the client
// never guesses.
//
//   POST /auth/user-form {username, password, public_key?, dob?}
//
//   * username exists + password matches → login (created=false,
//     fresh token, recovery_pending like POST /login).
//   * username exists + password wrong → 401 "wrong password".
//     NO account is created, nothing is overwritten — an existing
//     username can never be re-registered through this endpoint.
//   * username does not exist → a new account is created exactly
//     like POST /register (created=true, 201). The recovery
//     credential is the 1-3 words the user sets right after via
//     POST /recovery/secret/set — no phrase is generated.
//
// Enumeration note: like /register this necessarily reveals
// whether a name is taken to someone who already knows the
// password or is registering — inherent to username registration
// (and /users/:username/exists answers the same question).

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import {
  hashSecret,
  issueToken,
  validatePassword,
  validateUsername,
  verifySecret,
} from '../auth';
import { rateLimit } from '../ratelimit';
import { json } from './handlers';
import { settleLoginRecovery } from './recovery';

interface UserFormReq {
  username: string;
  password: string;
  /** Required only when creating an account. */
  public_key?: string;
  /** "YYYY-MM-DD", registration only — only its hash is stored. */
  dob?: string;
}

export async function userForm(c: Context): Promise<Response> {
  const req = await json<UserFormReq>(c);
  await rateLimit(
    c.env,
    `user-form:${(req.username ?? '').trim().toLowerCase()}`,
    10,
    600,
    'user-form attempts',
  );
  validateUsername(req.username);
  validatePassword(req.password);
  const username = req.username.trim().toLowerCase();

  const existing = await db.getUserByUsername(c.env.DB, username);
  if (existing) {
    // ---- exists: login-or-error, NEVER create over it --------
    // Apply a confirmed recovery whose 24h delay has passed
    // (same logic as POST /login).
    const recoveryPending = await settleLoginRecovery(c.env.DB, existing.id);
    const user = await db.getUserByUsername(c.env.DB, username);
    if (!user) throw ApiError.unauthorized('wrong username or password');
    if (!(await verifySecret(req.password, user.password_hash))) {
      throw ApiError.unauthorized('wrong password');
    }
    await db.touchLastActive(c.env.DB, user.id);
    const [token, expiresAt] = await issueToken(c.env.TOKEN_SECRET, user.id);
    return Response.json({
      created: false,
      user_id: user.id,
      username: user.username,
      token,
      expires_at: expiresAt,
      recovery_pending: recoveryPending,
    });
  }

  // ---- does not exist: register, exactly like /register --------
  const publicKey = req.public_key ?? '';
  if (publicKey.trim() === '' || publicKey.length > 8192) {
    throw ApiError.badRequest('public_key is required (max 8192 chars)');
  }
  const dobHash =
    req.dob && req.dob.trim() !== '' ? await hashSecret(req.dob.trim()) : null;
  const user = {
    id: crypto.randomUUID(),
    username,
    password_hash: await hashSecret(req.password),
    dob_hash: dobHash,
    public_key: publicKey,
    // v1.0.3: no recovery phrase is generated — a placeholder
    // hash nobody can ever present (never verified).
    recovery_phrase_hash: await hashSecret(crypto.randomUUID()),
    display_name: null as string | null,
    avatar_path: null as string | null,
  };
  await db.createUser(c.env.DB, user);
  const [token, expiresAt] = await issueToken(c.env.TOKEN_SECRET, user.id);
  console.log(`registered new user (user-form) ${user.username}`);
  return Response.json(
    {
      created: true,
      user_id: user.id,
      username: user.username,
      token,
      expires_at: expiresAt,
      recovery_pending: false,
    },
    { status: 201 },
  );
}
