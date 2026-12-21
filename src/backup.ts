// Daily encrypted D1 → R2 snapshot (Cloudflare-only replacement
// for the Rust server's hourly encrypted GitHub backup — the
// port may not use any service outside Cloudflare).
//
// Cron: "0 3 * * *" (see wrangler.jsonc) → runBackup() from the
// scheduled handler. Reads every table, serialises to JSON,
// encrypts with AES-256-GCM under the BACKUP_KEY secret and puts
// `backups/d1-<ISO timestamp>.enc` in the R2 bucket, keeping the
// newest 7 snapshots. Without BACKUP_KEY the run is skipped
// (warned, never fails the cron).
//
// Restore: scripts/decrypt-backup.ts decrypts a snapshot back to
// JSON; import it into a fresh D1 with any normal tooling.

import type { Env } from './env';

/** Every table in migrations/0001 + 0002 — keep in sync. */
const TABLES = [
  'users',
  'envelopes',
  'missed_calls',
  'media',
  'recovery_requests',
  'groups',
  'group_members',
  'group_invites',
  'group_nicknames',
  'identity_keys',
  'prekeys',
  'devices',
  'device_prekeys',
  'pending_device_envelopes',
  'pending_links',
  'stories',
  'story_visible_to',
  'story_views',
  'sent_envelopes',
  'delivery_receipts',
  'fcm_tokens',
  'share_sessions',
  'online_users',
  'share_viewers',
];

/** Snapshots kept in R2 (daily → one week). */
const KEEP = 7;

function hexToBytes32(hex: string): Uint8Array | null {
  const h = hex.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(h)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function runBackup(env: Env): Promise<void> {
  const keyBytes = hexToBytes32(env.BACKUP_KEY ?? '');
  if (!keyBytes) {
    console.warn('backup skipped: BACKUP_KEY missing or not 64 hex chars');
    return;
  }

  // Read every table (D1 wait is not CPU; the stringify below is).
  // Personal-scale databases fit the Free plan's 10 ms cron budget;
  // a huge DB would need a paid plan or chunked exports.
  const snapshot: Record<string, unknown[]> = {};
  let rows = 0;
  for (const t of TABLES) {
    const res = await env.DB.prepare(`SELECT * FROM "${t}"`).all();
    snapshot[t] = res.results as unknown[];
    rows += res.results.length;
  }
  const plaintext = new TextEncoder().encode(JSON.stringify(snapshot));

  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      plaintext as BufferSource,
    ),
  );
  // Layout: 12-byte nonce ‖ ciphertext+tag — same as the Rust
  // backup format's spirit (nonce prepended).
  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv, 0);
  blob.set(ct, iv.length);

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const name = `backups/d1-${stamp}.enc`;
  await env.MEDIA.put(name, blob);
  console.log(`backup ok: ${rows} rows → ${name} (${blob.length} bytes)`);

  // Keep the newest KEEP snapshots (ISO names sort lexicographically).
  const listed = await env.MEDIA.list({ prefix: 'backups/' });
  const keys = listed.objects.map((o) => o.key).sort().reverse();
  for (const k of keys.slice(KEEP)) await env.MEDIA.delete(k);
}
