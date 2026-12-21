// Decrypt a daily D1 snapshot back to JSON.
//
//   BACKUP_KEY=<64 hex> npx tsx scripts/decrypt-backup.ts backups/d1-....enc
//   npx tsx scripts/decrypt-backup.ts <file.enc> <64-hex-key>
//
// Prints the JSON to stdout (redirect to a file to import).

import { readFileSync } from 'node:fs';

const [file, keyArg] = process.argv.slice(2);
if (!file) {
  console.error('usage: tsx scripts/decrypt-backup.ts <file.enc> [64-hex BACKUP_KEY]');
  process.exit(1);
}
const hex = keyArg ?? process.env.BACKUP_KEY ?? '';
if (!/^[0-9a-fA-F]{64}$/.test(hex.trim())) {
  console.error('BACKUP_KEY must be 64 hex chars (argument or env)');
  process.exit(1);
}

const raw = new Uint8Array(readFileSync(file));
if (raw.length < 13) {
  console.error('file too small to be a snapshot');
  process.exit(1);
}
const keyBytes = new Uint8Array(32);
const h = hex.trim();
for (let i = 0; i < 32; i++) keyBytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);

const iv = raw.subarray(0, 12);
const ct = raw.subarray(12);

const key = await crypto.subtle.importKey('raw', keyBytes as BufferSource, { name: 'AES-GCM' }, false, ['decrypt']);
const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, ct as BufferSource);
process.stdout.write(new TextDecoder().decode(pt));
