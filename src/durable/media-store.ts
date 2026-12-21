// MediaStore — file storage WITHOUT R2 (v2.2.0).
//
// Why: R2's free tier still needs a payment method on file to
// switch the subscription on, so a card-free Cloudflare account
// cannot deploy a Worker with an R2 binding. SQLite-backed
// Durable Objects ARE on the Workers Free plan (5 GB total per
// account, 1 GB per object), so the bytes that used to live in
// the `tabut-media` R2 bucket now live here instead:
//
//   avatars/<userId>.<ext>          ≤512 KB
//   group-avatars/<groupId>.<ext>   ≤512 KB
//   media/<mediaId>.bin             chat photo ≤16 MB / video ≤100 MB, 7-day TTL
//   stories/<storyId>.bin           24-hour TTL
//   tmp/<uploadId>/<index>          upload staging chunks
//   backups/d1-<stamp>.enc          daily encrypted snapshot, newest 7
//
// Keys are sharded over 16 objects by hash, so no single object
// hits the Free plan's 1 GB per-object ceiling while the account
// total stays within its 5 GB. Each object stores its files as
// 1 MiB BLOB rows; reads stream chunk by chunk, so a 100 MB
// video is never buffered whole in the Worker or the object.
//
// The helpers below are the whole surface the rest of the server
// uses (storePut / storeGet / storeStream / storeHead /
// storeDelete / storeList / storeConcat) — same keys and same
// behaviour as the old R2 calls, only the shelf changed.

import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../env';

const SHARDS = 16;
const CHUNK_BYTES = 1024 * 1024; // 1 MiB per BLOB row

/** FNV-1a — stable shard for a key, no crypto needed. */
function shardFor(key: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0) % SHARDS;
}

function stubFor(env: Env, key: string) {
  return env.MEDIA_STORE.get(
    env.MEDIA_STORE.idFromName(`media-${shardFor(key)}`),
  );
}

function storeRequest(path: string, key: string, init?: RequestInit): Request {
  return new Request(
    `https://media-store${path}?key=${encodeURIComponent(key)}`,
    init,
  );
}

/** Store bytes (or a stream of bytes) under `key`, replacing any old value. */
export async function storePut(
  env: Env,
  key: string,
  body: Uint8Array | ArrayBuffer | ReadableStream<Uint8Array>,
): Promise<void> {
  const res = await stubFor(env, key).fetch(
    storeRequest('/put', key, {
      method: 'POST',
      body: body as BodyInit,
      // Required by the runtime when the body is a stream.
      ...(body instanceof ReadableStream
        ? ({ duplex: 'half' } as Record<string, string>)
        : {}),
    } as RequestInit),
  );
  if (!res.ok) throw new Error(`media store put failed (${res.status})`);
}

/** Whole object as bytes, or null when the key does not exist. */
export async function storeGet(
  env: Env,
  key: string,
): Promise<ArrayBuffer | null> {
  const res = await storeStream(env, key);
  if (!res) return null;
  return res.arrayBuffer();
}

/**
 * Streaming read: the Response body yields the file chunk by
 * chunk. Null when the key does not exist. `content-length` is
 * set on the response.
 */
export async function storeStream(
  env: Env,
  key: string,
): Promise<Response | null> {
  const res = await stubFor(env, key).fetch(storeRequest('/get', key));
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`media store get failed (${res.status})`);
  return res;
}

/** Size in bytes, or null when the key does not exist. */
export async function storeHead(
  env: Env,
  key: string,
): Promise<number | null> {
  const res = await stubFor(env, key).fetch(storeRequest('/head', key));
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`media store head failed (${res.status})`);
  const data = (await res.json()) as { size: number };
  return data.size;
}

/** Delete a key. Deleting a missing key is fine (like R2). */
export async function storeDelete(env: Env, key: string): Promise<void> {
  const res = await stubFor(env, key).fetch(
    storeRequest('/delete', key, { method: 'POST' }),
  );
  if (!res.ok) throw new Error(`media store delete failed (${res.status})`);
}

/** Every key starting with `prefix`, across all shards, sorted. */
export async function storeList(
  env: Env,
  prefix: string,
): Promise<string[]> {
  const perShard = await Promise.all(
    Array.from({ length: SHARDS }, async (_, shard) => {
      const stub = env.MEDIA_STORE.get(
        env.MEDIA_STORE.idFromName(`media-${shard}`),
      );
      const res = await stub.fetch(storeRequest('/list', prefix));
      if (!res.ok) throw new Error(`media store list failed (${res.status})`);
      return (await res.json()) as string[];
    }),
  );
  return perShard.flat().sort();
}

/**
 * Concatenate existing objects into `destKey` by streaming each
 * part in order — the upload-assembly path, without ever holding
 * the whole file in memory. Returns the total byte size.
 */
export async function storeConcat(
  env: Env,
  partKeys: string[],
  destKey: string,
): Promise<number> {
  let total = 0;
  let partIndex = 0;
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      for (;;) {
        if (!reader) {
          if (partIndex >= partKeys.length) {
            controller.close();
            return;
          }
          const part = await storeStream(env, partKeys[partIndex++]);
          if (!part || !part.body) {
            controller.error(new Error('a part object is missing'));
            return;
          }
          reader = part.body.getReader();
        }
        const { done, value } = await reader.read();
        if (done) {
          reader = null;
          continue;
        }
        total += value.byteLength;
        controller.enqueue(value);
        return;
      }
    },
  });
  await storePut(env, destKey, stream);
  return total;
}

// ---------------------------------------------------------------------------

interface ObjectRow {
  size: number;
  chunks: number;
}

export class MediaStore extends DurableObject<Env> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS objects (
         key TEXT PRIMARY KEY,
         size INTEGER NOT NULL,
         chunks INTEGER NOT NULL,
         updated INTEGER NOT NULL
       )`,
    );
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS chunks (
         key TEXT NOT NULL,
         idx INTEGER NOT NULL,
         data BLOB NOT NULL,
         PRIMARY KEY (key, idx)
       )`,
    );
  }

  private meta(key: string): ObjectRow | null {
    const rows = this.sql
      .exec('SELECT size, chunks FROM objects WHERE key = ?', key)
      .toArray() as unknown as ObjectRow[];
    return rows[0] ?? null;
  }

  private remove(key: string): void {
    this.sql.exec('DELETE FROM chunks WHERE key = ?', key);
    this.sql.exec('DELETE FROM objects WHERE key = ?', key);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const key = url.searchParams.get('key') ?? '';
    if (!key) return new Response('missing key', { status: 400 });

    switch (url.pathname) {
      case '/put':
        return this.put(key, request);
      case '/get':
        return this.get(key);
      case '/head': {
        const meta = this.meta(key);
        if (!meta) return new Response('not found', { status: 404 });
        return Response.json({ size: meta.size });
      }
      case '/delete':
        this.ctx.storage.transactionSync(() => this.remove(key));
        return Response.json({ deleted: true });
      case '/list': {
        const rows = this.sql
          .exec(
            'SELECT key FROM objects WHERE key LIKE ? ORDER BY key',
            `${key.replace(/[%_]/g, '\\$&')}%`,
          )
          .toArray() as unknown as { key: string }[];
        return Response.json(rows.map((r) => r.key));
      }
      default:
        return new Response('not found', { status: 404 });
    }
  }

  /**
   * Write to a temporary key first, then swap it into place in
   * one transaction — a failed or interrupted upload never
   * destroys the previous value, and readers never see a
   * half-written object (the meta row is what makes it visible).
   */
  private async put(key: string, request: Request): Promise<Response> {
    const tmpKey = `${key}#tmp-${crypto.randomUUID()}`;
    let size = 0;
    let idx = 0;
    let pending = new Uint8Array(0);
    const flush = (bytes: Uint8Array) => {
      this.sql.exec(
        'INSERT INTO chunks (key, idx, data) VALUES (?, ?, ?)',
        tmpKey,
        idx++,
        bytes,
      );
    };
    try {
      if (request.body) {
        const reader = request.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          const merged = new Uint8Array(pending.byteLength + value.byteLength);
          merged.set(pending);
          merged.set(value, pending.byteLength);
          pending = merged;
          while (pending.byteLength >= CHUNK_BYTES) {
            flush(pending.slice(0, CHUNK_BYTES));
            pending = pending.slice(CHUNK_BYTES);
          }
        }
      }
      if (pending.byteLength > 0 || idx === 0) flush(pending);
      const chunks = idx;
      this.ctx.storage.transactionSync(() => {
        this.remove(key);
        this.sql.exec('UPDATE chunks SET key = ? WHERE key = ?', key, tmpKey);
        this.sql.exec(
          'INSERT INTO objects (key, size, chunks, updated) VALUES (?, ?, ?, ?)',
          key,
          size,
          chunks,
          Date.now(),
        );
      });
      return Response.json({ size, chunks });
    } catch (err) {
      this.ctx.storage.transactionSync(() => this.remove(tmpKey));
      throw err;
    }
  }

  private get(key: string): Response {
    const meta = this.meta(key);
    if (!meta) return new Response('not found', { status: 404 });
    const sql = this.sql;
    let idx = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (idx >= meta.chunks) {
          controller.close();
          return;
        }
        const rows = sql
          .exec('SELECT data FROM chunks WHERE key = ? AND idx = ?', key, idx++)
          .toArray() as unknown as { data: ArrayBuffer }[];
        if (rows.length === 0) {
          controller.error(new Error('a stored chunk is missing'));
          return;
        }
        controller.enqueue(new Uint8Array(rows[0].data));
      },
    });
    return new Response(stream, {
      headers: {
        'content-type': 'application/octet-stream',
        'content-length': String(meta.size),
      },
    });
  }
}
