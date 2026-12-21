// Encrypted media relay (port of Rust media.rs) — chunked upload
// of ENCRYPTED blobs, re-downloadable.
//
//   POST /media/upload?kind=image|video
//     Headers: Authorization: Bearer <token>
//              X-Upload-Id: <client uuid>   X-Chunk-Index: 0..n-1
//              X-Total-Chunks: <n>
//     Body: raw bytes of this chunk (max 10 MB per chunk)
//   -> {"status":"chunk_received","chunk_index":n}  (or, on the
//      last chunk) {"media_id":"...","kind":"image",
//      "size_bytes":1234,"url":"/media/<id>"}
//
//   GET /media/<id> (Bearer or ?token=) -> raw bytes.
//   Downloading does NOT delete anything: the object stays stored,
//   re-downloadable, until the hourly janitor deletes it 7 days
//   after upload (MEDIA_TTL_SECS) — v0.2.0 changed away from
//   download-once so a receiver offline at send time (or retrying
//   a failed download) still gets the file.
//
// Staging: chunks land at tmp/<upload_id>/<index> in MediaStore
// (SQLite Durable Objects — no R2, so no payment method needed
// to deploy). The last chunk checks the total size from the
// stored chunk sizes, enforces image 16 MB / video 100 MB, then
// concatenates the parts by streaming into media/<id>.bin —
// the whole file is never buffered in memory.

// Story-media staging ONLY (v2.3.0 zero-storage chat media).
//
// Chat photo/video/voice/document files are NEVER stored on
// the server: they ride the live WebSocket relay
// (media_start → binary chunks → media_end → media_ack in
// durable/inbox.ts), the sender's phone holds the encrypted
// file in its outbox until the recipient's device confirms it
// saved the file locally, and retries when the recipient comes
// online. There is no GET /media/<id> download anymore.
//
// The one exception is stories: a story must be viewable by
// its audience over 24 h while the author may be offline, so
// its encrypted bytes are staged here, claimed by
// POST /stories into stories/<id>.bin, and deleted with the
// story. Unclaimed staging is janitor-deleted after 1 hour.
//
//   POST /media/upload?kind=image|video   (story staging)
//     Headers: Authorization, X-Upload-Id, X-Chunk-Index,
//              X-Total-Chunks; body = raw chunk (≤10 MB)
//   -> {"status":"chunk_received",...} or on the last chunk
//      {"media_id":"...","kind":"image","size_bytes":1234}
//      Pass media_id to POST /stories to claim it.

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import { requireAuth } from './handlers';
import {
  storeConcat,
  storeDelete,
  storeHead,
  storePut,
} from '../durable/media-store';

const IMAGE_MAX_BYTES = 16 * 1024 * 1024;
const VIDEO_MAX_BYTES = 100 * 1024 * 1024;
const CHUNK_MAX_BYTES = 10 * 1024 * 1024;
const MAX_CHUNKS = 1000;

export async function uploadChunk(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const kind = new URL(c.req.url).searchParams.get('kind');
  if (!kind) throw ApiError.badRequest('query ?kind=image|video is required');
  if (kind !== 'image' && kind !== 'video') {
    throw ApiError.badRequest('kind must be image or video');
  }
  const uploadId = c.req.raw.headers.get('x-upload-id');
  if (
    !uploadId ||
    uploadId.length > 64 ||
    uploadId.includes('/') ||
    uploadId.includes('..')
  ) {
    throw ApiError.badRequest('invalid X-Upload-Id');
  }
  const chunkIndexRaw = c.req.raw.headers.get('x-chunk-index');
  const totalChunksRaw = c.req.raw.headers.get('x-total-chunks');
  const chunkIndex = chunkIndexRaw !== null && /^\d+$/.test(chunkIndexRaw) ? parseInt(chunkIndexRaw, 10) : Number.NaN;
  const totalChunks = totalChunksRaw !== null && /^\d+$/.test(totalChunksRaw) ? parseInt(totalChunksRaw, 10) : Number.NaN;
  if (Number.isNaN(chunkIndex) || Number.isNaN(totalChunks)) {
    throw ApiError.badRequest('missing/invalid X-Chunk-Index header');
  }
  if (totalChunks === 0 || totalChunks > MAX_CHUNKS || chunkIndex >= totalChunks) {
    throw ApiError.badRequest('invalid chunk range');
  }
  const body = new Uint8Array(await c.req.arrayBuffer());
  if (body.byteLength > CHUNK_MAX_BYTES) {
    throw ApiError.badRequest('chunk too large (max 10 MB per chunk)');
  }
  await storePut(c.env, `tmp/${uploadId}/${chunkIndex}`, body);

  if (chunkIndex + 1 !== totalChunks) {
    return Response.json({
      status: 'chunk_received',
      chunk_index: chunkIndex,
      total_chunks: totalChunks,
    });
  }

  // Last chunk — check every part is present and the total is
  // within the limit, then stream-concatenate into the final key.
  const limit = kind === 'image' ? IMAGE_MAX_BYTES : VIDEO_MAX_BYTES;
  const partKeys: string[] = [];
  let total = 0;
  for (let i = 0; i < totalChunks; i++) {
    const key = `tmp/${uploadId}/${i}`;
    const size = await storeHead(c.env, key);
    if (size === null) {
      throw ApiError.badRequest(`missing chunk ${i} — re-upload the file`);
    }
    partKeys.push(key);
    total += size;
    if (total > limit) {
      await deleteTmp(c, uploadId, totalChunks);
      throw ApiError.badRequest(
        `${kind} too large — max ${Math.floor(limit / (1024 * 1024))} MB`,
      );
    }
  }
  const mediaId = crypto.randomUUID();
  await storeConcat(c.env, partKeys, `media/${mediaId}.bin`);
  await deleteTmp(c, uploadId, totalChunks);
  await db.storeMedia(c.env.DB, mediaId, userId, kind, total);
  // Uploading is activity — it resets the 30-day clock.
  await db.touchLastActive(c.env.DB, userId);
  console.log(`media uploaded ${mediaId} kind=${kind} size=${total}`);
  return Response.json({
    media_id: mediaId,
    kind,
    size_bytes: total,
  });
}

async function deleteTmp(c: Context, uploadId: string, totalChunks: number): Promise<void> {
  for (let i = 0; i < totalChunks; i++) {
    try {
      await storeDelete(c.env, `tmp/${uploadId}/${i}`);
    } catch {
      /* best effort */
    }
  }
}

