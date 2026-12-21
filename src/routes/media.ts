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
//   Downloading does NOT delete anything: the object stays in R2,
//   re-downloadable, until the hourly janitor deletes it 7 days
//   after upload (MEDIA_TTL_SECS) — v0.2.0 changed away from
//   download-once so a receiver offline at send time (or retrying
//   a failed download) still gets the file.
//
// Staging: chunks land at tmp/<upload_id>/<index>; the last
// chunk assembles them in order (R2 has no multi-part API here —
// a single buffered concat, ≤100 MB, well inside Workers'
// limits), enforces image 16 MB / video 100 MB, then stores
// media/<id>.bin + the media row.

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import { param, requireAuth } from './handlers';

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
  await c.env.MEDIA.put(`tmp/${uploadId}/${chunkIndex}`, body, {
    httpMetadata: { contentType: 'application/octet-stream' },
  });

  if (chunkIndex + 1 !== totalChunks) {
    return Response.json({
      status: 'chunk_received',
      chunk_index: chunkIndex,
      total_chunks: totalChunks,
    });
  }

  // Last chunk — assemble in order, enforce the size limit, then store.
  const limit = kind === 'image' ? IMAGE_MAX_BYTES : VIDEO_MAX_BYTES;
  const parts: Uint8Array[] = [];
  let total = 0;
  for (let i = 0; i < totalChunks; i++) {
    const part = await c.env.MEDIA.get(`tmp/${uploadId}/${i}`);
    if (!part) {
      throw ApiError.badRequest(`missing chunk ${i} — re-upload the file`);
    }
    const bytes = new Uint8Array(await part.arrayBuffer());
    parts.push(bytes);
    total += bytes.byteLength;
    if (total > limit) {
      await deleteTmp(c, uploadId, totalChunks);
      throw ApiError.badRequest(
        `${kind} too large — max ${Math.floor(limit / (1024 * 1024))} MB`,
      );
    }
  }
  const assembled = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    assembled.set(p, off);
    off += p.length;
  }
  const mediaId = crypto.randomUUID();
  await c.env.MEDIA.put(`media/${mediaId}.bin`, assembled, {
    httpMetadata: { contentType: 'application/octet-stream' },
  });
  await deleteTmp(c, uploadId, totalChunks);
  await db.storeMedia(c.env.DB, mediaId, userId, kind, total);
  // Uploading is activity — it resets the 30-day clock.
  await db.touchLastActive(c.env.DB, userId);
  console.log(`media uploaded ${mediaId} kind=${kind} size=${total}`);
  return Response.json({
    media_id: mediaId,
    kind,
    size_bytes: total,
    url: `/media/${mediaId}`,
  });
}

async function deleteTmp(c: Context, uploadId: string, totalChunks: number): Promise<void> {
  for (let i = 0; i < totalChunks; i++) {
    try {
      await c.env.MEDIA.delete(`tmp/${uploadId}/${i}`);
    } catch {
      /* best effort */
    }
  }
}

export async function download(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  await db.touchLastActive(c.env.DB, userId);
  const mediaId = param(c, 'id');
  const media = await db.getMedia(c.env.DB, mediaId);
  if (!media) throw ApiError.notFound('media not found or expired');
  const obj = await c.env.MEDIA.get(`media/${mediaId}.bin`);
  if (!obj) throw ApiError.notFound('media file is gone');
  // Re-downloadable: only mark it downloaded. The row and the
  // object stay until the janitor deletes them 7 days after
  // upload — the receiver can retry a failed download, and can
  // still fetch it when they were offline at send time.
  await db.markMediaDownloaded(c.env.DB, mediaId);
  const { owner, kind, size } = media;
  console.log(`media downloaded ${mediaId} owner=${owner} kind=${kind} size=${size}`);
  return new Response(await obj.arrayBuffer(), {
    status: 200,
    headers: {
      'content-type': 'application/octet-stream',
      'content-disposition': `attachment; filename="${mediaId}.bin"`,
    },
  });
}
