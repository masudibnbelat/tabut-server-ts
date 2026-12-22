// Stories (port of Rust stories.rs): 24h ephemeral text/photo/
// video, friends-only audience, E2E key envelopes.
//
//   POST   /stories              create (claims a /media/upload)
//   GET    /stories/feed         stories I may see (≤200, live only)
//   POST   /stories/:id/view     record a view → {view_count}
//   GET    /stories/:id/viewers  viewer identities — AUTHOR ONLY
//   GET    /stories/:id/media    media bytes (auth + audience + Range)
//   GET    /stories/:id/thumb    360px grid thumb (404 in this port)
//   DELETE /stories/:id          author only
//
// Rules enforced HERE, never left to the client:
//   * 24h expiry via the expires_at column (created_at + 86400);
//     view/media refuse expired stories, the hourly janitor
//     removes their rows + files.
//   * Audience FRIENDS ONLY (v1.0.8): visibility is friends|
//     specific (public rejected); the client sends its accepted-
//     chat snapshot as visible_to at post time — the server has
//     no friend graph. `friends` skips unknown names (stale
//     snapshot), `specific` rejects them.
//   * view_count is public in story_json; viewer IDENTITIES are
//     owner-only (v1.2.5) — list_viewers answers 403 otherwise.
//
// Media: photo/video stories reference a chunked upload made
// first via POST /media/upload. Creating the story CLAIMS that
// upload — bytes move to stories/<story_id>.bin and the media row
// is deleted — so the story owns the bytes for its whole 24h
// life. Photo derivatives (360px thumb / 960px full, Rust
// `image` crate) are not portable to Workers: bytes are stored
// as-is, /thumb answers 404 'this story has no thumbnail', and
// the app falls back to the full media (documented deviation).

import type { Context } from 'hono';
import { ApiError } from '../errors';
import * as db from '../db';
import type { StoryRow } from '../db';
import { param, json, requireAuth } from './handlers';
import { storeDelete, storeGet, storePut } from '../durable/media-store';

const STORY_TTL_SECS = 24 * 60 * 60;
const KEY_ENVELOPE_MAX = 200_000;

/** story_json — identical field set to the Rust handler. */
async function storyJson(c: Context, story: StoryRow, viewerId: string): Promise<Record<string, unknown>> {
  const author = await db.getUserById(c.env.DB, story.author_user_id);
  const viewCount = await db.viewCount(c.env.DB, story.id);
  const viewedByMe = await db.viewedBy(c.env.DB, story.id, viewerId);
  return {
    id: story.id,
    author_username: author?.username ?? 'unknown',
    author_display_name: author?.display_name?.trim() ? author.display_name : (author?.username ?? 'unknown'),
    author_has_avatar: (author?.avatar_path ?? null) !== null,
    kind: story.kind,
    text: story.text ?? '',
    // Opaque to the server: per-viewer wrapped keys + the
    // encrypted story text (v1.3.7).
    key_envelope: story.key_envelope,
    media_url: story.media_path !== null ? `/stories/${story.id}/media` : null,
    visibility: story.visibility,
    created_at: story.created_at,
    expires_at: story.expires_at,
    view_count: viewCount,
    // v1.2.5 — the count is PUBLIC by design; viewer names are
    // never serialised here (only list_viewers, owner-only).
    viewed_by_me: viewedByMe,
  };
}

/** Expired → delete row (+file) and 404; returns the live story. */
async function loadLiveStory(c: Context, storyId: string): Promise<StoryRow> {
  const story = await db.getStory(c.env.DB, storyId);
  if (!story) throw ApiError.notFound('no such story');
  if (story.expires_at <= db.now()) {
    await purgeStory(c, story);
    throw ApiError.notFound('story has expired');
  }
  return story;
}

async function purgeStory(c: Context, story: StoryRow): Promise<void> {
  await db.deleteStoryRows(c.env.DB, story.id);
  if (story.media_path) {
    try {
      await storeDelete(c.env, story.media_path);
    } catch {
      /* best effort */
    }
  }
  try {
    await storeDelete(c.env, `stories/${story.id}_thumb.bin`);
  } catch {
    /* best effort */
  }
}

async function requireVisible(c: Context, story: StoryRow, userId: string): Promise<void> {
  if (!(await db.canViewStory(c.env.DB, story, userId))) {
    throw ApiError.forbidden('this story is not shared with you');
  }
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

interface CreateStoryReq {
  kind: string;
  text?: string;
  visibility?: string;
  visible_to?: string[];
  media_id?: string;
  key_envelope?: string;
}

export async function createStory(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const req = await json<CreateStoryReq>(c);

  const kind = (req.kind ?? '').trim().toLowerCase();
  if (kind !== 'text' && kind !== 'photo' && kind !== 'video') {
    throw ApiError.badRequest('kind must be text, photo or video');
  }
  // Friends-only (v1.0.8): no public stories. Empty visibility
  // defaults to friends; `public` is rejected outright.
  const visibility = (req.visibility ?? '').trim().toLowerCase() === ''
    ? 'friends'
    : (req.visibility ?? '').trim().toLowerCase();
  if (visibility !== 'friends' && visibility !== 'specific') {
    throw ApiError.badRequest(
      'visibility must be friends or specific — public stories are not allowed',
    );
  }
  let text = (req.text ?? '').trim();
  const keyEnvelope =
    req.key_envelope && req.key_envelope.trim() !== ''
      ? req.key_envelope.trim()
      : null;
  if (keyEnvelope !== null && keyEnvelope.length > KEY_ENVELOPE_MAX) {
    throw ApiError.badRequest('key_envelope too large');
  }
  // Fail closed (v2.2.1): every story must carry its sealed
  // e2eeg1 key envelope (text + media key inside). A story
  // without one would store readable text/media on the server,
  // so it is refused. The stored text column stays empty.
  if (keyEnvelope === null || !keyEnvelope.startsWith('e2eeg1.')) {
    throw ApiError.badRequest(
      'stories must be end-to-end encrypted — a sealed key_envelope is required',
    );
  }
  text = '';
  if (kind !== 'text' && !req.media_id) {
    throw ApiError.badRequest('photo/video stories need a media_id from POST /media/upload');
  }

  // Resolve the audience usernames to user ids BEFORE inserting.
  const audienceIds: string[] = [];
  if (visibility === 'specific') {
    const list = req.visible_to ?? [];
    if (list.length === 0) {
      throw ApiError.badRequest('specific stories need at least one contact');
    }
    for (const uname of list) {
      const u = uname.trim().toLowerCase();
      if (u === '') continue;
      const user = await db.getUserByUsername(c.env.DB, u);
      if (!user) throw ApiError.badRequest(`unknown username: ${u}`);
      if (user.id !== userId && !audienceIds.includes(user.id)) {
        audienceIds.push(user.id);
      }
    }
    if (audienceIds.length === 0) {
      throw ApiError.badRequest('specific stories need at least one real contact');
    }
  } else {
    for (const uname of req.visible_to ?? []) {
      const u = uname.trim().toLowerCase();
      if (u === '') continue;
      const user = await db.getUserByUsername(c.env.DB, u);
      // Unknown names in a friends snapshot are skipped, not
      // rejected — the snapshot may be stale after a rename.
      if (user && user.id !== userId && !audienceIds.includes(user.id)) {
        audienceIds.push(user.id);
      }
    }
  }

  const storyId = crypto.randomUUID();
  const now = db.now();
  const expiresAt = now + STORY_TTL_SECS;
  const mediaPath = kind === 'text' ? null : `stories/${storyId}.bin`;

  // Claim the uploaded media: move its bytes under the story id
  // and delete the media row, so every allowed viewer can watch.
  if (req.media_id) {
    const mediaId = req.media_id;
    const media = await db.getMedia(c.env.DB, mediaId);
    if (!media) {
      throw ApiError.badRequest('media_id not found or already downloaded — upload it again');
    }
    const { owner, kind: mediaKind } = media;
    if (owner !== userId) throw ApiError.forbidden('that media upload is not yours');
    const want = kind === 'photo' ? 'image' : 'video';
    if (mediaKind !== want) {
      throw ApiError.badRequest(`media kind ${mediaKind} does not match story kind ${kind}`);
    }
    const src = await storeGet(c.env, `media/${mediaId}.bin`);
    if (!src) throw ApiError.badRequest('uploaded media file is gone');
    const bytes = src;
    // No photo derivatives on Workers (no image crate): store
    // the bytes as-is; /thumb answers 404 and the app fetches
    // the full media instead.
    await storePut(c.env, `stories/${storyId}.bin`, bytes);
    await storeDelete(c.env, `media/${mediaId}.bin`);
    await db.deleteMedia(c.env.DB, mediaId);
  }

  await db.insertStory(
    c.env.DB,
    {
      id: storyId,
      author_user_id: userId,
      kind,
      text,
      media_path: mediaPath,
      visibility,
      created_at: now,
      expires_at: expiresAt,
      key_envelope: keyEnvelope,
    },
    audienceIds,
  );
  await db.touchLastActive(c.env.DB, userId);
  const story = await db.getStory(c.env.DB, storyId);
  if (!story) throw ApiError.internal('story vanished after insert');
  const created = await storyJson(c, story, userId);
  console.log(`story created ${storyId} kind=${kind} visibility=${visibility}`);
  return Response.json({ story: created }, { status: 201 });
}

// ---------------------------------------------------------------------------
// Feed
// ---------------------------------------------------------------------------

export async function listFeed(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const rows = await db.listStoriesForFeed(c.env.DB);
  const out: Record<string, unknown>[] = [];
  for (const story of rows) {
    if (await db.canViewStory(c.env.DB, story, userId)) {
      out.push(await storyJson(c, story, userId));
    }
  }
  return Response.json({ stories: out });
}

// ---------------------------------------------------------------------------
// View / viewers
// ---------------------------------------------------------------------------

export async function viewStory(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const storyId = param(c, 'id');
  const story = await loadLiveStory(c, storyId);
  await requireVisible(c, story, userId);
  await db.recordStoryView(c.env.DB, storyId, userId);
  await db.touchLastActive(c.env.DB, userId);
  const count = await db.viewCount(c.env.DB, storyId);
  return Response.json({ view_count: count });
}

/** Viewer identities are OWNER-ONLY (v1.2.5) — the view count is
 * public in story_json, but who viewed never leaves the author. */
export async function listStoryViewers(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const storyId = param(c, 'id');
  const story = await db.getStory(c.env.DB, storyId);
  if (!story) throw ApiError.notFound('no such story');
  if (story.author_user_id !== userId) {
    throw ApiError.forbidden('only the author can see viewers');
  }
  const rows = await db.listStoryViewers(c.env.DB, storyId);
  const viewers: Record<string, unknown>[] = [];
  for (const row of rows) {
    const u = await db.getUserById(c.env.DB, row.viewer_user_id);
    if (!u) continue;
    viewers.push({
      username: u.username,
      display_name: u.display_name?.trim() ? u.display_name : u.username,
      has_avatar: u.avatar_path !== null,
      viewed_at: row.viewed_at,
    });
  }
  return Response.json({ viewers });
}

// ---------------------------------------------------------------------------
// Media + thumb
// ---------------------------------------------------------------------------

function storyContentType(kind: string): string {
  return kind === 'video' ? 'video/mp4' : 'image/jpeg';
}

export async function getStoryMedia(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const storyId = param(c, 'id');
  const story = await loadLiveStory(c, storyId);
  await requireVisible(c, story, userId);
  if (story.media_path === null) throw ApiError.notFound('text stories have no media');
  const obj = await storeGet(c.env, story.media_path);
  if (!obj) throw ApiError.notFound('story media file is gone');
  const contentType = storyContentType(story.kind);
  const bytes = obj;
  const total = bytes.byteLength;

  // Range support (v1.1.8): the app's story downloader resumes
  // from a kept partial file. Only the single-range forms the
  // app sends are honoured (`bytes=N-`, `bytes=N-M`); anything
  // else gets the full 200 or a 416, both of which the client
  // already handles.
  const rangeHeader = c.req.raw.headers.get('range');
  const range = rangeHeader?.startsWith('bytes=') ? rangeHeader.slice('bytes='.length) : null;
  if (range !== null) {
    const parts = range.split('-', 2);
    const start = parts[0] !== '' && /^\d+$/.test(parts[0]) ? parseInt(parts[0], 10) : Number.NaN;
    const end =
      parts[1] === undefined || parts[1] === ''
        ? total - 1
        : /^\d+$/.test(parts[1])
          ? parseInt(parts[1], 10)
          : Number.NaN;
    const s = Number.isNaN(start) ? Number.MAX_SAFE_INTEGER : start;
    const e = Number.isNaN(end) ? Number.MAX_SAFE_INTEGER : end;
    if (s < total && e < total && s <= e) {
      const slice = bytes.slice(s, e + 1);
      return new Response(slice, {
        status: 206,
        headers: {
          'content-type': contentType,
          'accept-ranges': 'bytes',
          'content-range': `bytes ${s}-${e}/${total}`,
          'content-length': String(slice.byteLength),
        },
      });
    }
    if (s >= total) {
      return new Response(null, {
        status: 416,
        headers: { 'content-range': `bytes */${total}` },
      });
    }
  }
  return new Response(bytes, {
    status: 200,
    headers: { 'content-type': contentType, 'accept-ranges': 'bytes' },
  });
}

/** 360px grid thumb (v1.1.3). The `image`-crate derivatives are
 * not portable to Workers, so no thumb is ever produced — after
 * the same auth + audience + expiry checks as the full media,
 * this answers 404 'this story has no thumbnail' and the app
 * falls back to the full media. */
export async function getStoryThumb(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const storyId = param(c, 'id');
  const story = await loadLiveStory(c, storyId);
  await requireVisible(c, story, userId);
  if (story.media_path === null) throw ApiError.notFound('text stories have no media');
  const obj = await storeGet(c.env, `stories/${storyId}_thumb.bin`);
  if (!obj) throw ApiError.notFound('this story has no thumbnail');
  return new Response(obj, {
    status: 200,
    headers: { 'content-type': 'image/jpeg' },
  });
}

export async function deleteStory(c: Context): Promise<Response> {
  const userId = await requireAuth(c);
  const storyId = param(c, 'id');
  const story = await db.getStory(c.env.DB, storyId);
  if (!story) throw ApiError.notFound('no such story');
  if (story.author_user_id !== userId) {
    throw ApiError.forbidden('only the author can delete a story');
  }
  const mediaPath = await db.deleteStoryRows(c.env.DB, storyId);
  if (mediaPath) {
    try {
      await storeDelete(c.env, mediaPath);
    } catch {
      /* best effort */
    }
  }
  try {
    await storeDelete(c.env, `stories/${storyId}_thumb.bin`);
  } catch {
    /* best effort */
  }
  console.log(`story deleted ${storyId}`);
  return Response.json({ deleted: true });
}
