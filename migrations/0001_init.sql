-- Tabut server schema (D1 / SQLite).
-- 1:1 port of the Rust server's tabut.db, plus two small infra
-- tables (online_users for presence fan-out, share_viewers for
-- share-bye delivery). No plaintext messages, no private keys —
-- same rules as before.

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    dob_hash TEXT,
    public_key TEXT NOT NULL,
    recovery_phrase_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_active_at INTEGER,
    last_username_change INTEGER,
    display_name TEXT,
    avatar_path TEXT,
    last_seen_at INTEGER,
    recovery_secret_hash TEXT
);

-- Offline 1-1 envelopes: opaque base64 ciphertext, deleted on
-- delivery / ack, max 7 days (janitor).
CREATE TABLE envelopes (
    id TEXT PRIMARY KEY,
    to_user_id TEXT NOT NULL,
    from_user_id TEXT NOT NULL,
    envelope TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_envelopes_to ON envelopes(to_user_id);

-- Encrypted media blobs (R2 holds the bytes), re-downloadable
-- until the 7-day janitor deletes the row + object.
CREATE TABLE media (
    id TEXT PRIMARY KEY,
    owner_user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    downloaded INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE recovery_requests (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    requested_at INTEGER NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    new_password_hash TEXT,
    effective_at INTEGER
);
CREATE INDEX idx_recovery_user ON recovery_requests(user_id);

CREATE TABLE groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    creator_user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    photo_path TEXT,
    photo_version INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE group_members (
    group_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX idx_group_members_user ON group_members(user_id);

CREATE TABLE group_invites (
    code TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_group_invites_group ON group_invites(group_id);

CREATE TABLE group_nicknames (
    group_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    nickname TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

-- E2EE identity-key directory (public keys only).
CREATE TABLE identity_keys (
    user_id TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Legacy (single-device) X3DH prekeys.
CREATE TABLE prekeys (
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind, key_id)
);

-- Multi-device registry (see MULTIDEVICE.md).
CREATE TABLE devices (
    device_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    name TEXT,
    platform TEXT,
    public_key TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER
);
CREATE INDEX idx_devices_user ON devices(user_id);

CREATE TABLE device_prekeys (
    device_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, kind, key_id)
);

-- Per-device offline store: one row per (envelope, device).
CREATE TABLE pending_device_envelopes (
    envelope_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    from_user_id TEXT NOT NULL,
    envelope TEXT NOT NULL,
    sync INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (envelope_id, device_id)
);
CREATE INDEX idx_device_env_device ON pending_device_envelopes(device_id);

-- QR-first sign-in pending links.
CREATE TABLE pending_links (
    code TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    name TEXT,
    platform TEXT,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    approved_user_id TEXT,
    approved_username TEXT,
    token TEXT,
    token_expires_at INTEGER,
    approved_at INTEGER
);
CREATE INDEX idx_pending_links_device ON pending_links(device_id);

CREATE TABLE stories (
    id TEXT PRIMARY KEY,
    author_user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL DEFAULT '',
    media_path TEXT,
    visibility TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    key_envelope TEXT
);
CREATE INDEX idx_stories_author ON stories(author_user_id);
CREATE INDEX idx_stories_expires ON stories(expires_at);

CREATE TABLE story_visible_to (
    story_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    PRIMARY KEY (story_id, user_id)
);
CREATE INDEX idx_story_visible_user ON story_visible_to(user_id);

CREATE TABLE story_views (
    story_id TEXT NOT NULL,
    viewer_user_id TEXT NOT NULL,
    viewed_at INTEGER NOT NULL,
    PRIMARY KEY (story_id, viewer_user_id)
);
CREATE INDEX idx_story_views_story ON story_views(story_id);

-- client_msg_id dedup: a retry is answered `sent`, never
-- re-forwarded.
CREATE TABLE sent_envelopes (
    client_msg_id TEXT PRIMARY KEY,
    to_user_id TEXT NOT NULL,
    from_user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE delivery_receipts (
    envelope_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (envelope_id, user_id, kind)
);

CREATE TABLE fcm_tokens (
    user_id TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE share_sessions (
    room_id TEXT PRIMARY KEY,
    host_user_id TEXT NOT NULL,
    viewer_username TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_share_host ON share_sessions(host_user_id);

-- --- infra tables (new in the Workers port) ---

-- Presence registry: who currently has a live /ws socket. Written
-- on first-connect / last-disconnect by the inbox DO; the online /
-- offline presence broadcast fans out to exactly these users.
CREATE TABLE online_users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    since INTEGER NOT NULL
);

-- App viewers of a share room (was the in-memory
-- share_app_viewers map in Rust), so a revoke can push share-bye
-- even though the HTTP handler holds no sockets.
CREATE TABLE share_viewers (
    room_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (room_id, user_id)
);
