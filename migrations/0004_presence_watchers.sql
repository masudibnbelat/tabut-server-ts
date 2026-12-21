-- Presence privacy (v2.2.1): presence used to broadcast to EVERY
-- online user, so any account could watch who is online and
-- when they were last seen. Now a client sends a `watch` frame
-- naming its contacts, and presence goes only to watchers
-- (plus the user themself).
CREATE TABLE presence_watchers (
    watcher_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    PRIMARY KEY (watcher_id, target_id)
);
CREATE INDEX idx_presence_watchers_target ON presence_watchers(target_id);
