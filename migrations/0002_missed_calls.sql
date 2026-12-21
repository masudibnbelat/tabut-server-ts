-- Server-generated missed-call notifications. These used to ride
-- the `envelopes` table as a base64 JSON blob; they move to a
-- typed table (same columns the blob carried — the wire frame is
-- reconstructed on flush, so apps see no difference).
CREATE TABLE missed_calls (
    id TEXT PRIMARY KEY,
    to_user_id TEXT NOT NULL,
    from_user_id TEXT NOT NULL,
    from_username TEXT NOT NULL,
    is_video INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_missed_calls_to ON missed_calls(to_user_id);
