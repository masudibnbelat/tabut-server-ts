-- Zero-storage relay (user decision): chat message content, dedup
-- rows and receipt rows are never written again — the tables are
-- dropped so it is structurally impossible for the database to
-- hold a chat message. Messages exist only on the sender's and
-- the recipient's phones; the server is a live postman.
--
-- What REMAINS (metadata / explicitly allowed by the user):
--   accounts, identity keys + prekeys, devices, group membership,
--   stories (24h), avatars, missed_calls, FCM tokens, presence,
--   share-room metadata, recovery requests, daily encrypted backup.
--
-- media stays: it is the transient index for story uploads and
-- avatars only (chat media now rides the WebSocket live relay and
-- never touches R2).

DROP TABLE IF EXISTS envelopes;
DROP TABLE IF EXISTS pending_device_envelopes;
DROP TABLE IF EXISTS sent_envelopes;
DROP TABLE IF EXISTS delivery_receipts;
