-- Key lifetime chosen on the consent page, in days; NULL means the key never expires.
ALTER TABLE oauth_codes ADD COLUMN key_days INTEGER;
-- Set when a user first approves the client. Clients nobody approved are pruned after a day.
ALTER TABLE oauth_clients ADD COLUMN consented_at INTEGER;
-- The Inbox API key that created a message, so only that key can cancel it.
ALTER TABLE messages ADD COLUMN api_key_id INTEGER;
