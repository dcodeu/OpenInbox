-- Per-mailbox permissions for keys made on the OAuth consent page: a JSON object of
-- {mailboxId: [scopes]}. NULL keeps the old meaning: the key's scopes apply to every mailbox it can
-- use (all of them, or mailbox_ids).
ALTER TABLE api_keys ADD COLUMN mailbox_scopes TEXT;
ALTER TABLE oauth_codes ADD COLUMN mailbox_scopes TEXT;
