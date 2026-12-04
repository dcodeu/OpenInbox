-- OAuth sign-in for the MCP endpoint: clients register themselves (RFC 7591) and get an
-- authorization code after the user approves them. The access token is an ordinary API key, so
-- it lives in api_keys and is listed, limited and revoked like any other.
CREATE TABLE oauth_clients (
  id TEXT PRIMARY KEY,             -- client_id, random
  name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL,     -- JSON array, matched exactly
  created_at INTEGER NOT NULL
);

-- Single use: the token endpoint deletes the row as it reads it.
CREATE TABLE oauth_codes (
  code_hash TEXT PRIMARY KEY,      -- SHA-256 hex of the code
  client_id TEXT NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,    -- PKCE, S256 only
  scopes TEXT NOT NULL,            -- JSON array the user approved
  expires_at INTEGER NOT NULL
);
CREATE INDEX oauth_codes_expiry ON oauth_codes (expires_at);
