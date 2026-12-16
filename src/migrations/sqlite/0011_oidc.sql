-- 只有明确登记协议参数的客户端才可进入授权流程。
CREATE TABLE op_clients (
 client_id TEXT NOT NULL PRIMARY KEY,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 introspection INTEGER NOT NULL CHECK(introspection IN (0,1)),
 offline INTEGER NOT NULL CHECK(offline IN (0,1)),
 FOREIGN KEY(client_id) REFERENCES clients(client_id) ON DELETE CASCADE
) STRICT;

-- 一次明确同意对应一个独立授权族。保留已用码摘要直到整个族到期。
CREATE TABLE op_grants (
 grant_hash BLOB NOT NULL PRIMARY KEY,
 client_id TEXT NOT NULL,
 user_id INTEGER NOT NULL,
 security_version INTEGER NOT NULL,
 browser_hash BLOB NOT NULL,
 session_hash BLOB NOT NULL,
 redirect_uri TEXT NOT NULL,
 scope TEXT NOT NULL,
 nonce TEXT NOT NULL,
 rp_state TEXT NOT NULL,
 challenge TEXT NOT NULL,
 auth_time INTEGER NOT NULL,
 phase TEXT NOT NULL CHECK(phase IN ('pending','denied','code','issued','revoked')),
 code_hash BLOB NULL UNIQUE,
 consent_at INTEGER NULL,
 expires_at INTEGER NOT NULL,
 FOREIGN KEY(client_id) REFERENCES op_clients(client_id) ON DELETE CASCADE,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX op_owner_idx ON op_grants(user_id,client_id);
CREATE INDEX op_browser_idx ON op_grants(browser_hash);
CREATE INDEX op_expiry_idx ON op_grants(expires_at);

CREATE TABLE op_tokens (
 token_hash BLOB NOT NULL PRIMARY KEY,
 grant_hash BLOB NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('access','refresh')),
 expires_at INTEGER NOT NULL,
 used_at INTEGER NULL,
 FOREIGN KEY(grant_hash) REFERENCES op_grants(grant_hash) ON DELETE CASCADE
) STRICT;
CREATE INDEX op_family_idx ON op_tokens(grant_hash);
