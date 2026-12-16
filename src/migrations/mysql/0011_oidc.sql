-- 只有明确登记协议参数的客户端才可进入授权流程。
CREATE TABLE op_clients (
 client_id VARCHAR(64) NOT NULL PRIMARY KEY,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 introspection BIGINT NOT NULL CHECK(introspection IN (0,1)),
 offline BIGINT NOT NULL CHECK(offline IN (0,1)),
 FOREIGN KEY(client_id) REFERENCES clients(client_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 一次明确同意对应一个独立授权族。保留已用码摘要直到整个族到期。
CREATE TABLE op_grants (
 grant_hash BINARY(32) NOT NULL PRIMARY KEY,
 client_id VARCHAR(64) NOT NULL,
 user_id BIGINT NOT NULL,
 security_version BIGINT NOT NULL,
 browser_hash BINARY(32) NOT NULL,
 session_hash BINARY(32) NOT NULL,
 redirect_uri TEXT NOT NULL,
 scope TEXT NOT NULL,
 nonce TEXT NOT NULL,
 rp_state TEXT NOT NULL,
 challenge VARCHAR(43) NOT NULL,
 auth_time BIGINT NOT NULL,
 phase VARCHAR(12) NOT NULL CHECK(phase IN ('pending','denied','code','issued','revoked')),
 code_hash BINARY(32) NULL UNIQUE,
 consent_at BIGINT NULL,
 expires_at BIGINT NOT NULL,
 FOREIGN KEY(client_id) REFERENCES op_clients(client_id) ON DELETE CASCADE,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE INDEX op_owner_idx ON op_grants(user_id,client_id);
CREATE INDEX op_browser_idx ON op_grants(browser_hash);
CREATE INDEX op_expiry_idx ON op_grants(expires_at);

CREATE TABLE op_tokens (
 token_hash BINARY(32) NOT NULL PRIMARY KEY,
 grant_hash BINARY(32) NOT NULL,
 kind VARCHAR(8) NOT NULL CHECK(kind IN ('access','refresh')),
 expires_at BIGINT NOT NULL,
 used_at BIGINT NULL,
 FOREIGN KEY(grant_hash) REFERENCES op_grants(grant_hash) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX op_family_idx ON op_tokens(grant_hash);
