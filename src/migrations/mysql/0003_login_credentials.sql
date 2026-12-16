-- 密码首验和正式会话共用撤销机制。用途参与查询，首验不能直接访问业务资源。
CREATE TABLE login_credentials (
 token_hash BINARY(32) NOT NULL PRIMARY KEY,
 browser_hash BINARY(32) NOT NULL,
 user_id BIGINT NOT NULL,
 security_version BIGINT NOT NULL,
 purpose VARCHAR(16) NOT NULL CHECK (purpose IN ('first','session')),
 issued_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL, CHECK (expires_at > issued_at),
 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX login_browser_idx ON login_credentials(browser_hash);
CREATE INDEX login_expiry_idx ON login_credentials(expires_at);
CREATE INDEX login_user_idx ON login_credentials(user_id);
