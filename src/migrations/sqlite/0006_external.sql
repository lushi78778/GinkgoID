-- 旧会话无法证明是否完成强认证，按普通密码会话处理。
ALTER TABLE login_credentials ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password';

CREATE TABLE external_links (
    provider TEXT NOT NULL,
    upstream_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    bound_at INTEGER NOT NULL,
    PRIMARY KEY (provider, upstream_id),
    UNIQUE (user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;

-- 同一浏览器的同平台同意图只允许一个进行中的流程。上游令牌不落库。
CREATE TABLE external_flows (
    scope_hash BLOB NOT NULL PRIMARY KEY,
    browser_hash BLOB NOT NULL,
    handle_hash BLOB NOT NULL,
    stage TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    security_version INTEGER NOT NULL,
    upstream_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX external_expiry_idx ON external_flows(expires_at);
CREATE INDEX external_browser_idx ON external_flows(browser_hash);
