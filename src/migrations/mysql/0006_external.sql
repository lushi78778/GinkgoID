-- 旧会话无法证明是否完成强认证，按普通密码会话处理。
ALTER TABLE login_credentials ADD COLUMN auth_method VARCHAR(16) NOT NULL DEFAULT 'password';

CREATE TABLE external_links (
    provider VARCHAR(16) NOT NULL,
    upstream_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL,
    bound_at BIGINT NOT NULL,
    PRIMARY KEY (provider, upstream_id),
    UNIQUE (user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 同一浏览器的同平台同意图只允许一个进行中的流程。上游令牌不落库。
CREATE TABLE external_flows (
    scope_hash BINARY(32) NOT NULL PRIMARY KEY,
    browser_hash BINARY(32) NOT NULL,
    handle_hash BINARY(32) NOT NULL,
    stage VARCHAR(16) NOT NULL,
    user_id BIGINT NOT NULL,
    security_version BIGINT NOT NULL,
    upstream_id BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE INDEX external_expiry_idx ON external_flows(expires_at);
CREATE INDEX external_browser_idx ON external_flows(browser_hash);
