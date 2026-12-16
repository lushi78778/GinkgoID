-- 凭据按原始 ID 的 SHA-256 全站唯一，完整公钥与计数器保存在凭据数据中。
CREATE TABLE login_passkeys (
    key_hash BINARY(32) NOT NULL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    credential BLOB NOT NULL,
    created_at BIGINT NOT NULL,
    frozen_at BIGINT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX login_passkeys_user_idx ON login_passkeys(user_id);

-- 每个浏览器、用途和登记会话只保留一个进行中的挑战。
CREATE TABLE passkey_challenges (
    scope_hash BINARY(32) NOT NULL PRIMARY KEY,
    challenge_hash BINARY(32) NOT NULL,
    session_data BLOB NOT NULL,
    expires_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE INDEX passkey_expiry_idx ON passkey_challenges(expires_at);
