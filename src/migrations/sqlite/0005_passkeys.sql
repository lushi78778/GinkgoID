-- 凭据按原始 ID 的 SHA-256 全站唯一，完整公钥与计数器保存在凭据数据中。
CREATE TABLE login_passkeys (
    key_hash BLOB NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    credential BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    frozen_at INTEGER NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
CREATE INDEX login_passkeys_user_idx ON login_passkeys(user_id);

-- 每个浏览器、用途和登记会话只保留一个进行中的挑战。
CREATE TABLE passkey_challenges (
    scope_hash BLOB NOT NULL PRIMARY KEY,
    challenge_hash BLOB NOT NULL,
    session_data BLOB NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX passkey_expiry_idx ON passkey_challenges(expires_at);
