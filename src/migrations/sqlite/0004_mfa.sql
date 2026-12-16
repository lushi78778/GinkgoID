-- 只有完成双重确认后才写入正式因素。恢复期间保留占位，禁止退回仅密码登录。
CREATE TABLE login_totp (
    user_id INTEGER NOT NULL PRIMARY KEY,
    sealed_secret BLOB NOT NULL,
    last_step INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    retry_at INTEGER NOT NULL,
    recovery_hash BLOB NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;

CREATE TABLE login_recovery_codes (
    user_id INTEGER NOT NULL,
    code_hash BLOB NOT NULL,
    PRIMARY KEY (user_id, code_hash),
    FOREIGN KEY (user_id) REFERENCES login_totp(user_id) ON DELETE CASCADE
) STRICT;
