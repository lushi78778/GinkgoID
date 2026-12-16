-- 每次批准独立留痕。补发、使用和最终完成分开记录，不保存原始票据及恢复码。
CREATE TABLE admin_recoveries (
    permit_hash BLOB NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    security_version INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    cancelled_at INTEGER NULL,
    verified_at INTEGER NULL,
    proof_hash BLOB NULL,
    completed_at INTEGER NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
) STRICT;
CREATE INDEX admin_recovery_user_idx ON admin_recoveries(user_id,completed_at,cancelled_at);
