-- 每次批准独立留痕。补发、使用和最终完成分开记录，不保存原始票据及恢复码。
CREATE TABLE admin_recoveries (
    permit_hash BINARY(32) NOT NULL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    security_version BIGINT NOT NULL,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    cancelled_at BIGINT NULL,
    verified_at BIGINT NULL,
    proof_hash BINARY(32) NULL,
    completed_at BIGINT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;
CREATE INDEX admin_recovery_user_idx ON admin_recoveries(user_id,completed_at,cancelled_at);
