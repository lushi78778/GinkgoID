-- 只有完成双重确认后才写入正式因素。恢复期间保留占位，禁止退回仅密码登录。
CREATE TABLE login_totp (
    user_id BIGINT NOT NULL PRIMARY KEY,
    sealed_secret VARBINARY(96) NOT NULL,
    last_step BIGINT NOT NULL,
    failures BIGINT NOT NULL,
    retry_at BIGINT NOT NULL,
    recovery_hash BINARY(32) NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE login_recovery_codes (
    user_id BIGINT NOT NULL,
    code_hash BINARY(32) NOT NULL,
    PRIMARY KEY (user_id, code_hash),
    FOREIGN KEY (user_id) REFERENCES login_totp(user_id) ON DELETE CASCADE
) ENGINE=InnoDB;
