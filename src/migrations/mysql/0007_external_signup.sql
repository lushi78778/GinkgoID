-- 新验证码送达后才切换引用。并发发送按上一版序号条件更新。
ALTER TABLE external_flows ADD COLUMN email_hash BINARY(32) NULL;
ALTER TABLE external_flows ADD COLUMN mail_revision BIGINT NOT NULL DEFAULT 0;

CREATE TABLE signup_agreements (
    user_id BIGINT NOT NULL PRIMARY KEY,
    terms_version VARCHAR(64) NOT NULL,
    privacy_version VARCHAR(64) NOT NULL,
    accepted_at BIGINT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 安全通知仅引用邮箱绑定，换绑后不向新邮箱投递旧绑定的事件。
CREATE TABLE unlink_notices (
    event_id BINARY(32) NOT NULL PRIMARY KEY,
    binding_id BINARY(16) NOT NULL,
    provider VARCHAR(16) NOT NULL,
    available_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES user_emails(binding_id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX unlink_due_idx ON unlink_notices(available_at,event_id);
