-- 新验证码送达后才切换引用。并发发送按上一版序号条件更新。
ALTER TABLE external_flows ADD COLUMN email_hash BLOB NULL;
ALTER TABLE external_flows ADD COLUMN mail_revision INTEGER NOT NULL DEFAULT 0;

CREATE TABLE signup_agreements (
    user_id INTEGER NOT NULL PRIMARY KEY,
    terms_version TEXT NOT NULL,
    privacy_version TEXT NOT NULL,
    accepted_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;

-- 安全通知仅引用邮箱绑定，换绑后不向新邮箱投递旧绑定的事件。
CREATE TABLE unlink_notices (
    event_id BLOB NOT NULL PRIMARY KEY,
    binding_id BLOB NOT NULL,
    provider TEXT NOT NULL,
    available_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES user_emails(binding_id) ON DELETE CASCADE
) STRICT;
CREATE INDEX unlink_due_idx ON unlink_notices(available_at,event_id);
