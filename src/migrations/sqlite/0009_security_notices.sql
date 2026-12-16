-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE security_notices (
    event_id BLOB NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind TEXT NOT NULL CHECK(kind IN ('recovery','email_change')),
    address TEXT NOT NULL,
    available_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
