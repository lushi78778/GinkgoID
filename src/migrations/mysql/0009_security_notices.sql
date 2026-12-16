-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE security_notices (
    event_id BINARY(32) NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind VARCHAR(24) NOT NULL CHECK(kind IN ('recovery','email_change')),
    address VARCHAR(320) NOT NULL,
    available_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
