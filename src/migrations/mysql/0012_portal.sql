CREATE TABLE portal_apps (
 app_id VARCHAR(32) NOT NULL PRIMARY KEY,
 owner_id BIGINT NOT NULL,
 revision BIGINT NOT NULL,
 title VARCHAR(100) NOT NULL,
 domain VARCHAR(253) NOT NULL,
 reserved_domain VARCHAR(253) NULL UNIQUE,
 privacy_uri TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 offline BIGINT NOT NULL,
 introspect BIGINT NOT NULL,
 stage VARCHAR(20) NOT NULL,
 proof VARCHAR(64) NOT NULL,
 deadline BIGINT NOT NULL,
 reason VARCHAR(500) NOT NULL,
 FOREIGN KEY(owner_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE INDEX portal_owner_idx ON portal_apps(owner_id,app_id);
CREATE INDEX portal_stage_idx ON portal_apps(stage,app_id);
CREATE TABLE management_events (
 event_id BINARY(32) NOT NULL PRIMARY KEY,
 actor_id BIGINT NOT NULL,
 target VARCHAR(64) NOT NULL,
 operation VARCHAR(32) NOT NULL,
 reason VARCHAR(500) NOT NULL,
 happened_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE INDEX management_events_idx ON management_events(target,happened_at);
-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE notice_upgrade (
    event_id BINARY(32) NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind VARCHAR(24) NOT NULL CHECK(kind IN ('recovery','email_change','role')),
    address VARCHAR(320) NOT NULL,
    available_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0
) ENGINE=InnoDB;
INSERT INTO notice_upgrade SELECT * FROM security_notices;
DROP TABLE security_notices;
ALTER TABLE notice_upgrade RENAME TO security_notices;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
