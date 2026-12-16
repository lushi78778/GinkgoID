CREATE TABLE portal_apps (
 app_id TEXT NOT NULL PRIMARY KEY,
 owner_id INTEGER NOT NULL,
 revision INTEGER NOT NULL,
 title TEXT NOT NULL,
 domain TEXT NOT NULL,
 reserved_domain TEXT NULL UNIQUE,
 privacy_uri TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 logout_uri TEXT NOT NULL,
 offline INTEGER NOT NULL,
 introspect INTEGER NOT NULL,
 stage TEXT NOT NULL,
 proof TEXT NOT NULL,
 deadline INTEGER NOT NULL,
 reason TEXT NOT NULL,
 FOREIGN KEY(owner_id) REFERENCES users(id)
) STRICT;
CREATE INDEX portal_owner_idx ON portal_apps(owner_id,app_id);
CREATE INDEX portal_stage_idx ON portal_apps(stage,app_id);
CREATE TABLE management_events (
 event_id BLOB NOT NULL PRIMARY KEY,
 actor_id INTEGER NOT NULL,
 target TEXT NOT NULL,
 operation TEXT NOT NULL,
 reason TEXT NOT NULL,
 happened_at INTEGER NOT NULL
) STRICT;
CREATE INDEX management_events_idx ON management_events(target,happened_at);
-- 仅保留短期投递快照，换绑或删除绑定后仍可提醒原收件人。
CREATE TABLE notice_upgrade (
    event_id BLOB NOT NULL PRIMARY KEY CHECK(length(event_id)=32),
    kind TEXT NOT NULL CHECK(kind IN ('recovery','email_change','role')),
    address TEXT NOT NULL,
    available_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO notice_upgrade SELECT * FROM security_notices;
DROP TABLE security_notices;
ALTER TABLE notice_upgrade RENAME TO security_notices;
CREATE INDEX security_notice_due_idx ON security_notices(available_at,event_id);
CREATE INDEX security_notice_exp_idx ON security_notices(expires_at,event_id);
