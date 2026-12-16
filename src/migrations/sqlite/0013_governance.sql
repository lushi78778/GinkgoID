-- 处置与投递分开保存，审计不保存票据明文及邮件地址。
CREATE TABLE closures (
 user_id INTEGER NOT NULL PRIMARY KEY,
 ticket BLOB NOT NULL UNIQUE,
 started INTEGER NOT NULL,
 due_at INTEGER NOT NULL,
 rule TEXT NOT NULL
) STRICT;
CREATE TABLE privacy_events (
 event_id BLOB NOT NULL PRIMARY KEY,
 user_id INTEGER NOT NULL,
 kind TEXT NOT NULL,
 outcome TEXT NOT NULL,
 created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE privacy_outbox (
 event_id BLOB NOT NULL PRIMARY KEY,
 user_id INTEGER NOT NULL,
 kind TEXT NOT NULL,
 available_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE offline_guards (
 purpose TEXT NOT NULL PRIMARY KEY,
 detail TEXT NOT NULL
) STRICT;
CREATE INDEX closure_due_idx ON closures(due_at,user_id);
CREATE INDEX privacy_due_idx ON privacy_outbox(available_at,event_id);
CREATE INDEX privacy_owner_idx ON privacy_events(user_id,created_at);
CREATE INDEX privacy_result_idx ON privacy_events(outcome,created_at);
CREATE INDEX privacy_exp_idx ON privacy_outbox(expires_at,event_id);
