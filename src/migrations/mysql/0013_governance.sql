-- 处置与投递分开保存，审计不保存票据明文及邮件地址。
CREATE TABLE closures (
 user_id BIGINT NOT NULL PRIMARY KEY,
 ticket BINARY(32) NOT NULL UNIQUE,
 started BIGINT NOT NULL,
 due_at BIGINT NOT NULL,
 rule VARCHAR(128) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE privacy_events (
 event_id BINARY(32) NOT NULL PRIMARY KEY,
 user_id BIGINT NOT NULL,
 kind VARCHAR(128) NOT NULL,
 outcome VARCHAR(128) NOT NULL,
 created_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE TABLE privacy_outbox (
 event_id BINARY(32) NOT NULL PRIMARY KEY,
 user_id BIGINT NOT NULL,
 kind VARCHAR(128) NOT NULL,
 available_at BIGINT NOT NULL,
 attempts BIGINT NOT NULL,
 expires_at BIGINT NOT NULL
) ENGINE=InnoDB;
CREATE TABLE offline_guards (
 purpose VARCHAR(128) NOT NULL PRIMARY KEY,
 detail VARCHAR(128) NOT NULL
) ENGINE=InnoDB;
CREATE INDEX closure_due_idx ON closures(due_at,user_id);
CREATE INDEX privacy_due_idx ON privacy_outbox(available_at,event_id);
CREATE INDEX privacy_owner_idx ON privacy_events(user_id,created_at);
CREATE INDEX privacy_result_idx ON privacy_events(outcome,created_at);
CREATE INDEX privacy_exp_idx ON privacy_outbox(expires_at,event_id);
