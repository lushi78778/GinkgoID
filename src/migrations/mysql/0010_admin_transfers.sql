-- 操作编号与请求凭据仅保存摘要，交接与回执同一事务提交。
CREATE TABLE admin_transfers (
    action_hash BINARY(32) NOT NULL PRIMARY KEY,
    request_hash BINARY(32) NOT NULL,
    source_subject BINARY(16) NOT NULL,
    target_subject BINARY(16) NOT NULL,
    completed_at BIGINT NOT NULL,
    CHECK(source_subject <> target_subject)
) ENGINE=InnoDB;
