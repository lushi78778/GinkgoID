-- 操作编号与请求凭据仅保存摘要，交接与回执同一事务提交。
CREATE TABLE admin_transfers (
    action_hash BLOB NOT NULL PRIMARY KEY,
    request_hash BLOB NOT NULL,
    source_subject BLOB NOT NULL,
    target_subject BLOB NOT NULL,
    completed_at INTEGER NOT NULL,
    CHECK(source_subject <> target_subject)
) STRICT;
