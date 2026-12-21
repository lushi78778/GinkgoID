-- 历史身份复核与凭据重建，恢复快照时不导入任何批准或完成状态。
CREATE TABLE historical_recoveries (
 user_id INTEGER NOT NULL PRIMARY KEY,
 security_version INTEGER NOT NULL,
 approved_by INTEGER NOT NULL,
 approved_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 completed_at INTEGER,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) STRICT;
