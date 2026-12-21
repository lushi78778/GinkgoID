-- 历史身份复核与凭据重建，恢复快照时不导入任何批准或完成状态。
CREATE TABLE historical_recoveries (
 user_id BIGINT NOT NULL PRIMARY KEY,
 security_version BIGINT NOT NULL,
 approved_by BIGINT NOT NULL,
 approved_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL,
 completed_at BIGINT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
