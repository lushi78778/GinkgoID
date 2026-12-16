package dao

import "context"

// 保留 users 主键及其所有引用。旧版外部身份占位值不构成密码凭据。
// 迁移和版本写入均由 Initialize 的同一写事务提交。
const accountSchema150 = `
CREATE TABLE user_passwords(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,password_hash BLOB NOT NULL CHECK(length(password_hash)>0)) STRICT;
INSERT INTO user_passwords SELECT id,password_hash FROM users WHERE password_hash<>CAST('!external' AS BLOB);
CREATE TABLE user_terms(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,terms_version TEXT NOT NULL,terms_accepted_at INTEGER NOT NULL) STRICT;
INSERT INTO user_terms SELECT id,terms_version,terms_accepted_at FROM users;
CREATE TABLE account_closures(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,closure_id TEXT NOT NULL UNIQUE CHECK(closure_id<>''),closure_due INTEGER NOT NULL CHECK(closure_due>0)) STRICT;
INSERT INTO account_closures SELECT id,closure_id,closure_due FROM users WHERE closure_due>0;
DROP INDEX closure_deadline;
CREATE INDEX closure_deadline ON account_closures(closure_due,user_id);
ALTER TABLE demo_allowed_clients RENAME TO account_allowed_clients;
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin'));
ALTER TABLE users ADD COLUMN policy_id TEXT NOT NULL DEFAULT 'standard' CHECK(policy_id IN ('standard','protected','shared') AND (role='user' OR policy_id='standard'));
UPDATE users SET role=CASE WHEN is_admin THEN 'admin' ELSE 'user' END,
 policy_id=CASE WHEN is_demo THEN 'shared' WHEN protected_at IS NOT NULL THEN 'protected' ELSE 'standard' END;
ALTER TABLE users DROP COLUMN closure_due;
ALTER TABLE users DROP COLUMN closure_id;
ALTER TABLE users DROP COLUMN is_demo;
ALTER TABLE users DROP COLUMN is_admin;
ALTER TABLE users DROP COLUMN password_hash;
ALTER TABLE users DROP COLUMN terms_version;
ALTER TABLE users DROP COLUMN terms_accepted_at;
ALTER TABLE users DROP COLUMN totp_enabled;
ALTER TABLE users DROP COLUMN totp_secret;
ALTER TABLE users ADD COLUMN security_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN security_revision INTEGER NOT NULL DEFAULT 0;
-- 密码首次设置和替换都使现存会话过期，注册时还没有会话。
CREATE TRIGGER password_created AFTER INSERT ON user_passwords WHEN EXISTS(SELECT 1 FROM sessions WHERE user_id=NEW.user_id)
 BEGIN UPDATE users SET security_revision=security_revision+1 WHERE id=NEW.user_id; END;
CREATE TRIGGER password_changed AFTER UPDATE OF password_hash ON user_passwords
 BEGIN UPDATE users SET security_revision=security_revision+1 WHERE id=NEW.user_id; END;
CREATE TRIGGER password_removed AFTER DELETE ON user_passwords
 BEGIN UPDATE users SET security_revision=security_revision+1 WHERE id=OLD.user_id; END;
CREATE TRIGGER shared_permanent BEFORE UPDATE OF policy_id ON users WHEN OLD.policy_id='shared' AND NEW.policy_id<>'shared'
 BEGIN SELECT RAISE(ABORT,'shared account is permanent'); END;
CREATE VIEW account_state AS SELECT u.*,u.role='admin' AS is_admin,coalesce(c.closure_id,'') AS closure_id,coalesce(c.closure_due,0) AS closure_due
 FROM users u LEFT JOIN account_closures c ON c.user_id=u.id;
-- 离线令牌可以超过浏览器会话有效期，只校验安全版本和账号状态。
CREATE VIEW grant_sessions AS SELECT s.id,s.user_id FROM sessions s JOIN users u ON u.id=s.user_id
 WHERE u.security_revision=s.security_revision AND u.disabled_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM account_closures WHERE user_id=u.id);
PRAGMA user_version=150;`

func (s *Store) verifyAccountSchema(ctx context.Context) error {
	_, err := s.exec.ExecContext(ctx, `SELECT g.id,u.role,u.policy_id,u.security_revision,u.closure_due,p.password_hash,t.terms_version,a.client_id,s.security_revision,e.placeholder
 FROM grant_sessions g,account_state u,user_passwords p,user_terms t,account_allowed_clients a,sessions s,email_challenges e LIMIT 0`)
	return err
}

// 将缺失的历史保护原因归入管理审计。迁移记录使用系统身份，不推测原操作人。
// 没有旧时间的记录用迁移时间，单独标记来源。
func (s *Store) migrateAccount151(ctx context.Context) error {
	_, err := s.exec.ExecContext(ctx, `
 INSERT INTO admin_audit_events(event_id,request_id,actor_subject,target_subject,action,reason,result,created_at)
 SELECT lower(hex(randomblob(16))),lower(hex(randomblob(16))),'migration-151',u.subject,
 CASE WHEN u.protected_at IS NULL THEN 'import-protection' ELSE 'legacy-protection' END,
 u.protection_reason,'success',coalesce(u.protected_at,unixepoch())
 FROM users u WHERE (u.protected_at IS NOT NULL OR u.protection_reason<>'')
 AND NOT EXISTS(SELECT 1 FROM admin_audit_events a WHERE a.target_subject=u.subject AND a.action='protect' AND a.result='success'
 AND a.reason=u.protection_reason AND a.created_at=u.protected_at);
 ALTER TABLE users DROP COLUMN protected_at;
 ALTER TABLE users DROP COLUMN protection_reason;
 PRAGMA user_version=151;`)
	if err != nil {
		return err
	}
	return s.migrateAccount152(ctx)
}

// 删除完成凭证仅保存随机尝试编号和时间，不保留可识别账号的资料。
func (s *Store) migrateAccount152(ctx context.Context) error {
	if _, err := s.exec.ExecContext(ctx, `CREATE TABLE deletion_receipts(attempt_id TEXT PRIMARY KEY,committed_at INTEGER NOT NULL) STRICT; PRAGMA user_version=152;`); err != nil {
		return err
	}
	return s.migrateAccount153(ctx)
}

// RecordDeletion 在删除用户的同一事务中记录结果。
func (s *Store) RecordDeletion(ctx context.Context, id string, now int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	_, err := s.exec.ExecContext(ctx, "INSERT INTO deletion_receipts VALUES(?,?)", id, now)
	return err
}

// DeletionCommitted 核对待办是否确实已在该数据库提交。
func (s *Store) DeletionCommitted(ctx context.Context, id string) (bool, error) {
	var ok bool
	err := s.read().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM deletion_receipts WHERE attempt_id=?)", id).Scan(&ok)
	return ok, err
}

// 旧的长期锁定从升级时起改为一小时冷却。保留失败次数，不重置已消费时间步。
func (s *Store) migrateAccount153(ctx context.Context) error {
	if _, err := s.exec.ExecContext(ctx, `ALTER TABLE login_totp ADD COLUMN cooldown_until INTEGER NOT NULL DEFAULT 0;
 UPDATE login_totp SET cooldown_until=unixepoch()+3600 WHERE failed_attempts>=10;
 PRAGMA user_version=153;`); err != nil {
		return err
	}
	return s.verifyAccountSchema(ctx)
}
