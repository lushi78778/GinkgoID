package dao

import (
	"context"
	"fmt"
)

// schema.sql 固定为 1.2 基线，空库也按顺序执行迁移，避免两套表结构发生偏差。
const accountPolicySchema = `
ALTER TABLE users ADD COLUMN protected_at INTEGER;
ALTER TABLE users ADD COLUMN protection_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN policy_revision INTEGER NOT NULL DEFAULT 0 CHECK(policy_revision >= 0);
CREATE TABLE demo_allowed_clients (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
 created_at INTEGER NOT NULL,
 PRIMARY KEY(user_id,client_id)
) STRICT;
CREATE TABLE admin_audit_events (
 event_id TEXT PRIMARY KEY,
 request_id TEXT NOT NULL UNIQUE,
 actor_subject TEXT NOT NULL,
 target_subject TEXT NOT NULL,
 target_client_id TEXT NOT NULL DEFAULT '',
 action TEXT NOT NULL,
 reason TEXT NOT NULL,
 result TEXT NOT NULL,
 created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_created ON admin_audit_events(created_at);
CREATE INDEX audit_actor_time ON admin_audit_events(actor_subject,created_at);
CREATE INDEX audit_target_time ON admin_audit_events(target_subject,created_at);
PRAGMA user_version=130;`

func (s *Store) migrateAccountPolicy(ctx context.Context) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	var version int
	if err := s.read().QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 150:
		return s.migrateAccount151(ctx)
	case 151:
		return s.migrateAccount152(ctx)
	case 152:
		return s.migrateAccount153(ctx)
	case 153:
		if _, err := s.exec.ExecContext(ctx, "SELECT cooldown_until FROM login_totp LIMIT 0"); err != nil {
			return err
		}
		if _, err := s.exec.ExecContext(ctx, "SELECT attempt_id,committed_at FROM deletion_receipts LIMIT 0"); err != nil {
			return err
		}
		return s.verifyAccountSchema(ctx)
	case 0:
		var shape string
		if err := s.read().QueryRowContext(ctx, "SELECT group_concat(name, ',') FROM pragma_table_info('users')").Scan(&shape); err != nil {
			return err
		}
		if shape != "id,subject,username,password_hash,is_admin,terms_version,terms_accepted_at,totp_secret,totp_enabled,disabled_at,created_at,legacy_subject,is_demo" {
			return fmt.Errorf("无法识别账号表结构，拒绝升级")
		}
		if _, err := s.exec.ExecContext(ctx, accountPolicySchema); err != nil {
			return fmt.Errorf("升级账号策略: %w", err)
		}
	case 130, 131, 132, 133, 134, 135:
	default:
		return fmt.Errorf("不支持的数据库版本 %d", version)
	}
	_, err := s.exec.ExecContext(ctx, `SELECT u.is_demo,u.protected_at,u.protection_reason,u.policy_revision,d.client_id,a.request_id
 FROM users u, demo_allowed_clients d, admin_audit_events a LIMIT 0`)
	if err != nil {
		return err
	}
	if version < 131 {
		if _, err = s.exec.ExecContext(ctx, authSchema); err != nil {
			return fmt.Errorf("升级登录明细: %w", err)
		}
	}
	_, err = s.exec.ExecContext(ctx, `SELECT id,user_id,method,result,source,first_at,last_at,attempts,expires_at FROM auth_events LIMIT 0`)
	if err != nil {
		return err
	}
	if version < 132 {
		if _, err = s.exec.ExecContext(ctx, closureSchema); err != nil {
			return fmt.Errorf("升级自主注销: %w", err)
		}
	}
	_, err = s.exec.ExecContext(ctx, `SELECT u.closure_id,u.closure_due,c.user_id,c.code_mac,c.expires_at FROM users u,closure_codes c LIMIT 0`)
	if err != nil {
		return err
	}
	if version < 133 {
		if _, err = s.exec.ExecContext(ctx, authContextSchema); err != nil {
			return fmt.Errorf("升级认证事件: %w", err)
		}
	}
	_, err = s.exec.ExecContext(ctx, `SELECT client_id,device FROM auth_events LIMIT 0`)
	if err != nil {
		return err
	}
	if version < 134 {
		if _, err = s.exec.ExecContext(ctx, externalSchema); err != nil {
			return fmt.Errorf("升级第三方登录: %w", err)
		}
	}
	_, err = s.exec.ExecContext(ctx, `SELECT provider,remote_id,user_id,login,bound_at,last_used FROM external_identities LIMIT 0`)
	if err != nil {
		return err
	}
	if version < 135 {
		if _, err = s.exec.ExecContext(ctx, `ALTER TABLE email_challenges ADD COLUMN placeholder INTEGER NOT NULL DEFAULT 0 CHECK(placeholder IN(0,1)); PRAGMA user_version=135;`); err != nil {
			return err
		}
	}
	_, err = s.exec.ExecContext(ctx, "SELECT placeholder FROM email_challenges LIMIT 0")
	if err != nil {
		return err
	}
	var legacy bool
	if err = s.read().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE totp_enabled<>0 OR length(totp_secret)>0)").Scan(&legacy); err != nil {
		return err
	}
	if legacy {
		return fmt.Errorf("检测到旧版 TOTP 数据，需人工核对后再迁移")
	}
	if _, err = s.exec.ExecContext(ctx, accountSchema150); err != nil {
		return fmt.Errorf("升级账号模型: %w", err)
	}
	var broken bool
	if err = s.read().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)").Scan(&broken); err != nil {
		return err
	}
	if broken {
		return fmt.Errorf("账号迁移后存在无效外键，已中止升级")
	}
	return s.migrateAccount151(ctx)
}

// AccountClientAllowed 仅检查显式授权，空名单默认拒绝。
func (s *Store) AccountClientAllowed(ctx context.Context, userID int64, clientID string) (bool, error) {
	var ok bool
	err := s.read().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM account_allowed_clients WHERE user_id=? AND client_id=?)", userID, clientID).Scan(&ok)
	return ok, err
}

// SetSharedClients 只接收无开发者资料、无应用和无备用凭据的专用普通账号。
func (s *Store) SetSharedClients(ctx context.Context, userID int64, ids []string, now int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	res, err := s.exec.ExecContext(ctx, `UPDATE users SET policy_id='shared',security_revision=security_revision+1,policy_revision=policy_revision+1
 WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM account_closures WHERE user_id=?1) AND EXISTS(SELECT 1 FROM user_passwords WHERE user_id=?1) AND role='user' AND EXISTS(SELECT 1 FROM user_emails WHERE user_id=?1)
 AND NOT EXISTS(SELECT 1 FROM developer_profiles WHERE user_id=?1)
 AND NOT EXISTS(SELECT 1 FROM client_applications WHERE applicant_id=?1)
 AND NOT EXISTS(SELECT 1 FROM login_totp WHERE user_id=?1)
 AND NOT EXISTS(SELECT 1 FROM login_passkeys WHERE user_id=?1)
 AND NOT EXISTS(SELECT 1 FROM external_identities WHERE user_id=?1)
 AND NOT EXISTS(SELECT 1 FROM login_recovery_codes WHERE user_id=?1)`, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	if _, err := s.exec.ExecContext(ctx, "DELETE FROM account_allowed_clients WHERE user_id=?", userID); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.exec.ExecContext(ctx, "INSERT INTO account_allowed_clients VALUES(?,?,?)", userID, id, now); err != nil {
			return err
		}
	}
	_, err = s.exec.ExecContext(ctx, "UPDATE consents SET scope='',granted_at=NULL,revision=revision+1 WHERE user_id=?", userID)
	return err
}

// QuarantinePolicy 隔离策略过期的恢复记录。重复恢复相同版本不再变更账号。
func (s *Store) QuarantinePolicy(ctx context.Context, id, revision, now int64) error {
	_, err := s.exec.ExecContext(ctx, `UPDATE users SET disabled_at=coalesce(disabled_at,?1),
 security_revision=security_revision+1,policy_id=CASE WHEN policy_id='shared' THEN policy_id ELSE 'protected' END,
 policy_revision=?2 WHERE id=?3 AND policy_revision<?2 AND role='user'`, now, revision, id)
	return err
}

// AllowedClients 返回账号配置的完整名单，实际签发还要复核客户端是否有效。
func (s *Store) AllowedClients(ctx context.Context, id int64) ([]string, error) {
	rows, err := s.read().QueryContext(ctx, "SELECT client_id FROM account_allowed_clients WHERE user_id=? ORDER BY client_id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
