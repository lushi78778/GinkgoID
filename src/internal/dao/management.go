package dao

import (
	"context"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ManagedAccounts 按稳定内部编号倒序，邮箱只在查询时使用明文。
func (s *Store) ManagedAccounts(ctx context.Context, q, state, sub string, offset, limit int, now int64) ([]model.ManagedAccount, error) {
	rows, err := s.exec.QueryContext(ctx, `SELECT count(*) OVER(),u.subject,u.username,coalesce(e.address,''),u.is_admin,u.policy_id,u.closure_due>0,u.policy_id<>'standard',u.disabled_at IS NOT NULL,
 EXISTS(SELECT 1 FROM login_totp WHERE user_id=u.id),u.policy_revision,u.created_at,coalesce(l.latest_at,0),
 (SELECT count(*) FROM login_passkeys WHERE user_id=u.id),(SELECT count(*) FROM login_recovery_codes WHERE user_id=u.id),
 (SELECT count(*) FROM sessions WHERE user_id=u.id AND security_revision=u.security_revision AND revoked_at IS NULL AND expires_at>?)
 FROM account_state u LEFT JOIN user_emails e ON e.user_id=u.id LEFT JOIN user_login_activity l ON l.user_id=u.id
 WHERE (?='' OR u.subject=? OR u.username=? OR e.address=? COLLATE NOCASE)
 AND (?='' OR u.subject=?)
 AND CASE ? WHEN '' THEN 1 WHEN 'disabled' THEN u.disabled_at IS NOT NULL WHEN 'standard' THEN u.policy_id='standard' WHEN 'protected' THEN u.policy_id='protected' WHEN 'shared' THEN u.policy_id='shared' WHEN 'closing' THEN u.closure_due>0 WHEN 'active' THEN u.disabled_at IS NULL AND u.closure_due=0 WHEN 'pending' THEN e.user_id IS NULL
 WHEN 'admin' THEN u.is_admin WHEN 'developer' THEN EXISTS(SELECT 1 FROM developer_profiles d WHERE d.user_id=u.id AND d.status='approved')
 WHEN 'totp' THEN EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id)
 WHEN 'passkey' THEN EXISTS(SELECT 1 FROM login_passkeys k WHERE k.user_id=u.id AND k.cloned_at IS NULL) ELSE 0 END
 ORDER BY u.id DESC LIMIT ? OFFSET ?`, now, q, q, q, q, sub, sub, state, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ManagedAccount
	for rows.Next() {
		var a model.ManagedAccount
		if err := rows.Scan(&a.Matches, &a.Subject, &a.Username, &a.Email, &a.Admin, &a.Policy, &a.Closing, &a.Protected, &a.Disabled, &a.TOTP, &a.Revision, &a.Created, &a.LastLogin, &a.Passkeys, &a.Recovery, &a.Sessions); err != nil {
			return nil, err
		}
		if a.Email != "" {
			a.Email = model.MaskEmail(a.Email)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAccountPolicy 在同一写事务内对已复核的普通账号做条件更新。
func (s *Store) UpdateAccountPolicy(ctx context.Context, u model.User, action, reason string, now int64) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE users SET
 security_revision=security_revision+CASE WHEN ? LIKE 'revoke-rp/%' OR ?='promote' THEN 0 ELSE 1 END,
 disabled_at=CASE ? WHEN 'disable' THEN ? WHEN 'enable' THEN NULL ELSE disabled_at END,
 policy_id=CASE ? WHEN 'protect' THEN 'protected' WHEN 'unprotect' THEN 'standard' ELSE policy_id END,
 protected_at=CASE ? WHEN 'protect' THEN ? WHEN 'unprotect' THEN NULL ELSE protected_at END,
 protection_reason=CASE ? WHEN 'protect' THEN ? WHEN 'unprotect' THEN '' ELSE protection_reason END,
 policy_revision=policy_revision+1 WHERE id=? AND policy_revision=? AND role='user'`, action, action, action, now, action, action, now, action, reason, u.ID, u.PolicyRevision)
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
	return nil
}

// AppendAdminEvent 与管理写入共用事务。
func (s *Store) AppendAdminEvent(ctx context.Context, id string, e model.AdminEvent) error {
	result := e.Result
	if result == "" {
		result = "success"
	}
	if e.Action == "personal-archive" || e.Action == "account-csv" {
		result = "generated"
	}
	_, err := s.exec.ExecContext(ctx, `INSERT INTO admin_audit_events(event_id,request_id,actor_subject,target_subject,action,reason,result,created_at) VALUES(?,?,?,?,?,?,?,?)`, id, id, e.Actor, e.Target, e.Action, e.Reason, result, e.At)
	return err
}

// AdminEvents 按最近写入顺序返回有限的记录。
func (s *Store) AdminEvents(ctx context.Context, actor, target, action string, from, until int64) ([]model.AdminEvent, error) {
	rows, err := s.exec.QueryContext(ctx, "SELECT actor_subject,target_subject,action,reason,result,created_at FROM admin_audit_events WHERE (?='' OR actor_subject=?) AND (?='' OR target_subject=?) AND (?='' OR action=?) AND created_at>=? AND created_at<? ORDER BY created_at DESC,rowid DESC LIMIT 50", actor, actor, target, target, action, action, from, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AdminEvent
	for rows.Next() {
		var e model.AdminEvent
		if err := rows.Scan(&e.Actor, &e.Target, &e.Action, &e.Reason, &e.Result, &e.At); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SameAdminRequest 仅在原处理记录与操作参数完全一致时允许重试。
func (s *Store) SameAdminRequest(ctx context.Context, id, actor, target, action, reason string) (bool, error) {
	var ok bool
	err := s.exec.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM admin_audit_events WHERE request_id=? AND actor_subject=? AND target_subject=? AND action=? AND reason=? AND result='success')`, id, actor, target, action, reason).Scan(&ok)
	return ok, err
}

// SetExportResult 只允许从已生成转为终态，不能覆盖其他审计动作。
func (s *Store) SetExportResult(ctx context.Context, id string, complete bool) error {
	result := "interrupted"
	if complete {
		result = "sent"
	}
	res, err := s.exec.ExecContext(ctx, "UPDATE admin_audit_events SET result=? WHERE event_id=? AND result='generated' AND action IN ('personal-archive','account-csv')", result, id)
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
	return nil
}

// AdvanceAccountRevision 在角色交接事务中标记双方旧策略快照失效。
func (s *Store) AdvanceAccountRevision(ctx context.Context, u model.User) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	res, err := s.exec.ExecContext(ctx, "UPDATE users SET policy_revision=policy_revision+1 WHERE id=? AND policy_revision=?", u.ID, u.PolicyRevision)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}
