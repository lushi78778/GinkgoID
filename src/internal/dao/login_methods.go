package dao

// 保存动态验证码配置、通行密钥、恢复码与短期挑战。
// 一次性记录使用带前置条件的更新或删除。账号及有效期条件把每次操作限制在对应记录上。

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// LoginTOTP 读取指定账号的动态验证码配置。
func (s *Store) LoginTOTP(ctx context.Context, userID int64) (model.LoginTOTP, error) {
	var row model.LoginTOTP
	err := s.read().QueryRowContext(ctx, `SELECT key_version, secret, last_step, failed_attempts,cooldown_until FROM login_totp WHERE user_id = ?`, userID).
		Scan(&row.KeyVersion, &row.Secret, &row.LastStep, &row.FailedAttempts, &row.CooldownUntil)
	return row, loginMethodNotFound(err)
}

// InsertLoginTOTP 启用动态验证码并记下登记时已经使用的时间格。
func (s *Store) InsertLoginTOTP(ctx context.Context, userID int64, row model.LoginTOTP) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_totp(user_id, key_version, secret, last_step, failed_attempts) VALUES (?, ?, ?, ?, 0)`,
		userID, row.KeyVersion, row.Secret, row.LastStep)
	return err
}

// UseLoginTOTPStep 仅接受比已消费时间格更新且未锁定的验证码，并在成功时清零连续失败次数。
func (s *Store) UseLoginTOTPStep(ctx context.Context, userID, step int64, now int64) error {
	result, err := s.exec.ExecContext(ctx,
		`UPDATE login_totp SET last_step = ?, failed_attempts = 0,cooldown_until=0 WHERE user_id = ? AND last_step < ? AND cooldown_until<=?`,
		step, userID, step, now)
	return loginMethodChanged(result, err)
}

// IncrementLoginTOTPFailure 累加指定账号的动态验证码连续失败次数。
func (s *Store) IncrementLoginTOTPFailure(ctx context.Context, userID, now, until int64) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE login_totp SET failed_attempts=min(failed_attempts+1,15), cooldown_until=? WHERE user_id=? AND cooldown_until<=?`, until, userID, now)
	return loginMethodChanged(res, err)
}

// ResetLoginTOTPFailures 在密码登录成功后解除动态验证码的连续失败锁定。
func (s *Store) ResetLoginTOTPFailures(ctx context.Context, userID int64) error {
	_, err := s.exec.ExecContext(ctx,
		`UPDATE login_totp SET failed_attempts = 0,cooldown_until=0 WHERE user_id = ? AND failed_attempts > 0`,
		userID)
	return err
}

// DeleteLoginTOTP 删除指定账号的动态验证码配置。
func (s *Store) DeleteLoginTOTP(ctx context.Context, userID int64) error {
	_, err := s.exec.ExecContext(ctx, `DELETE FROM login_totp WHERE user_id = ?`, userID)
	return err
}

// LoginPasskeys 列出指定账号未被克隆冻结的通行密钥。
func (s *Store) LoginPasskeys(ctx context.Context, userID int64) ([]model.LoginPasskey, error) {
	return s.listLoginPasskeys(ctx, userID, false)
}

// ListManagedPasskeys 包含账号有权移除的通行密钥，包括已冻结项。
func (s *Store) ListManagedPasskeys(ctx context.Context, userID int64) ([]model.LoginPasskey, error) {
	return s.listLoginPasskeys(ctx, userID, true)
}

func (s *Store) listLoginPasskeys(ctx context.Context, userID int64, includeFrozen bool) ([]model.LoginPasskey, error) {
	rows, err := s.read().QueryContext(ctx, `SELECT id, credential, created_at, cloned_at FROM login_passkeys WHERE user_id = ? AND (? OR cloned_at IS NULL) ORDER BY created_at, id`, userID, includeFrozen)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.LoginPasskey
	for rows.Next() {
		var row model.LoginPasskey
		var cloned sql.NullInt64
		if err := rows.Scan(&row.ID, &row.Credential, &row.CreatedAt, &cloned); err != nil {
			return nil, err
		}
		row.ClonedAt = scanOptionalInt64(cloned)
		out = append(out, row)
	}
	return out, rows.Err()
}

// InsertLoginPasskey 登记凭据，凭据 ID 在本服务内全局唯一。
func (s *Store) InsertLoginPasskey(ctx context.Context, userID int64, row model.LoginPasskey) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_passkeys(id, user_id, credential, created_at) VALUES (?, ?, ?, ?)`,
		row.ID, userID, row.Credential, row.CreatedAt)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

// UpdateLoginPasskey 刷新指定账号下通行密钥的认证状态。
func (s *Store) UpdateLoginPasskey(ctx context.Context, userID int64, id, credential []byte) error {
	result, err := s.exec.ExecContext(ctx, `UPDATE login_passkeys SET credential = ? WHERE id = ? AND user_id = ? AND cloned_at IS NULL`, credential, id, userID)
	return loginMethodChanged(result, err)
}

// MarkLoginPasskeyCloned 冻结触发签名计数回退告警的可疑克隆通行密钥。
func (s *Store) MarkLoginPasskeyCloned(ctx context.Context, userID int64, id []byte, now int64) error {
	_, err := s.exec.ExecContext(ctx, `UPDATE login_passkeys SET cloned_at = ? WHERE id = ? AND user_id = ? AND cloned_at IS NULL`, now, id, userID)
	return err
}

// DeleteLoginPasskey 移除指定账号下的一把通行密钥。
func (s *Store) DeleteLoginPasskey(ctx context.Context, userID int64, id []byte) error {
	result, err := s.exec.ExecContext(ctx, `DELETE FROM login_passkeys WHERE id = ? AND user_id = ?`, id, userID)
	return loginMethodChanged(result, err)
}

// LoginRecoveryCount 返回指定账号有效的恢复码数量。
func (s *Store) LoginRecoveryCount(ctx context.Context, userID int64) (int, error) {
	var count int
	err := s.read().QueryRowContext(ctx, `SELECT count(*) FROM login_recovery_codes WHERE user_id = ?`, userID).Scan(&count)
	return count, err
}

// DeleteLoginRecoveryCodes 作废该账号的全部恢复码。
func (s *Store) DeleteLoginRecoveryCodes(ctx context.Context, userID int64) error {
	_, err := s.exec.ExecContext(ctx, `DELETE FROM login_recovery_codes WHERE user_id = ?`, userID)
	return err
}

// InsertLoginRecoveryCode 仅保存一枚恢复码的摘要。
func (s *Store) InsertLoginRecoveryCode(ctx context.Context, userID int64, hash [32]byte) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_recovery_codes(code_hash, user_id) VALUES (?, ?)`, hash[:], userID)
	return err
}

// HasLoginRecoveryCode 只读检查账号是否持有指定摘要的恢复码，用于避免在无效请求上消耗 bcrypt 并发槽位。
func (s *Store) HasLoginRecoveryCode(ctx context.Context, userID int64, hash [32]byte) (bool, error) {
	var exists int
	err := s.read().QueryRowContext(ctx, `SELECT 1 FROM login_recovery_codes WHERE user_id = ? AND code_hash = ?`, userID, hash[:]).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// UseLoginRecoveryCode 删除与账号匹配的一次性恢复码。
func (s *Store) UseLoginRecoveryCode(ctx context.Context, userID int64, hash [32]byte) error {
	result, err := s.exec.ExecContext(ctx, `DELETE FROM login_recovery_codes WHERE user_id = ? AND code_hash = ?`, userID, hash[:])
	return loginMethodChanged(result, err)
}

// ClearUserLoginMethods 清除指定账号的可选登录凭据和恢复码。
func (s *Store) ClearUserLoginMethods(ctx context.Context, userID int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	if _, err := s.exec.ExecContext(ctx, "DELETE FROM external_identities WHERE user_id=?", userID); err != nil {
		return err
	}
	if err := s.DeleteLoginTOTP(ctx, userID); err != nil {
		return err
	}
	if _, err := s.exec.ExecContext(ctx, `DELETE FROM login_passkeys WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return s.DeleteLoginRecoveryCodes(ctx, userID)
}

// InsertLoginChallenge 保存有时限且绑定用途的登录挑战；已登录用户发起的挑战记录 userID 以便吊销/注销时清理。
func (s *Store) InsertLoginChallenge(ctx context.Context, id, scope [32]byte, purpose string, payload []byte, expires int64, userID *int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_challenges(id_hash, scope_hash, purpose, payload, expires_at, user_id) VALUES (?, ?, ?, ?, ?, ?)`,
		id[:], scope[:], purpose, payload, expires, userID)
	return err
}

// DeleteLoginChallengesByUserID 清理指定账号尚未消费的登录/绑定挑战。
func (s *Store) DeleteLoginChallengesByUserID(ctx context.Context, userID int64) error {
	_, err := s.exec.ExecContext(ctx, `DELETE FROM login_challenges WHERE user_id = ?`, userID)
	return err
}

// TakeLoginChallenge 仅消费未到期且用途和上下文相符的挑战。通行密钥先独立提交，TOTP 设置与绑定一起提交。
func (s *Store) TakeLoginChallenge(ctx context.Context, id, scope [32]byte, purpose string, now int64) ([]byte, error) {
	var payload []byte
	err := s.exec.QueryRowContext(ctx, `DELETE FROM login_challenges WHERE id_hash = ? AND scope_hash = ? AND purpose = ? AND expires_at > ? RETURNING payload`,
		id[:], scope[:], purpose, now).Scan(&payload)
	return payload, loginMethodNotFound(err)
}

func loginMethodNotFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func loginMethodChanged(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// ClearRestoredLoginMethods 防止旧快照恢复已撤销的凭据或已消费的恢复码。
func (s *Store) ClearRestoredLoginMethods(ctx context.Context) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	for _, query := range []string{
		`DELETE FROM external_identities`,
		`DELETE FROM login_totp`,
		`DELETE FROM login_passkeys`,
		`DELETE FROM login_recovery_codes`,
	} {
		if _, err := s.exec.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}
