package store

import (
	"context"
	"database/sql"
	"errors"
)

// LoginTOTP 保存加密的动态验证码密钥及最后消费的时间格。
type LoginTOTP struct {
	KeyVersion string
	Secret     []byte
	LastStep   int64
}

// LoginTOTP 读取指定账号的动态验证码配置。
func (s *Store) LoginTOTP(ctx context.Context, userID int64) (LoginTOTP, error) {
	var row LoginTOTP
	err := s.exec.QueryRowContext(ctx, `SELECT key_version, secret, last_step FROM login_totp WHERE user_id = ?`, userID).
		Scan(&row.KeyVersion, &row.Secret, &row.LastStep)
	return row, loginMethodNotFound(err)
}

// InsertLoginTOTP 启用动态验证码并记下登记时已经使用的时间格。
func (s *Store) InsertLoginTOTP(ctx context.Context, userID int64, row LoginTOTP) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_totp(user_id, key_version, secret, last_step) VALUES (?, ?, ?, ?)`,
		userID, row.KeyVersion, row.Secret, row.LastStep)
	return err
}

// UseLoginTOTPStep 仅接受比已消费时间格更新的验证码。
func (s *Store) UseLoginTOTPStep(ctx context.Context, userID, step int64) error {
	result, err := s.exec.ExecContext(ctx, `UPDATE login_totp SET last_step = ? WHERE user_id = ? AND last_step < ?`, step, userID, step)
	return loginMethodChanged(result, err)
}

// DeleteLoginTOTP 删除指定账号的动态验证码配置。
func (s *Store) DeleteLoginTOTP(ctx context.Context, userID int64) error {
	_, err := s.exec.ExecContext(ctx, `DELETE FROM login_totp WHERE user_id = ?`, userID)
	return err
}

// LoginPasskey 保存通行密钥对应的公钥凭据和登记时间。
type LoginPasskey struct {
	ID         []byte
	Credential []byte
	CreatedAt  int64
}

// LoginPasskeys 列出指定账号的通行密钥。
func (s *Store) LoginPasskeys(ctx context.Context, userID int64) ([]LoginPasskey, error) {
	rows, err := s.exec.QueryContext(ctx, `SELECT id, credential, created_at FROM login_passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoginPasskey
	for rows.Next() {
		var row LoginPasskey
		if err := rows.Scan(&row.ID, &row.Credential, &row.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// InsertLoginPasskey 登记凭据，凭据 ID 在本服务内全局唯一。
func (s *Store) InsertLoginPasskey(ctx context.Context, userID int64, row LoginPasskey) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_passkeys(id, user_id, credential, created_at) VALUES (?, ?, ?, ?)`,
		row.ID, userID, row.Credential, row.CreatedAt)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

// UpdateLoginPasskey 刷新指定账号下通行密钥的认证状态。
func (s *Store) UpdateLoginPasskey(ctx context.Context, userID int64, id, credential []byte) error {
	result, err := s.exec.ExecContext(ctx, `UPDATE login_passkeys SET credential = ? WHERE id = ? AND user_id = ?`, credential, id, userID)
	return loginMethodChanged(result, err)
}

// DeleteLoginPasskey 移除指定账号下的一把通行密钥。
func (s *Store) DeleteLoginPasskey(ctx context.Context, userID int64, id []byte) error {
	result, err := s.exec.ExecContext(ctx, `DELETE FROM login_passkeys WHERE id = ? AND user_id = ?`, id, userID)
	return loginMethodChanged(result, err)
}

// LoginRecoveryCount 返回指定账号有效的恢复码数量。
func (s *Store) LoginRecoveryCount(ctx context.Context, userID int64) (int, error) {
	var count int
	err := s.exec.QueryRowContext(ctx, `SELECT count(*) FROM login_recovery_codes WHERE user_id = ?`, userID).Scan(&count)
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

// UseLoginRecoveryCode 删除与账号匹配的一次性恢复码。
func (s *Store) UseLoginRecoveryCode(ctx context.Context, userID int64, hash [32]byte) error {
	result, err := s.exec.ExecContext(ctx, `DELETE FROM login_recovery_codes WHERE user_id = ? AND code_hash = ?`, userID, hash[:])
	return loginMethodChanged(result, err)
}

// ClearUserLoginMethods 清除指定账号的可选登录凭据和恢复码。
func (s *Store) ClearUserLoginMethods(ctx context.Context, userID int64) error {
	if err := s.DeleteLoginTOTP(ctx, userID); err != nil {
		return err
	}
	if _, err := s.exec.ExecContext(ctx, `DELETE FROM login_passkeys WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return s.DeleteLoginRecoveryCodes(ctx, userID)
}

// InsertLoginChallenge 保存有时限且绑定用途的登录挑战。
func (s *Store) InsertLoginChallenge(ctx context.Context, id, scope [32]byte, purpose string, payload []byte, expires int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_challenges(id_hash, scope_hash, purpose, payload, expires_at) VALUES (?, ?, ?, ?, ?)`,
		id[:], scope[:], purpose, payload, expires)
	return err
}

// TakeLoginChallenge 在写事务中消费挑战，与认证结果一同提交。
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
	for _, query := range []string{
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
