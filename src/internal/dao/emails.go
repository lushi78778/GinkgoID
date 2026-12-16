package dao

// 读写邮箱绑定、短期挑战及客户端邮箱域策略。
// 挑战消费和绑定变更可放在同一事务。唯一约束使并发写入也不能给两个账号绑定同一地址。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// UserEmailByUserID 读取指定用户当前已验证的邮箱绑定记录，未绑定返回 ErrNotFound。
func (s *Store) UserEmailByUserID(ctx context.Context, userID int64) (model.UserEmail, error) {
	const q = `SELECT user_id, binding_id, address, domain, policy_version, verified_at
		FROM user_emails WHERE user_id = :user_id`
	var e model.UserEmail
	var bindingBytes []byte
	err := s.read().QueryRowContext(ctx, q, sql.Named("user_id", userID)).Scan(
		&e.UserID, &bindingBytes, &e.Address, &e.Domain, &e.PolicyVersion, &e.VerifiedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.UserEmail{}, ErrNotFound
	}
	if err != nil {
		return model.UserEmail{}, fmt.Errorf("查询用户已验证邮箱: %w", err)
	}
	copy(e.BindingID[:], bindingBytes)
	return e, nil
}

// UserEmailExistsByAddress 检查规范化邮箱地址是否已被任意账户占用。
func (s *Store) UserEmailExistsByAddress(ctx context.Context, address string) (bool, error) {
	var exists int
	if err := s.read().QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM user_emails WHERE address = :address COLLATE NOCASE)`,
		sql.Named("address", address),
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("查询邮箱占用状态: %w", err)
	}
	return exists == 1, nil
}

// UpsertUserEmail 写入或替换用户的已验证邮箱绑定，地址已被其他用户占用时返回 ErrConflict。
func (s *Store) UpsertUserEmail(ctx context.Context, email model.UserEmail) error {
	const q = `INSERT INTO user_emails(user_id, binding_id, address, domain, policy_version, verified_at)
		VALUES (:user_id, :binding_id, :address, :domain, :policy_version, :verified_at)
		ON CONFLICT(user_id) DO UPDATE SET
			binding_id = excluded.binding_id,
			address = excluded.address,
			domain = excluded.domain,
			policy_version = excluded.policy_version,
			verified_at = excluded.verified_at`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("user_id", email.UserID),
		sql.Named("binding_id", email.BindingID[:]),
		sql.Named("address", email.Address),
		sql.Named("domain", email.Domain),
		sql.Named("policy_version", email.PolicyVersion),
		sql.Named("verified_at", email.VerifiedAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("保存用户已验证邮箱: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// DeleteUserEmailByBinding 按不可变 binding_id 清理旧邮箱绑定及关联挑战，用于处置日志重放。
func (s *Store) DeleteUserEmailByBinding(ctx context.Context, userID int64, bindingID [16]byte) (int64, error) {
	if err := s.requireWriteTx(); err != nil {
		return 0, err
	}
	if _, err := s.exec.ExecContext(ctx,
		`DELETE FROM email_challenges WHERE user_id = :user_id AND expected_binding_id = :old_binding_id`,
		sql.Named("user_id", userID), sql.Named("old_binding_id", bindingID[:]),
	); err != nil {
		return 0, fmt.Errorf("清理旧绑定邮箱挑战: %w", err)
	}
	res, err := s.exec.ExecContext(ctx,
		`DELETE FROM user_emails WHERE user_id = :user_id AND binding_id = :old_binding_id`,
		sql.Named("user_id", userID), sql.Named("old_binding_id", bindingID[:]),
	)
	if err != nil {
		return 0, fmt.Errorf("清理旧邮箱绑定: %w", err)
	}
	return singleRowConditional(res)
}

// DeletePendingChallengesForTarget 重发验证码前移除同浏览器、同用途和同地址的未消费旧挑战。
func (s *Store) DeletePendingChallengesForTarget(ctx context.Context, browserHash [32]byte, purpose, address string) error {
	const q = `DELETE FROM email_challenges
		WHERE browser_hash = :browser_hash AND purpose = :purpose AND address = :address COLLATE NOCASE AND used_at IS NULL`
	if _, err := s.exec.ExecContext(ctx, q,
		sql.Named("browser_hash", browserHash[:]),
		sql.Named("purpose", purpose),
		sql.Named("address", address),
	); err != nil {
		return fmt.Errorf("清理同目标未消费邮箱挑战: %w", err)
	}
	return nil
}

// InsertEmailChallenge 保存新生成的邮箱验证码挑战。
func (s *Store) InsertEmailChallenge(ctx context.Context, ch model.EmailChallenge) error {
	const q = `INSERT INTO email_challenges(
		challenge_hash, browser_hash, address, domain, purpose, policy_version,
		user_id, session_id, expected_binding_id, flow_tx_hash, code_mac,
		placeholder, failed_attempts, issued_at, expires_at
	) VALUES (
		:challenge_hash, :browser_hash, :address, :domain, :purpose, :policy_version,
		:user_id, :session_id, :expected_binding_id, :flow_tx_hash, :code_mac,
		:placeholder,0, :issued_at, :expires_at
	)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("challenge_hash", ch.ChallengeHash[:]),
		sql.Named("browser_hash", ch.BrowserHash[:]),
		sql.Named("address", ch.Address),
		sql.Named("domain", ch.Domain),
		sql.Named("purpose", ch.Purpose),
		sql.Named("policy_version", ch.PolicyVersion),
		sql.Named("user_id", nullableInt64(ch.UserID)),
		sql.Named("session_id", nullableInt64(ch.SessionID)),
		sql.Named("expected_binding_id", nullableBytes(ch.ExpectedBindingID)),
		sql.Named("flow_tx_hash", nullableBytes(ch.FlowTxHash)),
		sql.Named("code_mac", ch.CodeMAC[:]), sql.Named("placeholder", boolToInt(ch.Placeholder)),
		sql.Named("issued_at", ch.IssuedAt),
		sql.Named("expires_at", ch.ExpiresAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("写入邮箱挑战: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// EmailChallengeByHash 按挑战句柄摘要读取邮箱挑战状态，未找到返回 ErrNotFound。
func (s *Store) EmailChallengeByHash(ctx context.Context, hash [32]byte) (model.EmailChallenge, error) {
	const q = `SELECT browser_hash, address, domain, purpose, policy_version,
		user_id, session_id, expected_binding_id, flow_tx_hash, code_mac,
		placeholder, failed_attempts, issued_at, expires_at, used_at
		FROM email_challenges WHERE challenge_hash = :hash`
	var ch model.EmailChallenge
	var browserHashBytes, codeMACBytes []byte
	var userID, sessionID, usedAt sql.NullInt64
	err := s.read().QueryRowContext(ctx, q, sql.Named("hash", hash[:])).Scan(
		&browserHashBytes, &ch.Address, &ch.Domain, &ch.Purpose, &ch.PolicyVersion,
		&userID, &sessionID, &ch.ExpectedBindingID, &ch.FlowTxHash, &codeMACBytes,
		&ch.Placeholder, &ch.FailedAttempts, &ch.IssuedAt, &ch.ExpiresAt, &usedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.EmailChallenge{}, ErrNotFound
	}
	if err != nil {
		return model.EmailChallenge{}, fmt.Errorf("查询邮箱挑战: %w", err)
	}
	ch.ChallengeHash = hash
	copy(ch.BrowserHash[:], browserHashBytes)
	copy(ch.CodeMAC[:], codeMACBytes)
	ch.UserID = scanOptionalInt64(userID)
	ch.SessionID = scanOptionalInt64(sessionID)
	ch.UsedAt = scanOptionalInt64(usedAt)
	return ch, nil
}

// IncrementEmailChallengeFailure 原子递增邮箱挑战失败次数（上限 5 次），返回受影响行数。
func (s *Store) IncrementEmailChallengeFailure(ctx context.Context, hash [32]byte, now int64) (int64, error) {
	const q = `UPDATE email_challenges SET failed_attempts = failed_attempts + 1
		WHERE challenge_hash = :hash AND used_at IS NULL AND expires_at > :now AND failed_attempts < 5`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("hash", hash[:]), sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("递增邮箱挑战失败次数: %w", err)
	}
	return singleRowConditional(res)
}

// ConsumeEmailChallenge 原子标记未过期且未达错误上限的邮箱挑战为已使用，返回受影响行数。
func (s *Store) ConsumeEmailChallenge(ctx context.Context, hash [32]byte, now int64) (int64, error) {
	const q = `UPDATE email_challenges SET used_at = :now
		WHERE challenge_hash = :hash AND placeholder=0 AND used_at IS NULL AND expires_at > :now AND failed_attempts < 5`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("hash", hash[:]))
	if err != nil {
		return 0, fmt.Errorf("消费邮箱挑战: %w", err)
	}
	return singleRowConditional(res)
}

// DeleteBrowserEmailChallenges 清理指定浏览器历次会话关联的账户邮箱挑战，用于显式登出。
func (s *Store) DeleteBrowserEmailChallenges(ctx context.Context, browserID int64) error {
	const q = `DELETE FROM email_challenges WHERE session_id IN (SELECT id FROM sessions WHERE browser_id = :browser_id)`
	if _, err := s.exec.ExecContext(ctx, q, sql.Named("browser_id", browserID)); err != nil {
		return fmt.Errorf("清理浏览器邮箱挑战: %w", err)
	}
	return nil
}

// DeleteUserEmailChallenges 清理指定用户关联的全部邮箱挑战。
func (s *Store) DeleteUserEmailChallenges(ctx context.Context, userID int64) error {
	const q = `DELETE FROM email_challenges
		WHERE user_id = :user_id OR session_id IN (SELECT id FROM sessions WHERE user_id = :user_id)`
	if _, err := s.exec.ExecContext(ctx, q, sql.Named("user_id", userID)); err != nil {
		return fmt.Errorf("清理用户邮箱挑战: %w", err)
	}
	return nil
}

// ReplaceEmailCode 只更新原挑战的验证码和发送时间，保留到期时间、错误次数和目标地址。
func (s *Store) ReplaceEmailCode(ctx context.Context, ch model.EmailChallenge, mac [32]byte, now int64) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE email_challenges SET code_mac=?,issued_at=?
        WHERE challenge_hash=? AND code_mac=? AND used_at IS NULL AND expires_at>? AND failed_attempts<?`,
		mac[:], now, ch.ChallengeHash[:], ch.CodeMAC[:], now, model.EmailChallengeMaxFailures)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}
