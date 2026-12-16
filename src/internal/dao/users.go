package dao

// 管理账号、浏览器和会话等表的读写。
// 浏览器代数、失效时间和撤销时间是不同维度。Service 在鉴定会话和执行退出时组合这些信息。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// CreateUser 原子写入身份、协议及可选的密码凭据并返回内部 ID，用户名或 subject 冲突时返回 ErrConflict。
func (s *Store) CreateUser(ctx context.Context, user model.User) (int64, error) {
	var id int64
	if s.tx == nil {
		err := s.WithTx(ctx, func(tx *Store) error {
			var err error
			id, err = tx.CreateUser(ctx, user)
			return err
		})
		if err != nil {
			return 0, err
		}
		return id, nil
	}
	if err := s.requireWriteTx(); err != nil {
		return 0, err
	}
	role := "user"
	if user.IsAdmin {
		role = "admin"
	}
	err := s.exec.QueryRowContext(ctx, `INSERT INTO users(subject,username,role,created_at) VALUES(?,?,?,?) RETURNING id`, user.Subject, user.Username, role, user.CreatedAt).Scan(&id)
	if isUniqueConstraintErr(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, fmt.Errorf("插入用户: %w", err)
	}
	if _, err = s.exec.ExecContext(ctx, "INSERT INTO user_terms VALUES(?,?,?)", id, user.TermsVersion, user.TermsAcceptedAt); err != nil {
		return 0, err
	}
	if len(user.PasswordHash) > 0 {
		if _, err = s.exec.ExecContext(ctx, "INSERT INTO user_passwords VALUES(?,?)", id, user.PasswordHash); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// UsernameReserved 检查指定密钥版本的用户名指纹是否仍在注销冷却期内。
func (s *Store) UsernameReserved(ctx context.Context, keyVersion string, usernameMAC [32]byte, now int64) (bool, error) {
	const q = `SELECT EXISTS (
		SELECT 1 FROM reserved_usernames
		WHERE key_version = :key_version AND username_mac = :username_mac AND reserved_until > :now
	)`
	var exists int
	err := s.exec.QueryRowContext(ctx, q,
		sql.Named("key_version", keyVersion),
		sql.Named("username_mac", usernameMAC[:]),
		sql.Named("now", now),
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("查询用户名保留状态: %w", err)
	}
	return exists == 1, nil
}

// ReserveUsername 记录注销用户名的带密钥指纹及原始到期时间，不延长既有更长的保留期。
func (s *Store) ReserveUsername(ctx context.Context, keyVersion string, usernameMAC [32]byte, until, now int64) error {
	const q = `INSERT INTO reserved_usernames(key_version, username_mac, reserved_until)
		SELECT :key_version, :username_mac, :reserved_until WHERE :reserved_until > :now
		ON CONFLICT(key_version, username_mac) DO UPDATE
		SET reserved_until = MAX(reserved_usernames.reserved_until, excluded.reserved_until)`
	if _, err := s.exec.ExecContext(ctx, q,
		sql.Named("key_version", keyVersion),
		sql.Named("username_mac", usernameMAC[:]),
		sql.Named("reserved_until", until),
		sql.Named("now", now),
	); err != nil {
		return fmt.Errorf("记录用户名保留指纹: %w", err)
	}
	return nil
}

// UserByUsername 按规范化用户名读取认证字段，未找到返回 ErrNotFound。
func (s *Store) UserByUsername(ctx context.Context, username string) (model.User, error) {
	const q = `SELECT id, subject, COALESCE(legacy_subject, subject), username, (SELECT password_hash FROM user_passwords WHERE user_id=account_state.id), is_admin, policy_id, protected_at, policy_revision, closure_id, closure_due, disabled_at FROM account_state WHERE username = :username`
	var u model.User
	var isAdmin int
	var disabled sql.NullInt64
	err := s.exec.QueryRowContext(ctx, q, sql.Named("username", username)).Scan(
		&u.ID, &u.Subject, &u.PrivacySubject, &u.Username, &u.PasswordHash, &isAdmin, &u.Policy, &u.ProtectedAt, &u.PolicyRevision, &u.ClosureID, &u.ClosureDue, &disabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("按用户名查询用户: %w", err)
	}
	u.IsAdmin = isAdmin == 1
	u.DisabledAt = scanOptionalInt64(disabled)
	return u, nil
}

// UserByID 按内部 ID 读取账户公开字段与当前角色（不含密码摘要），未找到返回 ErrNotFound。
func (s *Store) UserByID(ctx context.Context, id int64) (model.User, error) {
	const q = `SELECT id, subject, COALESCE(legacy_subject, subject), username, is_admin, policy_id, protected_at, policy_revision, closure_id, closure_due, disabled_at, created_at FROM account_state WHERE id = :id`
	var u model.User
	var isAdmin int
	var disabled sql.NullInt64
	err := s.exec.QueryRowContext(ctx, q, sql.Named("id", id)).Scan(
		&u.ID, &u.Subject, &u.PrivacySubject, &u.Username, &isAdmin, &u.Policy, &u.ProtectedAt, &u.PolicyRevision, &u.ClosureID, &u.ClosureDue, &disabled, &u.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("按 ID 查询用户: %w", err)
	}
	u.IsAdmin = isAdmin == 1
	u.DisabledAt = scanOptionalInt64(disabled)
	return u, nil
}

// UserAuthByID 按内部 ID 读取含密码摘要的账户记录，仅用于当前密码校验路径。
func (s *Store) UserAuthByID(ctx context.Context, id int64) (model.User, error) {
	const q = `SELECT id, subject, COALESCE(legacy_subject, subject), username, (SELECT password_hash FROM user_passwords WHERE user_id=account_state.id), is_admin, policy_id, protected_at, policy_revision, closure_id, closure_due, disabled_at FROM account_state WHERE id = :id`
	var u model.User
	var isAdmin int
	var disabled sql.NullInt64
	err := s.exec.QueryRowContext(ctx, q, sql.Named("id", id)).Scan(
		&u.ID, &u.Subject, &u.PrivacySubject, &u.Username, &u.PasswordHash, &isAdmin, &u.Policy, &u.ProtectedAt, &u.PolicyRevision, &u.ClosureID, &u.ClosureDue, &disabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("按 ID 查询用户认证字段: %w", err)
	}
	u.IsAdmin = isAdmin == 1
	u.DisabledAt = scanOptionalInt64(disabled)
	return u, nil
}

// UserBySubject 按不可变公开 subject 读取账户状态，未找到返回 ErrNotFound。
func (s *Store) UserBySubject(ctx context.Context, subject string) (model.User, error) {
	const q = `SELECT id, subject, COALESCE(legacy_subject, subject), username, is_admin, policy_id, protected_at, policy_revision, closure_id, closure_due, disabled_at FROM account_state WHERE subject = :subject`
	var u model.User
	var isAdmin int
	var disabled sql.NullInt64
	err := s.exec.QueryRowContext(ctx, q, sql.Named("subject", subject)).Scan(
		&u.ID, &u.Subject, &u.PrivacySubject, &u.Username, &isAdmin, &u.Policy, &u.ProtectedAt, &u.PolicyRevision, &u.ClosureID, &u.ClosureDue, &disabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("按 subject 查询用户: %w", err)
	}
	u.IsAdmin = isAdmin == 1
	u.DisabledAt = scanOptionalInt64(disabled)
	return u, nil
}

// ListUserIdentities 列出全部账户的内部 ID、隐私证据标识和用户名，供备份恢复重放匹配 subject_mac。
func (s *Store) ListUserIdentities(ctx context.Context) ([]model.UserIdentity, error) {
	rows, err := s.exec.QueryContext(ctx, `SELECT id, COALESCE(legacy_subject, subject), username FROM users ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("列出用户标识: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()
	var out []model.UserIdentity
	for rows.Next() {
		var item model.UserIdentity
		if err := rows.Scan(&item.ID, &item.PrivacySubject, &item.Username); err != nil {
			return nil, fmt.Errorf("扫描用户标识: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历用户标识: %w", err)
	}
	return out, nil
}

// UpdateUserPassword 更新指定用户的密码摘要，必须恰好写入一行，避免空更新后继续撤销凭据。
func (s *Store) UpdateUserPassword(ctx context.Context, id int64, passwordHash []byte) (int64, error) {
	const q = `INSERT INTO user_passwords SELECT id,:password_hash FROM users WHERE id=:id ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("password_hash", passwordHash), sql.Named("id", id))
	if err != nil {
		return 0, fmt.Errorf("更新用户密码摘要: %w", err)
	}
	return expectSingleRow(res)
}

// UpdateUsername 在当前用户名匹配时写入新名称，唯一约束冲突返回 ErrConflict。
func (s *Store) UpdateUsername(ctx context.Context, id int64, currentUsername, newUsername string) (int64, error) {
	const q = `UPDATE users SET username = :new_username WHERE id = :id AND username = :current_username`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("new_username", newUsername),
		sql.Named("id", id),
		sql.Named("current_username", currentUsername),
	)
	if isUniqueConstraintErr(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, fmt.Errorf("更新用户名: %w", err)
	}
	return singleRowConditional(res)
}

// SetUserAdmin 更新指定用户的管理员角色标记，用于同一事务内的管理员权限交接。
func (s *Store) SetUserAdmin(ctx context.Context, id int64, isAdmin bool) (int64, error) {
	const q = `UPDATE users SET security_revision=security_revision+1,role=CASE :is_admin WHEN 1 THEN 'admin' ELSE 'user' END
 WHERE id=:id AND disabled_at IS NULL AND policy_id='standard'
 AND NOT EXISTS(SELECT 1 FROM account_closures WHERE user_id=:id)`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("is_admin", boolToInt(isAdmin)), sql.Named("id", id))
	if err != nil {
		return 0, fmt.Errorf("更新管理员角色: %w", err)
	}
	return singleRowConditional(res)
}

// DisableUser 标记尚未停用的用户为停用状态，返回受影响行数。
func (s *Store) DisableUser(ctx context.Context, id, now int64) (int64, error) {
	const q = `UPDATE users SET security_revision=security_revision+1,disabled_at = :now, policy_revision = policy_revision + 1 WHERE id = :id AND disabled_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("id", id))
	if err != nil {
		return 0, fmt.Errorf("停用用户: %w", err)
	}
	return singleRowConditional(res)
}

// DeleteUser 按外键顺序删除指定用户及其关联邮箱、令牌、授权码、同意和会话记录。
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	stmts := []string{
		// 事件编号和请求编号也可能包含主体号，整条清除两侧可关联的审计。
		`DELETE FROM admin_audit_events WHERE actor_subject=(SELECT subject FROM users WHERE id=:user_id) OR target_subject=(SELECT subject FROM users WHERE id=:user_id)`,
		`DELETE FROM rate_limits WHERE key IN (SELECT 'data-export:'||subject FROM users WHERE id=:user_id UNION ALL SELECT 'admin-confirm:'||subject FROM users WHERE id=:user_id)`,
		`DELETE FROM rate_limits WHERE key IN ('password-change-account:'||:user_id,'login-settings-user:'||:user_id,'email-account:'||:user_id,'application-draft:'||:user_id,'application-dns:'||:user_id,'application-manage:'||:user_id,'application-rotate:'||:user_id)`,
		`DELETE FROM login_challenges WHERE user_id = :user_id`,
		`DELETE FROM email_challenges
			WHERE user_id = :user_id
			   OR session_id IN (SELECT id FROM sessions WHERE user_id = :user_id)
			   OR address COLLATE NOCASE IN (SELECT address FROM user_emails WHERE user_id = :user_id)`,
		`DELETE FROM user_emails WHERE user_id = :user_id`,
		`DELETE FROM access_tokens WHERE code_id IN (SELECT id FROM authorization_codes WHERE user_id = :user_id)`,
		`DELETE FROM refresh_tokens WHERE code_id IN (SELECT id FROM authorization_codes WHERE user_id = :user_id)`,
		`DELETE FROM authorization_codes WHERE user_id = :user_id`,
		`DELETE FROM authorization_requests WHERE reauth_session_id IN (SELECT id FROM sessions WHERE user_id = :user_id)`,
		`DELETE FROM consents WHERE user_id = :user_id`,
		`DELETE FROM sessions WHERE user_id = :user_id`,
	}
	for _, q := range stmts {
		if _, err := s.exec.ExecContext(ctx, q, sql.Named("user_id", id)); err != nil {
			return fmt.Errorf("注销删除用户数据: %w", err)
		}
	}
	// 主记录未删除时必须回滚之前的关联清理，不能留下仅部分注销的账户。
	res, err := s.exec.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("注销删除用户: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// AdminExists 查询当前是否存在管理员账户，用于初始化事务防重。
func (s *Store) AdminExists(ctx context.Context) (bool, error) {
	var exists int
	if err := s.exec.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE role='admin')`).Scan(&exists); err != nil {
		return false, fmt.Errorf("检查管理员是否存在: %w", err)
	}
	return exists == 1, nil
}

// ActiveAdminCount 统计当前未停用的管理员账户数量，用于最后一位管理员保护。
func (s *Store) ActiveAdminCount(ctx context.Context) (int64, error) {
	var count int64
	if err := s.exec.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled_at IS NULL`).Scan(&count); err != nil {
		return 0, fmt.Errorf("统计启用管理员数量: %w", err)
	}
	return count, nil
}

// InsertBrowser 创建新的浏览器关联记录并返回内部 ID。
func (s *Store) InsertBrowser(ctx context.Context, cookieHash [32]byte, expiresAt int64) (int64, error) {
	const q = `INSERT INTO browsers(cookie_hash, generation, expires_at) VALUES (:hash, 0, :expires_at) RETURNING id`
	var id int64
	err := s.exec.QueryRowContext(ctx, q, sql.Named("hash", cookieHash[:]), sql.Named("expires_at", expiresAt)).Scan(&id)
	if isUniqueConstraintErr(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, fmt.Errorf("插入浏览器关联记录: %w", err)
	}
	return id, nil
}

// BrowserByHash 按浏览器关联 Cookie 摘要读取记录，未找到返回 ErrNotFound。
func (s *Store) BrowserByHash(ctx context.Context, cookieHash [32]byte) (model.Browser, error) {
	const q = `SELECT id, cookie_hash, generation, expires_at FROM browsers WHERE cookie_hash = :hash`
	var b model.Browser
	var hashBytes []byte
	err := s.exec.QueryRowContext(ctx, q, sql.Named("hash", cookieHash[:])).Scan(&b.ID, &hashBytes, &b.Generation, &b.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Browser{}, ErrNotFound
	}
	if err != nil {
		return model.Browser{}, fmt.Errorf("查询浏览器关联记录: %w", err)
	}
	copy(b.CookieHash[:], hashBytes)
	return b, nil
}

// TouchBrowser 推进浏览器关联记录的到期时间，返回受影响行数。
func (s *Store) TouchBrowser(ctx context.Context, id, expiresAt int64) (int64, error) {
	const q = `UPDATE browsers SET expires_at = MAX(expires_at, :expires_at) WHERE id = :id`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("expires_at", expiresAt), sql.Named("id", id))
	if err != nil {
		return 0, fmt.Errorf("续期浏览器关联记录: %w", err)
	}
	return singleRowConditional(res)
}

// IncrementBrowserGeneration 递增指定浏览器的登录代数并校验旧代数，用于登出防旧表单重放。
func (s *Store) IncrementBrowserGeneration(ctx context.Context, id, expectedGen int64) (int64, error) {
	const q = `UPDATE browsers SET generation = generation + 1 WHERE id = :id AND generation = :expected_gen`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("id", id), sql.Named("expected_gen", expectedGen))
	if err != nil {
		return 0, fmt.Errorf("递增浏览器代数: %w", err)
	}
	return singleRowConditional(res)
}

// InsertSession 写入新会话并返回内部会话 ID。
func (s *Store) InsertSession(ctx context.Context, session model.Session) (int64, error) {
	const q = `INSERT INTO sessions(session_hash, user_id, browser_id, setup_only, auth_time, expires_at, admin_verified_at,security_revision)
		VALUES (:hash, :user_id, :browser_id, :setup_only, :auth_time, :expires_at, :verified,(SELECT security_revision FROM users WHERE id=:user_id)) RETURNING id`
	var id int64
	err := s.exec.QueryRowContext(ctx, q,
		sql.Named("hash", session.SessionHash[:]),
		sql.Named("user_id", session.UserID),
		sql.Named("browser_id", session.BrowserID),
		sql.Named("setup_only", boolToInt(session.SetupOnly)),
		sql.Named("auth_time", session.AuthTime), sql.Named("verified", session.PasskeyVerifiedAt),
		sql.Named("expires_at", session.ExpiresAt),
	).Scan(&id)
	if isUniqueConstraintErr(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, fmt.Errorf("插入会话: %w", err)
	}
	return id, nil
}

// SessionByHash 读取会话状态（包含已撤销或已过期记录），未找到返回 ErrNotFound。
func (s *Store) SessionByHash(ctx context.Context, hash [32]byte) (model.Session, error) {
	const q = `SELECT id, user_id, browser_id, setup_only, auth_time, expires_at, revoked_at, admin_verified_at
		FROM sessions WHERE session_hash = :hash AND security_revision=(SELECT security_revision FROM users WHERE id=sessions.user_id)`
	var sess model.Session
	var setupOnly int
	var revoked sql.NullInt64
	err := s.exec.QueryRowContext(ctx, q, sql.Named("hash", hash[:])).Scan(
		&sess.ID, &sess.UserID, &sess.BrowserID, &setupOnly,
		&sess.AuthTime, &sess.ExpiresAt, &revoked, &sess.PasskeyVerifiedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Session{}, ErrNotFound
	}
	if err != nil {
		return model.Session{}, fmt.Errorf("查询会话: %w", err)
	}
	sess.SessionHash = hash
	sess.SetupOnly = setupOnly == 1
	sess.RevokedAt = scanOptionalInt64(revoked)
	return sess, nil
}

// RenewSession 推进普通账户有效会话的过期时间（管理员与停用账户不可续期），返回受影响行数。
func (s *Store) RenewSession(ctx context.Context, id, now, expiresAt, renewBefore int64) (int64, error) {
	const q = `UPDATE sessions SET expires_at = :expires_at
		WHERE id = :id AND expires_at < :renew_before
		  AND expires_at > :now AND revoked_at IS NULL AND setup_only = 0
		  AND EXISTS (
		      SELECT 1 FROM users WHERE id = sessions.user_id AND role='user' AND users.security_revision=sessions.security_revision AND disabled_at IS NULL
		  )`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("expires_at", expiresAt),
		sql.Named("id", id),
		sql.Named("renew_before", renewBefore),
		sql.Named("now", now),
	)
	if err != nil {
		return 0, fmt.Errorf("续期会话: %w", err)
	}
	return singleRowConditional(res)
}

// RevokeSession 标记单条尚未撤销的会话为已撤销，返回受影响行数。
func (s *Store) RevokeSession(ctx context.Context, id, now int64) (int64, error) {
	const q = `UPDATE sessions SET revoked_at = :now WHERE id = :id AND revoked_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("id", id))
	if err != nil {
		return 0, fmt.Errorf("撤销会话: %w", err)
	}
	return singleRowConditional(res)
}

// RevokeUserSessions 撤销指定用户尚未撤销的全部会话，返回受影响行数。
func (s *Store) RevokeUserSessions(ctx context.Context, userID, now int64) (int64, error) {
	const q = `UPDATE sessions SET revoked_at = :now WHERE user_id = :user_id AND revoked_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("user_id", userID))
	if err != nil {
		return 0, fmt.Errorf("撤销用户全部会话: %w", err)
	}
	return res.RowsAffected()
}

// RevokeBrowserSessions 撤销指定浏览器的历次未撤销会话，用于浏览器级显式登出。
func (s *Store) RevokeBrowserSessions(ctx context.Context, browserID, now int64) (int64, error) {
	const q = `UPDATE sessions SET revoked_at = :now WHERE browser_id = :browser_id AND revoked_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("browser_id", browserID))
	if err != nil {
		return 0, fmt.Errorf("撤销浏览器历次会话: %w", err)
	}
	return res.RowsAffected()
}

// RevokeSetupSessions 撤销指定用户全部未撤销的邮箱验证用会话，用于首次邮箱绑定完成后清理。
func (s *Store) RevokeSetupSessions(ctx context.Context, userID, now int64) (int64, error) {
	const q = `UPDATE sessions SET revoked_at = :now WHERE user_id = :user_id AND setup_only = 1 AND revoked_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("user_id", userID))
	if err != nil {
		return 0, fmt.Errorf("撤销验证用会话: %w", err)
	}
	return res.RowsAffected()
}

// IncrementRateLimit 原子累加指定固定窗口的限流计数并返回写入后的计数。
func (s *Store) IncrementRateLimit(ctx context.Context, key string, start, end int64) (int64, error) {
	const q = `INSERT INTO rate_limits(key, window_start, window_end, count) VALUES (:key, :start, :end, 1)
		ON CONFLICT(key, window_start) DO UPDATE SET count = rate_limits.count + 1
		RETURNING count`
	var count int64
	if err := s.exec.QueryRowContext(ctx, q,
		sql.Named("key", key),
		sql.Named("start", start),
		sql.Named("end", end),
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("累加限流计数: %w", err)
	}
	return count, nil
}

// ResetRateLimits 清空普通请求限流窗口，保留发信预算。
func (s *Store) ResetRateLimits(ctx context.Context) (int64, error) {
	res, err := s.exec.ExecContext(ctx, "DELETE FROM rate_limits WHERE key NOT GLOB 'mail-budget:*'")
	if err != nil {
		return 0, fmt.Errorf("清空应用限流计数: %w", err)
	}
	return res.RowsAffected()
}

// AdvanceSecurityRevision 仅用于整个账号的凭据失效，不用于浏览器退出或单站撤权。
func (s *Store) AdvanceSecurityRevision(ctx context.Context, userID int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	res, err := s.exec.ExecContext(ctx, "UPDATE users SET security_revision=security_revision+1 WHERE id=?", userID)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}
