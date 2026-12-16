package dao

// 持久化授权流程、授权码、同意记录及访问和刷新令牌。
// 通过授权码的内部编号把派生令牌归到同一次授权。消费、撤销和轮换各有自己的字段与 SQL 条件。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// InsertCode 写入一次性授权码及已确认的授权绑定快照。
func (s *Store) InsertCode(ctx context.Context, code model.AuthorizationCode) error {
	const q = `INSERT INTO authorization_codes(
		code_hash, client_id, user_id, session_id, redirect_uri, scope, nonce,
		code_challenge, offline_consent_event_id, auth_time, created_at, expires_at
	) VALUES (
		:hash, :client_id, :user_id, :session_id, :uri, :scope, :nonce,
		:challenge, :offline_consent_event_id, :auth_time, :now, :expires_at
	)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("hash", code.CodeHash[:]),
		sql.Named("client_id", code.ClientID),
		sql.Named("user_id", code.UserID),
		sql.Named("session_id", code.SessionID),
		sql.Named("uri", code.RedirectURI),
		sql.Named("scope", code.Scope),
		sql.Named("nonce", code.Nonce),
		sql.Named("challenge", code.CodeChallenge),
		sql.Named("offline_consent_event_id", nullableBytes(code.OfflineConsentEventID)),
		sql.Named("auth_time", code.AuthTime),
		sql.Named("now", code.CreatedAt),
		sql.Named("expires_at", code.ExpiresAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("插入授权码: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// 签码兑换和 UserInfo 复用同一授权约束。刷新另行排除全部共享账号。
const grantSessionSQL = ` AND EXISTS(SELECT 1 FROM grant_sessions s WHERE s.id=c.session_id AND s.user_id=u.id)`
const grantPolicySQL = grantSessionSQL + `
 AND (u.policy_id IN ('standard','protected') OR
 (u.policy_id='shared' AND c.scope IN ('openid','openid profile','profile openid') AND EXISTS
 (SELECT 1 FROM account_allowed_clients d WHERE d.user_id=u.id AND d.client_id=c.client_id)))`

// CodeByHash 读取授权码、公开 subject 与用户状态，保留 used_at 供重放检测使用，未找到返回 ErrNotFound。
func (s *Store) CodeByHash(ctx context.Context, hash [32]byte) (model.CodeGrant, error) {
	const q = `SELECT c.id, c.client_id, c.user_id, c.session_id, c.redirect_uri, c.scope, c.nonce,
		c.code_challenge, c.offline_consent_event_id, c.auth_time, c.created_at, c.expires_at,
		c.used_at, c.invalidated_at, u.subject, COALESCE(u.legacy_subject, u.subject), u.disabled_at
		FROM authorization_codes c JOIN users u ON u.id = c.user_id
		WHERE c.code_hash = :hash` + grantPolicySQL
	var g model.CodeGrant
	var used, invalidated, userDisabled sql.NullInt64
	var offlineEventID []byte
	err := s.read().QueryRowContext(ctx, q, sql.Named("hash", hash[:])).Scan(
		&g.ID, &g.ClientID, &g.UserID, &g.SessionID, &g.RedirectURI, &g.Scope, &g.Nonce,
		&g.CodeChallenge, &offlineEventID, &g.AuthTime, &g.CreatedAt, &g.ExpiresAt,
		&used, &invalidated, &g.Subject, &g.PrivacySubject, &userDisabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.CodeGrant{}, ErrNotFound
	}
	if err != nil {
		return model.CodeGrant{}, fmt.Errorf("查询授权码: %w", err)
	}
	g.CodeHash = hash
	g.OfflineConsentEventID = offlineEventID
	g.UsedAt = scanOptionalInt64(used)
	g.InvalidatedAt = scanOptionalInt64(invalidated)
	g.UserDisabledAt = scanOptionalInt64(userDisabled)
	return g, nil
}

// ConsumeCode 原子标记未使用、未失效且未过期的授权码，返回受影响行数，防止并发重放，见 RFC 6749 §4.1.2。
func (s *Store) ConsumeCode(ctx context.Context, hash [32]byte, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET used_at = :now
		WHERE code_hash = :hash AND used_at IS NULL AND invalidated_at IS NULL AND expires_at > :now`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("hash", hash[:]))
	if err != nil {
		return 0, fmt.Errorf("消费授权码: %w", err)
	}
	return singleRowConditional(res)
}

// InvalidateUserCodes 使指定用户所有未消费的授权码失效，返回受影响行数。
func (s *Store) InvalidateUserCodes(ctx context.Context, userID, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now
		WHERE user_id = :user_id AND used_at IS NULL AND invalidated_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("user_id", userID))
	if err != nil {
		return 0, fmt.Errorf("使用户授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InvalidateClientCodes 使指定 RP 所有未消费的授权码失效，返回受影响行数。
func (s *Store) InvalidateClientCodes(ctx context.Context, clientID string, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now
		WHERE client_id = :client_id AND used_at IS NULL AND invalidated_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("client_id", clientID))
	if err != nil {
		return 0, fmt.Errorf("使 RP 授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InvalidateUserClientCodes 使指定用户与指定 RP 交集的未消费授权码失效，返回受影响行数。
func (s *Store) InvalidateUserClientCodes(ctx context.Context, userID int64, clientID string, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now
		WHERE user_id = :pair_user_id AND client_id = :pair_client_id
		  AND used_at IS NULL AND invalidated_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("now", now),
		sql.Named("pair_user_id", userID),
		sql.Named("pair_client_id", clientID),
	)
	if err != nil {
		return 0, fmt.Errorf("使用户 RP 授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InvalidateSessionCodes 使指定会话签发的未消费授权码失效，返回受影响行数。
func (s *Store) InvalidateSessionCodes(ctx context.Context, sessionID, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now
		WHERE session_id = :session_id AND used_at IS NULL AND invalidated_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("session_id", sessionID))
	if err != nil {
		return 0, fmt.Errorf("使会话授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InvalidateBrowserCodes 使指定浏览器历次会话签发的未消费授权码全部失效，用于显式登出。
func (s *Store) InvalidateBrowserCodes(ctx context.Context, browserID, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now
		WHERE used_at IS NULL AND invalidated_at IS NULL
		  AND session_id IN (SELECT id FROM sessions WHERE browser_id = :browser_id)`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("browser_id", browserID))
	if err != nil {
		return 0, fmt.Errorf("使浏览器授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InvalidateOfflineCodes 使包含 offline_access 范围的未消费授权码失效，用于关闭离线能力启动校正。
func (s *Store) InvalidateOfflineCodes(ctx context.Context, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now
		WHERE (' ' || scope || ' ') LIKE '% offline_access %'
		  AND used_at IS NULL AND invalidated_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("使离线授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InvalidateAllCodes 使全部未消费授权码失效，用于 OP 隐私规则版本升级。
func (s *Store) InvalidateAllCodes(ctx context.Context, now int64) (int64, error) {
	const q = `UPDATE authorization_codes SET invalidated_at = :now WHERE used_at IS NULL AND invalidated_at IS NULL`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now))
	if err != nil {
		return 0, fmt.Errorf("使全部授权码失效: %w", err)
	}
	return res.RowsAffected()
}

// InsertAccessToken 保存访问凭据摘要及当次实际 scope。
func (s *Store) InsertAccessToken(ctx context.Context, token model.AccessToken) error {
	const q = `INSERT INTO access_tokens(token_hash, code_id, scope, issued_at, expires_at)
		VALUES (:hash, :code_id, :scope, :now, :expires_at)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("hash", token.TokenHash[:]),
		sql.Named("code_id", token.CodeID),
		sql.Named("scope", token.Scope),
		sql.Named("now", token.IssuedAt),
		sql.Named("expires_at", token.ExpiresAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("插入访问令牌: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// UserInfo 只读取所需的身份字段和准入策略，不加载客户端密钥、回调列表和邮箱地址。
const accessIdentitySQL = `SELECT a.scope, a.expires_at, a.revoked_at,
 p.authorized_scope, p.disabled_at, u.subject, u.username, u.disabled_at, e.domain, COALESCE(policy.domains_json,'[]')
 FROM access_tokens a
 JOIN authorization_codes c ON c.id=a.code_id
 JOIN clients p ON p.id=c.client_id AND p.deleted_at IS NULL
 JOIN users u ON u.id=c.user_id
 JOIN user_emails e ON e.user_id=u.id
 LEFT JOIN client_email_policies policy ON policy.client_id=p.id
 WHERE a.token_hash=:hash` + grantPolicySQL

// AccessIdentityByHash 在同一条查询内读取授权上下文。没有已验证邮箱时不返回身份。
func (s *Store) AccessIdentityByHash(ctx context.Context, hash [32]byte) (model.AccessIdentity, error) {
	var domains string
	var id model.AccessIdentity
	var revoked, clientDisabled, userDisabled sql.NullInt64
	err := s.read().QueryRowContext(ctx, accessIdentitySQL, sql.Named("hash", hash[:])).Scan(
		&id.Scope, &id.ExpiresAt, &revoked,
		&id.AuthorizedScope, &clientDisabled, &id.Subject, &id.Username, &userDisabled, &id.EmailDomain, &domains,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.AccessIdentity{}, ErrNotFound
	}
	if err != nil {
		return model.AccessIdentity{}, fmt.Errorf("查询访问令牌身份: %w", err)
	}
	if err := json.Unmarshal([]byte(domains), &id.AllowedEmailDomains); err != nil {
		return model.AccessIdentity{}, fmt.Errorf("解码 RP 邮箱域策略: %w", err)
	}
	id.RevokedAt = scanOptionalInt64(revoked)
	id.ClientDisabledAt = scanOptionalInt64(clientDisabled)
	id.UserDisabledAt = scanOptionalInt64(userDisabled)
	return id, nil
}

// InsertRefreshToken 保存刷新凭据摘要与闲置/总有效期。
func (s *Store) InsertRefreshToken(ctx context.Context, token model.RefreshToken) error {
	const q = `INSERT INTO refresh_tokens(token_hash, code_id, issued_at, expires_at, grant_expires_at)
		VALUES (:hash, :code_id, :now, :expires_at, :grant_expires_at)`
	res, err := s.exec.ExecContext(ctx, q,
		sql.Named("hash", token.TokenHash[:]),
		sql.Named("code_id", token.CodeID),
		sql.Named("now", token.IssuedAt),
		sql.Named("expires_at", token.ExpiresAt),
		sql.Named("grant_expires_at", token.GrantExpiresAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("插入刷新令牌: %w", err)
	}
	_, err = expectSingleRow(res)
	return err
}

// RefreshByHash 读取刷新凭据、归属授权与轮换/撤销状态，未找到返回 ErrNotFound。
func (s *Store) RefreshByHash(ctx context.Context, hash [32]byte) (model.RefreshGrant, error) {
	const q = `SELECT r.code_id, c.client_id, c.user_id, c.session_id, c.scope,
		r.rotated_at, r.revoked_at, r.expires_at, r.grant_expires_at, u.disabled_at
		FROM refresh_tokens r
		JOIN authorization_codes c ON c.id = r.code_id
		JOIN users u ON u.id = c.user_id
		WHERE r.token_hash = :hash` + grantSessionSQL + ` AND u.policy_id IN ('standard','protected')`
	var g model.RefreshGrant
	var rotated, revoked, userDisabled sql.NullInt64
	err := s.read().QueryRowContext(ctx, q, sql.Named("hash", hash[:])).Scan(
		&g.CodeID, &g.ClientID, &g.UserID, &g.SessionID, &g.Scope,
		&rotated, &revoked, &g.ExpiresAt, &g.GrantExpiresAt, &userDisabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.RefreshGrant{}, ErrNotFound
	}
	if err != nil {
		return model.RefreshGrant{}, fmt.Errorf("查询刷新令牌: %w", err)
	}
	g.RotatedAt = scanOptionalInt64(rotated)
	g.RevokedAt = scanOptionalInt64(revoked)
	g.UserDisabledAt = scanOptionalInt64(userDisabled)
	return g, nil
}

// ConsumeRefreshToken 原子将仍有效的刷新凭据标记为已轮换，返回受影响行数，见 RFC 9700 §4.14.2。
func (s *Store) ConsumeRefreshToken(ctx context.Context, hash [32]byte, now int64) (int64, error) {
	const q = `UPDATE refresh_tokens SET rotated_at = :now
		WHERE token_hash = :hash AND rotated_at IS NULL AND revoked_at IS NULL
		  AND expires_at > :now AND grant_expires_at > :now`
	res, err := s.exec.ExecContext(ctx, q, sql.Named("now", now), sql.Named("hash", hash[:]))
	if err != nil {
		return 0, fmt.Errorf("轮换刷新令牌: %w", err)
	}
	return singleRowConditional(res)
}

// RevokeGrantTokens 在调用方的事务内成对撤销访问和刷新令牌。任一步失败都交由外层回滚。
// 已撤销的凭据允许重复处理，受影响行数可以为零。单独撤销访问令牌另走 RevokeAccessTokenByHash。
func (s *Store) RevokeGrantTokens(ctx context.Context, target model.TokenSelector, now int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	filter, args, err := grantUpdate(target, now)
	if err != nil {
		return err
	}
	if _, err := s.exec.ExecContext(ctx, "UPDATE access_tokens"+filter, args...); err != nil {
		return fmt.Errorf("撤销访问令牌: %w", err)
	}
	if _, err := s.exec.ExecContext(ctx, "UPDATE refresh_tokens"+filter, args...); err != nil {
		return fmt.Errorf("撤销刷新令牌: %w", err)
	}
	return nil
}

// RevokeBrowserTokens 撤销指定浏览器历次会话派生的全部 Access Token 与 Refresh Token。
func (s *Store) RevokeBrowserTokens(ctx context.Context, browserID, now int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	const revAccess = `UPDATE access_tokens SET revoked_at = :now
		WHERE revoked_at IS NULL AND code_id IN (
		    SELECT id FROM authorization_codes
		    WHERE session_id IN (SELECT id FROM sessions WHERE browser_id = :browser_id)
		)`
	const revRefresh = `UPDATE refresh_tokens SET revoked_at = :now
		WHERE revoked_at IS NULL AND code_id IN (
		    SELECT id FROM authorization_codes
		    WHERE session_id IN (SELECT id FROM sessions WHERE browser_id = :browser_id)
		)`
	if _, err := s.exec.ExecContext(ctx, revAccess, sql.Named("now", now), sql.Named("browser_id", browserID)); err != nil {
		return fmt.Errorf("撤销浏览器访问令牌: %w", err)
	}
	if _, err := s.exec.ExecContext(ctx, revRefresh, sql.Named("now", now), sql.Named("browser_id", browserID)); err != nil {
		return fmt.Errorf("撤销浏览器刷新令牌: %w", err)
	}
	return nil
}

// RevokeOfflineGrantTokens 撤销原授权含 offline_access 的全部 Access/Refresh Token，用于关闭离线能力启动校正。
func (s *Store) RevokeOfflineGrantTokens(ctx context.Context, now int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	const revAccess = `UPDATE access_tokens SET revoked_at = :now
		WHERE revoked_at IS NULL AND code_id IN (
		    SELECT id FROM authorization_codes WHERE (' ' || scope || ' ') LIKE '% offline_access %'
		)`
	const revRefresh = `UPDATE refresh_tokens SET revoked_at = :now
		WHERE revoked_at IS NULL AND code_id IN (
		    SELECT id FROM authorization_codes WHERE (' ' || scope || ' ') LIKE '% offline_access %'
		)`
	if _, err := s.exec.ExecContext(ctx, revAccess, sql.Named("now", now)); err != nil {
		return fmt.Errorf("撤销离线访问令牌: %w", err)
	}
	if _, err := s.exec.ExecContext(ctx, revRefresh, sql.Named("now", now)); err != nil {
		return fmt.Errorf("撤销离线刷新令牌: %w", err)
	}
	return nil
}

// RevokeAccessTokenByHash 撤销单条未撤销的 Access Token，用于 RFC 7009 令牌撤销端点。
func (s *Store) RevokeAccessTokenByHash(ctx context.Context, hash [32]byte, clientID string, now int64) (int64, error) {
	res, err := s.exec.ExecContext(ctx,
		`UPDATE access_tokens SET revoked_at = :now WHERE token_hash = :hash AND revoked_at IS NULL
 AND EXISTS(SELECT 1 FROM authorization_codes c WHERE c.id=access_tokens.code_id AND c.client_id=:client)`,
		sql.Named("now", now), sql.Named("hash", hash[:]), sql.Named("client", clientID))
	if err != nil {
		return 0, fmt.Errorf("按摘要撤销访问令牌: %w", err)
	}
	return singleRowConditional(res)
}

// RevokeAllTokens 撤销全部 Access Token 与 Refresh Token，用于 OP 隐私规则版本升级。
func (s *Store) RevokeAllTokens(ctx context.Context, now int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	if _, err := s.exec.ExecContext(ctx, `UPDATE access_tokens SET revoked_at = :now WHERE revoked_at IS NULL`, sql.Named("now", now)); err != nil {
		return fmt.Errorf("撤销全部访问令牌: %w", err)
	}
	if _, err := s.exec.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = :now WHERE revoked_at IS NULL`, sql.Named("now", now)); err != nil {
		return fmt.Errorf("撤销全部刷新令牌: %w", err)
	}
	return nil
}

// grantUpdate 按唯一目标选取固定谓词，避免用多个空参数拼接 OR。所有外部值仍通过参数绑定。
func grantUpdate(target model.TokenSelector, now int64) (string, []any, error) {
	if err := model.ValidateTokenSelector(target); err != nil {
		return "", nil, err
	}
	const base = " SET revoked_at = ? WHERE revoked_at IS NULL AND code_id "
	const byCode = base + "IN (SELECT id FROM authorization_codes WHERE "
	switch {
	case target.CodeID != nil:
		return base + "= ?", []any{now, *target.CodeID}, nil
	case target.SessionID != nil:
		return byCode + "session_id = ?)", []any{now, *target.SessionID}, nil
	case target.ClientID != nil:
		return byCode + "client_id = ?)", []any{now, *target.ClientID}, nil
	case target.UserID != nil:
		return byCode + "user_id = ?)", []any{now, *target.UserID}, nil
	case target.PairUserID != nil && target.PairClientID != nil:
		return byCode + "user_id = ? AND client_id = ?)", []any{now, *target.PairUserID, *target.PairClientID}, nil
	default:
		return "", nil, errors.New("未知令牌撤销目标")
	}
}
