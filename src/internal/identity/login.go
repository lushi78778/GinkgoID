package identity

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// LoginResult 仅供响应层写入对应 Cookie。首验凭据不具备业务会话权限。
type LoginResult struct {
	Token     string `json:"-"`
	FirstOnly bool
	ExpiresAt int64
}

func (LoginResult) String() string   { return "<redacted>" }
func (LoginResult) GoString() string { return "<redacted>" }

// NewBrowserToken 由服务端为当前浏览器生成独立随机绑定值。
func NewBrowserToken() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// 公开共享权限需在扣减预算和签发会话时使用同一条件。其他账号均使用个人账号额度。
const sharedLoginPolicy = `a.client_mode='allowlist' AND a.can_edit_identity=0 AND a.can_bind_external=0
 AND a.can_close_account=0 AND a.can_export_data=0 AND a.require_mfa=0
 AND NOT EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id)
 AND EXISTS(SELECT 1 FROM account_allowed_clients ac WHERE ac.user_id=u.id)`

// LoginPassword 先独立提交尝试预算，再在写锁之外计算 Argon2id。
func LoginPassword(ctx context.Context, st *storage.Store, h *Hasher, raw, password, source, browser string, now int64) (LoginResult, error) {
	if _, ok := decodeToken32(browser); !ok || strings.TrimSpace(source) == "" {
		return LoginResult{}, ErrInvalidInput
	}
	identifier, isEmail, err := NormalizeLoginIdentifier(raw)
	if err != nil {
		return LoginResult{}, ErrInvalidCredentials
	}
	var id, version int64
	var encoded, budgetKey string
	var accountLimit *BudgetExceededError
	err = st.RetryTx(ctx, func(tx *storage.Store) error {
		accountLimit = nil
		if err := reserveBudget(ctx, tx, "password-source", digestKey(source), 30, 900, now); err != nil {
			return err
		}
		var shared bool
		if isEmail {
			err = tx.QueryRow(ctx, `SELECT u.id,u.security_version,u.username_key,p.encoded_hash,COALESCE((`+sharedLoginPolicy+`),0)
 FROM user_emails e JOIN users u ON u.id=e.user_id JOIN user_passwords p ON p.user_id=u.id LEFT JOIN account_policies a ON a.user_id=u.id
 WHERE e.address_key=?`, identifier).Scan(&id, &version, &budgetKey, &encoded, &shared)
		} else {
			err = tx.QueryRow(ctx, `SELECT u.id,u.security_version,u.username_key,p.encoded_hash,COALESCE((`+sharedLoginPolicy+`),0)
 FROM users u JOIN user_passwords p ON p.user_id=u.id LEFT JOIN account_policies a ON a.user_id=u.id
 WHERE u.username_key=?`, identifier).Scan(&id, &version, &budgetKey, &encoded, &shared)
		}
		if err != nil && !storage.IsNoRows(err) {
			return storage.Classify(err)
		}
		// 公开共享账号依赖来源额度与进程散列并发上限，避免陌生浏览器共用个人账号额度。
		if shared {
			return nil
		}
		if budgetKey == "" {
			budgetKey = identifier
		}
		err = reserveBudget(ctx, tx, "password-account", digestKey(budgetKey), 10, 900, now)
		// 账号拒绝是业务结果。提交已用的来源额度，再向请求返回限流。
		if errors.As(err, &accountLimit) {
			return nil
		}
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	if accountLimit != nil {
		return LoginResult{}, accountLimit
	}
	ok, err := h.Verify(ctx, encoded, password)
	if err != nil {
		return LoginResult{}, err
	}
	if !ok {
		return LoginResult{}, ErrInvalidCredentials
	}
	var result LoginResult
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		// 验证期间的改密、停用及权限变更均使这次首验失效。
		// 无个人邮箱仅允许已锁定身份资料和客户端白名单的运维共享账号。
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		var required, admin, shared bool
		if isEmail {
			err = tx.QueryRow(ctx, `SELECT (a.require_mfa OR EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id)), EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin'), a.client_mode='allowlist'
 FROM users u JOIN account_policies a ON a.user_id=u.id JOIN user_emails e ON e.user_id=u.id
 WHERE u.id=? AND u.status='active' AND u.security_version=? AND e.address_key=? AND a.client_mode='all'`, id, version, identifier).Scan(&required, &admin, &shared)
		} else {
			err = tx.QueryRow(ctx, `SELECT (a.require_mfa OR EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id)), EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin'), a.client_mode='allowlist'
 FROM users u JOIN account_policies a ON a.user_id=u.id LEFT JOIN user_emails e ON e.user_id=u.id
 WHERE u.id=? AND u.status='active' AND u.security_version=? AND u.username_key=?
 AND ((a.client_mode='all' AND e.user_id IS NOT NULL) OR (`+sharedLoginPolicy+`))`, id, version, identifier).Scan(&required, &admin, &shared)
		}
		if storage.IsNoRows(err) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return storage.Classify(err)
		}
		purpose, ttl := "session", int64(30*86400)
		if shared {
			if err := checkSharedClient(ctx, tx, id); err != nil {
				return err
			}
			ttl = 8 * 3600
		}
		if required || admin {
			purpose, ttl = "first", 600
		}
		result = LoginResult{Token: NewBrowserToken(), FirstOnly: required || admin, ExpiresAt: now + ttl}
		tokenHash, browserHash := digestKey(result.Token), digestKey(browser)
		_, err = tx.Exec(ctx, `INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) VALUES(?,?,?,?,?,?,?)`, tokenHash[:], browserHash[:], id, version, purpose, now, result.ExpiresAt)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return result, nil
}

// checkSharedClient 仅接受唯一绑定。签发与客户端暂停共用客户端行锁。
// 调用方已锁账号，因账号策略变更造成的绑定变化不能跨越本次签发。
func checkSharedClient(ctx context.Context, tx *storage.Store, id int64) error {
	var client string
	err := tx.QueryRow(ctx, `SELECT MIN(client_id) FROM account_allowed_clients WHERE user_id=? GROUP BY user_id HAVING COUNT(*)=1`, id).Scan(&client)
	if storage.IsNoRows(err) {
		return ErrInvalidCredentials
	}
	if err != nil {
		return storage.Classify(err)
	}
	if err := tx.LockClient(ctx, client); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrInvalidCredentials
		}
		return err
	}
	var active bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM clients c JOIN op_clients o ON o.client_id=c.client_id
 WHERE c.client_id=? AND c.status='active')`, client).Scan(&active)
	if err != nil {
		return storage.Classify(err)
	}
	if !active {
		return ErrInvalidCredentials
	}
	return nil
}

// SessionUser 只接受正式会话。写操作仍需在业务事务内复核当前权限。
func SessionUser(ctx context.Context, st *storage.Store, token, browser string, now int64) (int64, error) {
	if _, ok := decodeToken32(token); !ok {
		return 0, ErrInvalidCredentials
	}
	if _, ok := decodeToken32(browser); !ok {
		return 0, ErrInvalidCredentials
	}
	th, bh := digestKey(token), digestKey(browser)
	var id int64
	err := st.QueryRow(ctx, `SELECT u.id FROM login_credentials c JOIN users u ON u.id=c.user_id
 WHERE c.token_hash=? AND c.browser_hash=? AND c.purpose='session' AND c.issued_at<=? AND c.expires_at>?
 AND u.status='active' AND u.security_version=c.security_version`, th[:], bh[:], now, now).Scan(&id)
	if storage.IsNoRows(err) {
		return 0, ErrInvalidCredentials
	}
	if err != nil {
		return 0, storage.Classify(err)
	}
	return id, nil
}

// LogoutBrowser 一次清除当前浏览器历次登录及未完成首验，保留其他浏览器。
func LogoutBrowser(ctx context.Context, st *storage.Store, browser string) error {
	if _, ok := decodeToken32(browser); !ok {
		return ErrInvalidInput
	}
	bh := digestKey(browser)
	// 登记挑战绑定到会话，随会话失效。独立登录挑战需要显式取消。
	scope := keyScope(browser, "")
	return st.RetryTx(ctx, func(tx *storage.Store) error {
		if _, err := tx.Exec(ctx, "DELETE FROM op_consents WHERE session_key IN (SELECT token_hash FROM login_credentials WHERE browser_hash=?)", bh[:]); err != nil {
			return err
		}
		// 离线授权允许会话自然过期，但用户主动退出时必须同时撤销当前浏览器的所有授权族。
		if _, err := tx.Exec(ctx, "UPDATE op_grants SET phase='revoked' WHERE browser_hash=? AND phase<>'revoked'", bh[:]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM external_flows WHERE browser_hash=?", bh[:]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM passkey_challenges WHERE scope_hash=?", scope[:]); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM login_credentials WHERE browser_hash=?", bh[:])
		return err
	})
}

// 动态码和经过设备用户验证的通行密钥共用会话期限，调用前须锁定用户并复核身份。
func issueVerifiedSession(ctx context.Context, tx *storage.Store, p factorProof, now int64) (LoginResult, error) {
	ttl := int64(30 * 86400)
	if p.admin {
		ttl = 8 * 3600
	}
	out := LoginResult{Token: NewBrowserToken(), ExpiresAt: now + ttl}
	th := digestKey(out.Token)
	_, err := tx.Exec(ctx, `INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at,auth_method) VALUES(?,?,?,?,'session',?,?,'verified')`, th[:], p.browser[:], p.id, p.version, now, out.ExpiresAt)

	if err != nil {
		return LoginResult{}, err
	}
	return out, nil
}

// bumpAndReissue 抬高安全版本使其他设备会话失效，同时为当前浏览器无缝续签新版本强认证会话。
func bumpAndReissue(ctx context.Context, tx *storage.Store, p factorProof, now int64) (LoginResult, error) {
	if err := bumpSecurityVersion(ctx, tx, p.id); err != nil {
		return LoginResult{}, err
	}
	p.version++
	return issueVerifiedSession(ctx, tx, p, now)
}
