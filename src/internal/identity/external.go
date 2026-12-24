package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/upstream"
)

// External 每个已配置平台各装配一个实例。回调地址仅从站点记录派生。
type External struct {
	st                             *storage.Store
	hasher                         *Hasher
	provider, id, secret, callback string
	transport                      http.RoundTripper
	now                            func() int64
}

func (*External) String() string   { return "<redacted>" }
func (*External) GoString() string { return "<redacted>" }

// NewExternal 禁止由请求指定远端地址。
func (s Site) NewExternal(h *Hasher, provider, id, secret string) (*External, error) {
	if _, _, ok := upstream.Authorization(provider); !ok || id == "" || secret == "" || h == nil || s.st == nil {
		return nil, ErrInvalidInput
	}
	return &External{st: s.st, hasher: h, provider: provider, id: id, secret: secret, callback: s.origin + "/auth/" + provider + "/callback", now: func() int64 { return time.Now().Unix() }}, nil
}

// ExternalContext 登录时 BindingSession 为空；绑定时必须携带发起时的正式会话。
type ExternalContext struct {
	signup         string
	Browser        string `json:"-"`
	BindingSession string `json:"-"`
}

func (ExternalContext) String() string   { return "<redacted>" }
func (ExternalContext) GoString() string { return "<redacted>" }

func (e *External) scope(in ExternalContext) [32]byte {
	b, _ := json.Marshal([]string{e.provider, e.id, e.callback, in.Browser, in.BindingSession, in.signup})
	return sha256.Sum256(b)
}

// 华为 Web 授权限制 state 的字符集，使用同样的 32 字节随机量并以十六进制传输。
func (e *External) newState() string {
	state := NewBrowserToken()
	if e.provider == "huawei" {
		b, _ := decodeToken32(state)
		return hex.EncodeToString(b[:])
	}
	return state
}

func (e *External) validState(state string) bool {
	if e.provider == "huawei" {
		b, err := hex.DecodeString(state)
		return err == nil && len(b) == 32 && state == hex.EncodeToString(b)
	}
	_, ok := decodeToken32(state)
	return ok
}

func (e *External) nonce(state string) string {
	if e.provider != "huawei" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(e.secret))
	mac.Write([]byte("ginkgoid-huawei-nonce-v1:" + state))
	return hex.EncodeToString(mac.Sum(nil))
}

// GitHub 与华为使用 S256。验证串由平台密钥和一次性 state 派生，不在数据库额外保存。
func (e *External) verifier(state string) string {
	if e.provider != "github" && e.provider != "huawei" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(e.secret))
	mac.Write([]byte("ginkgoid-pkce-v1:" + state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (e *External) bindingProof(ctx context.Context, st *storage.Store, in ExternalContext, now int64) (factorProof, error) {
	p, err := proof(ctx, st, in.BindingSession, in.Browser, now)
	if err != nil {
		return p, err
	}
	return p, checkBinding(ctx, st, p, now)
}

// 绑定与解绑都要求本地近期认证、可编辑的个人账号及保留的本地密码。
func checkBinding(ctx context.Context, st *storage.Store, p factorProof, now int64) error {
	if !p.recentVerified(now) {
		return ErrForbidden
	}
	var allowed bool
	err := st.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_policies a JOIN user_passwords w ON w.user_id=a.user_id
 WHERE a.user_id=? AND a.client_mode='all' AND a.can_edit_identity=1 AND a.can_bind_external=1)`, p.id).Scan(&allowed)
	if err != nil {
		return storage.Classify(err)
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

// Begin 发起前检查绑定资格，重启同一流程会替换旧挑战。
func (e *External) Begin(ctx context.Context, in ExternalContext, source string) (string, error) {
	if _, ok := decodeToken32(in.Browser); !ok || strings.TrimSpace(source) == "" {
		return "", ErrInvalidInput
	}
	now := e.now()
	var p factorProof
	if in.BindingSession != "" {
		var err error
		p, err = e.bindingProof(ctx, e.st, in, now)
		if err != nil {
			return "", err
		}
		var exists bool
		if err := e.st.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM external_links WHERE user_id=? AND provider=?)", p.id, e.provider).Scan(&exists); err != nil {
			return "", storage.Classify(err)
		}
		if exists {
			return "", ErrForbidden
		}
	}
	state := e.newState()
	scope, bh, sh := e.scope(in), digestKey(in.Browser), digestKey(state)
	err := e.st.WithTx(ctx, func(tx *storage.Store) error {
		if err := reserveBudget(ctx, tx, "external-start", digestKey(source), 30, 900, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM external_flows WHERE scope_hash=?", scope[:]); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO external_flows(scope_hash,browser_hash,handle_hash,stage,user_id,security_version,upstream_id,expires_at) VALUES(?,?,?,'state',?,?,'0',?)`, scope[:], bh[:], sh[:], p.id, p.version, now+600)
		return err
	})
	if err != nil {
		return "", err
	}
	endpoint, permissions, _ := upstream.Authorization(e.provider)
	q := url.Values{"client_id": {e.id}, "response_type": {"code"}, "redirect_uri": {e.callback}, "state": {state}, "scope": {permissions}}
	if nonce := e.nonce(state); nonce != "" {
		q.Set("display", "page")
		q.Set("nonce", nonce)
	}
	if v := e.verifier(state); v != "" {
		digest := digestKey(v)
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest[:]))
		q.Set("code_challenge_method", "S256")
	}
	return endpoint + "?" + q.Encode(), nil
}

func requireOne(n int64, err error) error {
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

// Callback 先抢占一次性 state，再在写事务外换码。退出或重新发起后，旧回调不能恢复确认记录。
func (e *External) Callback(ctx context.Context, in ExternalContext, state, code string) (string, error) {
	if !e.validState(state) || code == "" || len(code) > 4096 {
		return "", ErrInvalidCredentials
	}
	scope, sh := e.scope(in), digestKey(state)
	res, err := e.st.Exec(ctx, `UPDATE external_flows SET stage='exchanging' WHERE scope_hash=? AND handle_hash=? AND stage='state' AND expires_at>?`, scope[:], sh[:], e.now())
	if err != nil {
		return "", err
	}
	if err := requireOne(res.RowsAffected()); err != nil {
		return "", err
	}
	x, err := upstream.Exchange(ctx, e.transport, e.provider, e.id, e.secret, e.callback, code, e.verifier(state), e.nonce(state))
	if err != nil {
		return "", err
	}
	var id, version int64
	stage := "confirm"
	if in.signup != "" {
		var exists bool
		if err := e.st.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM external_links WHERE provider=? AND upstream_id=?)", e.provider, x.ID).Scan(&exists); err != nil {
			return "", storage.Classify(err)
		}
		if exists {
			return "", ErrForbidden
		}
		stage = "signup"
	} else if in.BindingSession != "" {
		p, err := e.bindingProof(ctx, e.st, in, e.now())
		if err != nil {
			return "", err
		}
		id, version = p.id, p.version
	} else {
		err := e.st.QueryRow(ctx, `SELECT u.id,u.security_version FROM external_links l JOIN users u ON u.id=l.user_id WHERE l.provider=? AND l.upstream_id=? AND u.status='active'`, e.provider, x.ID).Scan(&id, &version)
		if storage.IsNoRows(err) {
			return "", ErrExternalUnbound
		}
		if err != nil {
			return "", storage.Classify(err)
		}
	}
	handle := NewBrowserToken()
	hh := digestKey(handle)
	res, err = e.st.Exec(ctx, `UPDATE external_flows SET stage=?,handle_hash=?,user_id=?,security_version=?,upstream_id=? WHERE scope_hash=? AND handle_hash=? AND stage='exchanging' AND expires_at>?`, stage, hh[:], id, version, x.ID, scope[:], sh[:], e.now())
	if err != nil {
		return "", err
	}
	if err := requireOne(res.RowsAffected()); err != nil {
		return "", err
	}
	return handle, nil
}

// Confirm 对绑定要求额外密码确认。错误密码只提交预算，不消耗父流程。
// 已绑定登录按当前策略签发首验或普通会话，不能用第三方首验登记或重置本地因素。
func (e *External) Confirm(ctx context.Context, in ExternalContext, handle, password string) (LoginResult, error) {
	if _, ok := decodeToken32(handle); !ok {
		return LoginResult{}, ErrInvalidCredentials
	}
	scope, hh := e.scope(in), digestKey(handle)
	var id, version int64
	var upID string
	err := e.st.QueryRow(ctx, `SELECT user_id,security_version,upstream_id FROM external_flows WHERE scope_hash=? AND handle_hash=? AND stage='confirm' AND expires_at>?`, scope[:], hh[:], e.now()).Scan(&id, &version, &upID)
	if storage.IsNoRows(err) {
		return LoginResult{}, ErrInvalidCredentials
	}
	if err != nil {
		return LoginResult{}, storage.Classify(err)
	}
	if in.BindingSession != "" {
		err = e.st.WithTx(ctx, func(tx *storage.Store) error {
			return reserveBudget(ctx, tx, "external-password", digestKey(strconv.FormatInt(id, 10)), 5, 600, e.now())
		})
		if err != nil {
			return LoginResult{}, err
		}
		ok, err := CheckPassword(ctx, e.st, e.hasher, id, password)
		if err != nil {
			return LoginResult{}, err
		}
		if !ok {
			return LoginResult{}, ErrInvalidCredentials
		}
	}
	var out LoginResult
	err = e.st.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		now := e.now()
		res, err := tx.Exec(ctx, `DELETE FROM external_flows WHERE scope_hash=? AND handle_hash=? AND stage='confirm' AND expires_at>?`, scope[:], hh[:], now)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
		if in.BindingSession != "" {
			p, err := e.bindingProof(ctx, tx, in, now)
			if err != nil {
				return err
			}
			if p.id != id || p.version != version {
				return ErrInvalidCredentials
			}
			if _, err := tx.Exec(ctx, "INSERT INTO external_links(provider,upstream_id,user_id,bound_at) VALUES(?,?,?,?)", e.provider, upID, id, now); err != nil {
				return err
			}
			return nil
		}
		var required, registered, active bool
		err = tx.QueryRow(ctx, `SELECT a.require_mfa,
 EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id),
 EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id AND t.recovery_hash IS NULL)
 FROM users u JOIN external_links l ON l.user_id=u.id JOIN account_policies a ON a.user_id=u.id JOIN user_emails m ON m.user_id=u.id
 WHERE a.client_mode='all' AND l.provider=? AND l.upstream_id=? AND u.id=? AND u.status='active' AND u.security_version=?`, e.provider, upID, id, version).Scan(&required, &registered, &active)
		if storage.IsNoRows(err) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return storage.Classify(err)
		}
		if (required || registered) && !active {
			return ErrForbidden
		}
		purpose, ttl := "session", int64(30*86400)
		if active {
			purpose, ttl = "first", 600
		}
		out = LoginResult{Token: NewBrowserToken(), FirstOnly: active, ExpiresAt: now + ttl}
		th, bh := digestKey(out.Token), digestKey(in.Browser)
		_, err = tx.Exec(ctx, `INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at,auth_method) VALUES(?,?,?,?,?,?,?,'external')`, th[:], bh[:], id, version, purpose, now, out.ExpiresAt)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return out, nil
}

// AuthorizeOrigin 返回该上游授权页面的 HTTPS 源，供发起表单的 CSP form-action 放行。
func (e *External) AuthorizeOrigin() string {
	ep, _, ok := upstream.Authorization(e.provider)
	if !ok {
		return ""
	}
	u, err := url.Parse(ep)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return "https://" + u.Host
}

// UnbindAndRenew 解绑第三方登录并抬高安全版本撤销其他设备（含旧第三方会话）及授权，同时为当前浏览器续签新会话。
func (e *External) UnbindAndRenew(ctx context.Context, in ExternalContext) (LoginResult, error) {
	var out LoginResult
	err := withProof(ctx, e.st, in.BindingSession, in.Browser, e.now, func(tx *storage.Store, p factorProof, now int64) error {
		if err := checkBinding(ctx, tx, p, now); err != nil {
			return err
		}
		var required, active bool
		err := tx.QueryRow(ctx, `SELECT require_mfa,EXISTS(SELECT 1 FROM login_totp WHERE user_id=? AND recovery_hash IS NULL) FROM account_policies WHERE user_id=?`, p.id, p.id).Scan(&required, &active)
		if err != nil {
			return storage.Classify(err)
		}
		if required && !active {
			return ErrForbidden
		}
		res, err := tx.Exec(ctx, "DELETE FROM external_links WHERE user_id=? AND provider=?", p.id, e.provider)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
		event := digestKey(NewBrowserToken())
		res, err = tx.Exec(ctx, "INSERT INTO unlink_notices(event_id,binding_id,provider,available_at,attempts) SELECT ?,binding_id,?,?,0 FROM user_emails WHERE user_id=?", event[:], e.provider, now, p.id)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
		out, err = bumpAndReissue(ctx, tx, p, now)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return out, nil
}

// ExpectedIssuer 返回平台回调中可选的 RFC 9207 iss 预期值；空字符串表示不声明 iss。
func (e *External) ExpectedIssuer() string {
	return upstream.Issuer(e.provider)
}
