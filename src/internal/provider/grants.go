// Package provider 管理 2.0 机密客户端的授权、同意与令牌族，不读取旧版授权码。
package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

var (
	ErrClient = errors.New("客户端无效")
	ErrGrant  = errors.New("授权无效")
	ErrLogin  = errors.New("需要登录")
)

// Client 只使用服务器登记的精确地址和独立权限。
type Client struct {
	ID, Redirect, Logout string
	Introspect, Offline  bool
	digest               []byte
}

func (c Client) String() string   { return c.ID }
func (c Client) GoString() string { return c.ID }
func hash(v string) []byte        { d := sha256.Sum256([]byte(v)); return d[:] }
func encode(b []byte) string      { return base64.RawURLEncoding.EncodeToString(b) }

// Lookup 对 MySQL 非二进制排序规则额外核对原始客户端编号。
func Lookup(ctx context.Context, s *storage.Store, id string) (Client, error) {
	var c Client
	err := s.QueryRow(ctx, `SELECT c.client_id,c.secret_digest,o.redirect_uri,o.logout_uri,o.introspection,o.offline
 FROM clients c JOIN op_clients o ON c.client_id=o.client_id WHERE c.client_id=? AND c.status='active'`, id).Scan(&c.ID, &c.digest, &c.Redirect, &c.Logout, &c.Introspect, &c.Offline)
	if storage.IsNoRows(err) {
		return Client{}, ErrClient
	}
	if err != nil {
		return Client{}, storage.Classify(err)
	}
	if id == "" || c.ID != id || model.ValidateRedirectURI(c.Redirect) != nil || model.ValidateRedirectURI(c.Logout) != nil {
		return Client{}, ErrClient
	}
	return c, nil
}

// Authenticate 仅接受高熵客户端秘密，明文不存库。
func Authenticate(ctx context.Context, s *storage.Store, id, secret string) (Client, error) {
	c, err := Lookup(ctx, s, id)
	if err != nil {
		return Client{}, err
	}
	if len(secret) < 32 || !hmac.Equal(hash(secret), c.digest) {
		return Client{}, ErrClient
	}
	return c, nil
}

type Request struct {
	Client, Redirect, Scope, Nonce, State, Challenge string
	MaxAge                                           *int64 `json:"max_age,omitempty"`
}

// RequiresReauth 用于授权入口。到期秒不再接受，零值要求重新认证一次。
func (r Request) RequiresReauth(issued, now int64) bool {
	return r.MaxAge != nil && (*r.MaxAge == 0 || now-issued >= *r.MaxAge)
}

type Session struct{ Token, Browser string }

func (Session) String() string   { return "<redacted>" }
func (Session) GoString() string { return "<redacted>" }

type Consent struct {
	Request
	Code   string
	Denied bool
}

// 账号安全版本是策略和认证材料的撤销边界。已登记的离线授权只豁免会话自然到期，且仅限个人未受限账号。
const active = `u.status='active' AND u.security_version=g.security_version AND c.status='active'
 AND o.redirect_uri=g.redirect_uri AND (a.client_mode='all' OR EXISTS(SELECT 1 FROM account_allowed_clients l WHERE l.user_id=u.id AND l.client_id=g.client_id))
 AND (g.scope NOT LIKE '%offline_access%' OR (o.offline=1 AND a.client_mode='all' AND a.can_edit_identity=1))`
const joins = ` JOIN users u ON u.id=g.user_id JOIN account_policies a ON a.user_id=u.id
 JOIN clients c ON c.client_id=g.client_id JOIN op_clients o ON o.client_id=c.client_id `
const live = `EXISTS(SELECT 1 FROM login_credentials s WHERE s.token_hash=g.session_hash AND s.browser_hash=g.browser_hash AND s.user_id=g.user_id AND s.purpose='session' AND s.security_version=g.security_version AND s.expires_at>?)`

// Begin 将每个同意页面绑定到具体登录凭据，禁止把首验凭据升级为授权。
func Begin(ctx context.Context, s *storage.Store, r Request, b Session) (string, error) {
	c, err := Lookup(ctx, s, r.Client)
	if err != nil {
		return "", err
	}
	scopes, err := model.ParseScopeList(r.Scope)
	if err != nil || r.Redirect != c.Redirect || !oidc.ValidateCodeChallenge(r.Challenge) || !model.HasScope(r.Scope, "openid") {
		return "", ErrGrant
	}
	for _, v := range scopes {
		if v != "openid" && v != "profile" && !(v == "offline_access" && c.Offline) {
			return "", ErrGrant
		}
	}
	now := time.Now().Unix()
	handle := identity.NewBrowserToken()
	var (
		res interface{ RowsAffected() (int64, error) }
	)
	if r.MaxAge != nil && *r.MaxAge > 0 {
		age := *r.MaxAge
		res, err = s.Exec(ctx, `INSERT INTO op_grants(grant_hash,client_id,user_id,security_version,browser_hash,session_hash,redirect_uri,scope,nonce,rp_state,challenge,auth_time,phase,expires_at)
 SELECT ?,?,s.user_id,s.security_version,s.browser_hash,s.token_hash,?,?,?,?,?,s.issued_at,'pending',CASE WHEN s.issued_at+?< ? THEN s.issued_at+? ELSE ? END
 FROM login_credentials s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.browser_hash=? AND s.purpose='session' AND s.expires_at>? AND s.issued_at+?>? AND s.security_version=u.security_version AND u.status='active'`, hash(handle), r.Client, r.Redirect, strings.Join(scopes, " "), r.Nonce, r.State, r.Challenge, age, now+600, age, now+600, hash(b.Token), hash(b.Browser), now, age, now)
	} else {
		res, err = s.Exec(ctx, `INSERT INTO op_grants(grant_hash,client_id,user_id,security_version,browser_hash,session_hash,redirect_uri,scope,nonce,rp_state,challenge,auth_time,phase,expires_at)
 SELECT ?,?,s.user_id,s.security_version,s.browser_hash,s.token_hash,?,?,?,?,?,s.issued_at,'pending',?
 FROM login_credentials s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.browser_hash=? AND s.purpose='session' AND s.expires_at>? AND s.security_version=u.security_version AND u.status='active'`, hash(handle), r.Client, r.Redirect, strings.Join(scopes, " "), r.Nonce, r.State, r.Challenge, now+600, hash(b.Token), hash(b.Browser), now)
	}
	if err != nil {
		return "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", err
	}
	if n != 1 {
		return "", ErrLogin
	}
	return handle, nil
}

// Decide 空决定只查看。策略变化仍需提交终止记录，不能把拒绝当成事务错误回滚。
func Decide(ctx context.Context, s *storage.Store, b Session, handle, decision string) (Consent, error) {
	var out Consent
	if decision != "" && decision != "allow" && decision != "deny" {
		return out, ErrGrant
	}
	key := hash(handle)
	var id int64
	err := s.QueryRow(ctx, "SELECT user_id FROM op_grants WHERE grant_hash=? AND browser_hash=? AND session_hash=? AND phase IN ('pending','denied')", key, hash(b.Browser), hash(b.Token)).Scan(&id)
	if storage.IsNoRows(err) {
		return out, ErrGrant
	}
	if err != nil {
		return out, err
	}
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		now := time.Now().Unix()
		var allowed bool
		err := tx.QueryRow(ctx, `SELECT g.client_id,g.redirect_uri,g.scope,g.nonce,g.rp_state,g.challenge,
 (g.phase='pending' AND `+active+` AND `+live+`) FROM op_grants g`+joins+` WHERE g.grant_hash=? AND g.phase IN ('pending','denied') AND g.expires_at>? AND o.redirect_uri=g.redirect_uri`, now, key, now).Scan(&out.Client, &out.Redirect, &out.Scope, &out.Nonce, &out.State, &out.Challenge, &allowed)
		if storage.IsNoRows(err) {
			return ErrGrant
		}
		if err != nil {
			return err
		}
		if allowed && decision == "" {
			return nil
		}
		out.Denied = !allowed || decision == "deny"
		phase := "revoked"
		var digest any
		if !out.Denied {
			phase = "code"
			out.Code = identity.NewBrowserToken()
			digest = hash(out.Code)
		}
		res, err := tx.Exec(ctx, "UPDATE op_grants SET phase=?,code_hash=?,consent_at=?,expires_at=? WHERE grant_hash=? AND phase IN ('pending','denied')", phase, digest, now, now+60, key)
		if err != nil {
			return err
		}
		return one(res.RowsAffected())
	})
	return out, err
}
func one(n int64, err error) error {
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrGrant
	}
	return nil
}

// Withdraw 主动撤回只影响本人指定客户端，待确认页面保留一次返回拒绝的机会。
func Withdraw(ctx context.Context, s *storage.Store, b Session, client string) error {
	return s.WithTx(ctx, func(tx *storage.Store) error {
		id, err := identity.SessionUser(ctx, tx, b.Token, b.Browser, time.Now().Unix())
		if err != nil {
			return err
		}
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		if _, err := identity.SessionUser(ctx, tx, b.Token, b.Browser, time.Now().Unix()); err != nil {
			return err
		}
		// 受限账号不能通过旧表单处置其他使用者的授权。
		allowed, _, err := identity.CheckAccountAction(ctx, tx, id, identity.ActionEditIdentity)
		if err != nil {
			return err
		}
		if !allowed {
			return identity.ErrForbidden
		}
		_, err = tx.Exec(ctx, "UPDATE op_grants SET phase=CASE WHEN phase='pending' THEN 'denied' ELSE 'revoked' END WHERE user_id=? AND client_id=? AND phase IN ('pending','code','issued')", id, client)
		return err
	})
}

// AuthTime 返回正式登录时间，供 prompt 和 max_age 判断是否重新验证。
func AuthTime(ctx context.Context, s *storage.Store, b Session, now int64) (int64, error) {
	var issued int64
	err := s.QueryRow(ctx, `SELECT c.issued_at FROM login_credentials c JOIN users u ON u.id=c.user_id
 WHERE c.token_hash=? AND c.browser_hash=? AND c.security_version=u.security_version AND u.status='active'
 AND c.purpose='session' AND c.issued_at<=? AND c.expires_at>?`, hash(b.Token), hash(b.Browser), now, now).Scan(&issued)
	if storage.IsNoRows(err) {
		return 0, ErrLogin
	}
	return issued, err
}

// CheckHint 仅接受当前登录凭据实际派生的 ID Token。
func CheckHint(ctx context.Context, s *storage.Store, b Session, c oidc.IDClaims) error {
	sid, err := base64.RawURLEncoding.Strict().DecodeString(c.SID)
	if err != nil || len(sid) != 32 || len(c.Audience) != 1 {
		return ErrGrant
	}
	var sub []byte
	err = s.QueryRow(ctx, `SELECT u.subject FROM op_grants g`+joins+` WHERE g.grant_hash=? AND g.client_id=? AND g.session_hash=? AND g.browser_hash=? AND g.phase='issued' AND `+active+" AND "+live, sid, c.Audience[0], hash(b.Token), hash(b.Browser), time.Now().Unix()).Scan(&sub)
	if storage.IsNoRows(err) {
		return ErrGrant
	}
	if err != nil {
		return err
	}
	if encode(sub) != c.Subject {
		return ErrGrant
	}
	return nil
}

// Applications 只列出当前账号尚未过期的授权，供用户一次撤回单个应用。
func Applications(ctx context.Context, s *storage.Store, id int64) ([]string, error) {
	rows, err := s.Query(ctx, "SELECT DISTINCT client_id FROM op_grants WHERE user_id=? AND phase IN ('code','issued') AND expires_at>? ORDER BY client_id", id, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
