// Package provider 管理 2.0 机密客户端的授权、同意与令牌族，不读取旧版授权码。
package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

var (
	ErrClient          = errors.New("客户端无效")
	ErrGrant           = errors.New("授权无效")
	ErrLogin           = errors.New("需要登录")
	ErrConsentRequired = errors.New("需要授权同意")
	ErrAccessDenied    = errors.New("账号无权登录该应用")
)

// Client 只使用服务器登记的精确地址和独立权限。
type Client struct {
	ID, Redirect, Logout, Title, Privacy string
	Introspect, Offline                  bool
	noticeRevision                       int64
	digest                               []byte
}

func (c Client) String() string   { return c.ID }
func (c Client) GoString() string { return c.ID }
func hash(v string) []byte        { d := sha256.Sum256([]byte(v)); return d[:] }
func encode(b []byte) string      { return base64.RawURLEncoding.EncodeToString(b) }

// Lookup 对 MySQL 非二进制排序规则额外核对原始客户端编号。
func Lookup(ctx context.Context, s *storage.Store, id string) (Client, error) {
	var c Client
	err := s.QueryRow(ctx, `SELECT c.client_id,c.secret_digest,o.redirect_uri,o.logout_uri,o.introspection,o.offline,COALESCE(p.title,c.client_id),COALESCE(p.privacy_uri,''),o.notice_revision
	 FROM clients c JOIN op_clients o ON c.client_id=o.client_id LEFT JOIN portal_apps p ON p.app_id=c.client_id WHERE c.client_id=? AND c.status='active'`, id).Scan(&c.ID, &c.digest, &c.Redirect, &c.Logout, &c.Introspect, &c.Offline, &c.Title, &c.Privacy, &c.noticeRevision)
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
	MinAuthTime                                      int64  `json:"min_auth_time,omitempty"`
	ForceConsent, Silent                             bool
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
	Code, Title, Privacy string
	Denied               bool
}

// Authorization 返回待确认流程句柄或已签发的一次性授权码。
type Authorization struct{ Handle, Code string }

// 账号安全版本是策略和认证材料的撤销边界。已登记的离线授权只豁免会话自然到期，且仅限个人未受限账号。
const active = `u.status='active' AND u.security_version=g.security_version AND c.status='active'
 AND g.authorization_revision=i.authorization_revision AND g.notice_revision=o.notice_revision
 AND o.redirect_uri=g.redirect_uri AND (a.client_mode='all' OR (a.client_mode='allowlist' AND EXISTS(SELECT 1 FROM account_allowed_clients l WHERE l.user_id=u.id AND l.client_id=g.client_id)))
 AND (g.scope NOT LIKE '%offline_access%' OR (o.offline=1 AND a.client_mode='all' AND a.can_edit_identity=1))`
const joins = ` JOIN users u ON u.id=g.user_id JOIN account_policies a ON a.user_id=u.id
 JOIN clients c ON c.client_id=g.client_id JOIN op_clients o ON o.client_id=c.client_id JOIN instance_meta i ON i.id=1 `
const live = `EXISTS(SELECT 1 FROM login_credentials s WHERE s.token_hash=g.session_hash AND s.browser_hash=g.browser_hash AND s.user_id=g.user_id AND s.purpose='session' AND s.security_version=g.security_version AND s.expires_at>?)`

// Start 在同一事务内复核会话、当前客户端和已保存的同意。成功时只写一条待确认流程或直接签发新码。
func Start(ctx context.Context, s *storage.Store, r Request, b Session) (Authorization, error) {
	var out Authorization
	ctxUser, err := identity.SessionUser(ctx, s, b.Token, b.Browser, time.Now().Unix())
	if errors.Is(err, identity.ErrInvalidCredentials) {
		return out, ErrLogin
	}
	if err != nil {
		return out, err
	}
	scopes, err := model.ParseScopeList(r.Scope)
	if err != nil || !oidc.ValidateCodeChallenge(r.Challenge) || !slices.Contains(scopes, "openid") {
		return out, ErrGrant
	}
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, ctxUser); err != nil {
			return err
		}
		if err := tx.LockClient(ctx, r.Client); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return ErrClient
			}
			return err
		}
		c, err := Lookup(ctx, tx, r.Client)
		if err != nil {
			return err
		}
		if c.Redirect != r.Redirect {
			return ErrGrant
		}
		for _, v := range scopes {
			if v != "openid" && v != "profile" && !(v == "offline_access" && c.Offline) {
				return ErrGrant
			}
		}
		now := time.Now().Unix()
		var session consentSession
		var authorized, canEdit bool
		err = tx.QueryRow(ctx, `SELECT s.security_version,s.issued_at,s.expires_at,i.authorization_revision,a.client_mode='allowlist',a.can_edit_identity,
 (a.client_mode='all' OR (a.client_mode='allowlist' AND EXISTS(SELECT 1 FROM account_allowed_clients l WHERE l.user_id=u.id AND l.client_id=?)))
 FROM login_credentials s JOIN users u ON u.id=s.user_id JOIN account_policies a ON a.user_id=u.id JOIN instance_meta i ON i.id=1
 WHERE s.token_hash=? AND s.browser_hash=? AND s.user_id=? AND s.purpose='session' AND s.expires_at>?
 AND s.issued_at<=? AND s.security_version=u.security_version AND u.status='active'`, c.ID, hash(b.Token), hash(b.Browser), ctxUser, now, now).Scan(&session.version, &session.issued, &session.expires, &session.authorizationRevision, &session.shared, &canEdit, &authorized)
		if storage.IsNoRows(err) {
			return ErrLogin
		}
		if err != nil {
			return err
		}
		deadline := min(now+600, session.expires)
		if r.MinAuthTime > 0 && session.issued < r.MinAuthTime {
			return ErrLogin
		}
		if r.MaxAge != nil && *r.MaxAge > 0 {
			deadline = min(deadline, session.issued+*r.MaxAge)
			if deadline <= now {
				return ErrLogin
			}
		}
		offline := slices.Contains(scopes, "offline_access")
		if !authorized || offline && (session.shared || !canEdit) {
			return ErrAccessDenied
		}
		remembered := false
		var acceptedAt int64
		if !r.ForceConsent && !offline {
			remembered, acceptedAt, err = consentCovers(ctx, tx, c, ctxUser, session, b.Token, scopes, now)
			if err != nil {
				return err
			}
		}
		if r.Silent && !remembered {
			return ErrConsentRequired
		}
		handle := identity.NewBrowserToken()
		phase := "pending"
		var codeHash, consentAt any
		if remembered {
			phase = "code"
			out.Code = identity.NewBrowserToken()
			codeHash = hash(out.Code)
			consentAt = acceptedAt
			deadline = min(now+60, deadline)
		} else {
			out.Handle = handle
		}
		_, err = tx.Exec(ctx, `INSERT INTO op_grants(grant_hash,client_id,user_id,security_version,browser_hash,session_hash,redirect_uri,scope,nonce,rp_state,challenge,auth_time,phase,code_hash,consent_at,expires_at,authorization_revision,notice_revision)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, hash(handle), c.ID, ctxUser, session.version, hash(b.Browser), hash(b.Token), c.Redirect,
			strings.Join(scopes, " "), r.Nonce, r.State, r.Challenge, session.issued, phase, codeHash, consentAt, deadline, session.authorizationRevision, c.noticeRevision)
		return err
	})
	if err != nil {
		return Authorization{}, err
	}
	return out, nil
}

// Decide 空决定只查看。策略变化仍需提交终止记录，不能把拒绝当成事务错误回滚。
func Decide(ctx context.Context, s *storage.Store, b Session, handle, decision, policyVersion string) (Consent, error) {
	var out Consent
	if decision != "" && decision != "allow" && decision != "deny" {
		return out, ErrGrant
	}
	key := hash(handle)
	var id int64
	var client string
	err := s.QueryRow(ctx, "SELECT user_id,client_id FROM op_grants WHERE grant_hash=? AND browser_hash=? AND session_hash=? AND phase IN ('pending','denied')", key, hash(b.Browser), hash(b.Token)).Scan(&id, &client)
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
		if err := tx.LockClient(ctx, client); err != nil {
			return err
		}
		now := time.Now().Unix()
		var allowed bool
		var deadline int64
		var session consentSession
		err := tx.QueryRow(ctx, `SELECT g.client_id,g.redirect_uri,g.scope,g.nonce,g.rp_state,g.challenge,
 g.security_version,g.expires_at,g.authorization_revision,a.client_mode='allowlist',
 COALESCE((SELECT expires_at FROM login_credentials s WHERE s.token_hash=g.session_hash),0),
 (g.phase='pending' AND `+active+` AND `+live+`) FROM op_grants g`+joins+` WHERE g.grant_hash=? AND g.phase IN ('pending','denied') AND g.expires_at>? AND o.redirect_uri=g.redirect_uri`, now, key, now).Scan(&out.Client, &out.Redirect, &out.Scope, &out.Nonce, &out.State, &out.Challenge, &session.version, &deadline, &session.authorizationRevision, &session.shared, &session.expires, &allowed)
		if storage.IsNoRows(err) {
			return ErrGrant
		}
		if err != nil {
			return err
		}
		var c Client
		if allowed && decision != "deny" {
			c, err = Lookup(ctx, tx, client)
			if err != nil {
				return err
			}
			out.Title, out.Privacy = c.Title, c.Privacy
			if decision == "" {
				return nil
			}
		}
		out.Denied = !allowed || decision == "deny"
		phase := "revoked"
		var digest, consentAt any
		if !out.Denied {
			phase = "code"
			out.Code = identity.NewBrowserToken()
			digest, consentAt = hash(out.Code), now
			// 与撤回、退出和客户端处置保持相同的加锁顺序。流程更新失败时整笔同意回滚。
			if err := rememberConsent(ctx, tx, c, id, session, b.Token, policyVersion, out.Scope, now); err != nil {
				return err
			}
		}
		res, err := tx.Exec(ctx, "UPDATE op_grants SET phase=?,code_hash=?,consent_at=?,expires_at=? WHERE grant_hash=? AND phase IN ('pending','denied')", phase, digest, consentAt, min(deadline, now+60), key)
		if err != nil {
			return err
		}
		return one(res.RowsAffected())
	})
	if err != nil {
		return Consent{}, err
	}
	return out, nil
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
		// 个人账号撤回授权独立于资料编辑权限。共享账号使用当前浏览器退出。
		policy, err := identity.PolicyOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if !policy.CanWithdrawClientConsent() {
			return identity.ErrForbidden
		}
		if _, err := tx.Exec(ctx, "DELETE FROM op_consents WHERE user_id=? AND client_id=?", id, client); err != nil {
			return err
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

// Applications 同时列出可复用的在线同意和仍有效的授权族，供用户按应用撤回。
func Applications(ctx context.Context, s *storage.Store, id int64) ([]string, error) {
	now := time.Now().Unix()
	rows, err := s.Query(ctx, `SELECT a.client_id AS client_id FROM op_consents a JOIN users u ON u.id=a.user_id
 JOIN clients c ON c.client_id=a.client_id JOIN op_clients o ON o.client_id=c.client_id JOIN instance_meta i ON i.id=1
 WHERE a.user_id=? AND a.security_version=u.security_version AND a.expires_at>? AND c.status='active'
 AND a.authorization_revision=i.authorization_revision AND a.notice_revision=o.notice_revision
 UNION SELECT g.client_id FROM op_grants g`+joins+` WHERE g.user_id=? AND g.phase IN ('code','issued') AND g.expires_at>? AND `+active+` ORDER BY client_id`,
		id, now, id, now)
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
