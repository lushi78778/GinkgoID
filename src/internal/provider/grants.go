// Package provider 管理机密客户端的授权、同意与令牌族。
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
	ID, Redirect, Logout, Title, Privacy       string
	Introspect, Offline                        bool
	EmailRecipient, EmailContact, EmailPurpose string
	noticeRevision                             int64
	digest                                     []byte
}

func (c Client) String() string   { return c.ID }
func (c Client) GoString() string { return c.ID }
func hash(v string) []byte        { d := sha256.Sum256([]byte(v)); return d[:] }
func encode(b []byte) string      { return base64.RawURLEncoding.EncodeToString(b) }

// Lookup 对 MySQL 非二进制排序规则额外核对原始客户端编号。
func Lookup(ctx context.Context, s *storage.Store, id string) (Client, error) {
	var c Client
	err := s.QueryRow(ctx, `SELECT c.client_id,c.secret_digest,o.redirect_uri,o.logout_uri,o.introspection,o.offline,COALESCE(p.title,c.client_id),COALESCE(p.privacy_uri,''),o.notice_revision,o.email_recipient,o.email_contact,o.email_purpose
	 FROM clients c JOIN op_clients o ON c.client_id=o.client_id LEFT JOIN portal_apps p ON p.app_id=c.client_id WHERE c.client_id=? AND c.status='active'`, id).Scan(&c.ID, &c.digest, &c.Redirect, &c.Logout, &c.Introspect, &c.Offline, &c.Title, &c.Privacy, &c.noticeRevision, &c.EmailRecipient, &c.EmailContact, &c.EmailPurpose)
	if storage.IsNoRows(err) {
		return Client{}, ErrClient
	}
	if err != nil {
		return Client{}, storage.Classify(err)
	}
	if !c.validFor(id) {
		return Client{}, ErrClient
	}
	return c, nil
}

func (c Client) validFor(id string) bool {
	return id != "" && c.ID == id && model.ValidateRedirectURI(c.Redirect) == nil && model.ValidateRedirectURI(c.Logout) == nil
}

// AllowsScopes 由授权入口与持锁后的客户端复核共用。调用前先解析 scope 语法。
func (c Client) AllowsScopes(scopes []string) bool {
	if !slices.Contains(scopes, "openid") {
		return false
	}
	for _, v := range scopes {
		if v != "openid" && v != "profile" && !(v == "offline_access" && c.Offline) && !(v == "email" && c.EmailPurpose != "" && c.EmailRecipient != "" && c.EmailContact != "") {
			return false
		}
	}
	return true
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

// Request 只携带经入口解析的授权参数。MinAuthTime 仅由签名的恢复流程设置。
type Request struct {
	ForceLogin                                       bool `json:"-"`
	Client, Redirect, Scope, Nonce, State, Challenge string
	MaxAge                                           *int64 `json:"max_age,omitempty"`
	MinAuthTime                                      int64  `json:"min_auth_time,omitempty"`
	ForceConsent, Silent                             bool
}

// prompt=login 和 max_age=0 只要求重新登录一次。恢复时还须由浏览器层
// 验证登录凭据确已更换。正数 max_age 在恢复和等待写锁后仍按到期秒判断。
func (r Request) requiresReauth(issued, now int64) bool {
	if issued < r.MinAuthTime || r.MinAuthTime == 0 && r.ForceLogin {
		return true
	}
	if r.MaxAge == nil {
		return false
	}
	if *r.MaxAge == 0 {
		return r.MinAuthTime == 0
	}
	return now-issued >= *r.MaxAge
}

// 授权时间均为 Unix 秒。精确到达截止时间即失效，复用同意和手动同意共用同一码期限。
const (
	consentLifetime = 10 * 60
	codeLifetime    = 60
)

type Consent struct {
	Request
	Code, Title, Privacy                       string
	EmailRecipient, EmailContact, EmailPurpose string
	Denied                                     bool
}

// Authorization 返回待确认流程句柄或已签发的一次性授权码。
type Authorization struct{ Handle, Code string }

// 账号安全版本、站点与应用修订共同约束待办、授权码和令牌。
// 两库的默认排序规则不同。按主键定位后用 HEX 核对原始字节，避免 MySQL 将不同路径视为相等。
// 离线权限只能收紧策略。豁免会话自然到期还须由 Go 按完整 scope 名称判定。
const active = `u.status='active' AND u.security_version=g.security_version AND c.status='active'
 AND g.authorization_revision=i.authorization_revision AND g.notice_revision=o.notice_revision
 AND HEX(c.client_id)=HEX(g.client_id) AND HEX(o.redirect_uri)=HEX(g.redirect_uri)
 AND (a.client_mode='all' OR (a.client_mode='allowlist' AND EXISTS(SELECT 1 FROM account_allowed_clients l WHERE l.user_id=u.id AND l.client_id=g.client_id)))
 AND (INSTR(CONCAT(' ',g.scope,' '),' offline_access ')=0 OR (o.offline=1 AND a.client_mode='all' AND a.can_edit_identity=1))
 AND (INSTR(CONCAT(' ',g.scope,' '),' email ')=0 OR (o.email_purpose<>'' AND o.email_recipient<>'' AND o.email_contact<>'' AND a.client_mode='all'
 AND EXISTS(SELECT 1 FROM user_emails e WHERE e.user_id=u.id AND e.verified_at>0 AND e.address<>'')))`
const joins = ` JOIN users u ON u.id=g.user_id JOIN account_policies a ON a.user_id=u.id
 JOIN clients c ON c.client_id=g.client_id JOIN op_clients o ON o.client_id=c.client_id JOIN instance_meta i ON i.id=1 `
const sessionBinding = `s.token_hash=g.session_hash AND s.browser_hash=g.browser_hash AND s.user_id=g.user_id AND s.purpose='session' AND s.security_version=g.security_version`
const live = `EXISTS(SELECT 1 FROM login_credentials s WHERE ` + sessionBinding + ` AND s.expires_at>?)`

// Start 在同一事务内复核会话、当前客户端和已保存的同意。成功时只写一条待确认流程或直接签发新码。
func Start(ctx context.Context, s *storage.Store, r Request, b identity.Operator) (Authorization, error) {
	var out Authorization
	now := time.Now().Unix()
	pre, err := b.Session(ctx, s, now)
	if errors.Is(err, identity.ErrInvalidCredentials) {
		return out, ErrLogin
	}
	if err != nil {
		return out, err
	}
	if r.requiresReauth(pre.IssuedAt, now) {
		return out, ErrLogin
	}
	ctxUser := pre.UserID
	scopes, err := model.ParseScopeList(r.Scope)
	if err != nil || !oidc.ValidateCodeChallenge(r.Challenge) {
		return out, ErrGrant
	}
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, ctxUser); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return ErrLogin
			}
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
		if c.Redirect != r.Redirect || !c.AllowsScopes(scopes) {
			return ErrGrant
		}
		now := time.Now().Unix()
		var session consentSession
		var authorized, canEdit, hasEmail bool
		err = tx.QueryRow(ctx, `SELECT s.security_version,s.issued_at,s.expires_at,i.authorization_revision,a.client_mode='allowlist',a.can_edit_identity,
 EXISTS(SELECT 1 FROM user_emails e WHERE e.user_id=u.id AND e.verified_at>0 AND e.address<>''),
 (a.client_mode='all' OR (a.client_mode='allowlist' AND EXISTS(SELECT 1 FROM account_allowed_clients l WHERE l.user_id=u.id AND l.client_id=?)))
 FROM login_credentials s JOIN users u ON u.id=s.user_id JOIN account_policies a ON a.user_id=u.id JOIN instance_meta i ON i.id=1
 WHERE s.token_hash=? AND s.browser_hash=? AND s.user_id=? AND s.purpose='session' AND s.expires_at>?
 AND s.issued_at<=? AND s.security_version=u.security_version AND u.status='active'`, c.ID, hash(b.Token), hash(b.Browser), ctxUser, now, now).Scan(&session.version, &session.issued, &session.expires, &session.authorizationRevision, &session.shared, &canEdit, &hasEmail, &authorized)
		if storage.IsNoRows(err) {
			return ErrLogin
		}
		if err != nil {
			return err
		}
		deadline := min(now+consentLifetime, session.expires)
		if r.requiresReauth(session.issued, now) {
			return ErrLogin
		}
		if r.MaxAge != nil && *r.MaxAge > 0 {
			deadline = min(deadline, session.issued+*r.MaxAge)
		}
		offline := slices.Contains(scopes, "offline_access")
		if !authorized || offline && (session.shared || !canEdit) {
			return ErrAccessDenied
		}
		// 没有可披露的本站邮箱时，忽略该可选范围并继续处理登录。
		if session.shared || !hasEmail {
			scopes = slices.DeleteFunc(scopes, func(scope string) bool { return scope == "email" })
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
			deadline = min(now+codeLifetime, deadline)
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
func Withdraw(ctx context.Context, s *storage.Store, b identity.Operator, client string) error {
	// 无效会话不占用 SQLite 写连接。预检只定位账号，持锁后按当前时间重新认证。
	id, err := identity.SessionUser(ctx, s, b.Token, b.Browser, time.Now().Unix())
	if err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, id); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return identity.ErrInvalidCredentials
			}
			return err
		}
		current, err := identity.SessionUser(ctx, tx, b.Token, b.Browser, time.Now().Unix())
		if err != nil {
			return err
		}
		if current != id {
			return identity.ErrInvalidCredentials
		}
		// 个人账号撤回授权独立于资料编辑权限。共享账号使用当前浏览器退出。
		policy, err := identity.PolicyOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if !policy.CanWithdrawClientConsent() {
			return identity.ErrForbidden
		}
		// 保留联合索引定位，再核对原始编号。表单中的大小写变体应与未知客户端一样不产生变更。
		const owner = "user_id=? AND client_id=? AND HEX(client_id)=HEX(?)"
		if _, err := tx.Exec(ctx, "DELETE FROM op_consents WHERE "+owner, id, client, client); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE op_grants SET phase=CASE WHEN phase='pending' THEN 'denied' ELSE 'revoked' END WHERE "+owner+" AND phase IN ('pending','code','issued')", id, client, client)
		return err
	})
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
