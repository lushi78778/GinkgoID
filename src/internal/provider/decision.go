package provider

import (
	"context"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// 只读取同意所需的客户端元数据，不取客户端密钥。会话消失时仍要能定位待办，
// 在写事务中将它结束为拒绝，故使用 LEFT JOIN 并显式检查会话是否有效。
const pendingConsentSQL = `SELECT g.user_id,g.client_id,g.redirect_uri,g.scope,g.nonce,g.rp_state,g.challenge,
 g.security_version,g.expires_at,g.authorization_revision,a.client_mode='allowlist',
 COALESCE(s.expires_at,0),c.client_id,o.redirect_uri,o.logout_uri,o.notice_revision,
 COALESCE(p.title,c.client_id),COALESCE(p.privacy_uri,''),o.email_recipient,o.email_contact,o.email_purpose,
 (g.phase='pending' AND ` + active + ` AND s.token_hash IS NOT NULL AND s.expires_at>?)
 FROM op_grants g` + joins + `
 LEFT JOIN login_credentials s ON ` + sessionBinding + `
 LEFT JOIN portal_apps p ON p.app_id=c.client_id
 WHERE g.grant_hash=? AND g.browser_hash=? AND g.session_hash=?
 AND g.phase IN ('pending','denied') AND g.expires_at>?`

type pendingConsent struct {
	view           Consent
	client         Client
	session        consentSession
	user, deadline int64
	allowed        bool
}

func readPending(ctx context.Context, s *storage.Store, b identity.Operator, key []byte, now int64) (pendingConsent, error) {
	var p pendingConsent
	v, c, session := &p.view, &p.client, &p.session
	err := s.QueryRow(ctx, pendingConsentSQL, now, key, hash(b.Browser), hash(b.Token), now).Scan(
		&p.user, &v.Client, &v.Redirect, &v.Scope, &v.Nonce, &v.State, &v.Challenge,
		&session.version, &p.deadline, &session.authorizationRevision, &session.shared, &session.expires,
		&c.ID, &c.Redirect, &c.Logout, &c.noticeRevision, &c.Title, &c.Privacy, &c.EmailRecipient, &c.EmailContact, &c.EmailPurpose, &p.allowed)
	if storage.IsNoRows(err) {
		return pendingConsent{}, ErrGrant
	}
	if err != nil {
		return pendingConsent{}, storage.Classify(err)
	}
	// MySQL 默认排序规则可能忽略大小写。拒绝回跳也必须逐字匹配当前登记地址。
	if v.Redirect != c.Redirect || v.Client != c.ID {
		return pendingConsent{}, ErrGrant
	}
	if p.allowed {
		if !c.validFor(v.Client) {
			return pendingConsent{}, ErrClient
		}
		v.Title, v.Privacy = c.Title, c.Privacy
		if model.HasScope(v.Scope, "email") {
			v.EmailRecipient, v.EmailContact, v.EmailPurpose = c.EmailRecipient, c.EmailContact, c.EmailPurpose
		}
	}
	return p, nil
}

// Decide 空决定只查看。有效待办由一次只读查询完成，提交或结束失效流程
// 才获取写锁。锁外结果仅用于定位，持锁后重新取时并核对当前绑定和修订。
func Decide(ctx context.Context, s *storage.Store, b identity.Operator, handle, decision, policyVersion string) (Consent, error) {
	return DecideWithEmail(ctx, s, b, handle, decision, policyVersion, false)
}

// DecideWithEmail 只有用户单独勾选邮箱共享时，才为交互授权保留 email 范围。
func DecideWithEmail(ctx context.Context, s *storage.Store, b identity.Operator, handle, decision, policyVersion string, shareEmail bool) (Consent, error) {
	if decision != "" && decision != "allow" && decision != "deny" {
		return Consent{}, ErrGrant
	}
	key := hash(handle)
	var id int64
	var client string
	if decision == "" {
		pre, err := readPending(ctx, s, b, key, time.Now().Unix())
		if err != nil {
			return Consent{}, err
		}
		if pre.allowed {
			return pre.view, nil
		}
		id, client = pre.user, pre.view.Client
	} else {
		err := s.QueryRow(ctx, "SELECT user_id,client_id FROM op_grants WHERE grant_hash=? AND browser_hash=? AND session_hash=? AND phase IN ('pending','denied')", key, hash(b.Browser), hash(b.Token)).Scan(&id, &client)
		if storage.IsNoRows(err) {
			return Consent{}, ErrGrant
		}
		if err != nil {
			return Consent{}, storage.Classify(err)
		}
	}
	var out Consent
	err := s.WithTx(ctx, func(tx *storage.Store) error {
		if err := lockFamily(ctx, tx, id, client, key); err != nil {
			return err
		}
		now := time.Now().Unix()
		p, err := readPending(ctx, tx, b, key, now)
		if err != nil {
			return err
		}
		if p.user != id || p.view.Client != client {
			return ErrGrant
		}
		out = p.view
		// 只读预检与拿锁之间状态可能恢复。查看请求在任何情况下都不得签码。
		if decision == "" && p.allowed {
			return nil
		}
		out.Denied = !p.allowed || decision != "allow"
		phase := "revoked"
		var digest, consentAt any
		if !out.Denied {
			if !shareEmail {
				out.Scope = model.RemoveScope(out.Scope, "email")
			}
			phase = "code"
			out.Code = identity.NewBrowserToken()
			digest, consentAt = hash(out.Code), now
			if err := rememberConsent(ctx, tx, p.client, id, p.session, b.Token, policyVersion, out.Scope, now); err != nil {
				return err
			}
		}
		res, err := tx.Exec(ctx, "UPDATE op_grants SET phase=?,code_hash=?,consent_at=?,expires_at=?,scope=? WHERE grant_hash=? AND phase IN ('pending','denied')", phase, digest, consentAt, min(p.deadline, now+codeLifetime), out.Scope, key)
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
