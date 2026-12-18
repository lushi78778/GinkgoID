package provider

import (
	"context"
	"crypto/hmac"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

type Tokens struct {
	Access              string `json:"access_token"`
	Refresh             string `json:"refresh_token,omitempty"`
	Type                string `json:"token_type"`
	Expires             int64  `json:"expires_in"`
	Scope               string `json:"scope"`
	ID                  string `json:"id_token,omitempty"`
	Subject, Nonce, SID string `json:"-"`
	AuthTime            int64  `json:"-"`
}

func (Tokens) String() string   { return "<redacted>" }
func (Tokens) GoString() string { return "<redacted>" }

// Exchange 和 Refresh 共用锁顺序。先确认归属，再处理重放，最后校验首次兑换的绑定。
func Exchange(ctx context.Context, s *storage.Store, c Client, code, uri, verifier string) (Tokens, error) {
	return issue(ctx, s, c, code, uri, verifier, false)
}
func Refresh(ctx context.Context, s *storage.Store, c Client, token string) (Tokens, error) {
	return issue(ctx, s, c, token, "", "", true)
}
func issue(ctx context.Context, s *storage.Store, c Client, raw, uri, verifier string, refresh bool) (Tokens, error) {
	var out Tokens
	if len(raw) != 43 || len(c.digest) != 32 {
		return out, ErrGrant
	}
	selector := " FROM op_grants g" + joins + " WHERE g.code_hash=? AND g.client_id=?"
	used := "g.phase='issued'"
	phase := "code"
	if refresh {
		selector = " FROM op_grants g" + joins + " JOIN op_tokens t ON t.grant_hash=g.grant_hash WHERE t.token_hash=? AND t.kind='refresh' AND g.client_id=?"
		used = "t.used_at IS NOT NULL"
		phase = "issued"
	}
	key := hash(raw)
	var uid int64
	err := s.QueryRow(ctx, "SELECT g.user_id"+selector, key, c.ID).Scan(&uid)
	if storage.IsNoRows(err) {
		return out, ErrGrant
	}
	if err != nil {
		return out, err
	}
	replay := false
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, uid); err != nil {
			return err
		}
		// 轮换、暂停和发布修订共用客户端行锁。旧批准不能跨越客户端变更兑换。
		if err := tx.LockClient(ctx, c.ID); err != nil {
			return err
		}
		now := time.Now().Unix()
		var family, sub, digest []byte
		var redirect, challenge, status string
		var valid, consumed, online bool
		var end int64
		err := tx.QueryRow(ctx, "SELECT g.grant_hash,u.subject,c.secret_digest,g.redirect_uri,g.challenge,g.phase,g.scope,g.nonce,g.auth_time,g.expires_at,("+active+"),("+used+"),"+live+selector, now, key, c.ID).Scan(&family, &sub, &digest, &redirect, &challenge, &status, &out.Scope, &out.Nonce, &out.AuthTime, &end, &valid, &consumed, &online)
		if storage.IsNoRows(err) {
			return ErrGrant
		}
		if err != nil {
			return err
		}
		if !hmac.Equal(c.digest, digest) {
			return ErrClient
		}
		if consumed {
			replay = true
			_, err = tx.Exec(ctx, "UPDATE op_grants SET phase='revoked' WHERE grant_hash=?", family)
			return err
		}
		offline := model.HasScope(out.Scope, "offline_access")
		if !valid || status != phase || end <= now || !online && (!refresh || !offline) {
			return ErrGrant
		}
		if refresh {
			res, err := tx.Exec(ctx, "UPDATE op_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?", now, key, now)
			if err != nil {
				return err
			}
			if err := one(res.RowsAffected()); err != nil {
				return err
			}
		} else {
			if uri != redirect || !oidc.VerifyS256(verifier, challenge) {
				return ErrGrant
			}
			end = now + 600
			if offline {
				end = now + 90*86400
			}
			res, err := tx.Exec(ctx, "UPDATE op_grants SET phase='issued',expires_at=? WHERE grant_hash=? AND phase='code'", end, family)
			if err != nil {
				return err
			}
			if err := one(res.RowsAffected()); err != nil {
				return err
			}
		}
		out.Subject, out.SID = encode(sub), encode(family)
		out.Type = "Bearer"
		out.Expires = min(end-now, 600)
		add := func(kind string, ttl int64) (string, error) {
			raw := identity.NewBrowserToken()
			_, err := tx.Exec(ctx, "INSERT INTO op_tokens(token_hash,grant_hash,kind,expires_at) VALUES(?,?,?,?)", hash(raw), family, kind, min(end, now+ttl))
			return raw, err
		}
		out.Access, err = add("access", 600)
		if err == nil && offline {
			out.Refresh, err = add("refresh", 30*86400)
		}
		return err
	})
	if err != nil {
		return Tokens{}, err
	}
	if replay {
		return Tokens{}, ErrGrant
	}
	return out, nil
}

type Info struct {
	Subject, Username, Scope, Client string
	Expires                          int64
}

// Inspect 传入调用方时执行内省权限及归属检查。空调用方只用于 Bearer UserInfo。
func Inspect(ctx context.Context, s *storage.Store, raw string, caller *Client) (Info, error) {
	var i Info
	if len(raw) != 43 {
		return i, ErrGrant
	}
	var sub, digest []byte
	var allowed bool
	now := time.Now().Unix()
	err := s.QueryRow(ctx, `SELECT u.subject,u.username,g.scope,g.client_id,t.expires_at,c.secret_digest,o.introspection
 FROM op_tokens t JOIN op_grants g ON g.grant_hash=t.grant_hash`+joins+` WHERE t.token_hash=? AND t.kind='access' AND t.expires_at>? AND g.phase='issued' AND g.expires_at>? AND `+active+` AND (g.scope LIKE '%offline_access%' OR `+live+")", hash(raw), now, now, now).Scan(&sub, &i.Username, &i.Scope, &i.Client, &i.Expires, &digest, &allowed)
	if storage.IsNoRows(err) {
		return Info{}, ErrGrant
	}
	if err != nil {
		return Info{}, err
	}
	if caller != nil && (!allowed || !caller.Introspect || caller.ID != i.Client || !hmac.Equal(caller.digest, digest)) {
		return Info{}, ErrGrant
	}
	i.Subject = encode(sub)
	if !model.HasScope(i.Scope, "profile") {
		i.Username = ""
	}
	return i, nil
}

// Revoke 对未知和其他客户端的令牌也返回成功。
func Revoke(ctx context.Context, s *storage.Store, c Client, raw string) error {
	if len(raw) != 43 {
		return nil
	}
	_, err := s.Exec(ctx, `UPDATE op_grants SET phase='revoked' WHERE client_id=? AND phase='issued'
 AND grant_hash IN (SELECT grant_hash FROM op_tokens WHERE token_hash=?)
 AND client_id IN (SELECT client_id FROM clients WHERE secret_digest=?)`, c.ID, hash(raw), c.digest)
	return err
}
