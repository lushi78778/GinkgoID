package provider

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// 刷新每次只延长单枚令牌的可用期，绝不推进首次换码确定的授权族截止时间。
const (
	accessLifetime  = 10 * 60
	refreshLifetime = 30 * 86400
	familyLifetime  = 90 * 86400
)

// Tokens 的主体、认证时间和会话标识仅用于签发 ID Token。
type Tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token,omitempty"`
	Type    string `json:"token_type"`
	Expires int64  `json:"expires_in"`
	Scope   string `json:"scope"`
	ID      string `json:"id_token,omitempty"`
	claims  oidc.IDClaims
}

func (Tokens) String() string   { return "<redacted>" }
func (Tokens) GoString() string { return "<redacted>" }

// SignIDToken 只使用首次换码时从已核验授权族取得的声明。签名在事务提交后进行，
// 刷新结果不携带受众，不能借用刷新响应再签发一次 ID Token。
func (t *Tokens) SignIDToken(keys *oidc.KeySet, issuer string) error {
	if keys == nil || issuer == "" || len(t.claims.Audience) != 1 || t.ID != "" {
		return ErrGrant
	}
	claims := t.claims
	claims.Issuer = issuer
	claims.Issued = time.Now().Unix()
	claims.Expires = claims.Issued + 300
	token, err := keys.Sign(claims)
	if err != nil {
		return err
	}
	t.ID = token
	return nil
}

// 授权确认和 RP 退出使用排他锁，与换码、刷新采用同一锁序。锁账号保护安全版本，锁客户端保护密钥与回调，
// 锁授权族使只更新子令牌的刷新也与主动撤销串行。预检后记录被清理时按失效处理。
func lockFamily(ctx context.Context, tx *storage.Store, uid int64, client string, family []byte) error {
	err := tx.LockUser(ctx, uid)
	if err == nil {
		err = tx.LockClient(ctx, client)
	}
	if err == nil {
		err = tx.LockGrant(ctx, family)
	}
	if errors.Is(err, storage.ErrNotFound) {
		return ErrGrant
	}
	return err
}

// Exchange 和 Refresh 共用锁顺序。先确认归属，再处理重放，最后校验首次兑换的绑定。
func Exchange(ctx context.Context, s *storage.Store, c Client, code, uri, verifier string) (Tokens, error) {
	return issue(ctx, s, c, code, uri, verifier, false)
}

// Refresh 只允许离线授权在原授权族期限内换取单一后继。
func Refresh(ctx context.Context, s *storage.Store, c Client, token string) (Tokens, error) {
	return issue(ctx, s, c, token, "", "", true)
}

func issue(ctx context.Context, s *storage.Store, c Client, raw, uri, verifier string, refresh bool) (Tokens, error) {
	var out Tokens
	if len(raw) != 43 || len(c.digest) != 32 {
		return out, ErrGrant
	}
	selector := " WHERE g.code_hash=? AND g.client_id=?"
	used := "g.phase='issued'"
	phase := "code"
	if refresh {
		selector = " JOIN op_tokens t ON t.grant_hash=g.grant_hash WHERE t.token_hash=? AND t.kind='refresh' AND g.client_id=?"
		used = "t.used_at IS NOT NULL"
		phase = "issued"
	}
	key := hash(raw)
	var uid int64
	// 预检只按凭据索引定位锁对象。会话、客户端密钥和各项修订都在持锁后重新读取。
	var family []byte
	err := s.QueryRow(ctx, "SELECT g.user_id,g.grant_hash FROM op_grants g"+selector, key, c.ID).Scan(&uid, &family)
	if storage.IsNoRows(err) {
		return out, ErrGrant
	}
	if err != nil {
		return out, err
	}
	// 预生成随机材料，缩短持锁时间。只有事务确认离线范围才会写入并返回刷新令牌。
	access, next := identity.NewBrowserToken(), identity.NewBrowserToken()
	accessHash, nextHash := hash(access), hash(next)
	replay := false
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockIssuance(ctx, uid, c.ID, family); err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return ErrGrant
			}
			return err
		}
		now := time.Now().Unix()
		var sub, digest []byte
		var redirect, challenge, status string
		var valid, consumed, online bool
		var end int64
		err := tx.QueryRow(ctx, `SELECT u.subject,c.secret_digest,g.redirect_uri,g.challenge,g.phase,g.scope,
 g.nonce,g.auth_time,g.expires_at,(`+active+`),(`+used+`),`+live+`
 FROM op_grants g`+joins+selector+" AND g.grant_hash=? AND g.user_id=?", now, key, c.ID, family, uid).Scan(
			&sub, &digest, &redirect, &challenge, &status, &out.Scope, &out.claims.Nonce, &out.claims.AuthTime, &end, &valid, &consumed, &online)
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
			_, err = tx.Exec(ctx, "UPDATE op_grants SET phase='revoked' WHERE grant_hash=? AND phase='issued'", family)
			return err
		}
		offline := model.HasScope(out.Scope, "offline_access")
		if !valid || status != phase || end <= now || (refresh && !offline) || (!refresh && !online) {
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
			end = now + accessLifetime
			if offline {
				end = now + familyLifetime
			}
			res, err := tx.Exec(ctx, "UPDATE op_grants SET phase='issued',expires_at=? WHERE grant_hash=? AND phase='code'", end, family)
			if err != nil {
				return err
			}
			if err := one(res.RowsAffected()); err != nil {
				return err
			}
		}
		if !refresh {
			out.claims.Subject, out.claims.SID = encode(sub), encode(family)
			out.claims.Audience = []string{c.ID}
		}
		out.Type = "Bearer"
		out.Expires = min(end-now, accessLifetime)
		out.Access = access
		const insert = "INSERT INTO op_tokens(token_hash,grant_hash,kind,expires_at) VALUES(?,?,'access',?)"
		if offline {
			out.Refresh = next
			_, err = tx.Exec(ctx, insert+",(?,?,'refresh',?)", accessHash, family, now+out.Expires, nextHash, family, min(end, now+refreshLifetime))
		} else {
			_, err = tx.Exec(ctx, insert, accessHash, family, now+out.Expires)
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
	Subject, Username, Scope, Client, Email string
	Expires                                 int64
}

// Inspect 传入调用方时执行内省权限及归属检查。空调用方只用于 Bearer UserInfo。
func Inspect(ctx context.Context, s *storage.Store, raw string, caller *Client) (Info, error) {
	var i Info
	if len(raw) != 43 {
		return i, ErrGrant
	}
	var sub, digest []byte
	var allowed, online bool
	now := time.Now().Unix()
	err := s.QueryRow(ctx, `SELECT u.subject,u.username,g.scope,g.client_id,t.expires_at,c.secret_digest,o.introspection,`+live+`,
 CASE WHEN ?=1 AND INSTR(CONCAT(' ',g.scope,' '),' email ')>0
 THEN COALESCE((SELECT e.address FROM user_emails e WHERE e.user_id=u.id AND e.verified_at>0),'') ELSE '' END
 FROM op_tokens t JOIN op_grants g ON g.grant_hash=t.grant_hash`+joins+` WHERE t.token_hash=? AND t.kind='access' AND t.expires_at>? AND g.phase='issued' AND g.expires_at>? AND `+active, now, caller == nil, hash(raw), now, now).Scan(&sub, &i.Username, &i.Scope, &i.Client, &i.Expires, &digest, &allowed, &online, &i.Email)
	if storage.IsNoRows(err) {
		return Info{}, ErrGrant
	}
	if err != nil {
		return Info{}, err
	}
	// LIKE 会把下划线当通配符。只有明确登记的完整离线范围可以跨会话自然到期。
	if !online && !model.HasScope(i.Scope, "offline_access") {
		return Info{}, ErrGrant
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
