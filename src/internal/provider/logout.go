package provider

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// EndSession 只接收已验签的退出提示。展示时只读，确认时在同一事务中
// 复核提示归属、当前登记地址与授权状态，再清理该浏览器下的所有会话。
func EndSession(ctx context.Context, s *storage.Store, b identity.Operator, hint oidc.IDClaims, uri string, confirm bool) error {
	sid, err := base64.RawURLEncoding.Strict().DecodeString(hint.SID)
	if err != nil || len(sid) != 32 || len(hint.Audience) != 1 {
		return ErrGrant
	}
	id := hint.Audience[0]
	check := func(st *storage.Store) (int64, error) {
		now := time.Now().Unix()
		if hint.Expires <= now {
			return 0, ErrGrant
		}
		var uid int64
		var sub []byte
		var client Client
		err := st.QueryRow(ctx, `SELECT g.user_id,u.subject,c.client_id,o.redirect_uri,o.logout_uri
 FROM op_grants g`+joins+` WHERE g.grant_hash=? AND g.client_id=? AND g.session_hash=? AND g.browser_hash=?
 AND g.phase='issued' AND g.expires_at>? AND `+active+" AND "+live,
			sid, id, hash(b.Token), hash(b.Browser), now, now).Scan(&uid, &sub, &client.ID, &client.Redirect, &client.Logout)
		if storage.IsNoRows(err) {
			return 0, ErrGrant
		}
		if err != nil {
			return 0, storage.Classify(err)
		}
		if encode(sub) != hint.Subject || !client.validFor(id) || uri != "" && uri != client.Logout {
			return 0, ErrGrant
		}
		return uid, nil
	}
	uid, err := check(s)
	if err != nil || !confirm {
		return err
	}
	return s.RetryTx(ctx, func(tx *storage.Store) error {
		if err := lockFamily(ctx, tx, uid, id, sid); err != nil {
			return err
		}
		current, err := check(tx)
		if err != nil {
			return err
		}
		if current != uid {
			return ErrGrant
		}
		return identity.LogoutBrowser(ctx, tx, b.Browser)
	})
}
