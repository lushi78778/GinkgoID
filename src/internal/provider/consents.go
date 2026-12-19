package provider

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

type consentSession struct {
	version, issued, expires int64
	authorizationRevision    int64
	shared                   bool
}

// 私人账号按账号和客户端复用。共享账号只复用当前 OP 会话里的同意。
func (s consentSession) binding(token string) []byte {
	if s.shared {
		return hash(token)
	}
	return make([]byte, sha256.Size)
}

func noticeDigest(c Client) []byte {
	raw, _ := json.Marshal([3]string{c.Title, c.Privacy, c.Redirect})
	return hash(string(raw))
}

func consentKey(id int64, c Client, binding []byte) []byte {
	key := binary.BigEndian.AppendUint64(nil, uint64(id))
	key = append(key, binding...)
	key = append(key, c.ID...)
	return hash(string(key))
}

func consentCovers(ctx context.Context, tx *storage.Store, c Client, id int64, session consentSession, token string, requested []string, now int64) (bool, int64, error) {
	var scope string
	var acceptedAt int64
	err := tx.QueryRow(ctx, `SELECT scope,accepted_at FROM op_consents WHERE consent_key=? AND authorization_revision=? AND notice_revision=? AND notice_digest=?
 AND security_version=? AND expires_at>?`, consentKey(id, c, session.binding(token)), session.authorizationRevision, c.noticeRevision, noticeDigest(c), session.version, now).Scan(&scope, &acceptedAt)
	if storage.IsNoRows(err) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	return model.IsScopeSubset(strings.Join(requested, " "), scope), acceptedAt, nil
}

// 同一版本下增补范围，不因更窄的交互请求丢掉先前同意。离线访问独立确认，永不写进可静默复用的范围。
func rememberConsent(ctx context.Context, tx *storage.Store, c Client, id int64, session consentSession, token, version, scope string, now int64) error {
	scope = model.RemoveScope(scope, "offline_access")
	binding := session.binding(token)
	key, notice := consentKey(id, c, binding), noticeDigest(c)
	var previous string
	var current bool
	// 文档日期保留为同意证据。核验授权范围时使用独立的授权修订。
	err := tx.QueryRow(ctx, `SELECT scope, (authorization_revision=? AND notice_revision=? AND notice_digest=? AND security_version=? AND expires_at>?)
 FROM op_consents WHERE consent_key=?`, session.authorizationRevision, c.noticeRevision, notice, session.version, now, key).Scan(&previous, &current)
	if err != nil && !storage.IsNoRows(err) {
		return err
	}
	if current {
		scope = model.MergeScopes(previous, scope)
	}
	expiry := int64(math.MaxInt64)
	if session.shared {
		expiry = session.expires
	}
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE op_consents SET scope=?,policy_version=?,notice_digest=?,security_version=?,accepted_at=?,expires_at=?,authorization_revision=?,notice_revision=? WHERE consent_key=?`,
			scope, version, notice, session.version, now, expiry, session.authorizationRevision, c.noticeRevision, key)
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO op_consents(consent_key,user_id,client_id,session_key,scope,policy_version,notice_digest,security_version,accepted_at,expires_at,authorization_revision,notice_revision)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, key, id, c.ID, binding, scope, version, notice, session.version, now, expiry, session.authorizationRevision, c.noticeRevision)
	return err
}
