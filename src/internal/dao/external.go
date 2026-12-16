package dao

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const externalSchema = `
CREATE TABLE external_identities(
 provider TEXT NOT NULL CHECK(provider IN ('github','gitee')),
 remote_id INTEGER NOT NULL CHECK(remote_id>0),
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 login TEXT NOT NULL, bound_at INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(provider,remote_id), UNIQUE(user_id,provider)
) STRICT;
PRAGMA user_version=134;
`

// ExternalOwner 仅按平台及稳定标识定位账号。
func (s *Store) ExternalOwner(ctx context.Context, p string, id int64) (model.User, error) {
	var uid int64
	err := s.read().QueryRowContext(ctx, "SELECT user_id FROM external_identities WHERE provider=? AND remote_id=?", p, id).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, ErrNotFound
	}
	if err != nil {
		return model.User{}, err
	}
	return s.UserByID(ctx, uid)
}

// BindExternal 两个唯一约束阻止重复归属，禁止覆盖绑定。
func (s *Store) BindExternal(ctx context.Context, uid int64, x model.ExternalIdentity, now int64) error {
	_, err := s.exec.ExecContext(ctx, "INSERT INTO external_identities(provider,remote_id,user_id,login,bound_at) VALUES(?,?,?,?,?)", x.Provider, x.ID, uid, x.Login, now)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

// UseExternal 必须在登录写事务内复核绑定。
func (s *Store) UseExternal(ctx context.Context, uid int64, x model.ExternalIdentity, now int64) error {
	r, err := s.exec.ExecContext(ctx, "UPDATE external_identities SET login=?,last_used=? WHERE provider=? AND remote_id=? AND user_id=?", x.Login, now, x.Provider, x.ID, uid)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(r)
	return err
}

// UnbindExternal 只删除用户刚确认的那一项。
func (s *Store) UnbindExternal(ctx context.Context, uid int64, p string, id int64) error {
	r, err := s.exec.ExecContext(ctx, "DELETE FROM external_identities WHERE user_id=? AND provider=? AND remote_id=?", uid, p, id)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(r)
	return err
}

// ExternalLinks 列出本人绑定，供展示和个人下载。
func (s *Store) ExternalLinks(ctx context.Context, uid int64) ([]model.ExternalIdentity, error) {
	rows, err := s.read().QueryContext(ctx, "SELECT provider,remote_id,login,bound_at,last_used FROM external_identities WHERE user_id=? ORDER BY provider", uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ExternalIdentity{}
	for rows.Next() {
		var x model.ExternalIdentity
		if err := rows.Scan(&x.Provider, &x.ID, &x.Login, &x.BoundAt, &x.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// StartExternal 每个浏览器只保留最近一次授权。新授权原子替换旧回调和待确认信息。
func (s *Store) StartExternal(ctx context.Context, slot, scope [32]byte, payload []byte, expires int64, uid *int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO login_challenges(id_hash,scope_hash,purpose,payload,expires_at,user_id)
        VALUES(?,?,'external-state',?,?,?)
        ON CONFLICT(id_hash) DO UPDATE SET scope_hash=excluded.scope_hash,purpose=excluded.purpose,
        payload=excluded.payload,expires_at=excluded.expires_at,user_id=excluded.user_id`, slot[:], scope[:], payload, expires, uid)
	return err
}

// ClaimExternal 在远端换码或发送邮件前先独占该步骤，失败也不可重放。
func (s *Store) ClaimExternal(ctx context.Context, slot, scope [32]byte, purpose string, now int64) ([]byte, error) {
	var payload []byte
	err := s.exec.QueryRowContext(ctx, `UPDATE login_challenges SET purpose='external-pending'
        WHERE id_hash=? AND scope_hash=? AND purpose=? AND expires_at>? RETURNING payload`, slot[:], scope[:], purpose, now).Scan(&payload)
	return payload, loginMethodNotFound(err)
}

// ConfirmExternal 旧请求即使晚返回，也不能覆盖新发起的授权。
func (s *Store) ConfirmExternal(ctx context.Context, slot, previous, scope [32]byte, payload []byte, uid *int64, now, expires int64) error {
	r, err := s.exec.ExecContext(ctx, `UPDATE login_challenges SET purpose='external-confirm',scope_hash=?,payload=?,user_id=?,expires_at=?
        WHERE id_hash=? AND scope_hash=? AND purpose='external-pending' AND expires_at>?`, scope[:], payload, uid, expires, slot[:], previous[:], now)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(r)
	return err
}
