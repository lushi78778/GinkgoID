package dao

import (
	"context"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const closureSchema = `
ALTER TABLE users ADD COLUMN closure_id TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN closure_due INTEGER NOT NULL DEFAULT 0 CHECK((closure_due=0 AND closure_id='') OR (closure_due>0 AND closure_id<>''));
CREATE INDEX closure_deadline ON users(closure_due) WHERE closure_due>0;
CREATE TABLE closure_codes(
 user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 code_mac BLOB NOT NULL, expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX closure_expiry ON closure_codes(expires_at);
PRAGMA user_version=132;`

// ClosureBlocked 检查未结申请和未删除的客户端，暂停的客户端仍需处理。
func (s *Store) ClosureBlocked(ctx context.Context, id int64) (bool, error) {
	var blocked bool
	err := s.read().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM client_applications a LEFT JOIN clients c ON c.id=a.client_id WHERE applicant_id=? AND (status='pending' OR c.id IS NOT NULL AND c.deleted_at IS NULL)) OR EXISTS(SELECT 1 FROM developer_profiles WHERE user_id=? AND status='pending')`, id, id).Scan(&blocked)
	return blocked, err
}

// SetClosureCode 同一用户仅保留最新的操作验证码摘要。
func (s *Store) SetClosureCode(ctx context.Context, id int64, mac [32]byte, expires int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO closure_codes(user_id,code_mac,expires_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET code_mac=excluded.code_mac,expires_at=excluded.expires_at`, id, mac[:], expires)
	return err
}

// ConsumeClosureCode 与状态变更同事务消费，过期或不匹配时不影响其他申请。
func (s *Store) ConsumeClosureCode(ctx context.Context, id int64, mac [32]byte, now int64) (bool, error) {
	r, err := s.exec.ExecContext(ctx, `DELETE FROM closure_codes WHERE user_id=? AND code_mac=? AND expires_at>?`, id, mac[:], now)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// SetClosure 以策略版本防止旧申请覆盖新状态，恢复时允许跳过中间版本。
func (s *Store) SetClosure(ctx context.Context, u model.User, id string, due, revision int64) error {
	if err := s.requireWriteTx(); err != nil {
		return err
	}
	if (id == "") != (due == 0) {
		return ErrConflict
	}
	res, err := s.exec.ExecContext(ctx, `UPDATE users SET security_revision=security_revision+1,policy_revision=? WHERE id=? AND role='user' AND policy_revision=?`, revision, u.ID, u.PolicyRevision)
	if err != nil {
		return err
	}
	if _, err = expectSingleRow(res); err != nil {
		return err
	}
	if due == 0 {
		_, err = s.exec.ExecContext(ctx, "DELETE FROM account_closures WHERE user_id=?", u.ID)
	} else {
		_, err = s.exec.ExecContext(ctx, `INSERT INTO account_closures VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET closure_id=excluded.closure_id,closure_due=excluded.closure_due`, u.ID, id, due)
	}
	return err
}

// DueClosures 仅选取一批候选，释放读游标后由每个写事务复核申请编号。
func (s *Store) DueClosures(ctx context.Context, now, afterDue, afterID int64) ([]model.User, error) {
	rows, err := s.read().QueryContext(ctx, `SELECT subject,closure_id,closure_due,id FROM account_closures JOIN users ON users.id=user_id WHERE closure_due<=? AND (closure_due,user_id)>(?,?) ORDER BY closure_due,user_id LIMIT 32`, now, afterDue, afterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.User
	for rows.Next() {
		var u model.User
		if err := rows.Scan(&u.Subject, &u.ClosureID, &u.ClosureDue, &u.ID); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ClosureCodeExpiry 查询最近一次成功发码的截止时间，重启后也能计算重发间隔。
func (s *Store) ClosureCodeExpiry(ctx context.Context, id int64) (int64, error) {
	var expiry int64
	err := s.read().QueryRowContext(ctx, "SELECT COALESCE(MAX(expires_at),0) FROM closure_codes WHERE user_id=?", id).Scan(&expiry)
	return expiry, err
}
