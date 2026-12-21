package storage

import (
	"context"
	"errors"
)

// InsertAccount 写入账号基础行，角色、策略和凭据由调用方在同一事务内写入。
func (s *Store) InsertAccount(ctx context.Context, subject [16]byte, username, status string, now int64) (int64, error) {
	if s.tx == nil || s.readOnly || status != "pending" && status != "active" {
		return 0, ErrConstraint
	}
	res, err := s.Exec(ctx, "INSERT INTO users(subject,username,username_key,status,created_at) VALUES(?,?,?,?,?)", subject[:], username, username, status, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SubjectExists 仅用于唯一冲突后的归因，不作为插入前的唯一性保证。
func (s *Store) SubjectExists(ctx context.Context, subject [16]byte) (bool, error) {
	var found bool
	err := s.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE subject = ?)", subject[:]).Scan(&found)
	return found, Classify(err)
}

// LockAdministration 使用唯一的站点元数据行串行化管理员集合变更。
// SQLite 已在 BEGIN IMMEDIATE 取得写锁，MySQL 必须显式锁定同一行。
func (s *Store) LockAdministration(ctx context.Context) error {
	return s.lockRow(ctx, "SELECT id FROM instance_meta WHERE id=?", 1)
}

// LockUser 在重查账号状态与修改凭据之间保持用户行锁。
func (s *Store) LockUser(ctx context.Context, id int64) error {
	return s.lockRow(ctx, "SELECT id FROM users WHERE id=?", id)
}

// LockClient 串行化客户端变更与记忆同意的核对。认证事务先锁账号，再锁客户端。
func (s *Store) LockClient(ctx context.Context, id string) error {
	return s.lockRow(ctx, "SELECT 1 FROM clients WHERE client_id=?", id)
}

// LockGrant 在账号和客户端之后锁定授权族，串行化刷新、主动撤销与浏览器退出。
// SQLite 的写事务已独占写入，下一条业务查询会检查该行是否存在。
func (s *Store) LockGrant(ctx context.Context, key []byte) error {
	if s.driver == DriverSQLite && s.tx != nil && !s.readOnly {
		return nil
	}
	return s.lockRow(ctx, "SELECT 1 FROM op_grants WHERE grant_hash=?", key)
}

// LockIssuance 按账号、客户端、授权族顺序加锁。换码和刷新不修改前两行，
// MySQL 可持共享锁阻止并发改密或客户端轮换，同时让不同授权族并行提交。
// SQLite 的写事务已串行化，持锁后的业务联查会核对三者是否存在及归属。
func (s *Store) LockIssuance(ctx context.Context, uid int64, client string, family []byte) error {
	if s.tx == nil || s.readOnly {
		return ErrConstraint
	}
	if s.driver == DriverSQLite {
		return nil
	}
	if err := s.scanLock(ctx, "SELECT id FROM users WHERE id=? FOR SHARE", uid); err != nil {
		return err
	}
	if err := s.scanLock(ctx, "SELECT 1 FROM clients WHERE client_id=? FOR SHARE", client); err != nil {
		return err
	}
	return s.LockGrant(ctx, family)
}

func (s *Store) lockRow(ctx context.Context, q string, id any) error {
	if s.tx == nil || s.readOnly {
		return ErrConstraint
	}
	if s.driver == DriverMySQL {
		q += " FOR UPDATE"
	}
	return s.scanLock(ctx, q, id)
}

func (s *Store) scanLock(ctx context.Context, q string, id any) error {
	var got int64
	err := s.QueryRow(ctx, q, id).Scan(&got)
	// 预检后目标可能已被清理。保留底层未命中语义，同时让业务按锁对象映射失效原因。
	if IsNoRows(err) {
		return errors.Join(ErrNotFound, err)
	}
	return Classify(err)
}

// ReplacePassword 只接受刚刚完成验证的那一版摘要。并发改密后旧证明不能覆盖新密码。
func (s *Store) ReplacePassword(ctx context.Context, id int64, old, next string, now int64) (bool, error) {
	if s.tx == nil || s.readOnly {
		return false, ErrConstraint
	}
	res, err := s.Exec(ctx, "UPDATE user_passwords SET encoded_hash=?,changed_at=? WHERE user_id=? AND encoded_hash=?", next, now, id, old)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
