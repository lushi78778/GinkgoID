package storage

import "context"

// InsertPending 原子写入待设置主体，唯一键区分重名与随机标识冲突。
func (s *Store) InsertPending(ctx context.Context, subject [16]byte, username string, now int64) (int64, error) {
	res, err := s.Exec(ctx, "INSERT INTO users(subject,username,username_key,status,created_at) VALUES(?,?,?,'pending',?)", subject[:], username, username, now)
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
