package dao

import (
	"context"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const authSchema = `
CREATE TABLE auth_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
 method TEXT NOT NULL, result TEXT NOT NULL, source TEXT NOT NULL,
 first_at INTEGER NOT NULL,last_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 1,
 expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX auth_user_time ON auth_events(user_id,last_at DESC,id DESC);
CREATE INDEX auth_expiry ON auth_events(expires_at);
CREATE UNIQUE INDEX auth_bucket ON auth_events(ifnull(user_id,0),method,result,source,first_at/60) WHERE result NOT IN ('new','reuse','setup');
PRAGMA user_version=131;`

// SaveLoginEvent 用主体号重新定位用户，避免延迟失败记录挂到复用行号的新账号。未知主体单独聚合。
func (s *Store) SaveLoginEvent(ctx context.Context, subject, method, result, source string, now int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO auth_events(user_id,method,result,source,first_at,last_at,expires_at)
 SELECT u.id,?2,?3,?4,?5,?5,?5+86400*CASE WHEN ?3 IN ('new','reuse','setup') THEN 90 ELSE 30 END
 FROM (SELECT 1) LEFT JOIN users u ON u.subject=?1 WHERE ?1='' OR u.id IS NOT NULL
 ON CONFLICT DO UPDATE SET attempts=attempts+1,first_at=min(first_at,excluded.first_at),last_at=max(last_at,excluded.last_at),expires_at=max(expires_at,excluded.expires_at)`, subject, method, result, source, now)
	return err
}

// LoginEvents 以末次时间和事件号稳定翻页，不返回未知主体或已过期明细。
func (s *Store) LoginEvents(ctx context.Context, uid, now, before, id int64, limit int) ([]model.LoginEvent, error) {
	rows, err := s.exec.QueryContext(ctx, `SELECT id,first_at,last_at,method,result,source,attempts FROM auth_events WHERE user_id=? AND expires_at>? AND (last_at,id)<(?,?) ORDER BY last_at DESC,id DESC LIMIT ?`, uid, now, before, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.LoginEvent{}
	for rows.Next() {
		var e model.LoginEvent
		if err := rows.Scan(&e.ID, &e.FirstAt, &e.LastAt, &e.Method, &e.Result, &e.Source, &e.Attempts); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
