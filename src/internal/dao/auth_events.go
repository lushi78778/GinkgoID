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

const authContextSchema = `
ALTER TABLE auth_events ADD COLUMN client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_events ADD COLUMN device TEXT NOT NULL DEFAULT '';
CREATE INDEX auth_time ON auth_events(last_at DESC,id DESC);
DROP INDEX auth_bucket;
CREATE UNIQUE INDEX auth_bucket ON auth_events(ifnull(user_id,0),method,result,source,client_id,device,first_at/60) WHERE result NOT IN ('new','reuse','setup','ok','restricted');
PRAGMA user_version=133;`

// SaveLoginEvent 用主体号重新定位用户，避免延迟失败记录挂到复用行号的新账号。未知主体单独聚合。
func (s *Store) SaveLoginEvent(ctx context.Context, subject, method, result, source string, now int64) error {
	return s.SaveAuthEvent(ctx, subject, model.LoginEvent{Method: method, Result: result, Source: source}, now)
}

// SaveAuthEvent 仅接收服务端确定的应用和归类后的设备信息。
func (s *Store) SaveAuthEvent(ctx context.Context, subject string, e model.LoginEvent, now int64) error {
	_, err := s.exec.ExecContext(ctx, `INSERT INTO auth_events(user_id,method,result,source,first_at,last_at,expires_at,client_id,device)
 SELECT u.id,?2,?3,?4,?5,?5,?5+86400*CASE WHEN ?3 IN ('new','reuse','setup','ok','restricted') THEN 90 ELSE 30 END,?6,?7
 FROM (SELECT 1) LEFT JOIN users u ON u.subject=?1 WHERE ?1='' OR u.id IS NOT NULL
 ON CONFLICT DO UPDATE SET attempts=attempts+1,first_at=min(first_at,excluded.first_at),last_at=max(last_at,excluded.last_at),expires_at=max(expires_at,excluded.expires_at)`, subject, e.Method, e.Result, e.Source, now, e.ClientID, e.Device)
	return err
}

// LoginEvents 以末次时间和事件号稳定翻页，不返回未知主体或已过期明细。
func (s *Store) LoginEvents(ctx context.Context, uid, now, before, id int64, limit int) ([]model.LoginEvent, error) {
	return s.LoginEventsSince(ctx, uid, now, 0, before, id, limit)
}

// LoginEventsSince 按末次发生时间筛选，起点包含在内，终点由翻页游标确定。
func (s *Store) LoginEventsSince(ctx context.Context, uid, now, start, before, id int64, limit int) ([]model.LoginEvent, error) {
	rows, err := s.read().QueryContext(ctx, `SELECT id,first_at,last_at,method,result,source,attempts,client_id,device FROM auth_events WHERE user_id=? AND expires_at>? AND last_at>=? AND (last_at,id)<(?,?) ORDER BY last_at DESC,id DESC LIMIT ?`, uid, now, start, before, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.LoginEvent{}
	for rows.Next() {
		var e model.LoginEvent
		if err := rows.Scan(&e.ID, &e.FirstAt, &e.LastAt, &e.Method, &e.Result, &e.Source, &e.Attempts, &e.ClientID, &e.Device); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ReviewAuthEvents 限制查询时间范围和返回量。未识别账号的记录只参与全局查询。
func (s *Store) ReviewAuthEvents(ctx context.Context, f model.AuthFilter, start, now int64) ([]model.AuthReview, error) {
	rows, err := s.read().QueryContext(ctx, `SELECT coalesce(u.subject,''),a.last_at,a.method,a.result,a.source,a.attempts,a.client_id,a.device
 FROM auth_events a LEFT JOIN users u ON u.id=a.user_id
 WHERE a.last_at>=?1 AND a.last_at<?2 AND a.expires_at>?3 AND (?4='' OR u.subject=?4)
 AND (?5='' OR a.client_id=?5) AND (?6='' OR a.method=?6) AND (?7='' OR a.result=?7)
 ORDER BY a.last_at DESC,a.id DESC LIMIT 50`, start, start+86400, now, f.Subject, f.ClientID, f.Method, f.Result)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuthReview
	for rows.Next() {
		var e model.AuthReview
		if err := rows.Scan(&e.Subject, &e.LastAt, &e.Method, &e.Result, &e.Source, &e.Attempts, &e.ClientID, &e.Device); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
