package dao

import "context"

// ConsentHistory 仅查询本人名下的事件摘要，不导出内部快照和办理编号。
func (s *Store) ConsentHistory(ctx context.Context, version string, mac [32]byte) ([]map[string]any, error) {
	rows, err := s.exec.QueryContext(ctx, "SELECT event_type,coalesce(client_id,''),policy_version,occurred_at FROM consent_events WHERE key_version=? AND subject_mac=? ORDER BY occurred_at", version, mac[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var kind, client, policy string
		var at int64
		if err := rows.Scan(&kind, &client, &policy, &at); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"event": kind, "client_id": client, "policy": policy, "at": at})
	}
	return out, rows.Err()
}

// AccountOverview 按北京时间自然日统计，今日登录按账号去重。
func (s *Store) AccountOverview(ctx context.Context, now int64) (map[string]int, error) {
	start := (now+28800)/86400*86400 - 28800
	var total, disabled, created, active, sessions, pending int
	err := s.exec.QueryRowContext(ctx, `SELECT count(*),count(disabled_at),count(*) FILTER(WHERE created_at>=?1),
 (SELECT count(*) FROM user_login_activity WHERE latest_at>=?1),
 (SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND expires_at>?2),
 (SELECT count(*) FROM developer_profiles WHERE status='pending') FROM users`, start, now).Scan(&total, &disabled, &created, &active, &sessions, &pending)
	return map[string]int{"Total": total, "Disabled": disabled, "Created": created, "Active": active, "Sessions": sessions, "Pending": pending}, err
}
