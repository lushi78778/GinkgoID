package dao

import "context"

// ConsentHistory 仅查询本人名下的事件摘要，不导出内部快照和办理编号。
func (s *Store) ConsentHistory(ctx context.Context, version string, mac [32]byte, limit int) ([]map[string]any, error) {
	rows, err := s.read().QueryContext(ctx, "SELECT event_type,coalesce(client_id,''),policy_version,occurred_at FROM consent_events WHERE key_version=? AND subject_mac=? ORDER BY occurred_at LIMIT ?", version, mac[:], limit)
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
	var size, version int
	if err := s.read().QueryRowContext(ctx, `SELECT page_count*page_size/1024,user_version FROM pragma_page_count,pragma_page_size,pragma_user_version`).Scan(&size, &version); err != nil {
		return nil, err
	}
	var closing, overdue, delay int
	if err := s.read().QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE closure_due<=?1),max(0,?1-coalesce(min(closure_due),?1)) FROM account_closures WHERE closure_due>0`, now).Scan(&closing, &overdue, &delay); err != nil {
		return nil, err
	}
	var standard, protected, shared, total, disabled, created, active, sessions, pending int
	err := s.read().QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE policy_id='standard'),count(*) FILTER(WHERE policy_id='protected'),count(*) FILTER(WHERE policy_id='shared'),count(*),count(disabled_at),count(*) FILTER(WHERE created_at>=?1),
 (SELECT count(*) FROM user_login_activity WHERE latest_at>=?1),
 (SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id AND u.security_revision=s.security_revision WHERE revoked_at IS NULL AND expires_at>?2),
 (SELECT count(*) FROM developer_profiles WHERE status='pending') FROM users`, start, now).Scan(&standard, &protected, &shared, &total, &disabled, &created, &active, &sessions, &pending)
	return map[string]int{"DBKiB": size, "Schema": version, "Closing": closing, "Overdue": overdue, "Delay": delay, "Standard": standard, "Protected": protected, "Shared": shared, "Total": total, "Disabled": disabled, "Created": created, "Active": active, "Sessions": sessions, "Pending": pending}, err
}

// ApplicationSummaries 只读取下载所需字段，避免载入完整申请和回调列表。
func (s *Store) ApplicationSummaries(ctx context.Context, id int64, limit int) ([]map[string]string, error) {
	rows, err := s.read().QueryContext(ctx, "SELECT name,domain,status,purpose FROM client_applications WHERE applicant_id=? ORDER BY created_at DESC,id LIMIT ?", id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var name, domain, status, purpose string
		if err := rows.Scan(&name, &domain, &status, &purpose); err != nil {
			return nil, err
		}
		out = append(out, map[string]string{"name": name, "domain": domain, "status": status, "purpose": purpose})
	}
	return out, rows.Err()
}
