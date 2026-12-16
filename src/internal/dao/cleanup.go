package dao

import (
	"context"
	"fmt"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// 每批限制直接删除的行数。外键级联和索引维护仍会产生额外写入。
const cleanupBatchSize = 256

type cleanupTarget struct {
	table, predicate string
	args             []any
}

// 表名和条件仅来自固定清单。先子表后父表，保留仍被授权或流程引用的记录。
func cleanupTargets(limits model.CleanupLimits) []cleanupTarget {
	// 先处理到期会话，再按撤销索引处理剩余记录。第二次不筛选 expires_at，避免遍历所有未到期会话。
	const sessionUnused = ` AND NOT EXISTS (SELECT 1 FROM authorization_codes c WHERE c.session_id = sessions.id)
 AND NOT EXISTS (SELECT 1 FROM authorization_requests r WHERE r.reauth_session_id = sessions.id)`
	return []cleanupTarget{
		{"authorization_requests", `expires_at <= ?`, []any{limits.Now}},
		{"closure_codes", "expires_at <= ?", []any{limits.Now}},
		{"auth_events", "expires_at <= ?", []any{limits.Now}},
		{"email_challenges", `expires_at <= ?`, []any{limits.Now}},
		{"login_challenges", `expires_at <= ?`, []any{limits.Now}},
		{"access_tokens", `expires_at <= ?`, []any{limits.Now}},
		{"refresh_tokens", `grant_expires_at <= ?`, []any{limits.RefreshBefore}},
		{"authorization_codes", `expires_at <= ?
			  AND NOT EXISTS (SELECT 1 FROM access_tokens a WHERE a.code_id = authorization_codes.id)
			  AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.code_id = authorization_codes.id)`, []any{limits.CodeBefore}},
		{"sessions", "expires_at <= ?" + sessionUnused, []any{limits.Now}},
		{"sessions", "revoked_at IS NOT NULL" + sessionUnused, nil},
		{"browsers", `expires_at <= ?
			  AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.browser_id = browsers.id)
			  AND NOT EXISTS (SELECT 1 FROM authorization_requests r WHERE r.browser_id = browsers.id)`, []any{limits.Now}},
		{"rate_limits", `window_end <= ?`, []any{limits.RateBefore}},
		{"reserved_usernames", `reserved_until <= ?`, []any{limits.Now}},
		{"admin_audit_events", `created_at <= ?`, []any{limits.Now - 90*86400}},
		{"consent_events", `retain_until <= ?`, []any{limits.Now}},
	}
}

func (t cleanupTarget) selectSQL() string {
	return "SELECT rowid FROM " + t.table + " WHERE " + t.predicate + " LIMIT ?"
}

// 先读候选，释放游标后才申请写锁。空表或没有到期数据时不进入写事务。
func (s *Store) cleanupCandidates(ctx context.Context, t cleanupTarget) ([]int64, error) {
	rows, err := s.read().QueryContext(ctx, t.selectSQL(), append(t.args, cleanupBatchSize)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// rowid 只是候选定位符。读取后数据可能续期、被复用或新增引用，删除时必须复核完整条件。
func (s *Store) deleteCandidates(ctx context.Context, t cleanupTarget, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	query := "DELETE FROM " + t.table + " WHERE rowid IN (?" + strings.Repeat(",?", len(ids)-1) + ") AND (" + t.predicate + ")"
	args := make([]any, 0, len(ids)+1)
	for _, id := range ids {
		args = append(args, id)
	}
	args = append(args, t.args...)
	return s.WithTx(ctx, func(tx *Store) error {
		_, err := tx.exec.ExecContext(ctx, query, args...)
		return err
	})
}

// Cleanup 按批独立提交。取消或失败时保留已提交批次，下一轮继续使用到期条件筛选。
func (s *Store) Cleanup(ctx context.Context, limits model.CleanupLimits) error {
	for _, t := range cleanupTargets(limits) {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			ids, err := s.cleanupCandidates(ctx, t)
			if err != nil {
				return fmt.Errorf("筛选过期记录 %s: %w", t.table, err)
			}
			if err := s.deleteCandidates(ctx, t, ids); err != nil {
				return fmt.Errorf("清理过期记录 %s: %w", t.table, err)
			}
			if len(ids) < cleanupBatchSize {
				break
			}
		}
	}
	return nil
}
