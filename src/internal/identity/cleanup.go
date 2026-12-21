package identity

import (
	"context"
	"fmt"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// CleanupResult 汇总本批已提交的行数。More 表示至少一个查询读到了限额外的候选，
// 不承诺下一批仍能删除它（例如挑战已续期），也不需要全表计数。
type CleanupResult struct {
	Rows int64
	More bool
}

func (r *CleanupResult) add(batch CleanupResult) {
	r.Rows += batch.Rows
	r.More = r.More || batch.More
}

// CleanupExpired 每张表最多处理 limit 行，先在读池选主键，关闭游标后才提交
// 条件删除。同一秒过期的记录不要求先后顺序，避免在 SQLite 对整组做额外排序。
// 表名和列名只来自这里的固定清单。每批独立提交，出错时返回此前已确认删除的数量。
func CleanupExpired(ctx context.Context, st *storage.Store, now int64, limit int) (CleanupResult, error) {
	if limit < 1 || limit > 256 || st.InTx() {
		return CleanupResult{}, ErrInvalidInput
	}
	var total CleanupResult
	for _, target := range []struct{ table, key string }{
		{"privacy_outbox", "event_id"}, {"op_consents", "consent_key"},
		{"security_notices", "event_id"}, {"external_flows", "scope_hash"}, {"passkey_challenges", "scope_hash"},
		{"email_challenges", "challenge_hash"}, {"login_credentials", "token_hash"}, {"bootstrap_tokens", "token_hash"},
		{"authorization_codes", "digest"},
	} {
		n, err := cleanupByKey(ctx, st, target.table, target.key, "expires_at<=?", "expires_at", now, limit)
		if err != nil {
			return total, err
		}
		total.add(n)
	}
	// 只清理整族已过期的令牌，仍有效的族需要旧令牌定位撤销和重放。
	// 先分批清空子表，再删无子项的授权，避免一条级联删除长时间占用写锁。
	n, err := mutateSelected(ctx, st,
		"SELECT t.token_hash FROM op_grants g JOIN op_tokens t ON t.grant_hash=g.grant_hash WHERE g.expires_at<=? ORDER BY g.expires_at LIMIT ?",
		"DELETE FROM op_tokens", "token_hash", "EXISTS (SELECT 1 FROM op_grants g WHERE g.grant_hash=op_tokens.grant_hash AND g.expires_at<=?)", now, limit)
	if err != nil {
		return total, err
	}
	total.add(n)
	n, err = cleanupByKey(ctx, st, "op_grants", "grant_hash", "expires_at<=? AND NOT EXISTS (SELECT 1 FROM op_tokens t WHERE t.grant_hash=op_grants.grant_hash)", "expires_at", now, limit)
	if err != nil {
		return total, err
	}
	total.add(n)
	n, err = cleanupBudgets(ctx, st, now, limit)
	if err != nil {
		return total, err
	}
	total.add(n)
	n, err = cleanupByKey(ctx, st, "unlink_notices", "event_id", "attempts>=?", "available_at,event_id", maxUnlinkNoticeAttempts, limit)
	if err != nil {
		return total, err
	}
	total.add(n)
	return total, nil
}

// 单列主键适用于过期挑战和重试耗尽的解绑通知。重查原条件保护刚续期的记录。
func cleanupByKey(ctx context.Context, st *storage.Store, table, key, condition, order string, threshold int64, limit int) (CleanupResult, error) {
	return updateByKey(ctx, st, "DELETE FROM "+table, table, key, condition, order, threshold, limit)
}

// 先选有限个主键，再带原条件执行单条更新或删除。SQL 片段仅来自包内固定清单。
func updateByKey(ctx context.Context, st *storage.Store, mutation, table, key, condition, order string, threshold int64, limit int) (CleanupResult, error) {
	q := fmt.Sprintf("SELECT %s FROM %s WHERE %s ORDER BY %s LIMIT ?", key, table, condition, order)
	return mutateSelected(ctx, st, q, mutation, key, condition, threshold, limit)
}

func mutateSelected(ctx context.Context, st *storage.Store, q, mutation, key, condition string, threshold int64, limit int) (CleanupResult, error) {
	rows, err := st.Query(ctx, q, threshold, limit+1)
	if err != nil {
		return CleanupResult{}, err
	}
	args := []any{threshold}
	for rows.Next() {
		var value []byte
		if err := rows.Scan(&value); err != nil {
			rows.Close()
			return CleanupResult{}, storage.Classify(err)
		}
		args = append(args, value)
	}
	if err := rows.Close(); err != nil {
		return CleanupResult{}, storage.Classify(err)
	}
	if err := rows.Err(); err != nil {
		return CleanupResult{}, storage.Classify(err)
	}
	if len(args) == 1 {
		return CleanupResult{}, nil
	}
	more := len(args) > limit+1
	if more {
		args = args[:limit+1]
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)-1), ",")
	res, err := st.Exec(ctx, fmt.Sprintf("%s WHERE %s AND %s IN (%s)", mutation, condition, key, placeholders), args...)
	if err != nil {
		return CleanupResult{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return CleanupResult{}, err
	}
	return CleanupResult{Rows: n, More: more}, nil
}

const expiredBudgetsSQL = "SELECT bucket,key_digest,window_start FROM security_budgets WHERE window_end<=? ORDER BY window_end LIMIT ?"

// 预算主键的三列必须成组匹配。不能将三列拆成独立的 IN，否则会误删同一来源的其他窗口。
// 每批最多 256 组，含截止时间共 769 个绑定参数。单条 DELETE 自身原子提交。
func deleteBudgetsSQL(count int) string {
	return "DELETE FROM security_budgets WHERE window_end<=? AND (bucket,key_digest,window_start) IN (" + strings.TrimSuffix(strings.Repeat("(?,?,?),", count), ",") + ")"
}

func cleanupBudgets(ctx context.Context, st *storage.Store, now int64, limit int) (CleanupResult, error) {
	rows, err := st.Query(ctx, expiredBudgetsSQL, now, limit+1)
	if err != nil {
		return CleanupResult{}, err
	}
	args := []any{now}
	for rows.Next() {
		var bucket string
		var key []byte
		var start int64
		if err := rows.Scan(&bucket, &key, &start); err != nil {
			rows.Close()
			return CleanupResult{}, storage.Classify(err)
		}
		args = append(args, bucket, key, start)
	}
	if err := rows.Close(); err != nil {
		return CleanupResult{}, storage.Classify(err)
	}
	if err := rows.Err(); err != nil {
		return CleanupResult{}, storage.Classify(err)
	}
	if len(args) == 1 {
		return CleanupResult{}, nil
	}
	more := len(args) > 3*limit+1
	if more {
		args = args[:3*limit+1]
	}
	res, err := st.Exec(ctx, deleteBudgetsSQL((len(args)-1)/3), args...)
	if err != nil {
		return CleanupResult{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return CleanupResult{}, err
	}
	return CleanupResult{Rows: n, More: more}, nil
}
