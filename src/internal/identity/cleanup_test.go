package identity

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestCleanupBatchCost(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := newTestStore(t, d)
		now := time.Now().Unix()
		// 直接构造同一秒到期的大批固定窗口，模拟集中登录后产生的清理积压。
		for batch := range 32 {
			var args []any
			for j := range 128 {
				k := digestKey(fmt.Sprint(batch*128 + j))
				end := now
				if batch >= 16 {
					end++
				}
				args = append(args, k[:], now-600, end)
			}
			if _, err := s.Exec(ctx, "INSERT INTO security_budgets(bucket,key_digest,window_start,window_end,count) VALUES "+strings.TrimSuffix(strings.Repeat("('bulk',?,?,?,1),", 128), ","), args...); err != nil {
				t.Fatal(err)
			}
		}
		plan := storagetest.Explain(t, s, expiredBudgetsSQL, now, 128)
		if d == storage.DriverSQLite && (!strings.Contains(plan, "security_budgets_exp_idx") || strings.Contains(plan, "TEMP B-TREE")) {
			t.Error("预算清理应按到期索引取一批，无需临时排序")
		}
		if d == storage.DriverMySQL && strings.Contains(plan, "Using filesort") {
			t.Error("预算清理不应依赖额外排序")
		}
		var keys []any
		for j := range 128 {
			k := digestKey(fmt.Sprint(j))
			keys = append(keys, "bulk", k[:], now-600)
		}
		deletion := storagetest.Explain(t, s, deleteBudgetsSQL(128), append([]any{now}, keys...)...)
		if strings.Contains(deletion, "SCAN security_budgets") || strings.Contains(deletion, "table=security_budgets type=ALL") {
			t.Error("清理预算时扫描了整张预算表")
		}
		start := time.Now()
		for i := range 16 {
			if n, err := CleanupExpired(ctx, s, now, 128); err != nil || n.Rows != 128 || n.More != (i < 15) {
				t.Fatalf("删除 %+v: %v", n, err)
			}
		}
		t.Logf("测量 16 批各 128 个预算共耗时 %s", time.Since(start))
		if n, err := CleanupExpired(ctx, s, now, 128); err != nil || n.Rows != 0 {
			t.Fatal("未过期窗口被删除", n, err)
		}
		var n int64
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM security_budgets WHERE window_end>?", now).Scan(&n); err != nil || n != 2048 {
			t.Fatal("未过期窗口数量错误", n, err)
		}
		if n, err := CleanupExpired(ctx, s, now+1, 256); err != nil || n.Rows != 256 {
			t.Fatal("最大批次未按上限清理", n, err)
		}
		for _, limit := range []int{0, 257} {
			if _, err := CleanupExpired(ctx, s, now+1, limit); err != ErrInvalidInput {
				t.Fatalf("非法批次 %d 未被拒绝", limit)
			}
		}
	})
}

// 多个桶和窗口交叉重叠。模拟读完候选主键后其中一条已延长，不能误删延长的
// 窗口、同桶其他窗口，或不同主键分量组合出来的行。
func TestCleanupBudgetKeySet(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		s, ctx := newTestStore(t, d), t.Context()
		now := time.Now().Unix()
		a, b := digestKey("a"), digestKey("b")
		for _, row := range []struct {
			bucket     string
			key        []byte
			start, end int64
		}{
			{"first", a[:], 1, now}, {"second", b[:], 2, now + 1}, {"first", b[:], 2, now}, {"second", a[:], 1, now}, {"first", a[:], 2, now},
		} {
			if _, err := s.Exec(ctx, "INSERT INTO security_budgets VALUES(?,?,?,?,1)", row.bucket, row.key, row.start, row.end); err != nil {
				t.Fatal(err)
			}
		}
		res, err := s.Exec(ctx, deleteBudgetsSQL(2), now, "first", a[:], 1, "second", b[:], 2)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatal("不应删除未选中的主键或未过期窗口", n, err)
		}
		for _, tc := range []struct {
			limit int
			want  int64
		}{{1, 1}, {256, 2}, {256, 0}} {
			if n, err := CleanupExpired(ctx, s, now, tc.limit); err != nil || n.Rows != tc.want || n.More != (tc.limit == 1) {
				t.Fatal("清理批量或边界错误", n, err)
			}
		}
		if n, err := CleanupExpired(ctx, s, now+1, 256); err != nil || n.Rows != 1 {
			t.Fatal("续期后的窗口应在新截止时间清理", n, err)
		}
	})
}
