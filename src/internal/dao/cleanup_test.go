package dao

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// 使用实际驱动和生产 SQL。只检查是否出现整表扫描，不固定优化器的连接顺序。
func TestQueryPlans(t *testing.T) {
	st := openTestStore(t)
	check := func(label, query string, args ...any) {
		rows, err := st.db.Query("EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var a, b, c int
			var detail string
			if err := rows.Scan(&a, &b, &c, &detail); err != nil {
				t.Fatal(err)
			}
			t.Log(label, detail)
			if strings.HasPrefix(detail, "SCAN ") {
				t.Errorf("%s 出现扫描 %s", label, detail)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	check("UserInfo", accessIdentitySQL, sql.Named("hash", make([]byte, 32)))
	id, client := int64(1), "rp"
	for _, sel := range []model.TokenSelector{{CodeID: &id}, {SessionID: &id}, {ClientID: &client}, {UserID: &id}, {PairUserID: &id, PairClientID: &client}} {
		filter, args, err := grantUpdate(sel, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"access_tokens", "refresh_tokens"} {
			check(table, "UPDATE "+table+filter, args...)
		}
	}
	for _, target := range cleanupTargets(model.CleanupLimits{}) {
		check(target.table, target.selectSQL(), append(target.args, cleanupBatchSize)...)
	}
}

func seedExpiredWindows(t *testing.T, st *Store, n int) {
	t.Helper()
	_, err := st.db.Exec(`WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<?)
 INSERT INTO rate_limits SELECT 'window-'||i,1,2,1 FROM seq`, n)
	if err != nil {
		t.Fatal(err)
	}
}

func TestCleanupBatchesAndRecheck(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	seedExpiredWindows(t, st, cleanupBatchSize*3+1)
	limits := model.CleanupLimits{RateBefore: 2}
	var target cleanupTarget
	for _, item := range cleanupTargets(limits) {
		if item.table == "rate_limits" {
			target = item
		}
	}
	ids, err := st.cleanupCandidates(ctx, target)
	if err != nil || len(ids) != cleanupBatchSize {
		t.Fatalf("候选数量 %d %v", len(ids), err)
	}
	// 模拟预读和写事务之间的状态变化。截止时间已经推后的行不能删除。
	if _, err := st.db.Exec("UPDATE rate_limits SET window_end=3 WHERE rowid=?", ids[0]); err != nil {
		t.Fatal(err)
	}
	if err := st.deleteCandidates(ctx, target, ids); err != nil {
		t.Fatal(err)
	}
	if err := st.Cleanup(ctx, limits); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRow("SELECT count(*) FROM rate_limits").Scan(&n); err != nil || n != 1 {
		t.Fatalf("清理后剩余 %d %v", n, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := st.Cleanup(canceled, limits); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestCleanupSkipsEmptyWrites(t *testing.T) {
	st := openTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// 另一连接持有写事务时，空清理仍应能从 WAL 快照返回。
	if err := st.WithTx(ctx, func(tx *Store) error { return st.Cleanup(ctx, model.CleanupLimits{}) }); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupWriteSample(t *testing.T) {
	if testing.Short() {
		t.Skip("跳过大批量测量")
	}
	st := openTestStore(t)
	ctx := context.Background()
	const count = 8192
	seedExpiredWindows(t, st, count)
	start := time.Now()
	if err := st.WithTx(ctx, func(tx *Store) error {
		_, err := tx.exec.ExecContext(ctx, "DELETE FROM rate_limits WHERE window_end<=?", 2)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	single := time.Since(start)
	seedExpiredWindows(t, st, count)
	var maxWrite time.Duration
	batches := 0
	start = time.Now()
	for _, target := range cleanupTargets(model.CleanupLimits{RateBefore: 2}) {
		if target.table != "rate_limits" {
			continue
		}
		for {
			ids, err := st.cleanupCandidates(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			if len(ids) == 0 {
				break
			}
			before := time.Now()
			if err := st.deleteCandidates(ctx, target, ids); err != nil {
				t.Fatal(err)
			}
			maxWrite = max(maxWrite, time.Since(before))
			batches++
		}
	}
	t.Logf("%d 行，整表单次 %v，分批 %d 次，最长单批 %v，分批总计 %v", count, single, batches, maxWrite, time.Since(start))
	if batches != count/cleanupBatchSize {
		t.Fatalf("批数异常 %d", batches)
	}
}

// 故障发生在第二批中间，第一批应保持已提交，第二批必须完整回滚。
func TestCleanupRetryAfterBatchFailure(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	seedExpiredWindows(t, st, cleanupBatchSize*2)
	_, err := st.db.Exec(fmt.Sprintf(`CREATE TABLE cleanup_counter(n INTEGER);
 INSERT INTO cleanup_counter VALUES(0);
 CREATE TRIGGER stop_cleanup BEFORE DELETE ON rate_limits BEGIN
 UPDATE cleanup_counter SET n=n+1;
 SELECT CASE WHEN (SELECT n FROM cleanup_counter)>%d THEN RAISE(ABORT,'test_batch_failure') END;
 END;`, cleanupBatchSize+2))
	if err != nil {
		t.Fatal(err)
	}
	limits := model.CleanupLimits{RateBefore: 2}
	if err := st.Cleanup(ctx, limits); err == nil || !strings.Contains(err.Error(), "test_batch_failure") {
		t.Fatalf("清理应返回触发器错误 %v", err)
	}
	var n int
	if err := st.db.QueryRow("SELECT count(*) FROM rate_limits").Scan(&n); err != nil || n != cleanupBatchSize {
		t.Fatalf("失败后剩余 %d 行 %v", n, err)
	}
	if _, err := st.db.Exec("DROP TRIGGER stop_cleanup"); err != nil {
		t.Fatal(err)
	}
	if err := st.Cleanup(ctx, limits); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow("SELECT count(*) FROM rate_limits").Scan(&n); err != nil || n != 0 {
		t.Fatalf("重试后剩余 %d 行 %v", n, err)
	}
}
