package storage

// 故障与并发契约测试：提交结果未知分类、SQLite 写锁下的读可用性、MySQL 可控死锁与有界重试（DB04）。

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

func TestClassifyCommitError(t *testing.T) {
	unknown := []error{
		driver.ErrBadConn,
		mysql.ErrInvalidConn,
		context.DeadlineExceeded,
		context.Canceled,
		io.EOF,
		io.ErrUnexpectedEOF,
		&net.OpError{Op: "write", Net: "tcp", Err: errors.New("connection reset by peer")},
		errors.New("invalid connection"),
		errors.New("Error 2013: Lost connection to MySQL server during query"),
	}
	for _, err := range unknown {
		if got := classifyCommit(err); !IsCommitUnknown(got) {
			t.Errorf("%v 应识别为提交结果未知，实际 %v", err, got)
		}
	}
	// 死锁、锁等待与唯一冲突是引擎明确拒绝的结果，属于确定回滚，不得标记为未知。
	for _, err := range []error{
		&mysql.MySQLError{Number: 1213, Message: "Deadlock found"},
		&mysql.MySQLError{Number: 1205, Message: "Lock wait timeout exceeded"},
		&mysql.MySQLError{Number: 1062, Message: "Duplicate entry"},
	} {
		if got := classifyCommit(err); IsCommitUnknown(got) {
			t.Errorf("%v 是确定回滚，不应标记为提交结果未知", err)
		}
	}
	if classifyCommit(nil) != nil {
		t.Fatal("nil 提交错误应保持 nil")
	}
	if !IsRetryable(classify(&mysql.MySQLError{Number: 1213})) || !IsRetryable(classify(&mysql.MySQLError{Number: 1205})) {
		t.Fatal("死锁与锁等待超时应可重试")
	}
	if !errors.Is(classify(errors.New("constraint failed: UNIQUE constraint failed: users.subject (2067)")), ErrConflict) {
		t.Fatal("SQLite 唯一冲突文本应映射为 ErrConflict")
	}
	if !errors.Is(classify(errors.New("database is locked (5) (SQLITE_BUSY)")), ErrBusy) {
		t.Fatal("SQLite 忙文本应映射为 ErrBusy")
	}
}

func TestSQLite_ReadAvailableWhileWriteLockHeld(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ginkgoid.db")
	writer, err := Open(ctx, Options{Driver: DriverSQLite, SQLitePath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close(ctx)
	if err := Init(ctx, writer, "https://id.example.org", fixedNow()); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(ctx, Options{Driver: DriverSQLite, SQLitePath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(ctx)

	locked := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- writer.WithTx(ctx, func(tx *Store) error {
			if _, err := tx.Exec(ctx,
				`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, ?)`,
				bytes.Repeat([]byte{0x44}, 16), "writer", "writer", 1); err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked

	// 写事务占用写连接期间，另一连接的读路径必须在 WAL 下立即返回，且看不到未提交数据。
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var count int
	if err := reader.WithReadTx(readCtx, func(tx *Store) error {
		return tx.QueryRow(readCtx, `SELECT COUNT(*) FROM users`).Scan(&count)
	}); err != nil {
		t.Fatalf("写事务持有时读路径应可用: %v", err)
	}
	if count != 0 {
		t.Fatalf("未提交写入不应可见: count=%d", count)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("写事务提交失败: %v", err)
	}
	if err := reader.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("提交后读路径应看到新数据: count=%d err=%v", count, err)
	}
}

// TestMySQL_DeadlockMappedAndRetried 在真实 MySQL 上构造可控死锁，验证错误映射与 RetryTx 有界重试。
func TestMySQL_DeadlockMappedAndRetried(t *testing.T) {
	if strings.TrimSpace(os.Getenv("GINKGOID_TEST_MYSQL_DSN")) == "" {
		t.Skip("未设置 GINKGOID_TEST_MYSQL_DSN，跳过真实 MySQL 用例")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st := openTestStore(t, DriverMySQL)
	if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
		t.Fatalf("初始化失败: %v", err)
	}
	for _, id := range []string{"a", "b"} {
		if _, err := st.Exec(ctx, `INSERT INTO clients(client_id, secret_digest, created_at) VALUES(?, ?, ?)`, id, make([]byte, 32), 1); err != nil {
			t.Fatal(err)
		}
	}
	bump := func(tx *Store, id string) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET created_at = created_at + 1 WHERE client_id = ?`, id)
		return err
	}

	// 两个事务以相反顺序锁定两行，各自持有第一把锁后同时申请第二把，形成确定性死锁。
	acquired := make(chan struct{}, 8)
	release := make(chan struct{})
	runWithTx := func(first, second string) error {
		return st.WithTx(ctx, func(tx *Store) error {
			if err := bump(tx, first); err != nil {
				return err
			}
			select {
			case acquired <- struct{}{}:
			default:
			}
			<-release
			return bump(tx, second)
		})
	}
	errCh := make(chan error, 2)
	go func() { errCh <- runWithTx("a", "b") }()
	go func() { errCh <- runWithTx("b", "a") }()
	<-acquired
	<-acquired
	close(release)
	deadlocks, successes := 0, 0
	for i := 0; i < 2; i++ {
		err := <-errCh
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrDeadlock):
			deadlocks++
		default:
			t.Fatalf("死锁场景出现非预期错误: %v", err)
		}
	}
	if deadlocks != 1 || successes != 1 {
		t.Fatalf("应恰好一方死锁回滚、一方成功: deadlocks=%d successes=%d", deadlocks, successes)
	}

	// 同一场景改用 RetryTx：死锁方在有限重试后成功，双方最终都提交。
	var attempts atomic.Int64
	acquired2 := make(chan struct{}, 16)
	release2 := make(chan struct{})
	runRetry := func(first, second string) error {
		return st.RetryTx(ctx, func(tx *Store) error {
			attempts.Add(1)
			if err := bump(tx, first); err != nil {
				return err
			}
			select {
			case acquired2 <- struct{}{}:
			default:
			}
			<-release2
			return bump(tx, second)
		})
	}
	errCh2 := make(chan error, 2)
	go func() { errCh2 <- runRetry("a", "b") }()
	go func() { errCh2 <- runRetry("b", "a") }()
	<-acquired2
	<-acquired2
	close(release2)
	for i := 0; i < 2; i++ {
		if err := <-errCh2; err != nil {
			t.Fatalf("RetryTx 应让双方最终成功: %v", err)
		}
	}
	if attempts.Load() < 3 {
		t.Fatalf("应至少发生一次死锁重试: attempts=%d", attempts.Load())
	}
}
