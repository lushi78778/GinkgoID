package storage

// 验证双引擎连接、事务、错误分类与实例锁。
// SQLite 用例始终运行；MySQL 用例在提供 GINKGOID_TEST_MYSQL_DSN 时针对真实 MySQL 8.4 运行。

import (
	"context"
	"errors"

	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage/mysqltest"
)

func openTestStore(t *testing.T, driver Driver) *Store {
	t.Helper()
	ctx := context.Background()
	var opts Options
	if driver == DriverSQLite {
		opts = Options{Driver: DriverSQLite, SQLitePath: filepath.Join(t.TempDir(), "ginkgoid.db")}
	} else {
		dsn, ca := mysqltest.Database(t)
		opts = Options{Driver: driver, MySQLDSN: dsn, MySQLTLSCA: ca}
	}
	st, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("打开 %s 测试库失败: %v", driver, err)
	}
	t.Cleanup(func() { _ = st.Close(context.Background()) })

	return st
}

// eachDriver 依次在可用引擎上运行同一用例。
func eachDriver(t *testing.T, fn func(t *testing.T, driver Driver)) {
	t.Helper()
	for _, driver := range []Driver{DriverSQLite, DriverMySQL} {
		t.Run(string(driver), func(t *testing.T) { fn(t, driver) })
	}
}

func TestOpen_SQLiteReadOnlyRejectsWrite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ginkgoid.db")
	st, err := Open(ctx, Options{Driver: DriverSQLite, SQLitePath: path})
	if err != nil {
		t.Fatalf("打开 SQLite 失败: %v", err)
	}
	defer st.Close(ctx)
	if _, err := st.exec.ExecContext(ctx, `CREATE TABLE probe (id INTEGER PRIMARY KEY) STRICT`); err != nil {
		t.Fatalf("建表失败: %v", err)
	}
	if err := st.Close(ctx); err != nil {
		t.Fatalf("关闭写连接失败: %v", err)
	}

	ro, err := OpenReadOnly(ctx, Options{Driver: DriverSQLite, SQLitePath: path})
	if err != nil {
		t.Fatalf("只读打开 SQLite 失败: %v", err)
	}
	defer ro.Close(ctx)
	if err := ro.WithTx(ctx, func(tx *Store) error { return nil }); err == nil {
		t.Fatal("只读 Store 必须拒绝写事务")
	}
	if _, err := ro.read().ExecContext(ctx, `INSERT INTO probe VALUES (1)`); err == nil {
		t.Fatal("只读连接必须拒绝写入")
	}
}

func TestOpen_MySQLRejectsInsecureDSN(t *testing.T) {
	cases := map[string]string{
		"禁用明文TLS":   "u:p@tcp(127.0.0.1:3306)/db?tls=false",
		"跳过证书校验":    "u:p@tcp(127.0.0.1:3306)/db?tls=skip-verify",
		"允许降级明文":    "u:p@tcp(127.0.0.1:3306)/db?tls=preferred",
		"允许本地任意文件":  "u:p@tcp(127.0.0.1:3306)/db?allowAllFiles=true",
		"允许回退明文连接":  "u:p@tcp(127.0.0.1:3306)/db?allowFallbackToPlaintext=true",
		"多语句":       "u:p@tcp(127.0.0.1:3306)/db?multiStatements=true",
		"参数插值":      "u:p@tcp(127.0.0.1:3306)/db?interpolateParams=true",
		"客户端上报匹配行数": "u:p@tcp(127.0.0.1:3306)/db?clientFoundRows=true",
		"解析时间为本地类型": "u:p@tcp(127.0.0.1:3306)/db?parseTime=true",
		"缺少数据库名":    "u:p@tcp(127.0.0.1:3306)/",
		"Unix套接字":   "u:p@unix(/tmp/mysql.sock)/db",
		"DSN语法错误":   "not-a-dsn",
	}
	for name, dsn := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(context.Background(), Options{Driver: DriverMySQL, MySQLDSN: dsn}); err == nil {
				t.Fatalf("DSN %q 应被拒绝", dsn)
			} else if strings.Contains(err.Error(), "p@tcp") || strings.Contains(err.Error(), "u:p") {
				t.Fatalf("错误信息泄露 DSN: %v", err)
			}
		})
	}
}

func TestCheckMySQLVersion(t *testing.T) {
	for _, ok := range []string{"8.4.0", "8.4.13", "8.4.11-0ubuntu0.24.04.1", "8.4.1-commercial"} {
		if err := checkMySQLVersion(ok); err != nil {
			t.Errorf("版本 %s 应被接受: %v", ok, err)
		}
	}
	for _, bad := range []string{"5.7.44", "8.0.16", "8.0.36-0ubuntu0.22.04.1", "8.3.99", "8.4", "8.4.0invalid", "8.4.1-MariaDB", "8.4.1.2", "9.0.0", "MariaDB", ""} {
		if err := checkMySQLVersion(bad); err == nil {
			t.Errorf("版本 %q 应被拒绝", bad)
		}
	}
}

func TestSplitSQLStatements(t *testing.T) {
	script := `-- 注释; 不应切分
CREATE TABLE a (id INT); -- 行尾注释
INSERT INTO a VALUES ('x;y');
/* 块注释; */
INSERT INTO a VALUES ("q;""z""");
INSERT INTO a VALUES (` + "`t;c`" + `);
`
	stmts, err := splitSQLStatements(script)
	if err != nil {
		t.Fatalf("拆分失败: %v", err)
	}
	if len(stmts) != 4 {
		t.Fatalf("期望 4 条语句，实际 %d: %#v", len(stmts), stmts)
	}
	if !strings.Contains(stmts[1], "'x;y'") || !strings.Contains(stmts[2], `"q;""z"""`) {
		t.Fatalf("引号内分号被错误切分: %#v", stmts)
	}
	for _, bad := range []string{"SELECT 'unterminated", "SELECT /* unterminated", "SELECT \"x"} {
		if _, err := splitSQLStatements(bad); err == nil {
			t.Errorf("未闭合脚本 %q 应报错", bad)
		}
	}
}

func TestStore_TransactionAndErrorClassification(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		version, err := st.EngineVersion(ctx)
		if err != nil || version == "" {
			t.Fatalf("读取引擎版本失败: %q %v", version, err)
		}

		// 事务回滚：写入失败后不留下任何记录。
		rollbackErr := errors.New("模拟业务失败")
		err = st.WithTx(ctx, func(tx *Store) error {
			if _, err := tx.exec.ExecContext(ctx,
				`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, ?)`,
				make([]byte, 16), "alice", "alice", 100); err != nil {
				return err
			}
			return rollbackErr
		})
		if !errors.Is(err, rollbackErr) {
			t.Fatalf("期望业务错误原样返回，实际 %v", err)
		}
		var count int
		if err := st.read().QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("回滚后应无记录: count=%d err=%v", count, err)
		}

		// 唯一冲突与 CHECK 约束映射为哨兵错误。
		err = st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx,
				`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, ?)`,
				make([]byte, 16), "alice", "alice", 100)
			return err
		})
		if err != nil {
			t.Fatalf("首次插入失败: %v", err)
		}
		err = st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx,
				`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, ?)`,
				make([]byte, 16), "alice2", "alice", 100)
			return err
		})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("重复唯一键应映射为 ErrConflict，实际 %v", err)
		}
		err = st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx,
				`INSERT INTO users(subject, username, username_key, status, created_at) VALUES(?, ?, ?, ?, ?)`,
				[]byte("0123456789abcdef"), "bob", "bob", "unknown", 100)
			return err
		})
		if !errors.Is(err, ErrConstraint) {
			t.Fatalf("非法状态应映射为 ErrConstraint，实际 %v", err)
		}

		// 只读快照可读取已提交数据。
		if err := st.WithReadTx(ctx, func(tx *Store) error {
			return tx.read().QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
		}); err != nil || count != 1 {
			t.Fatalf("只读快照查询失败: count=%d err=%v", count, err)
		}
	})
}

func TestStore_InstanceLockExcludesSecondHolder(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		lock, err := st.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatalf("首次获取实例锁失败: %v", err)
		}
		if _, err := st.AcquireInstanceLock(ctx); err == nil {
			t.Fatal("同一数据库第二次获取实例锁应失败")
		}
		if err := lock.Release(); err != nil {
			t.Fatalf("释放实例锁失败: %v", err)
		}
		again, err := st.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatalf("释放后重新获取应成功: %v", err)
		}
		if err := again.Release(); err != nil {
			t.Fatalf("第二次释放失败: %v", err)
		}
	})
}

func TestReadOnlyConnection(t *testing.T) {
	eachDriver(t, func(t *testing.T, d Driver) {
		ctx := context.Background()
		opts := Options{Driver: d, SQLitePath: filepath.Join(t.TempDir(), "ro.db")}
		if d == DriverMySQL {
			opts.SQLitePath = ""
			opts.MySQLDSN, opts.MySQLTLSCA = mysqltest.Database(t)
		}
		st, err := Open(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close(ctx)
		if _, err := st.Exec(ctx, "CREATE TABLE probe(id INTEGER PRIMARY KEY)"); err != nil {
			t.Fatal(err)
		}
		ro, err := OpenReadOnly(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer ro.Close(ctx)
		const q = "INSERT INTO probe VALUES(1)"
		if _, err = ro.Exec(ctx, q); err == nil {
			t.Fatal("只读入口允许写入")
		}
		if _, err = ro.exec.ExecContext(ctx, q); err == nil {
			t.Fatal("引擎未落实只读限制")
		}
	})
}

func TestLock_ConcurrentCheckAndRelease(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		lock, err := st.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatalf("获取实例锁失败: %v", err)
		}
		done := make(chan struct{}, 4)
		for range 4 {
			go func() {
				defer func() { done <- struct{}{} }()
				for range 20 {
					_ = lock.Check(ctx)
					_ = lock.CheckFresh(ctx, 500*time.Millisecond)
				}
			}()
		}
		if err := lock.Release(); err != nil {
			t.Fatalf("释放实例锁失败: %v", err)
		}
		for range 4 {
			<-done
		}
		if err := lock.Check(ctx); err == nil {
			t.Fatal("释放后 Check 应失败")
		}
		if err := lock.CheckFresh(ctx, 500*time.Millisecond); err == nil {
			t.Fatal("释放后 CheckFresh 应立即失败")
		}
	})
}

func TestLock_InvalidatesFailedProbe(t *testing.T) {
	eachDriver(t, func(t *testing.T, d Driver) {
		if d == DriverSQLite {
			return // SQLite 文件锁没有远端探活缓存。
		}
		ctx := t.Context()
		st := openTestStore(t, d)
		lock, err := st.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Release()
		if err := lock.Check(ctx); err != nil {
			t.Fatal(err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := lock.CheckFresh(cancelled, time.Hour); err != nil {
			t.Fatalf("成功记录应可短期复用: %v", err)
		}
		if err := lock.Check(cancelled); err == nil {
			t.Fatal("强制探测应遵守上下文取消")
		}
		if err := lock.CheckFresh(cancelled, time.Hour); err == nil {
			t.Fatal("强制探测失败后仍返回旧的成功记录")
		}
		if err := lock.CheckFresh(ctx, time.Hour); err != nil {
			t.Fatalf("后续探测应恢复: %v", err)
		}
	})
}

// MySQL 命名锁只属于取得它的连接。读写事务换到池内其他连接会脱离互斥保护。
func TestOfflineStoreLockBinding(t *testing.T) {
	eachDriver(t, func(t *testing.T, d Driver) {
		ctx, s := t.Context(), openTestStore(t, d)
		lock, err := s.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Release()
		offline, err := lock.OfflineStore()
		if err != nil {
			t.Fatal(err)
		}
		check := func(tx *Store) error {
			var ok int
			if d == DriverMySQL {
				if err := tx.QueryRow(ctx, "SELECT IS_USED_LOCK(?)=CONNECTION_ID()", lock.name).Scan(&ok); err != nil {
					return err
				}
			} else if err := tx.QueryRow(ctx, "SELECT 1").Scan(&ok); err != nil {
				return err
			}
			if ok != 1 {
				return errors.New("离线命令没有使用持锁连接")
			}
			return nil
		}
		if err := check(offline); err != nil {
			t.Fatal(err)
		}
		if err := offline.WithReadTx(ctx, check); err != nil {
			t.Fatal(err)
		}
		if err := offline.WithTx(ctx, check); err != nil {
			t.Fatal(err)
		}
		if err := lock.Release(); err != nil {
			t.Fatal(err)
		}
		if _, err := lock.OfflineStore(); err == nil {
			t.Fatal("已释放的锁仍可绑定")
		}
		if d == DriverMySQL {
			unexpected := func(*Store) error { t.Fatal("持锁连接断开后仍执行离线事务"); return nil }
			if offline.WithReadTx(ctx, unexpected) == nil || offline.WithTx(ctx, unexpected) == nil {
				t.Fatal("错误回退到连接池")
			}
			if err := s.Ping(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}
