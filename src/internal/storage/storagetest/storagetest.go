// Package storagetest 为每个领域用例提供隔离数据库。
package storagetest

import (
	"context"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/mysqltest"
	"path/filepath"
	"testing"
)

// Open 打开独立测试库并在用例完成后关闭。
func Open(t *testing.T, driver storage.Driver) *storage.Store {
	t.Helper()
	ctx := context.Background()
	var opts storage.Options
	if driver == storage.DriverSQLite {
		opts = storage.Options{Driver: driver, SQLitePath: filepath.Join(t.TempDir(), "ginkgoid.db")}
	} else {
		dsn, ca := mysqltest.Database(t)
		opts = storage.Options{Driver: driver, MySQLDSN: dsn, MySQLTLSCA: ca}
	}
	st, err := storage.Open(ctx, opts)
	if err != nil {
		t.Fatalf("打开 %s 测试库失败: %v", driver, err)
	}
	t.Cleanup(func() { _ = st.Close(context.Background()) })
	return st
}

// EachDriver 依次在 SQLite 与可用 MySQL 上运行同一用例。
func EachDriver(t *testing.T, fn func(t *testing.T, driver storage.Driver)) {
	t.Helper()
	for _, driver := range []storage.Driver{storage.DriverSQLite, storage.DriverMySQL} {
		t.Run(string(driver), func(t *testing.T) { fn(t, driver) })
	}
}
