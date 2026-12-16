package storage

// SQLite 引擎实现：单写连接、短 BEGIN IMMEDIATE、WAL、FULL 同步与独立只读池。
// 每条连接通过 DSN 参数应用相同 PRAGMA，打开后逐项校验实际值。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // 注册纯 Go SQLite 驱动。
)

func openSQLite(ctx context.Context, path string) (*Store, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("SQLite 路径必须为非空绝对路径")
	}
	u := url.URL{Scheme: "file", Path: path}
	dsn := u.String() + "?_txlock=immediate&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 连接: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := verifySQLitePragmas(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	// 独立只读池避免 query_only 泄漏到写事务，并由 SQLite 拒绝误写。
	readers, err := sql.Open("sqlite", u.String()+"?mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("打开 SQLite 只读连接: %w", err)
	}
	readers.SetMaxOpenConns(4)
	readers.SetMaxIdleConns(4)
	if err := verifyReader(ctx, readers); err != nil {
		_ = readers.Close()
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, readers: readers, exec: db, driver: DriverSQLite, sqlitePath: path}, nil
}

func openSQLiteReadOnly(ctx context.Context, path string) (*Store, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("SQLite 路径必须为非空绝对路径")
	}
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite", u.String()+"?mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 只读连接: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := verifyReader(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("SQLite 数据库不可读: %w", err)
	}
	return &Store{db: db, readers: db, exec: db, driver: DriverSQLite, readOnly: true, sqlitePath: path}, nil
}

func verifySQLitePragmas(ctx context.Context, db *sql.DB) error {
	var mode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
		return fmt.Errorf("切换 WAL 模式: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("SQLite 未进入 WAL 模式，实际为 %q", mode)
	}
	var fk, busy, syncMode int
	if err := db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		return fmt.Errorf("foreign_keys PRAGMA 校验失败: val=%d err=%v", fk, err)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy < 5000 {
		return fmt.Errorf("busy_timeout PRAGMA 校验失败: val=%d err=%v", busy, err)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil || syncMode != 2 {
		return fmt.Errorf("synchronous PRAGMA 校验失败: val=%d err=%v", syncMode, err)
	}
	return nil
}

// sqliteVersion 返回运行时内核版本，供启动诊断记录。
func sqliteVersion(ctx context.Context, st *Store) (string, error) {
	var ver string
	if err := st.read().QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&ver); err != nil {
		return "", fmt.Errorf("查询 SQLite 版本: %w", err)
	}
	return ver, nil
}

func verifyReader(ctx context.Context, db *sql.DB) error {
	var ro, fk, wait int
	if err := db.QueryRowContext(ctx, "SELECT * FROM pragma_query_only,pragma_foreign_keys,pragma_busy_timeout").Scan(&ro, &fk, &wait); err != nil {
		return err
	}
	if ro != 1 || fk != 1 || wait < 5000 {
		return errors.New("SQLite 读连接配置不一致")
	}
	return nil
}
