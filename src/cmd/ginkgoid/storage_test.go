package main

// 验证 2.0 存储运维命令：init、migrate plan/apply 与 doctor 的 SQLite 路径与阻断诊断。

import (
	"bytes"
	"context"
	"database/sql"
	"github.com/lushi78778/GinkgoID/src/internal/storage/mysqltest"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite" // 测试直接构造旧库结构。
)

func storageEnv(dir, dbName string) map[string]string {
	return map[string]string{
		"GINKGOID_ISSUER":      "https://id.example.org",
		"GINKGOID_DB_DRIVER":   "sqlite",
		"GINKGOID_SQLITE_PATH": filepath.Join(dir, dbName),
	}
}

func envLookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func TestCLI_InitMigrateDoctor(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	env := storageEnv(dir, "ginkgoid.db")
	lookup := envLookup(env)
	var out bytes.Buffer

	// 数据库文件不存在时 doctor 给出不可用诊断与建议。
	err := run(ctx, []string{"doctor"}, lookup, strings.NewReader(""), &out)
	if err == nil || !strings.Contains(out.String(), "状态: 不可用") || !strings.Contains(out.String(), "建议") {
		t.Fatalf("未初始化时 doctor 应报告不可用: err=%v out=%s", err, out.String())
	}

	out.Reset()
	if err := run(ctx, []string{"init"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("init 失败: %v", err)
	}
	if !strings.Contains(out.String(), "基线初始化完成") || !strings.Contains(out.String(), "结构版本: 14") {
		t.Fatalf("init 输出不符: %s", out.String())
	}
	if strings.Contains(out.String(), dir) {
		t.Fatalf("init 输出不应泄露绝对路径: %s", out.String())
	}

	// 重复 init 必须拒绝。
	if err := run(ctx, []string{"init"}, lookup, strings.NewReader(""), &out); err == nil {
		t.Fatal("重复 init 应失败")
	}

	out.Reset()
	if err := run(ctx, []string{"migrate", "plan"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("migrate plan 失败: %v", err)
	}
	if !strings.Contains(out.String(), "无需迁移") || !strings.Contains(out.String(), "与配置 issuer 一致") {
		t.Fatalf("plan 输出不符: %s", out.String())
	}

	out.Reset()
	if err := run(ctx, []string{"migrate", "apply"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("migrate apply 失败: %v", err)
	}
	if !strings.Contains(out.String(), "版本 14 → 14") {
		t.Fatalf("apply 输出不符: %s", out.String())
	}

	out.Reset()
	if err := run(ctx, []string{"doctor"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("doctor 失败: %v", err)
	}
	if !strings.Contains(out.String(), "结构校验: 通过") || !strings.Contains(out.String(), "可以提供服务") {
		t.Fatalf("doctor 输出不符: %s", out.String())
	}

	// issuer 与站点标识不一致时 doctor 应阻断。
	env["GINKGOID_ISSUER"] = "https://other.example.org"
	out.Reset()
	if err := run(ctx, []string{"doctor"}, lookup, strings.NewReader(""), &out); err == nil || !strings.Contains(out.String(), "不一致") {
		t.Fatalf("issuer 不一致应阻断: err=%v out=%s", err, out.String())
	}

	// 参数与子命令错误。
	env["GINKGOID_ISSUER"] = "https://id.example.org"
	for _, args := range [][]string{
		{"init", "extra"}, {"migrate"}, {"migrate", "unknown"}, {"migrate", "plan", "extra"}, {"doctor", "extra"},
	} {
		if err := run(ctx, args, lookup, strings.NewReader(""), &out); err == nil {
			t.Errorf("命令 %v 应报错", args)
		}
	}
}

func TestCLI_InitRejectsForeignDatabase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	env := storageEnv(dir, "legacy.db")
	db, err := sql.Open("sqlite", "file:"+env["GINKGOID_SQLITE_PATH"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE legacy_users (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := run(ctx, []string{"init"}, envLookup(env), strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "不是空库") {
		t.Fatalf("误指向旧库应拒绝初始化: err=%v out=%s", err, out.String())
	}
	out.Reset()
	if err := run(ctx, []string{"migrate", "plan"}, envLookup(env), strings.NewReader(""), &out); err == nil || !strings.Contains(out.String(), "拒绝自动初始化") {
		t.Fatalf("计划应报告已有表: err=%v out=%s", err, out.String())
	}
	// 旧表不得被删除。
	db, err = sql.Open("sqlite", "file:"+env["GINKGOID_SQLITE_PATH"]+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='legacy_users')`).Scan(&exists); err != nil || !exists {
		t.Fatalf("旧表应保留: exists=%v err=%v", exists, err)
	}
}

func TestCLI_PlanOnEmptyExistingFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	env := storageEnv(dir, "empty.db")
	if err := os.WriteFile(env["GINKGOID_SQLITE_PATH"], nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run(ctx, []string{"migrate", "plan"}, envLookup(env), strings.NewReader(""), &out)
	if err == nil || !strings.Contains(out.String(), "未初始化") {
		t.Fatalf("空库计划应报告未初始化: err=%v out=%s", err, out.String())
	}
	// 只读命令不得创建任何表或结构。
	db, err := sql.Open("sqlite", "file:"+env["GINKGOID_SQLITE_PATH"]+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("migrate plan 不得修改结构: tables=%d err=%v", tables, err)
	}
}

func TestCLI_FaultRecoveryDrill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	env := storageEnv(dir, "drill.db")
	lookup := envLookup(env)
	var out bytes.Buffer
	if err := run(ctx, []string{"init"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("init 失败: %v", err)
	}
	db, err := sql.Open("sqlite", "file:"+env["GINKGOID_SQLITE_PATH"])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// 1. 模拟迁移中断：doctor 阻断并提示未完成迁移；修复记录后恢复可用。
	if _, err := db.ExecContext(ctx, `UPDATE schema_migrations SET status = 'running', finished_at = NULL WHERE version = 1`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(ctx, []string{"doctor"}, lookup, strings.NewReader(""), &out); err == nil || !strings.Contains(out.String(), "未完成迁移: 1") {
		t.Fatalf("中断迁移应被 doctor 阻断: err=%v out=%s", err, out.String())
	}
	if err := run(ctx, []string{"migrate", "apply"}, lookup, strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "未完成") {
		t.Fatalf("中断迁移时 apply 应拒绝: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE schema_migrations SET status = 'completed', finished_at = 1 WHERE version = 1`); err != nil {
		t.Fatal(err)
	}

	// 2. 模拟结构漂移：契约外列必须被 doctor 检出；清理后恢复。
	if _, err := db.ExecContext(ctx, `ALTER TABLE users ADD COLUMN extra_flag INTEGER`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(ctx, []string{"doctor"}, lookup, strings.NewReader(""), &out); err == nil || !strings.Contains(out.String(), "契约外列 extra_flag") {
		t.Fatalf("结构漂移应被 doctor 检出: err=%v out=%s", err, out.String())
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE users DROP COLUMN extra_flag`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(ctx, []string{"doctor"}, lookup, strings.NewReader(""), &out); err != nil || !strings.Contains(out.String(), "可以提供服务") {
		t.Fatalf("修复后 doctor 应通过: err=%v out=%s", err, out.String())
	}
}

func TestCoreBoot(t *testing.T) {
	for _, driver := range []string{"sqlite", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			env := storageEnv(dir, "test.db")
			if driver == "mysql" {
				dsn, ca := mysqltest.Database(t)
				delete(env, "GINKGOID_SQLITE_PATH")
				env["GINKGOID_DB_DRIVER"] = driver
				for name, b := range map[string][]byte{"GINKGOID_MYSQL_DSN_FILE": []byte(dsn), "GINKGOID_MYSQL_TLS_CA_FILE": ca} {
					env[name] = filepath.Join(dir, name)
					if err := os.WriteFile(env[name], b, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			lookup := envLookup(env)
			if _, closeDB, err := openRuntime(ctx, lookup, true); err == nil {
				closeDB()
				t.Fatal("误接管空库")
			}
			if err := runInit(ctx, nil, lookup, io.Discard); err != nil {
				t.Fatal(err)
			}
			st, closeDB, err := openRuntime(ctx, lookup, true)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeDB != nil {
					closeDB()
				}
			}()
			if err := runMigrateApply(ctx, lookup, io.Discard); err == nil {
				t.Fatal("实例运行时仍允许迁移")
			}
			for path, want := range map[string]int{"/livez": 200, "/readyz": 200, "/login": 404} {
				r := httptest.NewRecorder()
				coreProbe(st).ServeHTTP(r, httptest.NewRequest("GET", path, nil))
				if r.Code != want {
					t.Errorf("%s: %d", path, r.Code)
				}
			}
			closeDB()
			closeDB = nil
			checkCoreJobs(t, lookup)
		})
	}
}

func TestBootstrapCommands(t *testing.T) {
	env := storageEnv(t.TempDir(), "bootstrap.db")
	lookup := envLookup(env)
	ctx := context.Background()
	if err := runInit(ctx, nil, lookup, io.Discard); err != nil {
		t.Fatal(err)
	}
	var a, b bytes.Buffer
	if err := run(ctx, []string{"bootstrap", "create", "owner"}, lookup, nil, &a); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"bootstrap", "reissue"}, lookup, nil, &b); err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(a.String())) != 43 || b.String() == a.String() {
		t.Fatal("补发未更换引导票据")
	}
	if err := run(ctx, []string{"admin", "bootstrap"}, lookup, nil, io.Discard); err == nil {
		t.Fatal("不允许 2.0 配置打开旧库")
	}
}
