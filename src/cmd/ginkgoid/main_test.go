package main

// 验证命令入口及本地健康探测的参数与行为。
// 对照 main.go 看 HTTP 服务与命令行探针各自如何准备地址和依赖。

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
)

func TestHealthcheckAddress(t *testing.T) {
	for input, want := range map[string]string{
		":8080": "127.0.0.1:8080", "0.0.0.0:8080": "127.0.0.1:8080", "[::]:8081": "[::1]:8081",
		"127.0.0.2:8080": "127.0.0.2:8080", "[2001:db8::1]:8080": "[2001:db8::1]:8080",
	} {
		if got, err := healthcheckAddress(input); err != nil || got != want {
			t.Errorf("healthcheckAddress(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := healthcheckAddress("8080"); err == nil {
		t.Fatal("应拒绝缺少主机和端口分隔符的地址")
	}
}

// TestCLI_BootstrapUserAndMaintenance 验证本地 CLI 管理员引导、重复引导拒绝、建号、重置密码与凭据失效。
func TestCLI_BootstrapUserAndMaintenance(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	env := map[string]string{
		"GINKGOID_DB_PATH":              filepath.Join(dir, "ginkgoid.db"),
		"GINKGOID_PRIVACY_KEYS_JSON":    `{"active":"v1","keys":{"v1":"` + strings.Repeat("11", 32) + `"}}`,
		"GINKGOID_PRIVACY_JOURNAL_PATH": filepath.Join(dir, "actions.log"),
		"GINKGOID_BCRYPT_COST":          "10",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	var out bytes.Buffer
	// 1. 首次 bootstrap 成功。
	if err := run(ctx, []string{"admin", "bootstrap", "--username", "owner", "--password-stdin"}, lookup, strings.NewReader("owner-password-123\n"), &out); err != nil {
		t.Fatalf("admin bootstrap 失败: %v", err)
	}
	// 2. 重复 bootstrap 必须拒绝。
	if err := run(ctx, []string{"admin", "bootstrap", "--username", "owner2", "--password-stdin"}, lookup, strings.NewReader("owner-password-123\n"), &out); err == nil {
		t.Fatal("重复 admin bootstrap 应返回错误")
	}
	// 3. 创建普通用户并重置密码。
	out.Reset()
	if err := run(ctx, []string{"user", "create", "--username", "alice", "--password-stdin"}, lookup, strings.NewReader("alice-password-123\n"), &out); err != nil {
		t.Fatalf("user create 失败: %v", err)
	}
	if err := run(ctx, []string{"user", "reset-password", "--username", "alice", "--password-stdin"}, lookup, strings.NewReader("alice-new-pass-456\n"), &out); err != nil {
		t.Fatalf("user reset-password 失败: %v", err)
	}
	// 4. 拒绝停用最后一位管理员。
	if err := run(ctx, []string{"user", "disable", "--username", "owner"}, lookup, strings.NewReader(""), &out); err == nil {
		t.Fatal("停用最后一位管理员应返回错误")
	}
	// 5. maintenance invalidate-credentials 成功。
	if err := run(ctx, []string{"maintenance", "invalidate-credentials"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("maintenance invalidate-credentials 失败: %v", err)
	}
	if err := run(ctx, []string{"maintenance", "restore-backup"}, lookup, strings.NewReader(""), &out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("恢复时缺少独立日志应失败，实际 %v", err)
	}
	if err := os.WriteFile(env["GINKGOID_PRIVACY_JOURNAL_PATH"], nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(ctx, []string{"maintenance", "check-admin-transfers"}, lookup, strings.NewReader(""), &out); err != nil || !strings.Contains(out.String(), "待核对 0") {
		t.Fatal(out.String(), err)
	}
	if info, err := os.Stat(env["GINKGOID_PRIVACY_JOURNAL_PATH"]); err != nil || info.Size() != 0 {
		t.Fatal("诊断改写处置日志", err)
	}
	if err := run(ctx, []string{"maintenance", "restore-backup"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatalf("恢复时明确提供空处置日志应成功，实际 %v", err)
	}
	st, err := dao.Open(ctx, env["GINKGOID_DB_PATH"])
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	checkPending := func(want bool) {
		t.Helper()
		if pending, err := st.RestoreReviewPending(ctx); err != nil || pending != want {
			t.Fatalf("待验收状态=%t，期望 %t，err=%v", pending, want, err)
		}
	}
	checkPending(true)
	for range 2 {
		if err := run(ctx, []string{"maintenance", "confirm-restore", "--review-id", "DR-01"}, lookup, strings.NewReader(""), &out); err != nil {
			t.Fatalf("恢复验收确认失败: %v", err)
		}
	}
	checkPending(false)
	if err := run(ctx, []string{"maintenance", "restore-backup"}, lookup, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	checkPending(true)
}
