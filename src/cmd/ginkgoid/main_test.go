package main

import (
	"io"
	"strings"
	"testing"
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

func TestServeWithoutStorageDriver(t *testing.T) {
	lookup := envLookup(map[string]string{"GINKGOID_ISSUER": "https://id.example.org"})
	err := run(t.Context(), []string{"serve"}, lookup, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "GINKGOID_DB_DRIVER") {
		t.Fatalf("缺少数据库驱动应直接拒绝启动，实际错误: %v", err)
	}
	if err = run(t.Context(), []string{"serve", "--restore-validation"}, lookup, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "不接受额外参数") {
		t.Fatalf("serve 应拒绝旧参数，实际错误: %v", err)
	}
	for _, name := range []string{"admin", "user", "maintenance"} {
		err = run(t.Context(), []string{name}, lookup, nil, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "未知子命令") {
			t.Errorf("预期移除命令 %q，实际错误: %v", name, err)
		}
	}
}
