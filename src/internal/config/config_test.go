package config

// 测试配置解析、启动校验及网络信任边界。
// 分别改变一个配置条件，以应用读取后的值和错误判断边界行为。

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExtractRateLimitKey_ProxyAndUnmap 验证 IPv4 映射解包、可信代理匹配与 IPv6 /64 归并。
func TestExtractRateLimitKey_ProxyAndUnmap(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

	cases := []struct {
		name       string
		remoteAddr string
		realIPs    []string
		proxies    []netip.Prefix
		want       string
		wantErr    bool
	}{
		{"无代理直连IPv4", "198.51.100.10:12345", []string{"203.0.113.1"}, nil, "198.51.100.10/32", false},
		{"双栈IPv4映射地址命中可信代理", "[::ffff:127.0.0.1]:54321", []string{"203.0.113.9"}, trusted, "203.0.113.9/32", false},
		{"可信代理转发IPv6按64归并", "127.0.0.1:54321", []string{"2001:db8:abcd:1234::99"}, trusted, "2001:db8:abcd:1234::/64", false},
		{"可信代理缺失X-Real-IP拒绝", "127.0.0.1:54321", nil, trusted, "", true},
		{"可信代理多值X-Real-IP拒绝", "127.0.0.1:54321", []string{"1.1.1.1", "2.2.2.2"}, trusted, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtractRateLimitKey(tc.remoteAddr, tc.realIPs, tc.proxies)
			if (err != nil) != tc.wantErr {
				t.Fatalf("case=%s: err=%v wantErr=%t", tc.name, err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("case=%s: got=%q want=%q", tc.name, got, tc.want)
			}
		})
	}
}

func TestReadFilePermissionsAndRedaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	const secret = "fixture-$token#value"
	if err := os.WriteFile(path, []byte("GINKGOID_SMTP_PASSWORD_B64=YQ==\nTEST_SECRET='"+secret+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if values, err := ReadFile(path); err != nil || values["TEST_SECRET"] != secret || values["GINKGOID_SMTP_PASSWORD_B64"] != "YQ==" {
		t.Fatalf("单文件配置读取失败: %v", err)
	}
	if err := os.WriteFile(path, []byte("INVALID_"+secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("解析错误不得输出配置内容")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path); err == nil || !strings.Contains(err.Error(), "其他用户不得访问") {
		t.Fatalf("应拒绝其他用户可读的配置文件: %v", err)
	}
}

func TestSecretsRedacted(t *testing.T) {
	for _, v := range []slog.LogValuer{Config{}, ExternalClient{Secret: "private"}} {
		if fmt.Sprintf("%+v %#v", v, v) != "<redacted> <redacted>" || slog.AnyValue(v).Resolve().String() != "<redacted>" {
			t.Errorf("%T 未脱敏", v)
		}
	}
}
