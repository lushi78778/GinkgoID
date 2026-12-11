package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseServeEnv() map[string]string {
	return map[string]string{
		"GINKGOID_ISSUER":              "https://id.example.org",
		"GINKGOID_PRIVACY_KEYS_FILE":   "/run/ginkgoid/privacy-keys.json",
		"GINKGOID_SIGNING_KEY_FILE":    "/run/ginkgoid/signing-key.pem",
		"GINKGOID_SMTP_ADDR":           "smtp.example.org:465",
		"GINKGOID_SMTP_USER":           "noreply@example.org",
		"GINKGOID_SMTP_FROM":           "noreply@example.org",
		"GINKGOID_SMTP_PASSWORD_FILE":  "/run/ginkgoid/smtp-password",
		"GINKGOID_EMAIL_HMAC_KEY_FILE": "/run/ginkgoid/email-hmac-key",
	}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

// TestLoad_Validation 验证环境变量加载、默认值及越界拒绝，见技术文档 §14.1 与 §18.5。
func TestLoad_Validation(t *testing.T) {
	cfg, err := Load(mapLookup(baseServeEnv()), true)
	if err != nil {
		t.Fatalf("合法默认配置加载失败: %v", err)
	}
	if cfg.AllowRegistration || cfg.EnableOfflineAccess {
		t.Error("自助注册与离线能力默认必须关闭")
	}
	if cfg.BcryptCost != 12 || cfg.BcryptMaxConcurrency != 2 {
		t.Errorf("默认 bcrypt 参数不符: cost=%d conc=%d", cfg.BcryptCost, cfg.BcryptMaxConcurrency)
	}

	cases := []struct {
		name string
		key  string
		val  string
	}{
		{"issuer含末尾斜杠", "GINKGOID_ISSUER", "https://id.example.org/"},
		{"issuer使用HTTP", "GINKGOID_ISSUER", "http://id.example.org"},
		{"issuer含path", "GINKGOID_ISSUER", "https://id.example.org/op"},
		{"非法CIDR", "GINKGOID_TRUSTED_PROXY_CIDRS", "not-a-cidr"},
		{"bcrypt_cost过小", "GINKGOID_BCRYPT_COST", "9"},
		{"bcrypt_cost过大", "GINKGOID_BCRYPT_COST", "15"},
		{"相对路径DB", "GINKGOID_DB_PATH", "data/ginkgoid.db"},
		{"allowed_domains无列表", "GINKGOID_EMAIL_MODE", "allowed_domains"},
		{"未知日志级别", "GINKGOID_LOG_LEVEL", "trace"},
		{"隐私联系邮箱格式错误", "GINKGOID_PRIVACY_CONTACT_EMAIL", "not-an-email"},
		{"未知SMTP服务商", "GINKGOID_SMTP_PROVIDER", "unknown"},
		{"自定义SMTP无地址", "GINKGOID_SMTP_ADDR", ""},
		{"自定义SMTP无用户名", "GINKGOID_SMTP_USER", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseServeEnv()
			env[tc.key] = tc.val
			if _, err := Load(mapLookup(env), true); err == nil {
				t.Errorf("case=%s 期望加载失败，实际成功", tc.name)
			}
		})
	}
}

func TestLoad_SMTPProvider(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		addr     string
		user     string
		wantAddr string
		wantUser string
		wantErr  string
	}{
		{name: "Resend默认", provider: "resend", wantAddr: "smtp.resend.com:465", wantUser: "resend"},
		{name: "Resend替代端口", provider: "resend", addr: "smtp.resend.com:2465", user: "resend", wantAddr: "smtp.resend.com:2465", wantUser: "resend"},
		{name: "Resend用户名错误", provider: "resend", user: "noreply@example.org", wantErr: "GINKGOID_SMTP_USER"},
		{name: "阿里云默认", provider: "aliyun", wantAddr: "smtpdm.aliyun.com:465", wantUser: "noreply@example.org"},
		{name: "阿里云区域地址", provider: "aliyun", addr: "smtpdm-ap-southeast-1.aliyuncs.com:465", user: "noreply@example.org", wantAddr: "smtpdm-ap-southeast-1.aliyuncs.com:465", wantUser: "noreply@example.org"},
		{name: "阿里云用户名不匹配", provider: "aliyun", user: "other@example.org", wantErr: "GINKGOID_SMTP_USER"},
		{name: "自定义SMTP", provider: "custom", addr: "smtp.example.org:465", user: "smtp-user", wantAddr: "smtp.example.org:465", wantUser: "smtp-user"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseServeEnv()
			env["GINKGOID_SMTP_PROVIDER"] = tc.provider
			env["GINKGOID_SMTP_ADDR"] = tc.addr
			env["GINKGOID_SMTP_USER"] = tc.user
			cfg, err := Load(mapLookup(env), true)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("期望 %s 配置错误，实际为 %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.SMTPAddr != tc.wantAddr || cfg.SMTPUser != tc.wantUser {
				t.Errorf("SMTP 地址和用户名为 (%q, %q)，期望 (%q, %q)", cfg.SMTPAddr, cfg.SMTPUser, tc.wantAddr, tc.wantUser)
			}
		})
	}
}

// TestExtractRateLimitKey_ProxyAndUnmap 验证 IPv4 映射解包、可信代理匹配与 IPv6 /64 归并，见技术文档 §13.2。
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

// TestLoadPrivacyKeyRing_Validation 验证隐私密钥环的 JSON 解析与长度检查，见技术文档 §14.1。
func TestLoadPrivacyKeyRing_Validation(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "keys.json")
	hexKey := strings.Repeat("ab", 32)
	if err := os.WriteFile(goodPath, []byte(`{"active":"v1","keys":{"v1":"`+hexKey+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadPrivacyKeyRing(goodPath)
	if err != nil {
		t.Fatalf("加载合法密钥环失败: %v", err)
	}
	if ring.Active != "v1" || len(ring.Keys["v1"]) != 32 {
		t.Fatalf("密钥环内容不符: %+v", ring)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"active":"v2","keys":{"v1":"`+hexKey+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivacyKeyRing(badPath); err == nil {
		t.Error("active 版本缺失应报错")
	}
}

func TestReadSecretFilePermissions(t *testing.T) {
	dir := t.TempDir()
	insecure := filepath.Join(dir, "world-readable.key")
	if err := os.WriteFile(insecure, []byte("secret-value-012345678901234567890123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(insecure, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(insecure); err == nil || !strings.Contains(err.Error(), "权限过宽") {
		t.Fatalf("应拒绝其他用户可读的密钥文件，实际: %v", err)
	}

	secure := filepath.Join(dir, "owner-only.key")
	if err := os.WriteFile(secure, []byte("secret-value-012345678901234567890123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(secure); err != nil {
		t.Fatalf("0600 密钥文件应允许读取: %v", err)
	}
}
