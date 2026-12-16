package config

// 测试配置解析、启动校验及网络信任边界。
// 分别改变一个配置条件，以应用读取后的值和错误判断边界行为。

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseServeEnv() map[string]string {
	return map[string]string{
		"GINKGOID_ISSUER":             "https://id.example.org",
		"GINKGOID_PRIVACY_KEYS_JSON":  `{"active":"v1","keys":{"v1":"` + strings.Repeat("ab", 32) + `"}}`,
		"GINKGOID_SIGNING_KEY_B64":    base64.StdEncoding.EncodeToString([]byte("sample-signing-pem")),
		"GINKGOID_SMTP_ADDR":          "smtp.example.org:465",
		"GINKGOID_SMTP_USER":          "noreply@example.org",
		"GINKGOID_SMTP_FROM":          "noreply@example.org",
		"GINKGOID_SMTP_PASSWORD_B64":  base64.StdEncoding.EncodeToString([]byte("synthetic SMTP password")),
		"GINKGOID_EMAIL_HMAC_KEY_B64": base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

// TestLoad_Validation 验证环境变量加载、默认值及越界拒绝。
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
		{"无签名私钥", "GINKGOID_SIGNING_KEY_B64", ""},
		{"公钥编码错误", "GINKGOID_JWKS_EXTRA_PEMS_B64", "invalid!"},
		{"邮箱密钥太短", "GINKGOID_EMAIL_HMAC_KEY_B64", "YQ=="},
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

// TestLoad_ResendWithAliyun 验证两家密钥独立，部分配置会报错。
func TestLoad_ResendWithAliyun(t *testing.T) {
	env := baseServeEnv()
	env["GINKGOID_SMTP_PROVIDER"] = "aliyun"
	env["GINKGOID_SMTP_ADDR"] = ""
	env["GINKGOID_SMTP_USER"] = ""
	env["GINKGOID_SMTP_RESEND_FROM"] = "no-reply@resend.example.org"
	if _, err := Load(mapLookup(env), true); err == nil {
		t.Fatal("只提供 Resend 发信地址时应拒绝启动")
	}
	env["GINKGOID_SMTP_RESEND_PASSWORD_B64"] = "Zml4dHVyZS1yZXNlbmQ="
	cfg, err := Load(mapLookup(env), true)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPResendFrom != "no-reply@resend.example.org" || cfg.SMTPResendPassword != "fixture-resend" ||
		cfg.SMTPPassword == cfg.SMTPResendPassword || cfg.SMTPAddr != "smtpdm.aliyun.com:465" {
		t.Fatal("双通道配置未正确区分")
	}
	if cfg.MailDailyLimit != 150 || cfg.AliyunMailDailyLimit != 100 || cfg.AliyunMailTotalLimit != 1900 {
		t.Fatal("默认发信预算不符")
	}
	env["GINKGOID_SMTP_DAILY_LIMIT"] = "0"
	if _, err := Load(mapLookup(env), true); err == nil {
		t.Fatal("零值全局额度应被拒绝")
	}
}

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

func TestPrivacyKeyRingValidation(t *testing.T) {
	hexKey := strings.Repeat("ab", 32)
	ring, err := parsePrivacyKeyRing([]byte(`{"active":"v1","keys":{"v1":"` + hexKey + `"}}`))
	if err != nil {
		t.Fatalf("加载合法密钥环失败: %v", err)
	}
	if ring.Active != "v1" || len(ring.Keys["v1"]) != 32 {
		t.Fatalf("密钥环内容不符: %+v", ring)
	}

	if _, err := parsePrivacyKeyRing([]byte(`{"active":"v2","keys":{"v1":"` + hexKey + `"}}`)); err == nil {
		t.Error("active 版本缺失应报错")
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
	for _, v := range []slog.LogValuer{Config{}, ExternalClient{Secret: "private"}, PrivacyKeyRing{}} {
		if fmt.Sprintf("%+v %#v", v, v) != "<redacted> <redacted>" || slog.AnyValue(v).Resolve().String() != "<redacted>" {
			t.Errorf("%T 未脱敏", v)
		}
	}
}
