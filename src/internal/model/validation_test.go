package model

// 用表格用例检查格式、规范化及协议值校验。
// 每个输入有稳定预期，适合直接跟踪纯函数的分支。

import (
	"strings"
	"testing"
)

// TestNormalizeUsername_Rules 验证用户名规范化及边界约束。
func TestNormalizeUsername_Rules(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"正常小写", "alice_01", "alice_01", false},
		{"大写转小写", "Alice.Bob-2", "alice.bob-2", false},
		{"最短3字节", "a1b", "a1b", false},
		{"最长32字节", "a" + strings.Repeat("b", 31), "a" + strings.Repeat("b", 31), false},
		{"过短", "ab", "", true},
		{"过长", "a" + strings.Repeat("b", 32), "", true},
		{"首字符非字母数字", "_alice", "", true},
		{"含前导空格不裁剪", " alice", "", true},
		{"含尾随空格不裁剪", "alice ", "", true},
		{"含非ASCII字符", "用户abc", "", true},
		{"含非法符号", "alice@org", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeUsername(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("raw=%q: err=%v, wantErr=%t", tc.raw, err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("raw=%q: got=%q, want=%q", tc.raw, got, tc.want)
			}
		})
	}
}

// TestValidatePassword_Rules 验证密码 UTF-8、长度与 NUL 规则。
func TestValidatePassword_Rules(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{"12位ASCII", "abcdefghijkl", false},
		{"12个中文字符36字节", strings.Repeat("银", 12), false},
		{"刚好72字节", strings.Repeat("a", 72), false},
		{"超过72字节", strings.Repeat("a", 73), true},
		{"不足12码点", "abcdefghijk", true},
		{"包含NUL字节", "abcdef\x00ghijkl", true},
		{"非法UTF8", "abcdefghijkl\xff", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("case=%s: err=%v, wantErr=%t", tc.name, err, tc.wantErr)
			}
		})
	}
}

// TestNormalizeEmail_Rules 验证邮箱格式、域大小写归并与禁止形态。
func TestNormalizeEmail_Rules(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantAddr   string
		wantDomain string
		wantErr    bool
	}{
		{"标准邮箱保留本地大小写", "Alice.Tag+1@Example.ORG", "Alice.Tag+1@example.org", "example.org", false},
		{"多级域名", "bob@mail.sub.example.cn", "bob@mail.sub.example.cn", "mail.sub.example.cn", false},
		{"缺少at", "alice.example.org", "", "", true},
		{"多个at", "a@b@example.org", "", "", true},
		{"本地部分开头为点", ".alice@example.org", "", "", true},
		{"本地部分连续点", "a..b@example.org", "", "", true},
		{"带引号本地部分拒绝", `"alice"@example.org`, "", "", true},
		{"IPv4字面量拒绝", "alice@192.0.2.1", "", "", true},
		{"域名末尾点拒绝", "alice@example.org.", "", "", true},
		{"单级域名拒绝", "alice@localhost", "", "", true},
		{"非ASCII拒绝", "用户@example.org", "", "", true},
		{"本地超过64字节", strings.Repeat("a", 65) + "@example.org", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, domain, err := NormalizeEmail(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("raw=%q: err=%v, wantErr=%t", tc.raw, err, tc.wantErr)
			}
			if addr != tc.wantAddr || domain != tc.wantDomain {
				t.Errorf("got=(%q, %q), want=(%q, %q)", addr, domain, tc.wantAddr, tc.wantDomain)
			}
		})
	}
}

// TestValidateRedirectURIs_Boundaries 验证 redirect_uri 协议安全约束与主机白名单。
func TestValidateRedirectURIs_Boundaries(t *testing.T) {
	cases := []struct {
		name         string
		uris         []string
		allowedHosts []string
		wantErr      bool
	}{
		{"标准HTTPS回调", []string{"https://app.example.org/callback"}, nil, false},
		{"保留非保留查询参数", []string{"https://app.example.org/cb?from=op"}, nil, false},
		{"匹配主机白名单", []string{"https://notes.example.org/cb"}, []string{"notes.example.org"}, false},
		{"不匹配主机白名单", []string{"https://evil.example.org/cb"}, []string{"notes.example.org"}, true},
		{"HTTP非TLS拒绝", []string{"http://app.example.org/callback"}, nil, true},
		{"含userinfo拒绝", []string{"https://user@app.example.org/callback"}, nil, true},
		{"含fragment拒绝", []string{"https://app.example.org/callback#frag"}, nil, true},
		{"含空fragment拒绝", []string{"https://app.example.org/callback#"}, nil, true},
		{"含通配符拒绝", []string{"https://*.example.org/callback"}, nil, true},
		{"含反斜杠拒绝", []string{"https://app.example.org\\callback"}, nil, true},
		{"预占code参数拒绝", []string{"https://app.example.org/cb?code=1"}, nil, true},
		{"预占state参数拒绝", []string{"https://app.example.org/cb?state=1"}, nil, true},
		{"预占iss参数拒绝", []string{"https://app.example.org/cb?iss=1"}, nil, true},
		{"重复URI拒绝", []string{"https://app.example.org/cb", "https://app.example.org/cb"}, nil, true},
		{"空列表拒绝", nil, nil, true},
		{"超长URI拒绝", []string{"https://app.example.org/" + strings.Repeat("a", 2040)}, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRedirectURIs(tc.uris, tc.allowedHosts)
			if (err != nil) != tc.wantErr {
				t.Fatalf("case=%s: err=%v, wantErr=%t", tc.name, err, tc.wantErr)
			}
		})
	}
}

// TestScopeHelpers_Rules 验证 scope 解析、固定顺序过滤与子集判断，见 RFC 6749 §3.3。
func TestScopeHelpers_Rules(t *testing.T) {
	scopes, err := ParseScopeList("profile openid unknown_scope offline_access")
	if err != nil {
		t.Fatalf("解析合法 scope 失败: %v", err)
	}
	if got := FilterKnownScopes(scopes, false); got != "openid profile" {
		t.Errorf("离线关闭时过滤结果=%q，期望 %q", got, "openid profile")
	}
	if got := FilterKnownScopes(scopes, true); got != "openid profile offline_access" {
		t.Errorf("离线开启时过滤结果=%q，期望 %q", got, "openid profile offline_access")
	}
	if !IsScopeSubset("openid profile", "openid profile offline_access") {
		t.Error("期望 openid profile 为子集")
	}
	if IsScopeSubset("openid profile", "openid") {
		t.Error("期望扩权请求不是子集")
	}
	if _, err := ParseScopeList("openid  profile"); err == nil {
		t.Error("多余空格应报错")
	}
	if _, err := ParseScopeList(`openid "quoted"`); err == nil {
		t.Error("包含双引号的非 NQCHAR 应报错")
	}
}

// TestValidateTokenSelector_Rules 验证 TokenSelector 单目标互斥约束。
func TestValidateTokenSelector_Rules(t *testing.T) {
	id := int64(1)
	cid := "rp1"
	if err := ValidateTokenSelector(TokenSelector{}); err == nil {
		t.Error("空选择器应报错")
	}
	if err := ValidateTokenSelector(TokenSelector{CodeID: &id}); err != nil {
		t.Errorf("单选 CodeID 不应报错: %v", err)
	}
	if err := ValidateTokenSelector(TokenSelector{CodeID: &id, UserID: &id}); err == nil {
		t.Error("混用两个目标应报错")
	}
	if err := ValidateTokenSelector(TokenSelector{PairUserID: &id}); err == nil {
		t.Error("组合目标缺少 PairClientID 应报错")
	}
	if err := ValidateTokenSelector(TokenSelector{PairUserID: &id, PairClientID: &cid}); err != nil {
		t.Errorf("完整组合目标不应报错: %v", err)
	}
}

func TestAuthorizationRequestPendingAt(t *testing.T) {
	flow := AuthorizationRequest{ExpiresAt: 100}
	if !flow.PendingAt(99) || flow.PendingAt(100) || flow.PendingAt(101) {
		t.Fatal("到期当秒必须失效")
	}
	finished := int64(98)
	flow.FinishedAt = &finished
	if flow.PendingAt(99) {
		t.Fatal("已结束流程不能继续")
	}
}

func TestTokenSelectorRejectsNonPositiveIDs(t *testing.T) {
	client := "rp"
	for _, id := range []int64{-1, 0} {
		for _, sel := range []TokenSelector{{CodeID: &id}, {UserID: &id}, {SessionID: &id}, {PairUserID: &id, PairClientID: &client}} {
			if ValidateTokenSelector(sel) == nil {
				t.Fatal("拒绝零值或负数撤销目标")
			}
		}
	}
}
