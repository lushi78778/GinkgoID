package controller

// 测试部分浏览器 HTTP 辅助行为。
// 优先检查请求和响应可观测的属性，如重试提示和错误页。

import (
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/service"
	"github.com/lushi78778/GinkgoID/src/internal/version"
	"github.com/lushi78778/GinkgoID/src/web"
)

func TestHomeRecordLinks(t *testing.T) {
	h, err := New(Config{
		Issuer:          "https://id.example.org",
		ICPRecordNumber: "某ICP备00000000号-1",
		PSBRecordNumber: "某公网安备00000000000000号",
		Services:        &service.Services{},
		WebFS:           web.FS,
	})
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	h.Home(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("首页状态码为 %d", w.Code)
	}
	for _, want := range []string{
		"GinkgoID " + version.Release,
		`href="https://github.com/lushi78778/GinkgoID" target="_blank" rel="noopener noreferrer"`,
		`href="/developers"`,
		`href="https://beian.miit.gov.cn/" target="_blank" rel="noopener noreferrer">某ICP备00000000号-1</a>`,
		`href="https://beian.mps.gov.cn/#/query/webSearch?code=00000000000000" target="_blank" rel="noopener noreferrer">某公网安备00000000000000号</a>`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("首页缺少页脚内容 %s", want)
		}
	}
}

func TestDeveloperGuide(t *testing.T) {
	h, err := New(Config{
		Issuer: "https://login.example.com:8443", Services: &service.Services{}, WebFS: web.FS,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.DeveloperGuide(w, httptest.NewRequest(http.MethodGet, "https://other.example.org/developers", nil))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("开发者文档响应为 %d，响应头为 %v", w.Code, w.Header())
	}
	for _, want := range []string{
		`href="https://login.example.com:8443/.well-known/openid-configuration"`,
		`href="https://login.example.com:8443/token"`,
		`href="https://login.example.com:8443/revoke"`,
		"Host: login.example.com:8443", "app.example.org",
		`href="/account/developer"`, `href="/account/apps"`, "_ginkgoid.app.example.org", "client_secret_basic",
		"发起授权与处理回调", "刷新、撤销和内省", "grant_type=authorization_code", "authorization_response_iss_parameter_supported",
		"正文以 GinkgoID 2.0 为准", "v1.5.0-alpha.1/docs/",
		`<svg class="diagram-svg"`, `class="guide-toc"`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("开发者文档缺少 %q", want)
		}
	}
	if strings.Contains(w.Body.String(), "id.example.org") || strings.Contains(w.Body.String(), "other.example.org") {
		t.Fatal("接入示例仍使用默认域名或受请求 Host 影响")
	}
}

func TestPublicPolicies(t *testing.T) {
	h, err := New(Config{
		Issuer:               "https://id.example.org",
		TermsVersion:         "example-terms-v1",
		PrivacyPolicyVersion: "local-draft",
		PrivacyController:    "示例服务",
		PrivacyContactEmail:  "privacy+ops@example.org",
		LegalEffectiveDate:   "2026-12-09",
		PrivacyStorage:       "示例托管说明",
		PrivacyMailDelivery:  "示例邮件投递说明",
		PrivacyDistribution:  "境外服务商 Cloudflare 提供访问分发",
		Services:             &service.Services{},
		WebFS:                web.FS,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		path    string
		handler http.HandlerFunc
		want    []string
	}{
		{"/terms", h.Terms, []string{
			"<dt>服务提供者</dt><dd>示例服务</dd>", "example-terms-v1",
			`<time datetime="2026-12-09">`, `href="/privacy">《GinkgoID 个人信息处理规则》`,
			"授权撤回、账号停用与注销",
		}},
		{"/privacy", h.Privacy, []string{
			"<dt>个人信息处理者</dt><dd>示例服务</dd>", "示例托管说明", "示例邮件投递说明",
			"境外服务商 Cloudflare 提供访问分发",
			"测试部署草稿", "<table>", `href="/terms">《GinkgoID 账号服务协议》`,
			"如何查阅、更正、删除或撤回同意",
		}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.handler(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("协议页面状态为 %d，缓存响应头为 %v", w.Code, w.Header().Get("Cache-Control"))
			}
			body := html.UnescapeString(w.Body.String())
			for _, want := range append(tc.want, `href="mailto:privacy%2Bops@example.org">privacy+ops@example.org</a>`) {
				if !strings.Contains(body, want) {
					t.Errorf("协议页面缺少 %s", want)
				}
			}
		})
	}
}

func TestRateLimitResponses(t *testing.T) {
	h, err := New(Config{
		Issuer: "https://id.example.org", Services: &service.Services{}, WebFS: web.FS,
	})
	if err != nil {
		t.Fatal(err)
	}
	limit := &service.RateLimitError{Bucket: "email-addr", RetryAfterSeconds: 124}
	for _, tc := range []struct {
		name  string
		json  bool
		wants []string
	}{
		{"页面", false, []string{"此邮箱请求发送验证码的次数已达上限", "2 分 4 秒", `href="/register"`}},
		{"接口", true, []string{"此邮箱请求发送验证码的次数已达上限", `"retry_after":124`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			if !h.writeRateLimitOrBusy(w, limit, tc.json, "/register") || w.Code != http.StatusTooManyRequests ||
				w.Header().Get("Retry-After") != "124" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("限流响应状态为 %d，响应头为 %v", w.Code, w.Header())
			}
			for _, want := range tc.wants {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("限流响应缺少 %q", want)
				}
			}
		})
	}
}

func TestCheckSameOrigin(t *testing.T) {
	h := &Handler{origin: "https://id.example.org"}
	for _, tc := range []struct {
		name     string
		origins  []string
		referers []string
		want     bool
	}{
		{name: "表单同源", origins: []string{"https://id.example.org"}, want: true},
		{name: "浏览器仅发送 Referer", referers: []string{"https://id.example.org/account"}, want: true},
		{name: "同站不同源", origins: []string{"https://rp.id.example.org"}},
		{name: "伪造 Referer 不覆盖不同 Origin", origins: []string{"null"}, referers: []string{"https://id.example.org"}},
		{name: "重复来源", origins: []string{"https://id.example.org", "https://other.example.org"}},
		{name: "重复 Referer", referers: []string{"https://id.example.org", "https://other.example.org"}},
		{name: "地址含用户信息", referers: []string{"https://user@id.example.org"}},
		{name: "来源缺失"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/register", nil)
			r.Header["Origin"] = tc.origins
			r.Header["Referer"] = tc.referers
			if got := h.checkSameOrigin(r); got != tc.want {
				t.Fatalf("来源校验得到 %v，预期 %v", got, tc.want)
			}
		})
	}
}

func TestLookupFailureKeepsBrowserState(t *testing.T) {
	h, err := New(Config{Issuer: "https://id.example.org", Services: &service.Services{}, WebFS: web.FS})
	if err != nil {
		t.Fatal(err)
	}
	for _, jsonMode := range []bool{false, true} {
		w := httptest.NewRecorder()
		if h.renderLookupFailure(w, service.ErrUnauthenticated, service.ErrUnauthenticated, jsonMode) {
			t.Fatal("会话失效应交给入口处理")
		}
		if !h.renderLookupFailure(w, errors.New("private-storage-detail"), service.ErrUnauthenticated, jsonMode) {
			t.Fatal("未报告读取故障")
		}
		if w.Code != 500 || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "private-storage-detail") {
			t.Fatalf("读取故障响应不符合约定 %d", w.Code)
		}
		if jsonMode && !strings.Contains(w.Body.String(), `"error":"server_error"`) {
			t.Fatal("管理接口缺少 JSON 错误")
		}
	}
}
