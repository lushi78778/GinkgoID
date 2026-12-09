package handler

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/service"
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
		`href="https://beian.miit.gov.cn/" target="_blank" rel="noopener noreferrer">某ICP备00000000号-1</a>`,
		`href="https://beian.mps.gov.cn/#/query/webSearch?code=00000000000000" target="_blank" rel="noopener noreferrer">某公网安备00000000000000号</a>`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("首页缺少备案链接 %s", want)
		}
	}
}

func TestPrivacyContact(t *testing.T) {
	h, err := New(Config{
		Issuer:              "https://id.example.org",
		PrivacyController:   "示例服务",
		PrivacyContactEmail: "privacy+ops@example.org",
		Services:            &service.Services{},
		WebFS:               web.FS,
	})
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	h.Privacy(w, httptest.NewRequest(http.MethodGet, "/privacy", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("隐私规则页状态码为 %d", w.Code)
	}
	body := html.UnescapeString(w.Body.String())
	for _, want := range []string{
		"<dt>个人信息处理者</dt><dd>示例服务</dd>",
		`href="mailto:privacy%2Bops@example.org">privacy+ops@example.org</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("隐私规则页缺少 %s", want)
		}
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
