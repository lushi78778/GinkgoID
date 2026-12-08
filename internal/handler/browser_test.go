package handler

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/internal/service"
	"github.com/lushi78778/GinkgoID/web"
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
