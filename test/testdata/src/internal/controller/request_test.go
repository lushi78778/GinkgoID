package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/service"
	"github.com/lushi78778/GinkgoID/src/web"
)

func TestRequestSources(t *testing.T) {
	const media = "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		body, content string
		valid         bool
	}{
		{"a=body", media + "; charset=UTF-8", true},
		{"a=body", media + "; charset=gbk", false},
		{"a=1&%61=2", media, false}, {"=1", media, false}, {"a=%FF", media, false},
		{"a=" + strings.Repeat("a", maxBodyBytes), media, false},
	} {
		r := httptest.NewRequest("POST", "/?a=query", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.content)
		v, err := parseURLEncodedForm(httptest.NewRecorder(), r)
		if (err == nil) != tc.valid || (tc.valid && v["a"] != "body") {
			t.Errorf("form %s: %v", tc.content, err)
		}
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader("a=body"))
	r.Header.Add("Content-Type", media)
	r.Header.Add("Content-Type", media)
	if _, err := parseURLEncodedForm(httptest.NewRecorder(), r); err == nil {
		t.Fatal("重复的 Content-Type 被接受")
	}
}

func TestAdminJSONContract(t *testing.T) {
	for _, raw := range []string{`{"id":1}`, `{"id":1,"ID":2}`, `{"id":1,"id":2}`, `{"unknown":1}`, `{"id":1}{}`, `null`} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		var dst struct {
			ID int `json:"id"`
		}
		err := decodeStrictJSONObject(httptest.NewRecorder(), r, &dst)
		if (err == nil) != (raw == `{"id":1}`) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestOriginAndLoginBinding(t *testing.T) {
	h := Handler{origin: "https://id.example.org"}
	r := httptest.NewRequest("POST", "/login", nil)
	r.Header.Set("Referer", h.origin+"/login")
	if !h.checkSameOrigin(r) {
		t.Fatal("同源 Referer 被拒绝")
	}
	for name, value := range map[string]string{"Origin": h.origin, "Sec-Fetch-Site": "same-origin", "Referer": h.origin + "/login"} {
		r.Header[name] = []string{value, value}
		if h.checkSameOrigin(r) {
			t.Errorf("接受重复 %s", name)
		}
		r.Header.Del(name)
		r.Header.Set("Referer", h.origin+"/login")
	}
	token := computeCSRF("key", loginCSRFParts("tx", "browser", "1")...)
	for _, parts := range [][]string{loginCSRFParts("other", "browser", "1"), loginCSRFParts("tx", "other", "1"), loginCSRFParts("tx", "browser", "2")} {
		if verifyCSRF(token, "key", parts...) {
			t.Error("登录表单跨上下文复用")
		}
	}
}

func TestCookieBoundary(t *testing.T) {
	h := Handler{clock: func() time.Time { return time.Unix(100, 0) }}
	w := httptest.NewRecorder()
	h.setHostCookie(w, cookieSession, "old", 100)
	c := w.Result().Cookies()[0]
	if c.Value != "" || c.MaxAge >= 0 || c.Path != "/" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatal("到期 Cookie 未正确删除")
	}
	r := httptest.NewRequest("POST", "/logout", nil)
	v := strings.Repeat("A", 43)
	for range 2 {
		r.AddCookie(&http.Cookie{Name: cookieFlowPrefix + v, Value: v})
	}
	pairs, names := extractFlowPairs(r)
	if len(pairs) != 0 || len(names) != 1 || names[0] != cookieFlowPrefix+v {
		t.Fatal("重复流程 Cookie 处理错误")
	}
}

func TestSecretPageBoundary(t *testing.T) {
	h, err := New(Config{Issuer: "https://id.example.org", Services: &service.Services{}, WebFS: web.FS})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	h.clock = func() time.Time { return now }
	for _, expired := range []bool{false, true} {
		handle, err := h.reserveSecret(1, 1)
		if err != nil {
			t.Fatal(err)
		}
		h.publishSecret(handle, "client", "synthetic-secret")

		if _, ok := h.consumeOnceSecret(handle, 2, "client"); ok {
			t.Fatal("跨会话领取")
		}
		if _, ok := h.consumeOnceSecret(handle, 1, "other"); ok {
			t.Fatal("跨客户端领取")
		}
		if expired {
			now = now.Add(onceSecretTTL)
		}
		for attempt := range 2 {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/", strings.NewReader("once="+handle+"&csrf="+computeCSRF("key", "POST", "/", handle)))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("client_id", "client")
			h.renderOnceSecret(w, r, "key", 1, false)
			want := !expired && attempt == 0
			body := w.Body.String()
			if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "synthetic-secret") != want || strings.Contains(body, "data-sensitive") != want || (!want && w.Code != 410) || (want && w.Code != 200) {
				t.Errorf("expired=%v attempt=%d status=%d", expired, attempt, w.Code)
			}
		}
	}
}

func TestPublicAssets(t *testing.T) {
	h, err := New(Config{Issuer: "https://id.example.org", Services: &service.Services{}, WebFS: web.FS})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app.css", "logo.png", "applications.js", "ui.js", "passkeys.js", "browser-init.js", "unknown.js"} {
		r := httptest.NewRequest("GET", "/static/"+name, nil)
		r.SetPathValue("asset", name)
		w := httptest.NewRecorder()
		h.Static(w, r)
		if name == "unknown.js" {
			if w.Code != 404 {
				t.Error("未登记资源应返回 404")
			}
			continue
		}
		typ := "application/javascript"
		if name == "app.css" {
			typ = "text/css"
		} else if name == "logo.png" {
			typ = "image/png"
		}
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), typ) || w.Body.Len() == 0 || len(h.assets[name].Version) != 16 {
			t.Errorf("资源响应异常 %s", name)
		}
	}
}

func TestSecretReservationIsolation(t *testing.T) {
	h := Handler{clock: time.Now, onceSecrets: map[string]onceSecretEntry{}}
	first, err := h.reserveSecret(1, 7)
	if err != nil {
		t.Fatal(err)
	}
	h.publishSecret(first, "a", "value")
	for _, session := range []int64{1, 2, 2} {
		if _, err := h.reserveSecret(session, 7); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.reserveSecret(3, 7); err == nil {
		t.Fatal("跨会话绕过用户配额")
	}
	if _, err := h.reserveSecret(4, 8); err != nil {
		t.Fatal(err)
	}
	if value, ok := h.consumeOnceSecret(first, 1, "a"); !ok || value != "value" {
		t.Fatal("其他会话驱逐了凭据")
	}
}
