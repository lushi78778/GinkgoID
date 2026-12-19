package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
)

func TestIngressRateLimitConfig(t *testing.T) {
	if on, err := loadIngressRateLimitEnabled(envLookup(map[string]string{})); err != nil || !on {
		t.Fatalf("默认应开启入口限流: on=%v err=%v", on, err)
	}
	if on, err := loadIngressRateLimitEnabled(envLookup(map[string]string{"GINKGOID_RATE_LIMIT": "on"})); err != nil || !on {
		t.Fatalf("on 应开启入口限流: on=%v err=%v", on, err)
	}
	if on, err := loadIngressRateLimitEnabled(envLookup(map[string]string{"GINKGOID_RATE_LIMIT": "off"})); err != nil || on {
		t.Fatalf("off 应关闭入口限流: on=%v err=%v", on, err)
	}
	if _, err := loadIngressRateLimitEnabled(envLookup(map[string]string{"GINKGOID_RATE_LIMIT": "invalid"})); err == nil {
		t.Fatal("非法值应报错")
	}
}

func TestIngressLimiterBucketsAndRecovery(t *testing.T) {
	var l ingressLimiter
	now := time.Unix(1800000000, 0)
	for range 30 {
		if !l.allow(http.MethodPost, "/login", "198.51.100.1", now) {
			t.Fatal("写桶突发额度内不应拒绝")
		}
	}
	if l.allow(http.MethodPost, "/login", "198.51.100.1", now) {
		t.Fatal("写桶耗尽后应拒绝")
	}
	// 不同类别（页面/静态/机器端点）独立计桶。
	if !l.allow(http.MethodGet, "/login", "198.51.100.1", now) {
		t.Fatal("页面桶不应被写桶拖累")
	}
	if !l.allow(http.MethodGet, "/static/core.css", "198.51.100.1", now) {
		t.Fatal("静态桶不应被写桶拖累")
	}
	if !l.allow(http.MethodPost, "/token", "198.51.100.1", now) {
		t.Fatal("机器协议桶不应被普通写桶拖累")
	}
	// 1 秒后写桶按 10 req/s 恢复。
	if !l.allow(http.MethodPost, "/login", "198.51.100.1", now.Add(time.Second)) {
		t.Fatal("时间推进后写桶应恢复")
	}
}

func TestIngressLimiterHTMLAndJSON429(t *testing.T) {
	// 核对内联 style 哈希与 CSP 声明严格一致。
	start := strings.Index(ingress429HTML, "<style>") + len("<style>")
	end := strings.Index(ingress429HTML, "</style>")
	sum := sha256.Sum256([]byte(ingress429HTML[start:end]))
	wantHash := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	if !strings.Contains(ingress429HTMLCSP, wantHash) {
		t.Fatalf("429 HTML CSP 哈希不匹配: want %s in %s", wantHash, ingress429HTMLCSP)
	}

	rt := &coreRuntime{}
	var l ingressLimiter
	downstream := 0
	h := l.wrap(rt, config.Config{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstream++
		w.WriteHeader(http.StatusOK)
	}))

	// 打满写桶（30 次）后第 31 次应拦截且不进入下游。
	for range 30 {
		req := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", nil)
		req.RemoteAddr = "203.0.113.9:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("突发额度内返回了 %d", w.Code)
		}
	}
	// 浏览器 HTML 429
	reqHTML := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", nil)
	reqHTML.RemoteAddr = "203.0.113.9:12345"
	wHTML := httptest.NewRecorder()
	h.ServeHTTP(wHTML, reqHTML)
	if wHTML.Code != http.StatusTooManyRequests || !strings.Contains(wHTML.Header().Get("Content-Type"), "text/html") || wHTML.Header().Get("Retry-After") != "3" || !strings.Contains(wHTML.Header().Get("Strict-Transport-Security"), "includeSubDomains") {
		t.Fatalf("HTML 429 响应异常: code=%d ct=%s hsts=%s", wHTML.Code, wHTML.Header().Get("Content-Type"), wHTML.Header().Get("Strict-Transport-Security"))
	}
	// Passkey / JSON Accept 429
	reqJSON := httptest.NewRequest(http.MethodPost, "https://id.example.org/passkey/login", nil)
	reqJSON.RemoteAddr = "203.0.113.9:12345"
	wJSON := httptest.NewRecorder()
	h.ServeHTTP(wJSON, reqJSON)
	if wJSON.Code != http.StatusTooManyRequests || !strings.Contains(wJSON.Header().Get("Content-Type"), "application/json") || !strings.Contains(wJSON.Body.String(), `"rate_limited"`) {
		t.Fatalf("JSON 429 响应异常: code=%d ct=%s body=%s", wJSON.Code, wJSON.Header().Get("Content-Type"), wJSON.Body.String())
	}
	if downstream != 30 {
		t.Fatalf("超限请求不应进入下游，downstream=%d", downstream)
	}
	if rt.stats.limited.Load() != 2 {
		t.Fatalf("限流计数不符: got %d want 2", rt.stats.limited.Load())
	}
}

func TestPrefersJSON429Routes(t *testing.T) {
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks.json", "/token", "/userinfo", "/revoke", "/introspect", "/passkey/login", "/admin/api/clients", "/login", "/tokenized"} {
		want := path != "/login" && path != "/tokenized"
		req := httptest.NewRequest(http.MethodGet, "https://id.example.org"+path, nil)
		if got := prefersJSON429(req); got != want {
			t.Errorf("429 分流错误 %s: got %v want %v", path, got, want)
		}
	}
}
