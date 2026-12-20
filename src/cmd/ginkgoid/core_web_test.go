package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
)

func TestCoreWebOptIn(t *testing.T) {
	env := storageEnv(t.TempDir(), "browser.db")
	lookup := envLookup(env)
	ctx := context.Background()
	if err := runInit(ctx, nil, lookup, io.Discard); err != nil {
		t.Fatal(err)
	}
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	jobs := coreJobs{}
	check := func(status int) {
		t.Helper()
		app, err := coreHandler(ctx, rt, jobs, lookup)
		if status == 0 {
			if err == nil {
				t.Fatal("无效配置不应启动")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest("GET", "https://id.example.org/login", nil))
		if w.Code != status {
			t.Fatal(w.Code)
		}
	}
	check(404)
	env["GINKGOID_CORE_WEB"] = "true"
	check(0)
	jobs.enabled = true
	check(0)
	env["GINKGOID_EMAIL_HMAC_KEY_B64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	env["GINKGOID_MFA_KEY_B64"] = env["GINKGOID_EMAIL_HMAC_KEY_B64"]
	check(0)
	env["GINKGOID_MFA_KEY_B64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	check(200)
	env["GINKGOID_CORE_OIDC"] = "true"
	check(0)
	env["GINKGOID_CORE_OIDC"] = "false"
	env["GINKGOID_ALLOW_REGISTRATION"] = "true"
	check(0)
}

func TestReviewRejectsInconsistentConfig(t *testing.T) {
	jobs := coreJobs{enabled: true, send: func(context.Context, mailer.Message) error { return nil }}
	const web = "GINKGOID_CORE_WEB"
	valid := map[string]string{web: "true"}
	if err := validateReviewConfig(envLookup(valid), jobs); err != nil {
		t.Fatal(err)
	}
	if err := validateReviewConfig(envLookup(valid), coreJobs{enabled: true}); err == nil {
		t.Fatal("缺少邮件验证通道仍允许启动")
	}
	for _, key := range []string{
		"GINKGOID_ALLOW_REGISTRATION", "GINKGOID_CORE_PORTAL", "GINKGOID_CORE_OIDC",
	} {
		if err := validateReviewConfig(envLookup(map[string]string{web: "true", key: "true"}), jobs); err == nil {
			t.Errorf("恢复复核允许公开功能 %s", key)
		}
	}
	if err := validateReviewConfig(envLookup(nil), jobs); err == nil {
		t.Fatal("关闭账号 Web 时仍允许启动")
	}
}

// 恢复复核只允许引导与登录所需的路径，不能因服务增加路由而扩大开放范围。
func TestReviewAllowlist(t *testing.T) {
	app := reviewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for status, paths := range map[int][]string{
		204: {"/setup", "/setup/send", "/enroll", "/activate", "/login", "/identify", "/verify", "/account", "/logout", "/static/core.css", "/static/core.js", "/static/app.css", "/static/logo.png", "/static/passkeys.js", "/terms", "/privacy"},
		404: {"/", "/register", "/admin/users", "/admin/download", "/account/close", "/account/password", "/developer", "/auth/github/login/start", "/token", "/authorize", "/.well-known/openid-configuration", "/jwks.json", "/static/core_portal.js", "/setup/other"},
	} {
		for _, path := range paths {
			w := httptest.NewRecorder()
			app.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != status {
				t.Errorf("隔离复核路径 %s 返回 %d，期望 %d", path, w.Code, status)
			}
		}
	}
}
