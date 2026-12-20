package authweb

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// 使用与 serve 相同的装配入口，检查开关、站点来源和协议分流，不直接替换处理器的签名器。
func TestWebRouteContract(t *testing.T) {
	const origin = "https://id.example.org:8443"
	key, _ := testPair(t)
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		st := storagetest.Open(t, d)
		if err := storage.Init(t.Context(), st, origin, time.Now()); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.CoreBrowserConfig(func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatal(err)
		}
		start := func() http.Handler {
			t.Helper()
			app, err := New(t.Context(), st, cfg, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), nil)
			if err != nil {
				t.Fatal(err)
			}
			return app
		}
		app := start()
		get := func(target string, want int) *httptest.ResponseRecorder {
			t.Helper()
			w := httptest.NewRecorder()
			app.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
			if w.Code != want {
				t.Fatalf("%s 返回 %d，期望 %d", target, w.Code, want)
			}
			return w
		}
		for _, path := range []string{"/token", "/userinfo", "/introspect", "/revoke", "/.well-known/openid-configuration", "/jwks.json", "/authorize", "/resume", "/consent", "/end-session", "/developer", "/forgot"} {
			get(origin+path, 404)
		}
		get(origin+"/authorize?state=test", 400)
		cfg.SigningKeyPEM = key
		app = start()
		for path, status := range map[string]int{"/token": 405, "/introspect": 405, "/revoke": 405, "/userinfo": 401, "/.well-known/openid-configuration": 200, "/jwks.json": 200} {
			w := get(origin+path, status)
			if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || len(w.Result().Cookies()) != 0 {
				t.Errorf("%s 必须走无浏览器 Cookie 的 JSON 响应", path)
			}
			if (status == 200) != (w.Header().Get("Cache-Control") == "public, max-age=300") {
				t.Errorf("%s 缓存策略错误", path)
			}
			if path == "/.well-known/openid-configuration" && !strings.Contains(w.Body.String(), origin+"/authorize") {
				t.Error("发现文档丢失实例端口")
			}
			get(origin+path+"?x=1", 400)
			get("https://id.example.org"+path, 400)
			get(origin+path+"/", 404)
		}
		get(origin+"/%74oken", 400)
		get(origin+"/account?x=1", 400)
		for path, policy := range map[string]string{"/authorize?x=1": "strict-origin", "/end-session?x=1": "strict-origin", "/login?x=1": "same-origin"} {
			if w := get(origin+path, 400); w.Header().Get("Referrer-Policy") != policy {
				t.Errorf("%s 引用策略不符", path)
			}
		}
		for _, provider := range []string{"github", "gitee"} {
			w := get(origin+"/auth/"+provider+"/callback?code=mock", 404)
			if w.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Error("上游回调不应透出引用地址")
			}
		}
	})
}

// 浏览器 POST 必须先经过来源和 CSRF 检查。即使功能未启用也不能先执行具体动作。
func TestBrowserPostGate(t *testing.T) {
	const origin = "https://id.example.org"
	app := testApp(t, storage.DriverSQLite, origin, func(context.Context, mailer.Message) error { return nil })
	_, get, post, request := browserRequests(t, app, origin)
	login := get("/login", 200)
	for _, path := range []string{
		"/login", "/identify", "/logout", "/verify", "/enroll", "/activate", "/passkey/login", "/passkey/register", "/register", "/register/send", "/setup", "/setup/send", "/recover", "/forgot", "/forgot/send",
		"/account/email", "/account/email/send", "/account/password", "/account/passkey/remove", "/account/totp/remove", "/account/privacy", "/account/withdraw", "/account/close", "/account/download", "/closure", "/closure/cancel",
		"/developer", "/admin/users", "/admin/apps", "/admin/audit", "/admin/download", "/consent", "/end-session", "/auth/github/login/start", "/auth/gitee/signup/confirm",
	} {
		request(path, "csrf=invalid", origin, "application/x-www-form-urlencoded", 403)
	}
	name := post(login, "/identify", map[string][]string{"username": {"alice"}}, 200)
	// 已签名的账号名不能在第二步替换，跨表单复用和跨源提交也必须拒绝。
	v := map[string][]string{"username": {"bob"}}
	post(name.Body.String(), "/login", v, 403)
	request("/logout", "csrf="+v["csrf"][0], origin, "application/x-www-form-urlencoded", 403)
	request("/login", "username=alice&csrf="+v["csrf"][0], "https://other.example.org", "application/x-www-form-urlencoded", 403)
}
