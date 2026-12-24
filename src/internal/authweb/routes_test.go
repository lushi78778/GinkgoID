package authweb

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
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
		for _, provider := range []string{"github", "gitee", "huawei"} {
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
	for _, method := range []string{http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(method, origin+"/login", nil))
		if w.Code != http.StatusMethodNotAllowed || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s 不应进入表单或创建 Cookie", method)
		}
	}
	for _, path := range []string{
		"/login", "/identify", "/logout", "/verify", "/enroll", "/activate", "/passkey/login", "/passkey/register", "/register", "/register/send", "/setup", "/setup/send", "/recover", "/forgot", "/forgot/send",
		"/account/email", "/account/email/send", "/account/password", "/account/passkey/remove", "/account/totp/remove", "/account/privacy", "/account/withdraw", "/account/close", "/account/download", "/closure", "/closure/cancel",
		"/developer", "/admin/users", "/admin/apps", "/admin/audit", "/admin/download", "/consent", "/end-session", "/auth/github/login/start", "/auth/gitee/signup/confirm",
	} {
		request(path, "csrf=invalid", origin, "application/x-www-form-urlencoded", 403)
	}
	name := post(login, "/identify", url.Values{"username": {"alice"}}, 200)
	// 已签名的账号名不能在第二步替换，跨表单复用和跨源提交也必须拒绝。
	v := url.Values{"username": {"bob"}}
	post(name.Body.String(), "/login", v, 403)
	request("/logout", "csrf="+v["csrf"][0], origin, "application/x-www-form-urlencoded", 403)
	request("/login", "username=alice&csrf="+v["csrf"][0], "https://other.example.org", "application/x-www-form-urlencoded", 403)
}

// 发送失败时保留先前成功送达的挑战。注册和找回密码不能相互覆盖 Cookie。
// 邮箱使用本地测试地址，失败由邮件适配器返回，经过正式页面生成和表单签名。
func TestEmailChallengeDelivery(t *testing.T) {
	const origin = "https://id.example.org"
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		fail := false
		var mail mailer.Message
		app := testApp(t, d, origin, func(_ context.Context, msg mailer.Message) error {
			mail = msg
			if fail {
				return errors.New("test-smtp-error")
			}
			return nil
		})
		jar, get, post, _ := browserRequests(t, app, origin)
		for _, tc := range []struct{ path, cookie string }{{"/register", signupCookie}, {"/forgot", resetCookie}} {
			fail = false
			page := get(tc.path, 200)
			send := func(status int) *httptest.ResponseRecorder {
				t.Helper()
				return post(page, tc.path+"/send", url.Values{"email": {"visitor@example.org"}}, status)
			}
			mail = mailer.Message{}
			response := send(200).Body.String()
			code := regexp.MustCompile(`[0-9]{8}`).FindString(mail.Body)
			if mail.To != "visitor@example.org" || mail.Body == "" || strings.Contains(response, mail.Body) {
				t.Fatalf("%s 投递地址错误、正文为空或页面泄露邮件内容", tc.path)
			}
			if tc.path == "/register" {
				if mail.Subject != "GinkgoID 注册验证" || code == "" || strings.Contains(response, code) {
					t.Fatal("注册邮件缺少验证码或页面泄露了验证码")
				}
			} else if mail.Subject != "GinkgoID 密码重置验证" || code != "" || !strings.Contains(mail.Body, "未关联") || strings.Contains(response, "未关联") {
				t.Fatal("找回密码的占位挑战应仅向收件人发送提示，页面不可透露账号状态")
			}
			old := jar[tc.cookie]
			if old == nil || len(old.Value) != 43 || old.MaxAge != int(identity.EmailChallengeTTL) {
				t.Fatalf("%s 未返回挑战", tc.path)
			}
			fail = true
			w := send(503)
			if jar[tc.cookie] != old || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "test-smtp-error") {
				t.Fatalf("%s 发送失败后更新了挑战或透出内部错误", tc.path)
			}
		}
		if jar[signupCookie].Value == jar[resetCookie].Value {
			t.Fatal("两个用途复用了同一个挑战")
		}
	})
}
