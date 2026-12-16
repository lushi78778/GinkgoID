package authweb

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func testApp(t *testing.T, driver storage.Driver, origin string, send func(context.Context, mailer.Message) error) http.Handler {
	t.Helper()
	st := storagetest.Open(t, driver)
	ctx := context.Background()
	if err := storage.Init(ctx, st, origin, time.Now()); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.CoreBrowserConfig(func(name string) (string, bool) {
		if name == "GINKGOID_ALLOW_REGISTRATION" {
			return "true", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(ctx, st, cfg, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), send)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBrowserFlow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		const origin = "https://id.example.org"
		var code string
		app := testApp(t, d, origin, func(_ context.Context, msg mailer.Message) error {
			code = regexp.MustCompile("[0-9]{8}").FindString(msg.Body)
			return nil
		})
		jar := map[string]*http.Cookie{}
		request := func(path, body, from, content string, status int) *httptest.ResponseRecorder {
			t.Helper()
			method := "GET"
			if body != "" {
				method = "POST"
			}
			r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
			r.Header.Set("Origin", from)
			r.Header.Set("Content-Type", content)
			for _, cookie := range jar {
				r.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			app.ServeHTTP(w, r)
			if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s: %d want %d", method, path, w.Code, status)
			}
			for _, c := range w.Result().Cookies() {
				if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode {
					t.Fatal("Cookie 属性不符")
				}
				if c.MaxAge < 0 {
					delete(jar, c.Name)
				} else {
					jar[c.Name] = c
				}
			}
			return w
		}
		get := func(path string, status int) string { return request(path, "", "", "", status).Body.String() }
		const form = "application/x-www-form-urlencoded"
		post := func(html, path string, v url.Values, status int) *httptest.ResponseRecorder {
			t.Helper()
			match := regexp.MustCompile(fmt.Sprintf(`(?s)action="%s".*?name="csrf" value="([^"]+)"`, path)).FindStringSubmatch(html)
			if match == nil {
				t.Fatal("缺少表单", path)
			}
			v.Set("csrf", match[1])
			return request(path, v.Encode(), origin, form, status)
		}
		home := get("/login", 200)
		request("/identify", "csrf=bad", origin, form, 403)
		request("/identify", "csrf=bad", "https://other.example.org", form, 403)
		request("/identify", "csrf=a&csrf=b", origin, form, 400)
		request("/identify", "{}", origin, "application/json", 415)
		request("/identify", strings.Repeat("x", 100000), origin, form, 413)
		get("/login?password=bad", 400)
		get("/verify", 303)
		get("/terms", 200)
		get("/privacy", 200)
		reg := get("/register", 200)
		v := url.Values{"email": {"test@example.org"}}
		confirm := post(reg, "/register/send", v, 200).Body.String()
		if code == "" || strings.Contains(confirm, code) {
			t.Fatal("验证码发送或隔离失败")
		}
		const pw = "example-long-password"
		v.Set("username", "tester")
		v.Set("password", pw)
		v.Set("code", code)
		denied := post(confirm, "/register", v, 400)
		if strings.Contains(denied.Body.String(), pw) {
			t.Fatal("回显密码")
		}
		v.Set("terms", "on")
		v.Set("privacy", "on")
		if w := post(confirm, "/register", v, 303); w.Body.Len() != 0 {
			t.Fatal("跳转后不应继续渲染表单")
		}
		name := url.Values{"username": {"tester"}}
		password := post(home, "/identify", name, 200).Body.String()
		post(password, "/login", url.Values{"username": {"changed"}}, 403)
		name.Set("password", pw)
		if w := post(password, "/login", name, 303); w.Header().Get("Location") != "/account" {
			t.Fatal("登录跳转")
		}
		get("/login", 303)
		post(password, "/login", name, 403)
		account := get("/account", 200)
		if !strings.Contains(account, "tester") {
			t.Fatal("未显示账号")
		}
		post(account, "/logout", url.Values{}, 303)
		if len(jar) != 0 {
			t.Fatal("退出未清空 Cookie")
		}
		get("/account", 303)
	})
}
