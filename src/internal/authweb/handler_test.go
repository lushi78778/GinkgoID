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

	"encoding/base32"
	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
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
		adminSetup := func() {
			st := app.(*handler).st
			ctx := context.Background()
			ticket, _, err := identity.BootstrapAdmin(ctx, st, nil, "owner", time.Now().Unix())
			if err != nil {
				t.Fatal(err)
			}
			get("/setup?ticket=redacted", 400)
			v := url.Values{"ticket": {ticket}, "email": {"owner@example.org"}}
			confirm := post(get("/setup", 200), "/setup/send", v, 200).Body.String()
			if strings.Contains(confirm, ticket) || strings.Contains(confirm, code) {
				t.Fatal("页面包含票据或邮箱验证码")
			}
			v.Set("password", "administrator-password")
			v.Set("code", "0000000")
			post(confirm, "/setup", v, 400)
			v.Set("code", code)
			login := post(confirm, "/setup", v, 200).Body.String()
			if strings.Contains(login, ticket) || jar[setupCookie] != nil {
				t.Fatal("引导票据或子挑战残留")
			}
			post(confirm, "/setup", v, 400)
			credentials := url.Values{"username": {"owner"}, "password": {"administrator-password"}}
			post(login, "/login", credentials, 303)
			get("/account", 303)
			enroll := post(get("/verify", 200), "/enroll", url.Values{}, 200).Body.String()
			activate := func(html string) string {
				t.Helper()
				secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(regexp.MustCompile(`id="secret">([^<]+)`).FindStringSubmatch(html)[1])
				if err != nil {
					t.Fatal(err)
				}
				packet := regexp.MustCompile(`name="packet" value="([^"]+)"`).FindStringSubmatch(html)[1]
				codes := regexp.MustCompile(`<li><code>([^<]+)`).FindAllStringSubmatch(html, -1)
				post(html, "/activate", url.Values{"saved": {codes[0][1]}, "packet": {packet}, "code": {model.TOTPCode(secret, time.Now().Unix()/30)}}, 303)
				return codes[1][1]
			}
			recovery := activate(enroll)
			var id int64
			if err := st.QueryRow(ctx, "SELECT id FROM users WHERE username_key=?", "owner").Scan(&id); err != nil {
				t.Fatal(err)
			}
			admin, err := identity.UserByID(ctx, st, id)
			if err != nil {
				t.Fatal(err)
			}
			permit, err := identity.ApproveAdminRecovery(ctx, st, admin.Subject, time.Now().Unix())
			if err != nil {
				t.Fatal(err)
			}
			login = post(get("/login", 200), "/identify", url.Values{"username": {"owner"}}, 200).Body.String()
			post(login, "/login", credentials, 303)
			recoverPage := get("/recover", 200)
			if !strings.Contains(recoverPage, `name="permit"`) {
				t.Fatal("缺少批准输入框")
			}
			form := url.Values{"recovery": {recovery}, "confirm": {"on"}}
			post(recoverPage, "/recover", form, 400)
			form.Set("permit", permit)
			next := post(recoverPage, "/recover", form, 200).Body.String()
			if strings.Contains(next, permit) || strings.Contains(next, recovery) {
				t.Fatal("回显旧恢复凭据")
			}
			get("/account", 303)
			activate(next)
			get("/account", 303)
			if n, err := identity.CountUsableAdmins(ctx, st); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
		adminSetup()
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
