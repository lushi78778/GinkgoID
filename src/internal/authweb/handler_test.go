package authweb

import (
	"bytes"
	"context"
	"fmt"
	"io"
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
	"github.com/lushi78778/GinkgoID/src/internal/version"
)

func testApp(t *testing.T, driver storage.Driver, origin string, send func(context.Context, mailer.Message) error) http.Handler {
	t.Helper()
	cfg, err := config.CoreBrowserConfig(func(name string) (string, bool) {
		if name == "GINKGOID_ALLOW_REGISTRATION" {
			return "true", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	return configuredApp(t, driver, origin, cfg, send)
}

func configuredApp(t *testing.T, driver storage.Driver, origin string, cfg config.Config, send identity.SendMail) http.Handler {
	t.Helper()
	st := storagetest.Open(t, driver)
	ctx := context.Background()
	if err := storage.Init(ctx, st, origin, time.Now()); err != nil {
		t.Fatal(err)
	}
	h, err := New(ctx, st, cfg, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), send)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestFilingFooter(t *testing.T) {
	const origin = "https://id.example.org"
	app := testApp(t, storage.DriverSQLite, origin, func(context.Context, mailer.Message) error { return nil }).(*handler)
	render := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, origin+path, nil))
		if w.Code != http.StatusOK {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	if body := render("/"); strings.Contains(body, "beian.miit.gov.cn") || strings.Contains(body, "beian.mps.gov.cn") {
		t.Fatal("未配置备案时不应展示链接")
	}
	settings := map[string]string{
		"GINKGOID_ICP_RECORD_NUMBER": " 示例ICP备00000000号-1 ",
		"GINKGOID_PSB_RECORD_NUMBER": " 示例公网安备00000000000000号 ",
	}
	cfg, err := config.CoreBrowserConfig(func(key string) (string, bool) {
		value, ok := settings[key]
		return value, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	app.cfg = cfg
	for _, path := range []string{"/", "/login", "/developers", "/terms", "/privacy"} {
		body := render(path)
		for _, want := range []string{
			`href="https://beian.miit.gov.cn/" target="_blank" rel="noopener noreferrer">示例ICP备00000000号-1`,
			`href="https://beian.mps.gov.cn/#/query/webSearch?code=00000000000000" target="_blank" rel="noopener noreferrer">示例公网安备00000000000000号`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s 页脚缺少 %s", path, want)
			}
		}
	}
}

func TestBrowserFlow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		const origin = "https://id.example.org"
		var code string
		app := testApp(t, d, origin, func(_ context.Context, msg mailer.Message) error {
			code = regexp.MustCompile("[0-9]{8}").FindString(msg.Body)
			return nil
		})
		app.(*handler).cfg.PrivacyController = "测试站运营者"
		app.(*handler).cfg.PrivacyContactEmail = "privacy@example.org"
		app.(*handler).cfg.LegalEffectiveDate = "2026-12-16"
		jar, get, post, request := browserRequests(t, app, origin)
		for _, path := range []string{"/terms", "/privacy"} {
			body := get(path, 200)
			for _, want := range []string{origin, "测试站运营者", "mailto:privacy@example.org", "2026-12-16", "文件版本", "max-w-3xl panel", "details-grid panel-muted", "返回首页"} {
				if !strings.Contains(body, want) {
					t.Errorf("%s 未显示 %s", path, want)
				}
			}
		}
		app.(*handler).cfg.LegalEffectiveDate = ""
		for path, version := range map[string]string{"/terms": app.(*handler).cfg.TermsVersion, "/privacy": app.(*handler).cfg.PrivacyPolicyVersion} {
			if body := get(path, 200); !strings.Contains(body, `<time datetime="`+version+`">`+version+`</time>`) {
				t.Errorf("%s 未采用文档自己的生效日期", path)
			}
		}
		const form = "application/x-www-form-urlencoded"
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
			// 管理员不再强制首次登录绑定 TOTP，登录后直接进入账户页并可自愿登记。
			accountPage := get("/account", 200)
			setup := post(accountPage, "/enroll", url.Values{}, 200)
			if !strings.Contains(setup.Header().Get("Content-Security-Policy"), "img-src 'self' data:") || setup.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("二维码登记页应只在原 CSP 上放行内嵌图片，并禁止缓存")
			}
			enroll := setup.Body.String()
			activate := func(html string) string {
				t.Helper()
				if !strings.Contains(html, `src="data:image/png;base64,`) || !strings.Contains(html, `alt="动态验证码设置二维码"`) {
					t.Fatal("动态码登记与恢复页应显示本地生成的二维码")
				}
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
			post(get("/account", 200), "/logout", url.Values{}, 303)
			login = post(get("/login", 200), "/identify", url.Values{"username": {"owner"}}, 200).Body.String()
			post(login, "/login", credentials, 303)
			verifyPage := get("/verify", 200)
			for attempt := 1; attempt <= 6; attempt++ {
				status := 400
				if attempt == 6 {
					status = 429
				}
				invalid := post(verifyPage, "/verify", url.Values{"code": {"wrong"}}, status)
				if !strings.Contains(invalid.Body.String(), `href="/recover"`) {
					t.Fatal("验证失败丢失恢复入口", attempt)
				}
				if status == 429 && invalid.Header().Get("Retry-After") == "" {
					t.Fatal("未返回冷却时间")
				}
			}
			recoverPage := get("/recover", 200)
			if strings.Contains(recoverPage, `name="permit"`) {
				t.Fatal("管理员恢复页不应再要求离线批准票据")
			}
			form := url.Values{"recovery": {recovery}, "confirm": {"on"}}
			post(recoverPage, "/recover", form, 303)
			nextVerify := get("/verify", 200)
			next := post(nextVerify, "/enroll", url.Values{}, 200).Body.String()
			if strings.Contains(next, recovery) {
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
		app.(*handler).cfg.DemoURL = "https://demo.example.org/"
		landing := get("/", 200)
		for _, want := range []string{`data-page="home"`, `href="/login"`, `href="/register"`, `href="/developers"`, `href="https://demo.example.org/"`} {
			if !strings.Contains(landing, want) {
				t.Errorf("公开首页缺少 %s", want)
			}
		}
		guide := get("/developers", 200)
		if !strings.Contains(guide, `aria-label="接入指南目录"`) || !strings.Contains(guide, origin+"/token") {
			t.Fatal("开发者指南应展示目录和当前实例的示例端点")
		}
		// 这些 GET 曾作为旧书签转发。密码与邮箱的正式 POST 在后续用例单独覆盖。
		for _, path := range []string{
			"/account/login-methods", "/account/password", "/account/email", "/account/closure",
			"/account/developer", "/account/apps", "/admin/applications", "/admin/clients",
		} {
			request(path, "", "", "", 404)
		}
		home := get("/login", 200)
		if !strings.Contains(home, version.Release) {
			t.Fatal("2.0 登录页未显示当前服务版本")
		}
		if !strings.Contains(home, `href="/terms"`) || !strings.Contains(home, `href="/privacy"`) {
			t.Fatal("登录页缺少公开规则入口")
		}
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
		if got := request("/", "", "", "", 303).Header().Get("Location"); got != "/account" {
			t.Fatalf("已登录访问首页跳到了 %s", got)
		}
		post(password, "/login", name, 403)
		account := get("/account", 200)
		if !strings.Contains(account, `id="account-info"`) || !strings.Contains(account, "t***t@example.org") || strings.Contains(account, "test@example.org") {
			t.Fatal("账号信息缺失或输出了完整邮箱")
		}
		const next = "changed-password-456"
		change := url.Values{"current": {"wrong"}, "next": {next}, "repeat": {next}}
		failure := post(account, "/account/password", change, 400)
		if strings.Contains(failure.Body.String(), next) {
			t.Fatal("回显新密码")
		}
		change.Set("current", pw)
		oldSession := jar[sessionCookie].Value
		post(account, "/account/password", change, 303)
		if jar[sessionCookie] == nil || jar[sessionCookie].Value == oldSession {
			t.Fatal("改密后应为当前浏览器续签新会话")
		}
		refreshed := get("/account", 200)
		post(account, "/account/password", change, 403)
		get("/reauth", 200)
		post(refreshed, "/logout", url.Values{}, 303)
		password = post(get("/login", 200), "/identify", name, 200).Body.String()
		post(password, "/login", name, 400)
		name.Set("password", next)
		post(password, "/login", name, 303)
		// 冻结凭据仍应允许本人清理，列表不应解析或输出凭据内容。
		hash := bytes.Repeat([]byte{7}, 32)
		if _, err := app.(*handler).st.Exec(t.Context(), "INSERT INTO login_passkeys(key_hash,user_id,credential,created_at,frozen_at) SELECT ?,id,?,?,? FROM users WHERE username_key=?", hash, []byte("private-credential"), 1, 2, "tester"); err != nil {
			t.Fatal(err)
		}
		account = get("/account", 200)
		if strings.Contains(account, "private-credential") || !strings.Contains(account, "已冻结") {
			t.Fatal("通行密钥摘要异常")
		}
		post(account, "/account/passkey/remove", url.Values{"confirm": {"on"}, "reference": {"bad"}}, 400)
		ref := regexp.MustCompile(`name="reference" value="([^"]+)"`).FindStringSubmatch(account)[1]
		post(account, "/account/passkey/remove", url.Values{"reference": {ref}}, 400)
		oldSession = jar[sessionCookie].Value
		post(account, "/account/passkey/remove", url.Values{"reference": {ref}, "confirm": {"on"}}, 303)
		if jar[sessionCookie] == nil || jar[sessionCookie].Value == oldSession {
			t.Fatal("移除通行密钥后应续签当前会话")
		}
		account = get("/account", 200)
		if strings.Contains(account, "已冻结") {
			t.Fatal("移除未生效")
		}
		post(account, "/logout", url.Values{}, 303)
		if len(jar) != 0 {
			t.Fatal("退出未清空 Cookie")
		}
		get("/account", 303)
	})
}

func browserRequests(t *testing.T, app http.Handler, origin string) (map[string]*http.Cookie, func(string, int) string, func(string, string, url.Values, int) *httptest.ResponseRecorder, func(string, string, string, string, int) *httptest.ResponseRecorder) {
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
	return jar, get, post, request
}

// 该测试独占默认传输层，禁止与并行网络测试共享。
type fakeTransport struct{}

func (fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body string
	switch r.URL.Host + r.URL.Path {
	case "github.com/login/oauth/access_token":
		if r.FormValue("code_verifier") == "" {
			return nil, fmt.Errorf("缺少 PKCE")
		}
		body = `{"access_token":"test-only"}`
	case "api.github.com/user":
		if r.Header.Get("Authorization") != "Bearer test-only" {
			return nil, fmt.Errorf("缺少授权")
		}
		body = `{"id":77,"login":"example"}`
	default:
		return nil, fmt.Errorf("意外上游")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestExternalBrowser(t *testing.T) {
	for _, name := range []string{"github", "huawei"} {
		t.Run(name, func(t *testing.T) {
			original := http.DefaultTransport
			var mock *huaweiTransport
			http.DefaultTransport = fakeTransport{}
			if name == "huawei" {
				mock = newHuaweiTransport(t)
				http.DefaultTransport = mock
			}
			t.Cleanup(func() { http.DefaultTransport = original })
			testExternalBrowser(t, name, mock)
		})
	}
}

func testExternalBrowser(t *testing.T, name string, mock *huaweiTransport) {
	prefix := "GINKGOID_" + strings.ToUpper(name) + "_CLIENT"
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		const origin = "https://id.example.org"
		var code string
		send := func(_ context.Context, msg mailer.Message) error {
			code = regexp.MustCompile("[0-9]{8}").FindString(msg.Body)
			return nil
		}
		env := map[string]string{prefix + "_ID": "demo", "GINKGOID_ALLOW_REGISTRATION": "true"}
		lookup := func(key string) (string, bool) { v, ok := env[key]; return v, ok }
		if _, err := config.CoreBrowserConfig(lookup); err == nil {
			t.Fatal("接受了不完整的应用凭据")
		}
		env[prefix+"_SECRET"] = "demo-secret"
		cfg, err := config.CoreBrowserConfig(lookup)
		if err != nil {
			t.Fatal(err)
		}
		app := configuredApp(t, d, origin, cfg, send)
		_, get, post, _ := browserRequests(t, app, origin)
		authorize := func(mode, html string) string {
			t.Helper()
			base := "/auth/" + name + "/" + mode
			resp := post(html, base+"/start", url.Values{}, 303)
			loc := resp.Header().Get("Location")
			endpoint, err := url.Parse(loc)
			if err != nil || strings.Contains(loc, "demo-secret") {
				t.Fatal("授权链接错误", err)
			}
			q := endpoint.Query()
			state := q.Get("state")
			if name == "huawei" {
				mock.start(q)
				if endpoint.Host != "oauth-login.cloud.huawei.com" || endpoint.Path != "/oauth2/v3/authorize" ||
					q.Get("scope") != "openid" || q.Get("display") != "page" ||
					!regexp.MustCompile("^[0-9a-f]{64}$").MatchString(state) ||
					!regexp.MustCompile("^[0-9a-f]{64}$").MatchString(q.Get("nonce")) ||
					q.Get("code_challenge_method") != "S256" {
					t.Fatal("华为授权链接错误")
				}
			}
			cb := "/auth/" + name + "/callback?code=mock&state=" + url.QueryEscape(state)
			get(cb+"&state=again", 400)
			get(cb+"&iss=https%3A%2F%2Fevil.example", 400)
			if name == "huawei" {
				_, _, _, other := browserRequests(t, app, origin)
				other(cb, "", "", "", 400)
				get(cb, 303)
			} else {
				get(cb+"&iss="+url.QueryEscape("https://github.com/login/oauth"), 303)
			}
			get(cb, 400)
			get("/auth/"+name+"/other/confirm", 400)
			if mode == "login" {
				return ""
			}
			return get(base+"/confirm", 200)
		}
		if name == "huawei" {
			login := get("/login", 200)
			if !strings.Contains(login, "使用 华为账号 登录") {
				t.Fatal("缺少华为登录入口")
			}
			start := post(login, "/auth/huawei/login/start", url.Values{}, 303)
			u, err := url.Parse(start.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			invalid := u.Query()
			invalid.Set("nonce", "wrong-nonce")
			mock.start(invalid)
			loginCallback := "/auth/huawei/callback?code=mock&state=" + url.QueryEscape(u.Query().Get("state"))
			get(loginCallback, 503)
			// 身份核验失败后的旧回调不能重试换码。
			mock.start(u.Query())
			get(loginCallback, 400)
		}
		signup := authorize("signup", get("/register", 200))
		v := url.Values{"email": {"sample@example.org"}}
		confirm := post(signup, "/auth/"+name+"/signup/send", v, 200).Body.String()
		const password = "local-example-password"
		v.Set("code", code)
		v.Set("username", "example")
		v.Set("password", password)
		post(confirm, "/auth/"+name+"/signup/confirm", v, 400)
		v.Set("terms", "on")
		v.Set("privacy", "on")
		post(confirm, "/auth/"+name+"/signup/confirm", v, 303)
		authorize("login", get("/login", 200))
		account := get("/account", 200)
		post(account, "/auth/"+name+"/unbind/remove", url.Values{"confirm": {"on"}}, 400)
		post(account, "/logout", url.Values{}, 303)
		local := func() {
			t.Helper()
			credentials := url.Values{"username": {"example"}}
			page := post(get("/login", 200), "/identify", credentials, 200).Body.String()
			credentials.Set("password", password)
			post(page, "/login", credentials, 303)
		}
		local()
		enroll := post(get("/account", 200), "/enroll", url.Values{}, 200).Body.String()
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(regexp.MustCompile(`id="secret">([^<]+)`).FindStringSubmatch(enroll)[1])
		if err != nil {
			t.Fatal(err)
		}
		packet := regexp.MustCompile(`name="packet" value="([^"]+)"`).FindStringSubmatch(enroll)[1]
		saved := regexp.MustCompile(`<li><code>([^<]+)`).FindStringSubmatch(enroll)[1]
		step := time.Now().Unix() / 30
		post(enroll, "/activate", url.Values{"saved": {saved}, "packet": {packet}, "code": {model.TOTPCode(secret, step-1)}}, 303)
		// 账户页启用 TOTP 后保持当前登录态，可直接操作解绑和绑定。
		post(get("/account", 200), "/auth/"+name+"/unbind/remove", url.Values{"confirm": {"on"}}, 303)
		// 解绑和绑定不再强制登出，原会话应继续有效。
		bind := authorize("bind", get("/account", 200))
		post(bind, "/auth/"+name+"/bind/confirm", url.Values{"password": {"wrong"}}, 400)
		post(bind, "/auth/"+name+"/bind/confirm", url.Values{"password": {password}}, 303)
		if name == "huawei" {
			_, otherGet, otherPost, otherRequest := browserRequests(t, app, origin)
			start := otherPost(otherGet("/login", 200), "/auth/huawei/login/start", url.Values{}, 303)
			u, err := url.Parse(start.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			mock.start(u.Query())
			cb := "/auth/huawei/callback?code=mock&state=" + url.QueryEscape(u.Query().Get("state"))
			if w := otherRequest(cb, "", "", "", 303); w.Header().Get("Location") != "/verify" {
				t.Fatal("启用 TOTP 后华为登录必须继续验证")
			}
			code := model.TOTPCode(secret, time.Now().Unix()/30)
			otherPost(otherGet("/verify", 200), "/verify", url.Values{"code": {code}}, 303)
			otherGet("/account", 200)
		}
		acct := get("/account", 200)
		// 测试关闭动态验证码：错密码拒绝，正确密码关闭并续签会话，退出后可直接密码登录。
		post(acct, "/account/totp/remove", url.Values{"password": {"wrong"}, "confirm": {"on"}}, 400)
		post(acct, "/account/totp/remove", url.Values{"password": {password}, "confirm": {"on"}}, 303)
		post(get("/account", 200), "/logout", url.Values{}, 303)
		local()
		get("/account", 200)
	})
}

func TestChangeEmailWeb(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		const origin = "https://id.example.org"
		var code string
		fail := false
		app := testApp(t, d, origin, func(_ context.Context, msg mailer.Message) error {
			if fail {
				return mailer.ErrBusy
			}
			code = regexp.MustCompile("[0-9]{8}").FindString(msg.Body)
			return nil
		})
		jar, get, post, _ := browserRequests(t, app, origin)
		v := url.Values{"email": {"before@example.org"}}
		confirm := post(get("/register", 200), "/register/send", v, 200).Body.String()
		const pw = "example-password-123"
		v.Set("username", "sample")
		v.Set("password", pw)
		v.Set("code", code)
		v.Set("terms", "on")
		v.Set("privacy", "on")
		post(confirm, "/register", v, 303)
		login := post(get("/login", 200), "/identify", v, 200).Body.String()
		post(login, "/login", v, 303)
		account := get("/account", 200)
		address := url.Values{"email": {"after@example.org"}}
		start := func(status int) string { return post(account, "/account/email/send", address, status).Body.String() }
		old := start(200)
		page := start(200)
		post(old, "/account/email", url.Values{}, 403)
		fail = true
		start(503)
		data := url.Values{"email": {"after@example.org"}, "code": {code}, "current": {"wrong"}}
		post(page, "/account/email", data, 400)
		data.Set("current", pw)
		oldSession := jar[sessionCookie].Value
		post(page, "/account/email", data, 303)
		if jar[emailCookie] != nil || jar[sessionCookie] == nil || jar[sessionCookie].Value == oldSession {
			t.Fatal("换绑成功后应清除邮箱挑战并续签新会话")
		}
		post(page, "/account/email", data, 403)
		get("/account", 200)
		// 验证已验证邮箱登录与自助忘记密码重置流程。
		post(get("/account", 200), "/logout", url.Values{}, 303)
		byEmail := url.Values{"username": {"AFTER@example.org"}}
		pwPage := post(get("/login", 200), "/identify", byEmail, 200).Body.String()
		byEmail.Set("username", "after@example.org")
		byEmail.Set("password", pw)
		post(pwPage, "/login", byEmail, 303)
		post(get("/account", 200), "/logout", url.Values{}, 303)
		fail = false
		resetConfirm := post(get("/forgot", 200), "/forgot/send", url.Values{"email": {"after@example.org"}}, 200).Body.String()
		const resetPW = "brand-new-reset-password-789"
		post(resetConfirm, "/forgot", url.Values{"email": {"after@example.org"}, "code": {"00000000"}, "password": {resetPW}, "repeat": {resetPW}}, 400)
		post(resetConfirm, "/forgot", url.Values{"email": {"after@example.org"}, "code": {code}, "password": {resetPW}, "repeat": {resetPW}}, 303)
		byEmail.Set("password", resetPW)
		pwPage = post(get("/login", 200), "/identify", url.Values{"username": {"after@example.org"}}, 200).Body.String()
		post(pwPage, "/login", byEmail, 303)
		get("/account", 200)
	})
}

func TestPortalBoundaries(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		const origin = "https://op.example.org"
		a := testApp(t, d, origin, func(context.Context, mailer.Message) error { return nil }).(*handler)
		token, browser := identity.NewBrowserToken(), identity.NewBrowserToken()
		storagetest.Synthetic(t, a.st, token, browser, identity.NewBrowserToken())
		jar, get, post, _ := browserRequests(t, a, origin)
		jar[sessionCookie] = &http.Cookie{Name: sessionCookie, Value: token}
		jar[browserCookie] = &http.Cookie{Name: browserCookie, Value: browser}
		get("/developer", 404)
		get("/admin/apps", 403)
		get("/admin/users", 403)
		get("/admin/audit", 403)
		a.cfg.PortalEnabled = true
		html := get("/developer", 200)
		// 模拟策略更新前打开的旧表单，校验后台不能只依赖页面隐藏按钮。
		if _, err := a.st.Exec(context.Background(), "UPDATE account_policies SET can_edit_identity=0 WHERE user_id=1"); err != nil {
			t.Fatal(err)
		}
		if account := get("/account", 200); !strings.Contains(account, "受管理策略限制") || strings.Contains(account, `href="/developer"`) || strings.Contains(account, "/account/transfer") || strings.Contains(account, `id="account-info"`) {
			t.Fatal("受限账号仍可见管理操作")
		}
		get("/developer", 403)
		post(html, "/developer", url.Values{"op": {"save"}, "revision": {"0"}, "title": {"demo"}, "domain": {"demo.example.org"}, "privacy": {"https://demo.example.org/privacy"}, "redirect": {"https://demo.example.org/cb"}, "logout": {"https://demo.example.org/logout"}}, 403)
	})
}

func TestPasswordBusyResponse(t *testing.T) {
	r := httptest.NewRequest("POST", "/login", nil)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	new(handler).respondPage(w, r, new(page), identity.ErrHasherBusy)
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "繁忙") {
		t.Fatal(w.Code, w.Body.String())
	}
}
