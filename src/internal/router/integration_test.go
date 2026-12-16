package router

// 通过 HTTP 走完真实路由与服务的账号、会话和 OIDC 流程。
// 可以顺着测试中的响应、Cookie 和跳转一路追到授权码及令牌的后续请求。

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/lushi78778/GinkgoID/src/api/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/controller"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/journal"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/service"
	"github.com/lushi78778/GinkgoID/src/web"
)

type cookieJar map[string]*http.Cookie

func (j cookieJar) absorb(resp *http.Response) {
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			delete(j, c.Name)
		} else {
			j[c.Name] = c
		}
	}
}

func (j cookieJar) attach(req *http.Request) {
	for _, c := range j {
		req.AddCookie(c)
	}
}

func extractInputValue(t *testing.T, html, name string) string {
	t.Helper()
	re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `"\s+value="([^"]*)"`)
	m := re.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("未在 HTML 中找到隐藏字段 %q", name)
	}
	return m[1]
}

// TestRouter_FullOIDCCodeFlowAndRefreshReuse 验证完整 HTTP 端到端授权码流程、PKCE、JWKS 验签、UserInfo、刷新轮换与重用检测。
// TestRouter_FullOIDCCodeFlowAndRefreshReuse 从 HTTP 层跟踪授权、换码和刷新，最后观察重用后的凭据状态。
func TestRouter_FullOIDCCodeFlowAndRefreshReuse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := dao.Open(ctx, filepath.Join(dir, "e2e.db"))
	if err != nil {
		t.Fatalf("打开 SQLite 失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close(context.Background()) })

	now := time.Unix(1700000000, 0).UTC()
	if err := st.Initialize(ctx); err != nil {
		t.Fatalf("初始化失败: %v", err)
	}
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成 RSA 密钥失败: %v", err)
	}
	jwks, err := oidc.BuildJWKS(&privKey.PublicKey, nil)
	if err != nil {
		t.Fatalf("构建 JWKS 失败: %v", err)
	}
	j, err := journal.Open(filepath.Join(dir, "actions.log"))
	if err != nil {
		t.Fatalf("打开处置日志失败: %v", err)
	}

	var mailMu sync.Mutex
	var lastMail mailer.Message
	dnsRecords := map[string][]string{}
	svcs, err := service.NewServices(ctx, st, service.Options{
		External:          map[string]config.ExternalClient{"github": {ID: "mock-client", Secret: "mock-secret"}, "gitee": {ID: "mock-ge", Secret: "mock-secret"}},
		ExternalTransport: routerOAuthTransport{},
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			return dnsRecords[name], nil
		},
		Issuer:               "https://id.example.org",
		TermsVersion:         "2026-v1",
		PrivacyPolicyVersion: "2026-p1",
		AllowRegistration:    true,
		EnableOfflineAccess:  true,
		RequireNonce:         true,
		BcryptCost:           4,
		BcryptMaxConcurrency: 4,
		EmailMode:            config.EmailModeVerified,
		SigningKey:           privKey,
		PrivacyKeys:          config.PrivacyKeyRing{Active: "v1", Keys: map[string][]byte{"v1": make([]byte, 32)}},
		EmailHMACKey:         make([]byte, 32),
		Journal:              j,
		SendMail: func(_ context.Context, msg mailer.Message) error {
			mailMu.Lock()
			defer mailMu.Unlock()
			lastMail = msg
			return nil
		},
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("初始化 Services 失败: %v", err)
	}

	h, err := controller.New(controller.Config{
		Issuer:               "https://id.example.org",
		TermsVersion:         "2026-v1",
		PrivacyPolicyVersion: "2026-p1",
		AllowRegistration:    true,
		EnableOfflineAccess:  true,
		TrustedProxyCIDRs:    []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		JWKS:                 jwks,
		Services:             svcs,
		WebFS:                web.FS,
		Clock:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("初始化 Handler 失败: %v", err)
	}
	app := New(h)

	remoteAddr := "198.51.100.10:12345"
	doReq := func(req *http.Request, jar cookieJar) *httptest.ResponseRecorder {
		req.RemoteAddr = remoteAddr
		if jar != nil {
			jar.attach(req)
		}
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if jar != nil {
			jar.absorb(rec.Result())
		}
		return rec
	}

	// 1. 验证 Discovery 忽略伪造 Host 头，并声明 offline_access 与 refresh_token。
	reqDisc := httptest.NewRequest(http.MethodGet, "https://evil.example.net/.well-known/openid-configuration", nil)
	recDisc := doReq(reqDisc, nil)
	if recDisc.Code != http.StatusOK {
		t.Fatalf("Discovery 状态码=%d", recDisc.Code)
	}
	var disc map[string]any
	if err := json.Unmarshal(recDisc.Body.Bytes(), &disc); err != nil {
		t.Fatalf("解析 Discovery JSON 失败: %v", err)
	}
	if disc["issuer"] != "https://id.example.org" {
		t.Fatalf("Discovery issuer 受到 Host 污染: %v", disc["issuer"])
	}

	// 2. HEAD 不启动流程，POST 必须提供表单。
	if rec := doReq(httptest.NewRequest(http.MethodHead, "/authorize", nil), nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD /authorize 应返回 405，实际 %d", rec.Code)
	}
	if rec := doReq(httptest.NewRequest(http.MethodPost, "/authorize", nil), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("无表单的 POST /authorize 应返回 400，实际 %d", rec.Code)
	}

	// 3. CLI 引导管理员、完成邮箱验证并在后台登记 RP。
	if err := svcs.Account.BootstrapAdmin(ctx, service.BootstrapInput{Username: "owner", Password: "owner-password-123"}); err != nil {
		t.Fatalf("BootstrapAdmin 失败: %v", err)
	}
	jar := cookieJar{}
	initReq := httptest.NewRequest(http.MethodPost, "https://id.example.org/browser/init", nil)
	initReq.Header.Set("Origin", "https://id.example.org")
	initReq.Header.Set("X-Ginkgo-Browser-Init", "1")
	if rec := doReq(initReq, jar); rec.Code != http.StatusNoContent {
		t.Fatalf("POST /browser/init 状态码=%d", rec.Code)
	}

	// 登录获取 setup_only 会话 -> 发送并确认邮箱验证码 -> 重新完整登录。
	recLoginGet := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/login", nil), jar)
	if got := recLoginGet.Header().Get("Referrer-Policy"); got != "strict-origin" {
		t.Fatalf("登录表单必须保留浏览器的同源信息，Referrer-Policy=%q", got)
	}
	loginCSRF := extractInputValue(t, recLoginGet.Body.String(), "csrf")
	t.Run("第三方登录注册与回调", func(t *testing.T) {
		testExternalHTTP(t, doReq, jar, loginCSRF)
	})
	postLogin := func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", strings.NewReader(form.Encode()))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return doReq(req, jar)
	}

	if old := postLogin(url.Values{"username": {"owner"}, "password": {"owner-password-123"}, "csrf": {loginCSRF}}); old.Code != 403 {
		t.Fatalf("单步登录返回 %d", old.Code)
	}
	ownerForm := func(csrf, password string) url.Values {
		page := postLogin(url.Values{"username": {"owner"}, "step": {"identify"}, "csrf": {csrf}})
		return url.Values{"username": {"owner"}, "password": {password}, "csrf": {csrf}, "step": {"authenticate"}, "method": {"password"}, "identity_proof": {extractInputValue(t, page.Body.String(), "identity_proof")}}
	}
	loginForm := ownerForm(loginCSRF, "owner-password-123")
	reqLoginPost := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", strings.NewReader(loginForm.Encode()))
	reqLoginPost.Header.Set("Origin", "https://id.example.org")
	reqLoginPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLoginPost := doReq(reqLoginPost, jar)
	if recLoginPost.Code != http.StatusSeeOther || recLoginPost.Header().Get("Location") != "/account/email" {
		t.Fatalf("未验证邮箱管理员登录应跳转 /account/email: code=%d loc=%q", recLoginPost.Code, recLoginPost.Header().Get("Location"))
	}

	recEmailGet := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/account/email", nil), jar)
	sendForm := url.Values{"action": {"send"}, "email": {"owner@example.org"}, "current_password": {"owner-password-123"}, "csrf": {extractInputValue(t, recEmailGet.Body.String(), "csrf")}}
	reqSend := httptest.NewRequest(http.MethodPost, "https://id.example.org/account/email", strings.NewReader(sendForm.Encode()))
	reqSend.Header.Set("Origin", "https://id.example.org")
	reqSend.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recSend := doReq(reqSend, jar)
	if recSend.Code != http.StatusSeeOther {
		t.Fatalf("发送邮箱验证码失败: code=%d body=%s", recSend.Code, recSend.Body.String())
	}
	uSend, _ := url.Parse(recSend.Header().Get("Location"))
	chHandle := uSend.Query().Get("ch")
	recEmailConfirm := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org"+uSend.String(), nil), jar)
	mailMu.Lock()
	codeMatch := regexp.MustCompile(`验证码：(\d{8})`).FindStringSubmatch(lastMail.Body)
	mailMu.Unlock()
	if len(codeMatch) != 2 {
		t.Fatalf("未收到 8 位验证码邮件")
	}

	confirmForm := url.Values{"action": {"confirm"}, "email_challenge": {chHandle}, "email_code": {codeMatch[1]}, "csrf": {extractInputValue(t, recEmailConfirm.Body.String(), "csrf")}}
	reqConfirm := httptest.NewRequest(http.MethodPost, "https://id.example.org/account/email", strings.NewReader(confirmForm.Encode()))
	reqConfirm.Header.Set("Origin", "https://id.example.org")
	reqConfirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if rec := doReq(reqConfirm, jar); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("确认邮箱失败: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 重新完整登录获得管理员正式会话。
	recLogin2 := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/login", nil), jar)
	if !strings.Contains(recLogin2.Body.String(), "data-browser-ready") {
		t.Fatal("已初始化的登录页应允许清理标签页初始化标记")
	}
	identify := url.Values{"step": {"identify"}, "username": {"owner"}, "csrf": {extractInputValue(t, recLogin2.Body.String(), "csrf")}}
	choices := postLogin(identify)
	if choices.Code != http.StatusOK || !strings.Contains(choices.Body.String(), "使用动态验证码") ||
		!strings.Contains(choices.Body.String(), "使用通行密钥") {
		t.Fatalf("用户名步骤未显示登录选项: %d", choices.Code)
	}
	loginForm2 := url.Values{"step": {"authenticate"}, "method": {"password"}, "username": {"other"},
		"password": {"owner-password-123"}, "csrf": {extractInputValue(t, choices.Body.String(), "csrf")},
		"identity_proof": {extractInputValue(t, choices.Body.String(), "identity_proof")}}
	if rec := postLogin(loginForm2); rec.Code != http.StatusForbidden {
		t.Fatalf("登录证明未绑定用户名: %d", rec.Code)
	}
	loginForm2.Set("username", "owner")
	reqLoginPost2 := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", strings.NewReader(loginForm2.Encode()))
	reqLoginPost2.Header.Set("Origin", "https://id.example.org")
	reqLoginPost2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLoginPost2.Header.Set("X-Real-IP", "203.0.113.55")
	if rec := doReq(reqLoginPost2, jar); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account" {
		t.Fatalf("验证后登录失败: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/account/email?ch=bad", nil), jar); rec.Code != http.StatusBadRequest {
		t.Fatalf("邮箱管理应拒绝无效挑战句柄: %d", rec.Code)
	}

	settings := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/account/login-methods", nil), jar)
	if settings.Code != http.StatusOK || !strings.Contains(settings.Body.String(), `value="totp-begin"`) || !strings.Contains(settings.Body.String(), "添加通行密钥") ||
		!strings.Contains(settings.Body.String(), "生成恢复码") {
		t.Fatalf("登录方式设置页未正确渲染: %d", settings.Code)
	}

	postSettings := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://id.example.org/account/login-methods", strings.NewReader(values.Encode()))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return doReq(req, jar)
	}
	settingsCSRF := extractInputValue(t, settings.Body.String(), "csrf")
	// 管理员可设置第三方登录的二次验证。
	adminSetup := postSettings(url.Values{"csrf": {settingsCSRF}, "action": {"totp-begin"}, "current_password": {"owner-password-123"}})
	if adminSetup.Code != http.StatusOK || !strings.Contains(adminSetup.Body.String(), `value="totp-finish"`) {
		t.Fatalf("管理员应能设置二次验证，实际状态码: %d", adminSetup.Code)
	}

	// 普通账号可以正常展示动态验证码二维码并在输错验证码时保留设置流程。
	if _, err := svcs.Account.CreateUser(ctx, service.CreateUserInput{Username: "totp-user", Password: "totp-user-password-123"}); err != nil {
		t.Fatalf("创建普通测试用户失败: %v", err)
	}
	totpUser, err := st.UserByUsername(ctx, "totp-user")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertUserEmail(ctx, model.UserEmail{
		UserID: totpUser.ID, BindingID: [16]byte{9}, Address: "totp-user@example.org", Domain: "example.org",
		PolicyVersion: "policy-v1", VerifiedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	userJar := cookieJar{}
	reqUserInit := httptest.NewRequest(http.MethodPost, "https://id.example.org/browser/init", nil)
	reqUserInit.Header.Set("Origin", "https://id.example.org")
	reqUserInit.Header.Set("X-Ginkgo-Browser-Init", "1")
	if rec := doReq(reqUserInit, userJar); rec.Code != http.StatusNoContent {
		t.Fatalf("普通用户初始化浏览器失败: %d", rec.Code)
	}
	loginUser := func() {
		t.Helper()
		userLoginPage := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/login", nil), userJar)
		reqUserIdent := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", strings.NewReader(url.Values{
			"csrf": {extractInputValue(t, userLoginPage.Body.String(), "csrf")}, "step": {"identify"}, "username": {"totp-user"},
		}.Encode()))
		reqUserIdent.Header.Set("Origin", "https://id.example.org")
		reqUserIdent.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		userAuthPage := doReq(reqUserIdent, userJar)
		reqUserLogin := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", strings.NewReader(url.Values{
			"csrf": {extractInputValue(t, userAuthPage.Body.String(), "csrf")}, "step": {"authenticate"}, "method": {"password"},
			"username": {"totp-user"}, "identity_proof": {extractInputValue(t, userAuthPage.Body.String(), "identity_proof")},
			"password": {"totp-user-password-123"},
		}.Encode()))
		reqUserLogin.Header.Set("Origin", "https://id.example.org")
		reqUserLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if rec := doReq(reqUserLogin, userJar); rec.Code != http.StatusSeeOther {
			t.Fatalf("普通用户登录失败: %d", rec.Code)
		}
	}
	loginUser()
	// 策略变更先使旧会话失效；用新会话单独验证受保护账号的页面权限。
	if err := st.UpdateAccountPolicy(ctx, totpUser, "protect", now.Unix()); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(httptest.NewRequest("GET", "https://id.example.org/account/password", nil), userJar); rec.Code != 303 || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatal("保护后旧会话仍可用", rec.Code, rec.Header().Get("Location"))
	}
	loginUser()
	for _, path := range []string{"/account/password", "/account/email", "/account/username", "/account/login-methods", "/admin/users", "/admin/audit"} {
		if rec := doReq(httptest.NewRequest("GET", "https://id.example.org"+path, nil), userJar); rec.Code != 403 {
			t.Fatalf("未拒绝 %s: %d", path, rec.Code)
		}
	}
	totpUser.PolicyRevision++
	if err := st.UpdateAccountPolicy(ctx, totpUser, "unprotect", now.Unix()); err != nil {
		t.Fatal(err)
	}
	loginUser()
	userSettings := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/account/login-methods", nil), userJar)
	if !strings.Contains(userSettings.Body.String(), `value="totp-begin"`) {
		t.Fatal("普通账号应可设置动态验证码")
	}
	userSettingsCSRF := extractInputValue(t, userSettings.Body.String(), "csrf")
	postUserSettings := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://id.example.org/account/login-methods", strings.NewReader(values.Encode()))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return doReq(req, userJar)
	}
	setup := postUserSettings(url.Values{"csrf": {userSettingsCSRF}, "action": {"totp-begin"}, "current_password": {"totp-user-password-123"}})
	if setup.Code != http.StatusOK || !strings.Contains(setup.Body.String(), `src="data:image/png;base64,`) ||
		!strings.Contains(setup.Header().Get("Content-Security-Policy"), "img-src data:") ||
		setup.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("二维码页未正确渲染或未禁用缓存: %d", setup.Code)
	}
	enrollmentChallenge := extractInputValue(t, setup.Body.String(), "challenge")
	retry := postUserSettings(url.Values{"csrf": {userSettingsCSRF}, "action": {"totp-finish"}, "challenge": {enrollmentChallenge}, "code": {"invalid"}})
	if retry.Code != http.StatusBadRequest || !strings.Contains(retry.Body.String(), "验证码不匹配") ||
		extractInputValue(t, retry.Body.String(), "challenge") != enrollmentChallenge {
		t.Fatalf("输错验证码后未保留设置流程: %d", retry.Code)
	}

	accountURL := "https://id.example.org/account"
	recAccount := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), jar)
	if policy := recAccount.Header().Get("Content-Security-Policy"); !strings.Contains(policy, "form-action 'self' https://github.com https://gitee.com") {
		t.Fatal("账户页 CSP 拦截了第三方授权", policy)
	}
	for _, label := range []string{"管理员工具", "绑定 GitHub", "/admin/users", "/admin/audit", "#external"} {
		if !strings.Contains(recAccount.Body.String(), label) {
			t.Fatalf("缺少管理员入口 %s", label)
		}
	}
	if body := recAccount.Body.String(); recAccount.Code != http.StatusOK ||
		!strings.Contains(body, `id="account-subject">066001</code>`) || !strings.Contains(body, "198.51.100.10") ||
		strings.Contains(body, "203.0.113.55") || !strings.Contains(body, "暂无记录") {
		t.Fatalf("首次正式登录应显示用户 ID、直连 IP 和上次登录空状态: code=%d", recAccount.Code)
	}

	t.Run("管理员绑定与回调二次验证", func(t *testing.T) {
		testAdminExternalHTTP(t, doReq, jar, recAccount.Body.String())
	})
	now = now.Add(time.Minute)
	remoteAddr = "192.0.2.8:12345"
	for _, password := range []string{"wrong-password", "owner-password-123"} {
		recLogin := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/login?reauth=1", nil), jar)
		form := ownerForm(extractInputValue(t, recLogin.Body.String(), "csrf"), password)
		req := httptest.NewRequest(http.MethodPost, "https://id.example.org/login", strings.NewReader(form.Encode()))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Real-IP", "2001:db8::1")
		wantStatus := http.StatusSeeOther
		if password == "wrong-password" {
			req.Header.Set("X-Real-IP", "2001:db8::2")
			wantStatus = http.StatusUnauthorized
		}
		if rec := doReq(req, jar); rec.Code != wantStatus {
			t.Fatalf("再次登录状态码 = %d, 期望 %d", rec.Code, wantStatus)
		}
	}
	remoteAddr = "198.51.100.10:12345"
	recAccount = doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), jar)
	if body := recAccount.Body.String(); recAccount.Code != http.StatusOK ||
		!strings.Contains(body, "198.51.100.10") || !strings.Contains(body, "2001:db8::1") ||
		strings.Contains(body, "2001:db8::2") || strings.Contains(body, "暂无记录") {
		t.Fatalf("两次成功登录应保留完整 IP，排除认证失败的请求: code=%d", recAccount.Code)
	}

	for _, path := range []string{"/", "/login"} {
		rec := doReq(httptest.NewRequest("GET", "https://id.example.org"+path, nil), jar)
		if rec.Code != 303 || rec.Header().Get("Location") != "/account" {
			t.Fatalf("已登录访问 %s 未跳转", path)
		}
	}
	for _, path := range []string{"/admin/users", "/admin/audit"} {
		rec := doReq(httptest.NewRequest("GET", "https://id.example.org"+path, nil), jar)
		if rec.Code != 200 {
			t.Fatalf("管理入口 %s: %d", path, rec.Code)
		}
		if path == "/admin/users" {
			managed := regexp.MustCompile(`href="/admin/users/([0-9]+)#manage"`).FindStringSubmatch(rec.Body.String())
			if len(managed) != 2 || managed[1] == "066001" {
				t.Fatal("用户状态入口不正确")
			}
			target := doReq(httptest.NewRequest("GET", "https://id.example.org/admin/users/"+managed[1], nil), jar)
			for _, field := range []string{`id="manage"`, `value="disable"`, `value="revoke-sessions"`, "value=\"close\"", "value=\"delete\"", "name=\"confirm\"", `name="reason"`} {
				if !strings.Contains(target.Body.String(), field) {
					t.Fatalf("缺少管理字段 %s", field)
				}
			}
			_, part, _ := strings.Cut(target.Body.String(), "id=\"manage\"")
			for _, action := range []string{"delete", "promote"} {
				form := url.Values{"action": {action}, "confirm": {"wrong"}, "reason": {"测试"}}
				for _, key := range []string{"csrf", "revision", "clients"} {
					form.Set(key, extractInputValue(t, part, key))
				}
				req := httptest.NewRequest("POST", "https://id.example.org/admin/users/"+managed[1]+"/manage", strings.NewReader(form.Encode()))
				req.Header.Set("Origin", "https://id.example.org")
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if res := doReq(req, jar); res.Code != 400 {
					t.Fatalf("未拒绝错误确认 %s %d", action, res.Code)
				}
			}
			match := regexp.MustCompile(`href="/admin/users/([0-9]+)"`).FindStringSubmatch(rec.Body.String())
			if len(match) != 2 {
				t.Fatal("缺少账号详情链接")
			}
			detail := doReq(httptest.NewRequest("GET", "https://id.example.org/admin/users/"+match[1], nil), jar)
			if detail.Code != 200 || !strings.Contains(detail.Body.String(), "账号详情") {
				t.Fatal("账号详情加载失败")
			}
		}
	}
	for _, item := range []struct{ page, path, mime string }{{"/account", "/account/export", "application/zip"}, {"/admin/users", "/admin/users/export", "text/csv"}} {
		rec := doReq(httptest.NewRequest("GET", "https://id.example.org"+item.page, nil), jar)
		_, part, found := strings.Cut(rec.Body.String(), `action="`+item.path+`"`)
		if !found {
			t.Fatalf("未找到下载表单 %s", item.path)
		}
		form := url.Values{"csrf": {extractInputValue(t, part, "csrf")}, "password": {"owner-password-123"}}
		req := httptest.NewRequest("POST", "https://id.example.org"+item.path, strings.NewReader(form.Encode()))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		download := doReq(req, jar)
		if download.Code != 200 || !strings.HasPrefix(download.Header().Get("Content-Type"), item.mime) || !strings.Contains(download.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("下载 %s: %d", item.path, download.Code)
		}
	}
	// 通过管理页面读取 API CSRF，验证重复键 JSON 被拒绝，并创建 RP。
	recAdminPage := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/admin/clients", nil), jar)
	if strings.Contains(recAdminPage.Body.String(), "新增 RP") || !strings.Contains(recAdminPage.Body.String(), `href="/account/apps"`) {
		t.Fatal("管理页应引导到我的接入申请")
	}
	if rec := doReq(httptest.NewRequest("POST", "https://id.example.org/admin/clients", nil), jar); rec.Code != 405 {
		t.Fatalf("管理页旧建站入口仍可提交: %d", rec.Code)
	}
	apiCSRFMatch := regexp.MustCompile(`id="admin-api-csrf">([^<]+)</code>`).FindStringSubmatch(recAdminPage.Body.String())
	if len(apiCSRFMatch) != 2 {
		t.Fatalf("管理页未输出 API CSRF")
	}
	apiCSRF := apiCSRFMatch[1]

	dupJSON := `{"name":"A","name":"B","redirect_uris":["https://app.example.org/cb"]}`
	reqDup := httptest.NewRequest(http.MethodPost, "https://id.example.org/admin/api/clients", strings.NewReader(dupJSON))
	reqDup.Header.Set("Origin", "https://id.example.org")
	reqDup.Header.Set("Content-Type", "application/json")
	reqDup.Header.Set("X-CSRF-Token", apiCSRF)
	if rec := doReq(reqDup, jar); rec.Code != http.StatusBadRequest {
		t.Fatalf("重复 JSON 键应返回 400，实际 %d", rec.Code)
	}

	createJSON := `{"name":"Demo RP","redirect_uris":["https://app.example.org/callback"],"purpose":"登录演示"}`
	reqCreate := httptest.NewRequest(http.MethodPost, "https://id.example.org/admin/api/clients", strings.NewReader(createJSON))
	reqCreate.Header.Set("Origin", "https://id.example.org")
	reqCreate.Header.Set("Content-Type", "application/json")
	reqCreate.Header.Set("X-CSRF-Token", apiCSRF)
	recCreate := doReq(reqCreate, jar)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("创建 RP 失败: code=%d body=%s", recCreate.Code, recCreate.Body.String())
	}
	var rpResp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(recCreate.Body.Bytes(), &rpResp); err != nil {
		t.Fatalf("解析创建 RP 响应失败: %v", err)
	}

	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"DELETE", "/" + rpResp.ClientID, "{}", 400}, {"POST", "/" + rpResp.ClientID + "/rotate-secret", "{}", 400}, {"POST", "", strings.Repeat(" ", 17000), 413},
	} {
		req := httptest.NewRequest(tc.method, "https://id.example.org/admin/api/clients"+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", apiCSRF)
		if got := doReq(req, jar).Code; got != tc.want {
			t.Errorf("%s %s 返回 %d", tc.method, tc.path, got)
		}
	}
	// 4. 发起 GET /authorize（带 PKCE S256 + offline_access + prompt=consent）-> 同意页 -> 回调拿到 code。
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := oidc.ComputeS256Challenge(verifier)
	authQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {rpResp.ClientID},
		"redirect_uri":          {"https://app.example.org/callback"},
		"scope":                 {"openid profile offline_access"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"rp-state-1"},
		"nonce":                 {"rp-nonce-1"},
		"prompt":                {"consent"},
	}
	recAuth := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/authorize?"+authQuery.Encode(), nil), jar)
	if recAuth.Code != http.StatusSeeOther || !strings.HasPrefix(recAuth.Header().Get("Location"), "/consent?tx=") {
		t.Fatalf("已登录请求应跳转同意页: code=%d loc=%q", recAuth.Code, recAuth.Header().Get("Location"))
	}
	recConsentGet := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org"+recAuth.Header().Get("Location"), nil), jar)
	if strings.Contains(recConsentGet.Header().Get("Content-Security-Policy"), "form-action") {
		t.Error("同意页 CSP 必须省略 form-action 以允许跨源 303 跳转至 RP 回调")
	}
	cHTML := recConsentGet.Body.String()
	consentForm := url.Values{
		"csrf":                    {extractInputValue(t, cHTML, "csrf")},
		"tx":                      {extractInputValue(t, cHTML, "tx")},
		"snapshot_notice_version": {extractInputValue(t, cHTML, "snapshot_notice_version")},
		"snapshot_policy_version": {extractInputValue(t, cHTML, "snapshot_policy_version")},
		"snapshot_revision":       {extractInputValue(t, cHTML, "snapshot_revision")},
		"snapshot_scope":          {extractInputValue(t, cHTML, "snapshot_scope")},
		"decision":                {"allow"},
		"offline_decision":        {"allow"},
	}
	reqConsentPost := httptest.NewRequest(http.MethodPost, "https://id.example.org/consent", strings.NewReader(consentForm.Encode()))
	reqConsentPost.Header.Set("Origin", "https://id.example.org")
	reqConsentPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recConsentPost := doReq(reqConsentPost, jar)
	if recConsentPost.Code != http.StatusSeeOther {
		t.Fatalf("提交同意失败: code=%d body=%s", recConsentPost.Code, recConsentPost.Body.String())
	}
	cbURL, err := url.Parse(recConsentPost.Header().Get("Location"))
	if err != nil || cbURL.Host != "app.example.org" || cbURL.Query().Get("state") != "rp-state-1" || cbURL.Query().Get("code") == "" {
		t.Fatalf("回调 Location 异常: %q", recConsentPost.Header().Get("Location"))
	}
	authCode := cbURL.Query().Get("code")

	// 5. RP 后端调用 POST /token 换码，验证 no-store 头并用 /jwks.json 公钥验签 RS256 ID Token。
	basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(rpResp.ClientID)+":"+url.QueryEscape(rpResp.ClientSecret)))
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"redirect_uri":  {"https://app.example.org/callback"},
		"code_verifier": {verifier},
	}
	reqTok := httptest.NewRequest(http.MethodPost, "https://id.example.org/token", strings.NewReader(tokForm.Encode()))
	reqTok.Header.Set("Authorization", basicAuth)
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTok := doReq(reqTok, nil)
	if recTok.Code != http.StatusOK || recTok.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("换码失败: code=%d cc=%q body=%s", recTok.Code, recTok.Header().Get("Cache-Control"), recTok.Body.String())
	}
	var tok1 api.TokenResult
	if err := json.Unmarshal(recTok.Body.Bytes(), &tok1); err != nil {
		t.Fatalf("解析 token 响应失败: %v", err)
	}
	verifyIDTokenViaJWKS(t, app, tok1.IDToken, rpResp.ClientID, "rp-nonce-1", now.Unix())

	// 6. GET 与空 body POST /userinfo 均返回正确声明。
	reqUI := httptest.NewRequest(http.MethodPost, "https://id.example.org/userinfo", nil)
	reqUI.Header.Set("Authorization", "bEaReR   "+tok1.AccessToken)
	recUI := doReq(reqUI, nil)
	if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), `"preferred_username":"owner"`) ||
		!strings.Contains(recUI.Body.String(), `"sub":"066001"`) ||
		strings.Contains(recUI.Body.String(), "2001:db8::1") || strings.Contains(recUI.Body.String(), "198.51.100.10") {
		t.Fatalf("POST /userinfo 失败: code=%d body=%s", recUI.Code, recUI.Body.String())
	}

	// 7. 刷新轮换 + 重用检测。
	refForm1 := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok1.RefreshToken}, "scope": {""}}
	reqRef1 := httptest.NewRequest(http.MethodPost, "https://id.example.org/token", strings.NewReader(refForm1.Encode()))
	reqRef1.Header.Set("Authorization", basicAuth)
	reqRef1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRef1 := doReq(reqRef1, nil)
	if recRef1.Code != http.StatusOK {
		t.Fatalf("首次刷新失败: code=%d body=%s", recRef1.Code, recRef1.Body.String())
	}
	var tok2 api.TokenResult
	if err := json.Unmarshal(recRef1.Body.Bytes(), &tok2); err != nil || tok2.Scope != tok1.Scope || tok2.IDToken != "" || tok2.RefreshToken == "" || tok2.RefreshToken == tok1.RefreshToken {
		t.Fatal("刷新结果未保持原范围或轮换凭据")
	}
	t.Run("令牌撤销复核客户端归属", func(t *testing.T) {
		other := httptest.NewRequest(http.MethodPost, "https://id.example.org/admin/api/clients", strings.NewReader(createJSON))
		other.Header.Set("Origin", "https://id.example.org")
		other.Header.Set("Content-Type", "application/json")
		other.Header.Set("X-CSRF-Token", apiCSRF)
		created := doReq(other, jar)
		otherRP := rpResp
		if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &otherRP) != nil || otherRP.ClientID == rpResp.ClientID {
			t.Fatalf("创建第二个 RP 失败: %d", created.Code)
		}
		revoke := func(cid, secret, token string) int {
			form := url.Values{"token": {token}}
			req := httptest.NewRequest(http.MethodPost, "https://id.example.org/revoke", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(url.QueryEscape(cid), url.QueryEscape(secret))
			return doReq(req, nil).Code
		}
		userInfo := func(access string) int {
			req := httptest.NewRequest(http.MethodGet, "https://id.example.org/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+access)
			return doReq(req, nil).Code
		}
		if got := revoke(rpResp.ClientID, "incorrect-secret", tok1.AccessToken); got != http.StatusUnauthorized {
			t.Fatalf("无效客户端凭据应返回 401，实际 %d", got)
		}
		if got := revoke(otherRP.ClientID, otherRP.ClientSecret, tok1.AccessToken); got != http.StatusOK || userInfo(tok1.AccessToken) != http.StatusOK {
			t.Fatalf("其他 RP 撤销请求不能影响原令牌，实际 %d", got)
		}
		for range 2 {
			if got := revoke(rpResp.ClientID, rpResp.ClientSecret, tok1.AccessToken); got != http.StatusOK {
				t.Fatalf("所属 RP 的重复撤销应返回 200，实际 %d", got)
			}
		}
		if userInfo(tok1.AccessToken) != http.StatusUnauthorized || userInfo(tok2.AccessToken) != http.StatusOK {
			t.Fatal("撤销 Access Token 只应影响该令牌")
		}
	})

	// 重用已轮换的 tok1.RefreshToken -> 必须 400 invalid_grant 且撤销 tok2。
	reqReuse := httptest.NewRequest(http.MethodPost, "https://id.example.org/token", strings.NewReader(refForm1.Encode()))
	reqReuse.Header.Set("Authorization", basicAuth)
	reqReuse.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recReuse := doReq(reqReuse, nil)
	if recReuse.Code != http.StatusBadRequest || !strings.Contains(recReuse.Body.String(), `"invalid_grant"`) {
		t.Fatalf("重用旧刷新令牌应返回 400 invalid_grant: code=%d body=%s", recReuse.Code, recReuse.Body.String())
	}

	reqUIAfter := httptest.NewRequest(http.MethodGet, "https://id.example.org/userinfo", nil)
	reqUIAfter.Header.Set("Authorization", "Bearer "+tok2.AccessToken)
	if rec := doReq(reqUIAfter, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("重用触发撤销后新 Access Token 必须返回 401，实际 %d", rec.Code)
	}

	t.Run("授权表单与并行浏览器流程", func(t *testing.T) {
		verifyAuthorizationPost(t, doReq, jar, authQuery)
	})

	t.Run("撤回后清空授权，旧令牌与静默登录失效", func(t *testing.T) {
		params, _ := url.ParseQuery(authQuery.Encode())
		params.Set("scope", "openid profile")
		params.Set("prompt", "none")
		getAuthorization := func() *url.URL {
			t.Helper()
			rec := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/authorize?"+params.Encode(), nil), jar)
			location, err := rec.Result().Location()
			if rec.Code != http.StatusSeeOther || err != nil {
				t.Fatalf("授权响应异常: %d", rec.Code)
			}
			return location
		}
		code := getAuthorization().Query().Get("code")
		if code == "" {
			t.Fatal("已有同意时未发放授权码")
		}
		tokForm.Set("code", code)
		req := httptest.NewRequest(http.MethodPost, "https://id.example.org/token", strings.NewReader(tokForm.Encode()))
		req.Header.Set("Authorization", basicAuth)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := doReq(req, nil)
		var response api.TokenResult
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.AccessToken == "" {
			t.Fatalf("换码失败: %d", rec.Code)
		}
		checkUserInfo := func() int {
			req := httptest.NewRequest(http.MethodGet, "https://id.example.org/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+response.AccessToken)
			return doReq(req, nil).Code
		}
		if got := checkUserInfo(); got != http.StatusOK {
			t.Fatalf("撤回前 UserInfo = %d", got)
		}
		revokePath := "/account/consents/" + rpResp.ClientID + "/revoke"
		html := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), jar).Body.String()
		_, form, ok := strings.Cut(html, `action="`+revokePath+`"`)
		if !ok {
			t.Fatal("账户页未显示撤回入口")
		}
		csrf := extractInputValue(t, strings.SplitN(form, "</form>", 2)[0], "csrf")
		req = httptest.NewRequest(http.MethodPost, "https://id.example.org"+revokePath, strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if rec := doReq(req, jar); rec.Code != http.StatusSeeOther {
			t.Fatalf("撤回请求失败: %d", rec.Code)
		}
		if got := checkUserInfo(); got != http.StatusUnauthorized {
			t.Fatalf("撤回后 UserInfo = %d", got)
		}
		if got := getAuthorization().Query().Get("error"); got != "consent_required" {
			t.Fatalf("静默授权结果 = %q", got)
		}
		params.Del("prompt")
		if got := getAuthorization().Path; got != "/consent" {
			t.Fatalf("重新登录应要求用户授权，实际跳转 %q", got)
		}
	})

	t.Run("verified registration and application review", func(t *testing.T) {
		verifyApplicationLifecycle(t, doReq, jar, func() { now = now.Add(time.Minute) }, dnsRecords, func() string {
			mailMu.Lock()
			defer mailMu.Unlock()
			code := regexp.MustCompile(`验证码：(\d{8})`).FindStringSubmatch(lastMail.Body)
			if len(code) != 2 {
				t.Fatal("未收到注册验证码")
			}
			return code[1]
		}, func(id string) {
			application, err := st.ClientApplicationByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.ApproveVerifiedApplication(ctx, id, application.ApplicantID, now.Add(-31*time.Minute).Unix()); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("管理员删除 RP", func(t *testing.T) {
		clientURL := "https://id.example.org/admin/api/clients/" + rpResp.ClientID
		req := httptest.NewRequest(http.MethodDelete, clientURL, nil)
		req.Header.Set("Origin", "https://id.example.org")
		req.Header.Set("X-CSRF-Token", apiCSRF)
		if rec := doReq(req, jar); rec.Code != http.StatusNoContent {
			t.Fatalf("管理员删除 RP = %d", rec.Code)
		}
		if rec := doReq(httptest.NewRequest(http.MethodGet, clientURL, nil), jar); rec.Code != http.StatusNotFound {
			t.Fatalf("已删除 RP 仍可查询，状态 %d", rec.Code)
		}
	})
	t.Run("修改密码并结束既有会话", func(t *testing.T) {
		page := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), jar)
		for _, link := range []string{"/account/password", "/account/username", "/account/email", "/account/login-methods#passkeys", "#account-activity"} {
			if !strings.Contains(page.Body.String(), `href="`+link+`"`) {
				t.Fatalf("找不到账户入口 %s", link)
			}
		}
		passwordURL := accountURL + "/password"
		formPage := doReq(httptest.NewRequest(http.MethodGet, passwordURL, nil), jar)
		if formPage.Code != http.StatusOK {
			t.Fatalf("修改密码页状态码 %d", formPage.Code)
		}
		values := url.Values{
			"csrf": {extractInputValue(t, formPage.Body.String(), "csrf")}, "current_password": {"wrong-password"},
			"new_password": {"another-valid-password"}, "confirm_password": {"another-valid-password"},
		}
		post := func(origin string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, passwordURL, strings.NewReader(values.Encode()))
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return doReq(req, jar)
		}
		if got := post("https://other.example.org").Code; got != http.StatusForbidden {
			t.Fatalf("跨站修改密码未被拒绝: %d", got)
		}
		if got := post("https://id.example.org").Code; got != http.StatusUnauthorized {
			t.Fatalf("错误当前密码未被拒绝: %d", got)
		}
		values.Set("current_password", "owner-password-123")
		oldCookies := cookieJar{}
		for name, cookie := range jar {
			oldCookies[name] = cookie
		}
		if rec := post("https://id.example.org"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?password_changed=1" {
			t.Fatalf("修改密码未跳回登录页: %d", rec.Code)
		}
		if rec := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), oldCookies); rec.Code != http.StatusSeeOther ||
			rec.Header().Get("Location") != "/login" {
			t.Fatalf("改密前的会话仍能访问账户页: %d", rec.Code)
		}
		loginPage := doReq(httptest.NewRequest(http.MethodGet, "https://id.example.org/login", nil), jar)
		login := ownerForm(extractInputValue(t, loginPage.Body.String(), "csrf"), "owner-password-123")
		if rec := postLogin(login); rec.Code != http.StatusUnauthorized {
			t.Fatalf("旧密码仍可登录: %d", rec.Code)
		}
		login.Set("password", "another-valid-password")
		if rec := postLogin(login); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account" {
			t.Fatalf("新密码不能登录: %d", rec.Code)
		}
	})
	t.Run("浏览器登出验证来源和旧会话", func(t *testing.T) {
		page := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), jar)
		_, form, found := strings.Cut(page.Body.String(), `action="/logout"`)
		if !found {
			t.Fatal("账户页缺少登出表单")
		}
		csrf := extractInputValue(t, strings.SplitN(form, "</form>", 2)[0], "csrf")
		post := func(origin, token string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "https://id.example.org/logout", strings.NewReader(url.Values{"csrf": {token}}.Encode()))
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return doReq(req, jar)
		}
		if post("https://other.example.org", csrf).Code != http.StatusForbidden ||
			post("https://id.example.org", "incorrect-csrf").Code != http.StatusForbidden {
			t.Fatal("登出应拒绝跨源请求和错误的 CSRF 值")
		}
		oldCookies := cookieJar{}
		for name, cookie := range jar {
			oldCookies[name] = cookie
		}
		if rec := post("https://id.example.org", csrf); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Fatalf("合法登出应返回登录页: %d", rec.Code)
		}
		if len(jar) >= len(oldCookies) {
			t.Fatal("登出响应应删除会话 Cookie")
		}
		if got := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), oldCookies).Code; got != http.StatusSeeOther {
			t.Fatalf("旧 Cookie 应被重定向到登录页，实际 %d", got)
		}
		if got := doReq(httptest.NewRequest(http.MethodGet, accountURL, nil), userJar).Code; got != http.StatusOK {
			t.Fatalf("另一浏览器不应被登出，实际 %d", got)
		}
	})
}

func verifyAuthorizationPost(t *testing.T, doReq func(*http.Request, cookieJar) *httptest.ResponseRecorder, signedIn cookieJar, base url.Values) {
	t.Helper()
	const issuer = "https://id.example.org"
	post := func(path, body string, jar cookieJar) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, issuer+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://app.example.org")
		return doReq(req, jar)
	}
	form, _ := url.ParseQuery(base.Encode())
	form.Set("scope", "openid profile")
	form.Set("prompt", "none")
	for _, tc := range []struct{ path, form string }{
		{path: "/authorize?state=in-query", form: form.Encode()},
		{path: "/authorize", form: form.Encode() + "&client_id=duplicate"},
	} {
		rec := post(tc.path, tc.form, nil)
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Fatalf("歧义授权表单应在 OP 返回 400，实际 %d", rec.Code)
		}
	}

	start := func(state string, jar cookieJar) string {
		t.Helper()
		form.Set("state", state)
		rec := post("/authorize", form.Encode(), nil)
		resume := rec.Header().Get("Location")
		if rec.Code != http.StatusSeeOther || !strings.HasPrefix(resume, "/authorize/resume?tx=") ||
			rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("跨站表单应先跳转到 OP 续接页，实际 %d", rec.Code)
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, "__Host-ginkgo_flow_") ||
			!cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
			t.Fatal("POST 应仅签发独立的短期流程 Cookie")
		}
		jar.absorb(rec.Result())
		return resume
	}
	resume := func(path string, jar cookieJar) (int, url.Values) {
		t.Helper()
		rec := doReq(httptest.NewRequest(http.MethodGet, issuer+path, nil), jar)
		next, _ := url.Parse(rec.Header().Get("Location"))
		return rec.Code, next.Query()
	}

	// 模拟跨站 POST 无 OP Cookie，303 后恢复 Lax 会话。交错完成多个流程。
	first := start("post-first", signedIn)
	second := start("post-second", signedIn)
	for _, tc := range []struct{ path, state string }{
		{path: second, state: "post-second"},
		{path: first, state: "post-first"},
	} {
		code, values := resume(tc.path, signedIn)
		if code != http.StatusSeeOther || values.Get("state") != tc.state || values.Get("code") == "" || values.Get("iss") != issuer {
			t.Fatalf("续接应沿用登录和授权并携带 RFC 9207 iss，实际 HTTP %d values=%v", code, values)
		}
		if code, _ := resume(tc.path, signedIn); code != http.StatusBadRequest {
			t.Fatalf("已完成授权不能再次续接，实际 HTTP %d", code)
		}
	}

	anonymous := cookieJar{}
	path := start("anonymous", anonymous)
	code, values := resume(path, anonymous)
	if code != http.StatusSeeOther || values.Get("error") != "login_required" || values.Get("state") != "anonymous" || values.Get("iss") != issuer {
		t.Fatalf("无会话的 prompt=none 应直接返回协议错误并携带 iss，实际 HTTP %d values=%v", code, values)
	}
}

func verifyIDTokenViaJWKS(t *testing.T, app http.Handler, idToken, wantAud, wantNonce string, now int64) {
	t.Helper()
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://id.example.org/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("获取 /jwks.json 失败: %d", rec.Code)
	}
	var jwks oidc.JWKS
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) == 0 {
		t.Fatalf("解析 JWKS 失败: %v", err)
	}

	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		t.Fatalf("ID Token 格式非法")
	}
	hdrBytes, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var hdr map[string]string
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr["alg"] != "RS256" || hdr["kid"] == "" || hdr["typ"] != "JWT" {
		t.Fatal("ID Token 签名头不符")
	}

	var pub *rsa.PublicKey
	for _, k := range jwks.Keys {
		if k.KeyID == hdr["kid"] && k.Use == "sig" && k.KeyType == "RSA" && k.Algorithm == "RS256" {
			nBytes, _ := base64.RawURLEncoding.DecodeString(k.Modulus)
			eBytes, _ := base64.RawURLEncoding.DecodeString(k.Exponent)
			pub = &rsa.PublicKey{
				N: new(big.Int).SetBytes(nBytes),
				E: int(new(big.Int).SetBytes(eBytes).Int64()),
			}
		}
	}
	if pub == nil {
		t.Fatalf("未在 JWKS 中找到 kid=%q", hdr["kid"])
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("ID Token RS256 验签失败: %v", err)
	}

	payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims oidc.IDClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Issued != now || claims.Expires != now+model.IDTokenTTL || claims.AuthTime <= 0 || claims.AuthTime > claims.Issued {
		t.Fatal("ID Token 时间声明不符")
	}
	if claims.Issuer != "https://id.example.org" || claims.Subject != "066001" || len(claims.Audience) != 1 ||
		claims.Audience[0] != wantAud || claims.Nonce != wantNonce {
		t.Fatalf("ID Token claims 不符: %+v", claims)
	}
}

type routerOAuthTransport struct{}

func (routerOAuthTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	data := map[string]string{
		"https://gitee.com/oauth/token":               `{"access_token":"fixture"}`,
		"https://gitee.com/api/v5/user":               `{"id":53,"login":"external_admin"}`,
		"https://github.com/login/oauth/access_token": `{"access_token":"mock"}`,
		"https://api.github.com/user":                 `{"id":52,"login":"oauth_tester"}`,
		"https://api.github.com/user/emails":          `[{"primary":true,"verified":true,"email":"oauth-test@example.org"}]`,
	}[r.URL.String()]
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
}

func testExternalHTTP(t *testing.T, do func(*http.Request, cookieJar) *httptest.ResponseRecorder, jar cookieJar, csrf string) {
	isolated := cookieJar{}
	for k, v := range jar {
		isolated[k] = v
	}
	const origin = "https://id.example.org"
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+path, strings.NewReader(v.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return do(r, isolated)
	}
	start := post("/login", url.Values{"step": {"external"}, "provider": {"github"}, "csrf": {csrf}})
	loc, err := url.Parse(start.Header().Get("Location"))
	if err != nil || start.Code != 303 || loc.Host != "github.com" {
		t.Fatal("发起失败", start.Code)
	}
	callback := origin + "/auth/github/callback?code=test&state=" + url.QueryEscape(loc.Query().Get("state"))
	confirm := do(httptest.NewRequest("GET", callback, nil), isolated)
	if confirm.Code != 200 || !strings.Contains(confirm.Body.String(), "oauth-test@example.org") {
		t.Fatal("回调失败", confirm.Code)
	}
	v := url.Values{"terms": {"on"}, "age": {"on"}}
	for _, k := range []string{"handle", "provider", "csrf"} {
		v.Set(k, extractInputValue(t, confirm.Body.String(), k))
	}
	if result := post("/auth/confirm", v); result.Code != 303 || result.Header().Get("Location") != "/account" {
		t.Fatal("确认注册失败", result.Code)
	}
	account := do(httptest.NewRequest("GET", origin+"/account", nil), isolated)
	if strings.Contains(account.Body.String(), "管理员工具") {
		t.Fatal("普通用户看到了管理入口")
	}
	if do(httptest.NewRequest("GET", origin+"/admin/users", nil), isolated).Code == 200 {
		t.Fatal("普通用户能进入管理页面")
	}
	if account.Code != 200 || !strings.Contains(account.Body.String(), "oauth_tester") || !strings.Contains(account.Body.String(), "设置本地密码") {
		t.Fatal("未展示绑定", account.Code)
	}
}

func testAdminExternalHTTP(t *testing.T, do func(*http.Request, cookieJar) *httptest.ResponseRecorder, admin cookieJar, page string) {
	const origin = "https://id.example.org"
	post := func(path string, v url.Values, jar cookieJar) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", origin+path, strings.NewReader(v.Encode()))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return do(req, jar)
	}
	callback := func(start *httptest.ResponseRecorder, jar cookieJar) string {
		loc, err := url.Parse(start.Header().Get("Location"))
		if err != nil || start.Code != 303 || loc.Host != "gitee.com" {
			t.Fatal("跳转失败", start.Code)
		}
		res := do(httptest.NewRequest("GET", origin+"/auth/gitee/callback?code=test&state="+url.QueryEscape(loc.Query().Get("state")), nil), jar)
		if res.Code != 200 {
			t.Fatal("回调不应直接建会话", res.Code)
		}
		return res.Body.String()
	}
	_, form, _ := strings.Cut(page, `action="/account/external"`)
	confirm := callback(post("/account/external", url.Values{"csrf": {extractInputValue(t, form, "csrf")}, "action": {"bind"}, "provider": {"gitee"}}, admin), admin)
	v := url.Values{"password": {"owner-password-123"}}
	for _, k := range []string{"csrf", "provider", "handle"} {
		v.Set(k, extractInputValue(t, confirm, k))
	}
	if res := post("/auth/confirm", v, admin); res.Code != 303 || res.Header().Get("Location") != "/account#external" {
		t.Fatal("绑定失败", res.Code)
	}
	isolated := cookieJar{}
	init := httptest.NewRequest("POST", origin+"/browser/init", nil)
	init.Header.Set("Origin", origin)
	init.Header.Set("X-Ginkgo-Browser-Init", "1")
	if do(init, isolated).Code != 204 {
		t.Fatal("浏览器初始化失败")
	}
	login := do(httptest.NewRequest("GET", origin+"/login", nil), isolated)
	verify := callback(post("/login", url.Values{"step": {"external"}, "provider": {"gitee"}, "csrf": {extractInputValue(t, login.Body.String(), "csrf")}}, isolated), isolated)
	for _, label := range []string{"管理员二次验证", "passkeys.js", `value="totp"`, `value="passkey"`} {
		if !strings.Contains(verify, label) {
			t.Fatal("缺少验证控件", label)
		}
	}
	q := url.Values{"method": {"passkey-begin"}}
	for _, k := range []string{"csrf", "provider", "handle"} {
		q.Set(k, extractInputValue(t, verify, k))
	}
	if res := post("/auth/confirm", q, isolated); res.Code != 200 || !strings.Contains(res.Body.String(), "publicKey") {
		t.Fatal("无法签发设备挑战", res.Code)
	}
	q.Del("method")
	if post("/auth/confirm", q, isolated).Code != 400 {
		t.Fatal("管理员跳过了二次验证")
	}
	if do(httptest.NewRequest("GET", origin+"/admin/users", nil), isolated).Code == 200 {
		t.Fatal("未完成验证却能管理账号")
	}
}
