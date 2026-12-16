package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

type mockOAuth func(*http.Request) (*http.Response, error)

func (m mockOAuth) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

func TestExternalLifecycle(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, true)
	_, _, rp := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	a.rt.opts.External = map[string]config.ExternalClient{"github": {ID: "gh", Secret: "gh-test"}, "gitee": {ID: "ge", Secret: "ge-test"}}
	b, err := e.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	in := LoginInput{BrowserCredential: b.NewCredential, ExpectedGen: b.Generation, RateLimitKey: "192.0.2.1"}
	profile := `{"id":123,"login":"Someone","email":"untrusted@example.org"}`
	verified := true
	a.rt.opts.ExternalTransport = mockOAuth(func(r *http.Request) (*http.Response, error) {
		if r.URL.RawQuery != "" {
			t.Fatal("私密参数进入 URL")
		}
		var data string
		switch r.URL.Path {
		case "/login/oauth/access_token", "/oauth/token":
			if r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("code") != "test-code" || r.Form.Get("client_secret") == "" {
				t.Fatal("换码参数错误")
			}
			if r.URL.Host == "github.com" && len(r.Form.Get("code_verifier")) != 43 {
				t.Fatal("缺少 PKCE")
			}
			data = `{"access_token":"mock-token"}`
		case "/user", "/api/v5/user":
			if r.Header.Get("Authorization") != "Bearer mock-token" {
				t.Fatal("令牌传递失败")
			}
			data = profile
		case "/user/emails":
			data = `[{"email":"verified@example.org","primary":true,"verified":true}]`
			if !verified {
				data = `[{"email":"verified@example.org","primary":true,"verified":false}]`
			}
		default:
			t.Fatal("非预期上游")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data)), Header: http.Header{}}, nil
	})
	begin := func(p string, bind bool) string {
		target, err := a.BeginExternal(ctx, in, p, bind)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(target)
		if err != nil || u.Query().Get("redirect_uri") != "https://id.example.org/auth/"+p+"/callback" || u.Query().Has("client_secret") {
			t.Fatal("授权地址错误")
		}
		return u.Query().Get("state")
	}
	next := func(p string, bind bool) ExternalStep {
		state := begin(p, bind)
		wrong := in
		wrong.ExpectedGen++
		if _, err := a.ReceiveExternal(ctx, wrong, p, state, "test-code"); err == nil {
			t.Fatal("跨浏览器代次")
		}
		step, err := a.ReceiveExternal(ctx, in, p, state, "test-code")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ReceiveExternal(ctx, in, p, state, "test-code"); err == nil {
			t.Fatal("重复回调")
		}
		return step
	}
	finish := func(step ExternalStep, pw string) (SessionResult, error) {
		return a.FinishExternal(ctx, in, ExternalConfirmation{Provider: step.Provider, Handle: step.Handle, Age: true, Terms: true, Password: pw})
	}
	stale := begin("github", false)
	newer := begin("gitee", false)
	if _, err := a.ReceiveExternal(ctx, in, "github", stale, "test-code"); err == nil {
		t.Fatal("旧平台授权未失效")
	}
	if _, err := a.ReceiveExternal(ctx, in, "gitee", newer, ""); err == nil {
		t.Fatal("接受了取消授权")
	}
	if _, err := a.ReceiveExternal(ctx, in, "gitee", newer, "test-code"); err == nil {
		t.Fatal("取消后可重复回调")
	}
	abandoned := next("github", false)
	begin("gitee", false)
	if _, err := finish(abandoned, ""); err == nil {
		t.Fatal("新授权后旧注册仍有效")
	}
	flow, err := e.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid profile", State: "app-state", Nonce: "nonce-1", CodeChallengeMethod: "S256",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", BrowserCredential: in.BrowserCredential,
	})
	if err != nil || flow.Kind != StepNeedLogin {
		t.Fatal("上游登录前的 RP 流程", err, flow.Kind)
	}
	in.Tx, in.FlowCookie = flow.Tx, flow.FlowCookie
	gh := next("github", false)
	if gh.Email != "verified@example.org" || gh.Known {
		t.Fatal("未识别可信邮箱")
	}
	res, err := finish(gh, "")
	if err != nil || res.Username != "someone" || res.NewCredential == "" {
		t.Fatal("首次注册", err)
	}
	if _, err := finish(gh, ""); err == nil {
		t.Fatal("重复注册")
	}
	if gh.Tx != flow.Tx {
		t.Fatal("丢失下游流程")
	}
	resumed, err := e.svcs.Authorization.AdvanceAuthorization(ctx, FlowInput{Tx: gh.Tx, FlowCookie: flow.FlowCookie, SessionCredential: res.NewCredential, BrowserCredential: in.BrowserCredential})
	if err != nil || resumed.Kind != StepNeedConsent {
		t.Fatal("未恢复下游同意页", err, resumed.Kind)
	}
	in.Tx, in.FlowCookie = "", ""
	in.CurrentSession = res.NewCredential
	links, first, err := a.ExternalLinks(ctx, in.CurrentSession, in.BrowserCredential)
	if err != nil || !first || len(links) != 1 {
		t.Fatal("绑定结果", err)
	}
	e.execTestSQL(t, "UPDATE users SET policy_id='protected' WHERE username='someone'")
	res, err = finish(next("github", false), "")
	in.CurrentSession = res.NewCredential
	if err != nil {
		t.Fatal("保护账号应能用已绑定身份登录", err)
	}
	if _, err := a.SendFirstPassword(ctx, in); err == nil {
		t.Fatal("保护账号不得改密")
	}
	e.execTestSQL(t, "UPDATE users SET policy_id='standard' WHERE username='someone'")
	const password = "first-password-123"
	if err := a.UnbindExternal(ctx, in, "github", 123, password); err == nil {
		t.Fatal("无密码解绑")
	}
	handle, err := a.SendFirstPassword(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if body := e.sentMails[len(e.sentMails)-1].Body; !strings.Contains(body, "有效期：5 分钟") || strings.Contains(body, "10 分钟") {
		t.Fatal("首次设密邮件有效期错误")
	}
	if err = a.SetFirstPassword(ctx, in, handle, e.lastCode(t), password); err != nil {
		t.Fatal(err)
	}
	in.CurrentSession = ""
	e.svcs.Account.rt.opts.AllowRegistration = false
	res2, err := finish(next("github", false), "")
	if err != nil || res2.Subject != res.Subject {
		t.Fatal("关闭注册后无法登录", err)
	}
	in.CurrentSession = res2.NewCredential
	if _, err = finish(next("gitee", true), password); err != nil {
		t.Fatal("绑定", err)
	}
	res3, err := finish(next("gitee", false), "")
	if err != nil || res3.Subject != res.Subject {
		t.Fatal("双平台不一致", err)
	}
	in.CurrentSession = res3.NewCredential
	if err = a.UnbindExternal(ctx, in, "gitee", 123, password); err != nil {
		t.Fatal("解绑", err)
	}
	in.CurrentSession = ""
	if _, err = a.ReceiveExternal(ctx, in, "gitee", begin("gitee", false), "test-code"); !errors.Is(err, ErrRegistrationClosed) {
		t.Fatal("注册开关", err)
	}
	a.rt.opts.AllowRegistration = true
	profile = `{"id":456,"login":"Someone"}`
	if _, err = finish(next("github", false), ""); !errors.Is(err, ErrExternalConflict) {
		t.Fatal("已有邮箱不得自动关联", err)
	}
	verified = false
	if step := next("github", false); step.Email != "" {
		t.Fatal("未验证邮箱被采信")
	}
	ge := next("gitee", false)
	if ge.Email != "" {
		t.Fatal("错误信任邮箱")
	}
	ge, err = a.SendExternalEmail(ctx, in, "gitee", ge.Handle, "other@example.org")
	if err != nil {
		t.Fatal(err)
	}
	res4, err := a.FinishExternal(ctx, in, ExternalConfirmation{Provider: "gitee", Handle: ge.Handle, Terms: true, Age: true, Code: e.lastCode(t), Challenge: ge.Challenge, Password: password})
	if err != nil || res4.Subject == res.Subject || res4.Username == res.Username {
		t.Fatal("补验证及重名注册", err)
	}
	e.execTestSQL(t, "INSERT INTO account_closures SELECT id,'pending'||id,1700000030 FROM users WHERE username LIKE 'gid_%'")
	restricted, err := finish(next("gitee", false), "")
	if err != nil || !restricted.Closing || !restricted.SetupOnly {
		t.Fatal("注销冷静期登录", err)
	}
	e.clock.Advance(time.Minute)
	if _, err := finish(next("gitee", false), ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("到期仍允许登录", err)
	}
	e.execTestSQL(t, "DELETE FROM account_closures")
	e.execTestSQL(t, "UPDATE users SET policy_id='shared' WHERE username LIKE 'gid_%'")
	if _, err := finish(next("gitee", false), ""); !errors.Is(err, ErrForbidden) {
		t.Fatal("演示账号登录", err)
	}
	stale = begin("gitee", false)
	e.clock.Advance(6 * time.Minute)
	if _, err := a.ReceiveExternal(ctx, in, "gitee", stale, "test-code"); err == nil {
		t.Fatal("过期仍可换码")
	}
	if _, err := a.Login(ctx, LoginInput{Method: "github", Username: "someone", BrowserCredential: b.NewCredential, RateLimitKey: "192.0.2.2"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("表单冒充第三方登录", err)
	}
	if !model.ValidateBase64URL32(ge.Handle) {
		t.Fatal("句柄无效")
	}
}

// 管理员绑定后必须同时持有一次性平台确认和本站第二因素。
func TestAdminExternalSecondFactor(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, true)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	admin := LoginInput{CurrentSession: session, BrowserCredential: browser, RateLimitKey: "binding"}
	x := bindAdminExternal(t, a, admin)
	b, err := e.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	in := LoginInput{BrowserCredential: b.NewCredential, ExpectedGen: b.Generation, RateLimitKey: "admin-login"}
	next := func() ExternalConfirmation {
		step, err := mockExternalStep(ctx, a, in, externalFlow{Provider: x.Provider, Identity: x})
		if err != nil || !step.Admin || !step.Known {
			t.Fatalf("admin step %v", err)
		}
		return ExternalConfirmation{Provider: x.Provider, Handle: step.Handle}
	}
	q := next()
	if res, err := a.FinishExternal(ctx, in, q); err == nil || res.NewCredential != "" {
		t.Fatal("平台凭据单独建立了管理员会话")
	}
	settings := LoginMethodInput{Session: session, Browser: browser, Password: "owner-password-123", RateKey: "setup", Action: "totp-begin"}
	start, err := a.ChangeLoginMethod(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := totpEncoding.DecodeString(start.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	settings.Action, settings.Challenge, settings.Code = "totp-finish", start.Challenge, totpCode(secret, e.clock.Now().Unix()/30)
	if _, err = a.ChangeLoginMethod(ctx, settings); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30 * time.Second)
	code := totpCode(secret, e.clock.Now().Unix()/30)
	direct := in
	direct.Username, direct.Method, direct.Code = "owner", "totp", code
	if _, err = a.Login(ctx, direct); err == nil {
		t.Fatal("管理员单独使用 TOTP 登录")
	}
	q = next()
	q.Method, q.Code = "totp", code
	res, err := a.FinishExternal(ctx, in, q)
	if err != nil || !res.IsAdmin || res.NewCredential == "" {
		t.Fatalf("二次验证失败 %v", err)
	}
	if _, err = a.FinishExternal(ctx, in, q); err == nil {
		t.Fatal("重复使用授权确认")
	}
	replay := next()
	replay.Method, replay.Code = "totp", code
	if _, err = a.FinishExternal(ctx, in, replay); err == nil {
		t.Fatal("重复使用动态验证码")
	}
	actor := AdminActor{SessionCredential: session, BrowserCredential: browser}
	events, err := a.AuditLog(ctx, actor, "", "", "bind-github", "", "")
	if err != nil || len(events) != 1 {
		t.Fatal("缺少管理员绑定审计", err)
	}
	if err = a.UnbindExternal(ctx, admin, x.Provider, x.ID, ""); err == nil {
		t.Fatal("未验证就解绑")
	}
	if err = a.UnbindExternal(ctx, admin, x.Provider, x.ID, "owner-password-123"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = a.ExternalLinks(ctx, res.NewCredential, in.BrowserCredential); err == nil {
		t.Fatal("解绑没有撤销管理员会话")
	}
}

func bindAdminExternal(t *testing.T, a *AccountService, admin LoginInput) model.ExternalIdentity {
	t.Helper()
	ctx := context.Background()
	a.rt.opts.External = map[string]config.ExternalClient{"github": {ID: "test", Secret: "mock"}}
	x := model.ExternalIdentity{Provider: "github", Login: "admin-test", ID: 777}
	if _, err := a.BeginExternal(ctx, admin, x.Provider, true); err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"", "owner-password-123"} {
		step, err := mockExternalStep(ctx, a, admin, externalFlow{Provider: x.Provider, Identity: x, Binding: true})
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.FinishExternal(ctx, admin, ExternalConfirmation{Provider: x.Provider, Handle: step.Handle, Password: password})
		if (err == nil) != (password != "") {
			t.Fatalf("绑定确认结果不正确 %v", err)
		}
	}
	return x
}

func mockExternalStep(ctx context.Context, a *AccountService, in LoginInput, f externalFlow) (ExternalStep, error) {
	target, err := a.BeginExternal(ctx, in, f.Provider, f.Binding)
	if err != nil {
		return ExternalStep{}, err
	}
	loc, err := url.Parse(target)
	if err != nil {
		return ExternalStep{}, err
	}
	state := loc.Query().Get("state")
	var original externalFlow
	if err = a.readExternal(ctx, in, f.Provider, state, "external-state", false, &original); err != nil {
		return ExternalStep{}, err
	}
	original.Identity = f.Identity
	return a.issueExternal(ctx, in, state, original)
}
