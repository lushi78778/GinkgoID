package service

// 用临时 SQLite 驱动关键 Service 的业务状态变化。
// 在同一用例里比较正常返回、重放和后续凭据是否有效。

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/journal"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testEnv struct {
	svcs       *Services
	st         *dao.Store
	dbPath     string
	clock      *fakeClock
	signingKey *rsa.PrivateKey
	mu         sync.Mutex
	sentMails  []mailer.Message
}

func newTestEnv(t *testing.T, enableOffline, allowReg bool) *testEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	st, err := dao.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close(context.Background())
	})
	clk := &fakeClock{now: time.Unix(1700000000, 0).UTC()}
	if err := st.Initialize(ctx); err != nil {
		t.Fatalf("初始化失败: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成测试 RSA 密钥失败: %v", err)
	}
	j, err := journal.Open(filepath.Join(dir, "actions.log"))
	if err != nil {
		t.Fatalf("打开测试处置日志失败: %v", err)
	}
	env := &testEnv{st: st, dbPath: dbPath, clock: clk, signingKey: key}
	svcs, err := NewServices(ctx, st, Options{
		Issuer:               "https://id.example.org",
		TermsVersion:         "v1",
		PrivacyPolicyVersion: "p1",
		AllowRegistration:    allowReg,
		EnableOfflineAccess:  enableOffline,
		RequireNonce:         true,
		BcryptCost:           4, // 测试使用低 cost 加速。
		BcryptMaxConcurrency: 4,
		RegisterLimit:        5,
		RegisterWindowSec:    3600,
		LoginLimit:           20,
		LoginWindowSec:       900,
		EmailMode:            config.EmailModeVerified,
		SigningKey:           key,
		PrivacyKeys: config.PrivacyKeyRing{
			Active: "v1",
			Keys:   map[string][]byte{"v1": make([]byte, 32)},
		},
		EmailHMACKey: make([]byte, 32),
		Journal:      j,
		SendMail: func(_ context.Context, msg mailer.Message) error {
			env.mu.Lock()
			defer env.mu.Unlock()
			env.sentMails = append(env.sentMails, msg)
			return nil
		},
		Clock: clk.Now,
	})
	if err != nil {
		t.Fatalf("初始化 Services 失败: %v", err)
	}
	env.svcs = svcs
	return env
}

var codeRegex = regexp.MustCompile(`验证码：(\d{8})`)

func (e *testEnv) lastCode(t *testing.T) string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sentMails) == 0 {
		t.Fatal("未收到任何邮件")
	}
	m := codeRegex.FindStringSubmatch(e.sentMails[len(e.sentMails)-1].Body)
	if len(m) != 2 {
		t.Fatalf("邮件正文中未提取到 8 位验证码: %q", e.sentMails[len(e.sentMails)-1].Body)
	}
	return m[1]
}

// setupVerifiedAdminAndRP 创建并验证管理员邮箱、登录并登记一个测试 RP。
func (e *testEnv) setupVerifiedAdminAndRP(t *testing.T) (adminSess, browserCred string, rp ClientCreated) {
	t.Helper()
	ctx := context.Background()
	if err := e.svcs.Account.BootstrapAdmin(ctx, BootstrapInput{Username: "owner", Password: "owner-password-123"}); err != nil {
		t.Fatalf("BootstrapAdmin 失败: %v", err)
	}
	b, err := e.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatalf("EnsureBrowser 失败: %v", err)
	}
	// 首次登录未验证邮箱，仅获 setup_only 会话。
	setupRes, err := e.svcs.Account.Login(ctx, LoginInput{
		Username: "owner", Password: "owner-password-123",
		BrowserCredential: b.NewCredential, ExpectedGen: 0, RateLimitKey: "198.51.100.1/32",
	})
	if err != nil || !setupRes.SetupOnly {
		t.Fatalf("未验证邮箱管理员应获得 setup_only 会话: res=%+v err=%v", setupRes, err)
	}
	formCookie := "form-key-owner-0123456789012345678901234567"
	sendRes, err := e.svcs.Email.SendBindEmail(ctx, SendEmailInput{
		Email: "owner@example.org", FlowOrFormKey: formCookie,
		SessionCredential: setupRes.NewCredential, BrowserCredential: b.NewCredential,
		CurrentPassword: "owner-password-123", RateLimitKey: "198.51.100.1/32",
	})
	if err != nil {
		t.Fatalf("SendBindEmail 失败: %v", err)
	}
	if _, err := e.svcs.Email.ConfirmBindEmail(ctx, ConfirmBindEmailInput{RateLimitKey: "192.0.2.1",
		SessionCredential: setupRes.NewCredential, BrowserCredential: b.NewCredential,
		FlowOrFormKey: formCookie, Challenge: sendRes.Challenge, Code: e.lastCode(t),
	}); err != nil {
		t.Fatalf("ConfirmBindEmail 失败: %v", err)
	}

	// 验证邮箱后重新完整登录获得正式管理员会话。
	formalRes, err := e.svcs.Account.Login(ctx, LoginInput{
		Username: "owner", Password: "owner-password-123",
		BrowserCredential: b.NewCredential, ExpectedGen: 0, RateLimitKey: "198.51.100.1/32",
	})
	if err != nil || formalRes.SetupOnly || !formalRes.IsAdmin {
		t.Fatalf("验证后登录应获得正式管理员会话: res=%+v err=%v", formalRes, err)
	}

	rp, err = e.svcs.Client.CreateClient(ctx, AdminActor{
		SessionCredential: formalRes.NewCredential,
		BrowserCredential: b.NewCredential,
	}, ClientInput{
		Name:            "Notes App",
		RedirectURIs:    []string{"https://notes.example.org/callback"},
		Purpose:         "个人笔记登录",
		SeparateHandler: true,
	})
	if err != nil {
		t.Fatalf("CreateClient 失败: %v", err)
	}
	return formalRes.NewCredential, b.NewCredential, rp
}

// TestTokenService_FullFlowCodeReplayAndRefreshReuse 验证完整授权码、PKCE、授权码重放、刷新轮换与重用检测。
func TestTokenService_FullFlowCodeReplayAndRefreshReuse(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, true, false)
	adminSess, browserCred, rp := env.setupVerifiedAdminAndRP(t)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := oidc.ComputeS256Challenge(verifier)

	// 1. 发起带 offline_access 与 prompt=consent 的授权请求。
	step1, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType:        "code",
		ClientID:            rp.Client.ClientID,
		RedirectURI:         "https://notes.example.org/callback",
		Scope:               "openid profile offline_access",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		State:               "st-1",
		Nonce:               "nc-1",
		Prompt:              "consent",
		SessionCredential:   adminSess,
		BrowserCredential:   browserCred,
	})
	if err != nil || step1.Kind != StepNeedConsent {
		t.Fatalf("期望进入同意页: step=%+v err=%v", step1, err)
	}

	view, err := env.svcs.Authorization.InspectAuthorization(ctx, FlowInput{
		Tx: step1.Tx, FlowCookie: step1.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
	})
	if err != nil || !view.OfferOffline {
		t.Fatalf("期望同意页提供离线选项: view=%+v err=%v", view, err)
	}

	step2, err := env.svcs.Authorization.DecideConsent(ctx, ConsentInput{
		Tx: step1.Tx, FlowCookie: step1.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
		Decision: "allow", OfflineDecision: "allow",
		SnapshotNoticeVer: view.NoticeVersion, SnapshotPolicyVer: view.PolicyVersion,
		SnapshotRevision: view.ConsentRevision, SnapshotScope: view.RequestedScope,
	})
	if err != nil || step2.Kind != StepRedirectCode || step2.Code == "" {
		t.Fatalf("同意后应签发授权码: step=%+v err=%v", step2, err)
	}

	// 2. 使用错误 verifier 换码必须拒绝且不消费码。
	if _, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		Code: step2.Code, RedirectURI: "https://notes.example.org/callback",
		CodeVerifier: "aBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("错误 verifier 应返回 ErrInvalidGrant，实际 err=%v", err)
	}

	// 3. 使用正确 verifier 换码，取得 Access Token、ID Token 与 Refresh Token。
	tok1, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		Code: step2.Code, RedirectURI: "https://notes.example.org/callback",
		CodeVerifier: verifier,
	})
	if err != nil || tok1.AccessToken == "" || tok1.IDToken == "" || tok1.RefreshToken == "" {
		t.Fatalf("换码失败: tok=%+v err=%v", tok1, err)
	}

	// 让同次授权的第二次写入失败，访问令牌的撤销也必须回滚。
	env.execTestSQL(t, `CREATE TRIGGER fail_refresh BEFORE UPDATE OF revoked_at ON refresh_tokens
 BEGIN SELECT RAISE(ABORT,'test_refresh_failed'); END`)
	if err := env.svcs.Token.RevokeToken(ctx, rp.Client.ClientID, rp.ClientSecret, tok1.RefreshToken); err == nil || !strings.Contains(err.Error(), "test_refresh_failed") {
		t.Fatalf("撤销未保留存储错误 %v", err)
	}
	env.execTestSQL(t, "DROP TRIGGER fail_refresh")
	// 后续 UserInfo 与刷新轮换应继续正常工作。
	// 4. UserInfo 返回 sub 与 preferred_username；改名后 sub 不变、preferred_username 更新。
	ui1, err := env.svcs.Token.UserInfo(ctx, tok1.AccessToken)
	if err != nil || ui1.PreferredUsername != "owner" || ui1.Sub == "" {
		t.Fatalf("UserInfo 失败: ui=%+v err=%v", ui1, err)
	}
	if err := env.svcs.Account.ChangeUsername(ctx, ChangeUsernameInput{
		SessionCredential: adminSess, BrowserCredential: browserCred,
		CurrentUsername: "owner", NewUsername: "owner_new",
		CurrentPassword: "owner-password-123", RateLimitKey: "198.51.100.1/32",
	}); err != nil {
		t.Fatalf("ChangeUsername 失败: %v", err)
	}
	ui2, err := env.svcs.Token.UserInfo(ctx, tok1.AccessToken)
	if err != nil || ui2.Sub != ui1.Sub || ui2.PreferredUsername != "owner_new" {
		t.Fatalf("改名后 sub 须不变且用户名须更新: ui1=%+v ui2=%+v err=%v", ui1, ui2, err)
	}

	// 5. 正常轮换 Refresh Token 并收窄 scope（去掉 profile）。
	tok2, err := env.svcs.Token.RotateRefreshToken(ctx, RefreshInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		RefreshToken: tok1.RefreshToken, HasScope: true, Scope: "openid",
	})
	if err != nil || tok2.RefreshToken == "" || tok2.IDToken != "" {
		t.Fatalf("刷新轮换失败: tok2=%+v err=%v", tok2, err)
	}
	uiNarrow, err := env.svcs.Token.UserInfo(ctx, tok2.AccessToken)
	if err != nil || uiNarrow.PreferredUsername != "" {
		t.Fatalf("收窄为 openid 后不应返回 preferred_username: ui=%+v err=%v", uiNarrow, err)
	}

	// 6. 重用已轮换的旧 Refresh Token tok1.RefreshToken：必须返回 ErrTokenReused 且提交撤销 tok2！
	if _, err := env.svcs.Token.RotateRefreshToken(ctx, RefreshInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		RefreshToken: tok1.RefreshToken,
	}); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("重用旧刷新令牌应返回 ErrTokenReused，实际 err=%v", err)
	}
	// tok2 的 Access Token 和 Refresh Token 必须已全部失效。
	if _, err := env.svcs.Token.UserInfo(ctx, tok2.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("重用撤销后新 Access Token 必须失效，实际 err=%v", err)
	}
	if _, err := env.svcs.Token.RotateRefreshToken(ctx, RefreshInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		RefreshToken: tok2.RefreshToken,
	}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("重用撤销后新 Refresh Token 必须失效，实际 err=%v", err)
	}

	// 7. 再次签发新授权码并验证授权码重放撤销派生凭据（RFC 6749 §4.1.2）。
	step3, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType:        "code",
		ClientID:            rp.Client.ClientID,
		RedirectURI:         "https://notes.example.org/callback",
		Scope:               "openid profile",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		State:               "st-2",
		Nonce:               "nc-2",
		SessionCredential:   adminSess,
		BrowserCredential:   browserCred,
	})
	if err != nil || step3.Kind != StepRedirectCode {
		t.Fatalf("已有同版本在线同意时应直接签码: step=%+v err=%v", step3, err)
	}
	tok3, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		Code: step3.Code, RedirectURI: "https://notes.example.org/callback",
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("第二次换码失败: %v", err)
	}
	// 归属已确认的已用码即使换了回调或验证器，也应撤销派生凭据。
	for _, binding := range []struct{ redirect, verifier string }{
		{"https://notes.example.org/different", verifier},
		{"https://notes.example.org/callback", "aBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
	} {
		if _, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
			ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret, Code: step3.Code,
			RedirectURI: binding.redirect, CodeVerifier: binding.verifier,
		}); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("绑定不符的重放应拒绝，实际 %v", err)
		}
		if _, err := env.svcs.Token.UserInfo(ctx, tok3.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
			t.Fatalf("绑定不符的重放未撤销派生凭据: %v", err)
		}
	}
	// 重放已消费的 step3.Code。
	if _, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		Code: step3.Code, RedirectURI: "https://notes.example.org/callback",
		CodeVerifier: verifier,
	}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("重放已用授权码应返回 ErrInvalidGrant，实际 err=%v", err)
	}
	if _, err := env.svcs.Token.UserInfo(ctx, tok3.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("授权码重放后派生 Access Token 必须失效，实际 err=%v", err)
	}
}

func TestAuthorizationRechecksMaxAgeAtCodeIssue(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	auth := env.svcs.Authorization
	_, user, _, err := auth.rt.verifyActiveSessionInTx(ctx, env.st, session, browser, env.clock.Now().Unix(), false)
	if err != nil {
		t.Fatal(err)
	}
	now := env.clock.Now().Unix()
	if _, err := env.st.UpsertConsent(ctx, model.Consent{
		UserID: user.ID, ClientID: rp.Client.ClientID, Scope: "openid",
		NoticeVersion: rp.Client.NoticeVersion, PolicyVersion: auth.rt.opts.PrivacyPolicyVersion, GrantedAt: &now,
	}, 0); err != nil {
		t.Fatal(err)
	}
	for _, resume := range []bool{false, true} {
		for _, prompt := range []string{"", "none"} {
			in := AuthorizationInput{
				ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
				Scope: "openid", CodeChallenge: oidc.ComputeS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
				CodeChallengeMethod: "S256", State: "state", Nonce: "nonce", MaxAge: "1", Prompt: prompt,
				SessionCredential: session, BrowserCredential: browser, DeferSessionCheck: resume,
			}
			var step AuthorizationStep
			if resume {
				step, err = auth.StartAuthorization(ctx, in)
				if err != nil || step.Kind != StepResume {
					t.Fatalf("应建立待续接流程: %+v, %v", step, err)
				}
			}
			// 请求进入时刚好满足 max_age，进入写事务时已超出一秒。
			first := true
			auth.rt.opts.Clock = func() time.Time {
				if first {
					first = false
					return time.Unix(now+1, 0)
				}
				return time.Unix(now+2, 0)
			}
			if resume {
				step, err = auth.AdvanceAuthorization(ctx, FlowInput{
					Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser,
				})
			} else {
				step, err = auth.StartAuthorization(ctx, in)
			}
			auth.rt.opts.Clock = env.clock.Now
			if err != nil || step.Code != "" {
				t.Fatalf("超出 max_age，不能签发授权码: %+v, %v", step, err)
			}
			if prompt == "none" && (step.Kind != StepRedirectError || step.ErrorCode != "login_required") {
				t.Fatalf("静默请求应返回 login_required: %+v", step)
			}
			if prompt == "" && step.Kind != StepNeedLogin {
				t.Fatalf("交互请求应要求重新登录: %+v", step)
			}
		}
	}
}

type authTestReader func([]byte) (int, error)

func (r authTestReader) Read(p []byte) (int, error) { return r(p) }

func TestAuthorizationChangesBeforeCodeIssue(t *testing.T) {
	ctx := context.Background()
	for _, change := range []struct {
		name, protocolError string
	}{
		{"session", "login_required"}, {"email", "interaction_required"}, {"policy", "access_denied"},
	} {
		for _, resume := range []bool{false, true} {
			path := "direct"
			if resume {
				path = "resume"
			}
			t.Run(path+"/"+change.name, func(t *testing.T) {
				env := newTestEnv(t, false, false)
				session, browser, rp := env.setupVerifiedAdminAndRP(t)
				auth := env.svcs.Authorization
				now := env.clock.Now().Unix()
				sess, user, _, err := auth.rt.verifyActiveSessionInTx(ctx, env.st, session, browser, now, false)
				if err != nil {
					t.Fatal(err)
				}
				email, err := env.st.UserEmailByUserID(ctx, user.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := env.st.UpsertConsent(ctx, model.Consent{
					UserID: user.ID, ClientID: rp.Client.ClientID, Scope: "openid", GrantedAt: &now,
					NoticeVersion: rp.Client.NoticeVersion, PolicyVersion: auth.rt.opts.PrivacyPolicyVersion,
				}, 0); err != nil {
					t.Fatal(err)
				}
				in := AuthorizationInput{
					ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback", Scope: "openid",
					CodeChallenge: oidc.ComputeS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), CodeChallengeMethod: "S256",
					State: "state", Nonce: "nonce", Prompt: "none", SessionCredential: session, BrowserCredential: browser, DeferSessionCheck: resume,
				}
				var step AuthorizationStep
				if resume {
					step, err = auth.StartAuthorization(ctx, in)
					if err != nil || step.Kind != StepResume {
						t.Fatalf("建立续接流程失败: %+v, %v", step, err)
					}
				}
				// 生成授权码随机数发生在只读预检之后、进入最终写事务之前。
				first := true
				auth.rt.opts.Rand = authTestReader(func(p []byte) (int, error) {
					if first {
						first = false
						switch change.name {
						case "session":
							_, err = env.st.RevokeSession(ctx, sess.ID, now)
						case "email":
							err = env.st.WithTx(ctx, func(tx *dao.Store) error {
								_, e := tx.DeleteUserEmailByBinding(ctx, user.ID, email.BindingID)
								return e
							})
						case "policy":
							err = env.st.UpsertClientEmailPolicy(ctx, rp.Client.ClientID, []string{"allowed.example.org"})
						}
						if err != nil {
							t.Fatal(err)
						}
					}
					return rand.Read(p)
				})
				if resume {
					step, err = auth.AdvanceAuthorization(ctx, FlowInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser})
				} else {
					step, err = auth.StartAuthorization(ctx, in)
				}
				if err != nil || step.Kind != StepRedirectError || step.ErrorCode != change.protocolError || step.Code != "" {
					t.Fatalf("预期协议错误 %s，实际 %+v, %v", change.protocolError, step, err)
				}
			})
		}
	}
}

func TestSetupSessionCannotSatisfySilentMaxAgeZero(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	_, browser, rp := env.setupVerifiedAdminAndRP(t)
	if _, err := env.svcs.Account.CreateUser(ctx, CreateUserInput{Username: "setup-user", Password: "setup-password-123"}); err != nil {
		t.Fatal(err)
	}
	setup, err := env.svcs.Account.Login(ctx, LoginInput{
		Username: "setup-user", Password: "setup-password-123", BrowserCredential: browser, RateLimitKey: "198.51.100.2/32",
	})
	if err != nil || !setup.SetupOnly {
		t.Fatalf("预期只允许邮箱验证的会话: %+v, %v", setup, err)
	}
	in := AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback", Scope: "openid",
		CodeChallenge: oidc.ComputeS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), CodeChallengeMethod: "S256",
		State: "state", Nonce: "nonce", Prompt: "none", MaxAge: "0", SessionCredential: setup.NewCredential, BrowserCredential: browser,
	}
	for _, resume := range []bool{false, true} {
		in.DeferSessionCheck = resume
		step, err := env.svcs.Authorization.StartAuthorization(ctx, in)
		if resume && err == nil && step.Kind == StepResume {
			step, err = env.svcs.Authorization.AdvanceAuthorization(ctx, FlowInput{Tx: step.Tx, FlowCookie: step.FlowCookie,
				SessionCredential: setup.NewCredential, BrowserCredential: browser})
		}
		if err != nil || step.Kind != StepRedirectError || step.ErrorCode != "login_required" {
			t.Fatalf("resume=%t: 预期 login_required，实际 %+v, %v", resume, step, err)
		}
	}
}

// TestAccountService_RateLimitAndAdminSession 验证有效管理员会话可直接管理 RP 及登录限流。
func TestAccountService_RateLimitAndAdminSession(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	adminSess, browserCred, rp := env.setupVerifiedAdminAndRP(t)

	env.clock.Advance(6 * time.Minute)
	newName := "Notes Renamed"
	if _, err := env.svcs.Client.UpdateClient(ctx, AdminActor{
		SessionCredential: adminSess, BrowserCredential: browserCred,
	}, rp.Client.ClientID, ClientPatch{Name: &newName}); err != nil {
		t.Fatalf("有效管理员会话应可直接更新 RP，实际 %v", err)
	}

	// 验证登录限流在 20 次之后触发 ErrRateLimited。
	b, _ := env.svcs.Session.EnsureBrowser(ctx, "")
	for i := 0; i < 20; i++ {
		_, err := env.svcs.Account.Login(ctx, LoginInput{
			Username: "unknown", Password: "wrong-password-1234",
			BrowserCredential: b.NewCredential, ExpectedGen: 0, RateLimitKey: "203.0.113.55/32",
		})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("第 %d 次登录应返回 ErrInvalidCredentials，实际 err=%v", i+1, err)
		}
	}
	_, err := env.svcs.Account.Login(ctx, LoginInput{
		Username: "unknown", Password: "wrong-password-1234",
		BrowserCredential: b.NewCredential, ExpectedGen: 0, RateLimitKey: "203.0.113.55/32",
	})
	var rlErr *RateLimitError
	if !errors.As(err, &rlErr) || rlErr.RetryAfterSeconds <= 0 {
		t.Fatalf("第 21 次登录应触发 RateLimitError，实际 err=%v", err)
	}
}

// TestSessionService_BrowserLogoutCascade 验证浏览器级登出撤销历次会话及派生令牌并隔离另一浏览器。
// TestSessionService_BrowserLogoutCascade 对照不同浏览器的会话，检验退出撤销的范围。
func TestSessionService_BrowserLogoutCascade(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	adminSess, browserA, rp := env.setupVerifiedAdminAndRP(t)

	// 在浏览器 B 登录同一账户。
	bB, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	sessB, err := env.svcs.Account.Login(ctx, LoginInput{
		Username: "owner", Password: "owner-password-123",
		BrowserCredential: bB.NewCredential, ExpectedGen: 0, RateLimitKey: "198.51.100.3/32",
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := oidc.ComputeS256Challenge(verifier)
	// 在浏览器 A 签码换取 Access Token。
	stepA1, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		State: "s1", Nonce: "n1", SessionCredential: adminSess, BrowserCredential: browserA,
	})
	if err != nil || stepA1.Kind != StepNeedConsent {
		t.Fatalf("浏览器 A 首次授权应进入同意页: step=%+v err=%v", stepA1, err)
	}
	vA, _ := env.svcs.Authorization.InspectAuthorization(ctx, FlowInput{
		Tx: stepA1.Tx, FlowCookie: stepA1.FlowCookie, SessionCredential: adminSess, BrowserCredential: browserA,
	})
	stepA2, err := env.svcs.Authorization.DecideConsent(ctx, ConsentInput{
		Tx: stepA1.Tx, FlowCookie: stepA1.FlowCookie, SessionCredential: adminSess, BrowserCredential: browserA,
		Decision: "allow", SnapshotNoticeVer: vA.NoticeVersion, SnapshotPolicyVer: vA.PolicyVersion,
		SnapshotRevision: vA.ConsentRevision, SnapshotScope: vA.RequestedScope,
	})
	if err != nil {
		t.Fatal(err)
	}
	tokA, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
		ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret,
		Code: stepA2.Code, RedirectURI: "https://notes.example.org/callback", CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 让第二个授权码的兑换与登出竞争。无论提交顺序如何，登出后均不可使用派生凭据。
	stepRace, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		State: "race-state", Nonce: "race-nonce", SessionCredential: adminSess, BrowserCredential: browserA,
	})
	if err != nil || stepRace.Kind != StepRedirectCode {
		t.Fatalf("并发测试准备授权码失败: %+v, %v", stepRace, err)
	}
	type exchangeResult struct {
		tok TokenResult
		err error
	}
	exchanged := make(chan exchangeResult, 1)
	go func() {
		tok, err := env.svcs.Token.ExchangeCode(ctx, CodeInput{
			ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret, Code: stepRace.Code,
			RedirectURI: "https://notes.example.org/callback", CodeVerifier: verifier,
		})
		exchanged <- exchangeResult{tok, err}
	}()
	if err := env.svcs.Session.Logout(ctx, LogoutInput{BrowserCredential: browserA, ExpectedGen: 0}); err != nil {
		t.Fatalf("浏览器 A 登出失败: %v", err)
	}
	if result := <-exchanged; result.err == nil {
		if _, err := env.svcs.Token.UserInfo(ctx, result.tok.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
			t.Fatalf("并发签发的令牌在登出后应失效: %v", err)
		}
	} else if !errors.Is(result.err, ErrInvalidGrant) {
		t.Fatalf("登出先提交时，应拒绝兑换授权码: %v", result.err)
	}
	if _, err := env.svcs.Token.UserInfo(ctx, tokA.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("浏览器 A 登出后其派生 Access Token 必须失效，实际 err=%v", err)
	}
	// 浏览器 B 的会话必须仍有效。
	if _, err := env.svcs.Session.ResolveSession(ctx, sessB.NewCredential, bB.NewCredential, false); err != nil {
		t.Fatalf("浏览器 B 会话不应受浏览器 A 登出影响: %v", err)
	}
}

// TestAuthorizationService_ConsentCannotBypassReauthOrBinding 验证直接访问同意页无法绕过 prompt=login、max_age 与未绑定浏览器的 POST 流程，同时展示回调来源并拒绝空主机隐私链接。
func TestAuthorizationService_ConsentCannotBypassReauthOrBinding(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	adminSess, browserCred, rp := env.setupVerifiedAdminAndRP(t)
	challenge := oidc.ComputeS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")

	// 1. prompt=login 流程未经重认证不得进入同意页或签发授权码。
	stepLogin, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		State: "s-reauth", Nonce: "n-reauth", Prompt: "login",
		SessionCredential: adminSess, BrowserCredential: browserCred,
	})
	if err != nil || stepLogin.Kind != StepNeedLogin {
		t.Fatalf("prompt=login 应要求重新登录: step=%+v err=%v", stepLogin, err)
	}
	if _, err := env.svcs.Authorization.InspectAuthorization(ctx, FlowInput{
		Tx: stepLogin.Tx, FlowCookie: stepLogin.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("未经重认证的 InspectAuthorization 应返回 ErrUnauthenticated，实际 err=%v", err)
	}
	if _, err := env.svcs.Authorization.DecideConsent(ctx, ConsentInput{
		Tx: stepLogin.Tx, FlowCookie: stepLogin.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
		Decision: "allow", SnapshotNoticeVer: 1, SnapshotPolicyVer: "2026-p1", SnapshotRevision: 0, SnapshotScope: "openid",
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("未经重认证的 DecideConsent 应返回 ErrUnauthenticated，实际 err=%v", err)
	}

	// 2. max_age 超时后直接访问同意页必须被拒绝。
	env.clock.Advance(2 * time.Minute)
	stepAge, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		State: "s-age", Nonce: "n-age", MaxAge: "60",
		SessionCredential: adminSess, BrowserCredential: browserCred,
	})
	if err != nil || stepAge.Kind != StepNeedLogin {
		t.Fatalf("max_age 超时应要求重新登录: step=%+v err=%v", stepAge, err)
	}
	if _, err := env.svcs.Authorization.InspectAuthorization(ctx, FlowInput{
		Tx: stepAge.Tx, FlowCookie: stepAge.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
	}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("max_age 超时访问 InspectAuthorization 应返回 ErrUnauthenticated，实际 err=%v", err)
	}

	// 3. POST /authorize 产生的未绑定浏览器流程不得直接提交 DecideConsent。
	stepPost, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		State: "s-post", Nonce: "n-post", DeferSessionCheck: true,
	})
	if err != nil || stepPost.Kind != StepResume {
		t.Fatalf("POST /authorize 应进入 StepResume: step=%+v err=%v", stepPost, err)
	}
	if _, err := env.svcs.Authorization.DecideConsent(ctx, ConsentInput{
		Tx: stepPost.Tx, FlowCookie: stepPost.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
		Decision: "allow", SnapshotNoticeVer: 1, SnapshotPolicyVer: "2026-p1", SnapshotRevision: 0, SnapshotScope: "openid",
	}); !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("未绑定浏览器的流程直接 DecideConsent 应返回 ErrFlowUnavailable，实际 err=%v", err)
	}

	// 4. 正常同意视图必须包含回调来源 RedirectOrigin。
	stepNormal, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: challenge, CodeChallengeMethod: "S256",
		State: "s-ok", Nonce: "n-ok",
		SessionCredential: adminSess, BrowserCredential: browserCred,
	})
	if err != nil || stepNormal.Kind != StepNeedConsent {
		t.Fatalf("正常授权应进入同意页: step=%+v err=%v", stepNormal, err)
	}
	view, err := env.svcs.Authorization.InspectAuthorization(ctx, FlowInput{
		Tx: stepNormal.Tx, FlowCookie: stepNormal.FlowCookie,
		SessionCredential: adminSess, BrowserCredential: browserCred,
	})
	if err != nil || view.RedirectOrigin != "https://notes.example.org" {
		t.Fatalf("FlowView.RedirectOrigin 不符合预期: view=%+v err=%v", view, err)
	}

	// 5. 隐私链接必须拒绝空主机名与 userinfo。
	for _, bad := range []string{"https://:443/privacy", "https://user:pass@notes.example.org/privacy", "https://notes.example.org/a\\b"} {
		if validateDisplayURL(bad, true) == nil {
			t.Fatalf("非法隐私链接 %q 应被拒绝", bad)
		}
	}
}
