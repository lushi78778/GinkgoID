package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
)

// 每个测试使用独立临时数据库，从真实登录和同意流程取得可兑换的授权码。
func offlineCode(t *testing.T) (*testEnv, CodeInput, string, string) {
	t.Helper()
	env := newTestEnv(t, true, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	ctx := context.Background()
	in := CodeInput{ClientID: rp.Client.ClientID, ClientSecret: rp.ClientSecret, RedirectURI: "https://notes.example.org/callback", CodeVerifier: strings.Repeat("v", 43)}
	auth := env.svcs.Authorization
	step, err := auth.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: in.ClientID, RedirectURI: in.RedirectURI, Scope: "openid profile offline_access",
		CodeChallenge: oidc.ComputeS256Challenge(in.CodeVerifier), CodeChallengeMethod: "S256", State: "state", Nonce: "nonce", Prompt: "consent",
		SessionCredential: session, BrowserCredential: browser,
	})
	if err != nil || step.Kind != StepNeedConsent {
		t.Fatalf("创建离线授权 %v", err)
	}
	view, err := auth.InspectAuthorization(ctx, FlowInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser})
	if err != nil || !view.OfferOffline {
		t.Fatalf("离线授权展示 %v", err)
	}
	result, err := auth.DecideConsent(ctx, ConsentInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser,
		Decision: "allow", OfflineDecision: "allow", SnapshotNoticeVer: view.NoticeVersion, SnapshotPolicyVer: view.PolicyVersion, SnapshotRevision: view.ConsentRevision, SnapshotScope: view.RequestedScope})
	if err != nil || result.Code == "" {
		t.Fatalf("签码 %v", err)
	}
	in.Code = result.Code
	return env, in, session, browser
}

func TestOIDCPolicyRecheck(t *testing.T) {
	ctx := context.Background()
	env, in, _, _ := offlineCode(t)
	svc := env.svcs.Token
	env.execTestSQL(t, "UPDATE clients SET authorized_scope='openid'")
	if _, err := svc.ExchangeCode(ctx, in); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("超出当前范围的码被接受 %v", err)
	}
	env.execTestSQL(t, "UPDATE clients SET authorized_scope=''")
	tok, err := svc.ExchangeCode(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	ref := RefreshInput{ClientID: in.ClientID, ClientSecret: in.ClientSecret, RefreshToken: tok.RefreshToken, HasScope: true, Scope: "openid email"}
	if _, err := svc.RotateRefreshToken(ctx, ref); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("扩大范围 %v", err)
	}
	env.execTestSQL(t, "UPDATE clients SET authorized_scope='openid'")
	if _, err := svc.UserInfo(ctx, tok.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("旧令牌仍可读取超范围身份 %v", err)
	}
	ref.Scope = "openid"
	if _, err := svc.RotateRefreshToken(ctx, ref); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("原授权越界时仍可刷新 %v", err)
	}
	// 权限收紧不能阻止客户端主动清退凭据。
	for range 2 {
		if err := svc.RevokeToken(ctx, in.ClientID, in.ClientSecret, tok.RefreshToken); err != nil {
			t.Fatal(err)
		}
	}
	env.execTestSQL(t, "UPDATE clients SET authorized_scope=''")
	if _, err := svc.UserInfo(ctx, tok.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("撤销后访问令牌恢复 %v", err)
	}
	if _, err := svc.RotateRefreshToken(ctx, ref); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("撤销后刷新令牌恢复 %v", err)
	}
}

func TestOIDCConcurrentRefresh(t *testing.T) {
	ctx := context.Background()
	env, in, _, _ := offlineCode(t)
	svc := env.svcs.Token
	tok, err := svc.ExchangeCode(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	ref := RefreshInput{ClientID: in.ClientID, ClientSecret: in.ClientSecret, RefreshToken: tok.RefreshToken}
	type outcome struct {
		token TokenResult
		err   error
	}
	results := make(chan outcome, 2)
	start := make(chan struct{})
	for range 2 {
		go func() { <-start; v, e := svc.RotateRefreshToken(ctx, ref); results <- outcome{v, e} }()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || !errors.Is(b.err, ErrTokenReused) || a.token.AccessToken == "" || a.token.RefreshToken == "" {
		t.Fatalf("并发轮换结果 %v / %v", a.err, b.err)
	}
	if _, err := svc.UserInfo(ctx, a.token.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("重用后访问令牌仍有效 %v", err)
	}
	ref.RefreshToken = a.token.RefreshToken
	if _, err := svc.RotateRefreshToken(ctx, ref); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("重用后新刷新令牌仍有效 %v", err)
	}
}

func TestOIDCSessionAndGrantDeadlines(t *testing.T) {
	ctx := context.Background()
	env, in, session, browser := offlineCode(t)
	svc := env.svcs.Token
	tok, err := svc.ExchangeCode(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	advance := func(seconds int64) { env.clock.Advance(time.Duration(seconds) * time.Second) }
	advance(model.AccessTokenTTL)
	if _, err := svc.UserInfo(ctx, tok.AccessToken); !errors.Is(err, ErrInvalidAccessToken) {
		t.Fatalf("访问令牌到期边界 %v", err)
	}
	advance(model.AdminSessionTTL - model.AccessTokenTTL)
	if _, err := env.svcs.Session.ResolveSession(ctx, session, browser, true); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("管理员会话到期边界 %v", err)
	}
	// 会话自然到期后，独立同意的离线授权仍可轮换。绝对期限不会随轮换后移。
	ref := RefreshInput{ClientID: in.ClientID, ClientSecret: in.ClientSecret, RefreshToken: tok.RefreshToken}
	elapsed := model.AdminSessionTTL
	for elapsed < model.RefreshTokenMaxTTL {
		next, err := svc.RotateRefreshToken(ctx, ref)
		if err != nil || next.ExpiresIn != min(model.AccessTokenTTL, model.RefreshTokenMaxTTL-elapsed) {
			t.Fatalf("离线轮换剩余有效期 %d %v", next.ExpiresIn, err)
		}
		ref.RefreshToken = next.RefreshToken
		delta := min(model.RefreshTokenIdleTTL-1, model.RefreshTokenMaxTTL-1-elapsed)
		if delta == 0 {
			advance(1)
			break
		}
		advance(delta)
		elapsed += delta
	}
	if _, err := svc.RotateRefreshToken(ctx, ref); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("离线授权绝对期限 %v", err)
	}
}

func TestOIDCFlowPolicyAndConsentFailure(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	svc := env.svcs.Authorization
	req := AuthorizationInput{ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback", State: "valid", Scope: "openid profile", Nonce: "n", CodeChallengeMethod: "S256", CodeChallenge: oidc.ComputeS256Challenge(strings.Repeat("v", 43)), SessionCredential: session, BrowserCredential: browser, Prompt: "consent"}
	missing, err := svc.StartAuthorization(ctx, req)
	if err != nil || missing.ErrorCode != "invalid_request" || missing.State != "valid" {
		t.Fatal("缺少 response_type 的错误响应不正确")
	}
	req.State = strings.Repeat("s", 513)
	req.RequestParam = "unsupported"
	oversized, err := svc.StartAuthorization(ctx, req)
	if err != nil || oversized.State != "" || oversized.ErrorCode != "invalid_request" {
		t.Fatal("其他参数错误时回显超长 state")
	}
	req.ResponseType = "code"
	req.State = "valid"
	req.RequestParam = ""
	step, err := svc.StartAuthorization(ctx, req)
	if err != nil || step.Kind != StepNeedConsent {
		t.Fatalf("创建授权 %v", err)
	}
	flow := FlowInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser}
	view, err := svc.InspectAuthorization(ctx, flow)
	if err != nil {
		t.Fatal(err)
	}
	env.execTestSQL(t, "UPDATE clients SET authorized_scope='openid'")
	if _, err := svc.InspectAuthorization(ctx, flow); !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("同意页仍展示过期范围 %v", err)
	}
	if _, err := svc.AdvanceAuthorization(ctx, flow); !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("旧流程仍可续接 %v", err)
	}
	result, err := svc.DecideConsent(ctx, ConsentInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser, Decision: "allow", SnapshotScope: view.RequestedScope, SnapshotRevision: view.ConsentRevision, SnapshotPolicyVer: view.PolicyVersion, SnapshotNoticeVer: view.NoticeVersion})
	if !errors.Is(err, ErrFlowUnavailable) || result.Code != "" || result.RedirectURI != "" {
		t.Fatalf("超范围提交仍签码或回跳 %v", err)
	}
	env.execTestSQL(t, "UPDATE clients SET authorized_scope=''")
	env.execTestSQL(t, "ALTER TABLE consents RENAME TO unavailable_consents")
	if _, err := svc.InspectAuthorization(ctx, flow); err == nil || !strings.Contains(err.Error(), "consents") {
		t.Fatalf("修订号读取故障被忽略 %v", err)
	}
}

func TestOIDCLogoutRevokesOfflineGrant(t *testing.T) {
	ctx := context.Background()
	env, in, _, browser := offlineCode(t)
	token, err := env.svcs.Token.ExchangeCode(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.svcs.Session.Logout(ctx, LogoutInput{BrowserCredential: browser, ExpectedGen: 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svcs.Token.RotateRefreshToken(ctx, RefreshInput{ClientID: in.ClientID, ClientSecret: in.ClientSecret, RefreshToken: token.RefreshToken}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("显式退出后仍能刷新 %v", err)
	}
}

func TestOIDCCodeAndIdleExpiry(t *testing.T) {
	ctx := context.Background()
	env, in, _, _ := offlineCode(t)
	env.clock.Advance(time.Duration(model.AuthorizationCodeTTL) * time.Second)
	if _, err := env.svcs.Token.ExchangeCode(ctx, in); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("到期授权码可兑换 %v", err)
	}
	env, in, _, _ = offlineCode(t)
	token, err := env.svcs.Token.ExchangeCode(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(time.Duration(model.RefreshTokenIdleTTL) * time.Second)
	if _, err := env.svcs.Token.RotateRefreshToken(ctx, RefreshInput{ClientID: in.ClientID, ClientSecret: in.ClientSecret, RefreshToken: token.RefreshToken}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("超出闲置期限仍能刷新 %v", err)
	}
}

func TestDemoGrantBoundary(t *testing.T) {
	ctx := context.Background()
	env, in, session, browser := offlineCode(t)
	env.execTestSQL(t, "UPDATE users SET role='user',policy_id='shared'")
	req := AuthorizationInput{ResponseType: "code", ClientID: in.ClientID, RedirectURI: in.RedirectURI, Scope: "openid profile", Nonce: "n", State: "valid", CodeChallengeMethod: "S256", CodeChallenge: oidc.ComputeS256Challenge(in.CodeVerifier), SessionCredential: session, BrowserCredential: browser, Prompt: "consent"}
	start := func() AuthorizationStep {
		t.Helper()
		step, err := env.svcs.Authorization.StartAuthorization(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return step
	}
	if start().ErrorCode != "access_denied" {
		t.Fatal("空名单未拒绝")
	}
	env.execTestSQL(t, "INSERT INTO account_allowed_clients SELECT users.id,clients.id,1 FROM users,clients")
	if step := start(); step.ErrorCode != "" || step.Tx == "" {
		t.Fatal("演示站未进入同意流程")
	}
	if _, err := env.svcs.Token.ExchangeCode(ctx, in); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("共享身份兑换旧离线码: %v", err)
	}
}

func TestConsentPolicyDenied(t *testing.T) {
	for _, post := range []bool{false, true} {
		ctx := context.Background()
		env := newTestEnv(t, false, false)
		session, browser, rp := env.setupVerifiedAdminAndRP(t)
		svc := env.svcs.Authorization
		req := AuthorizationInput{ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback", State: "valid", Scope: "openid profile", Nonce: "n", CodeChallengeMethod: "S256", CodeChallenge: oidc.ComputeS256Challenge(strings.Repeat("v", 43)), SessionCredential: session, BrowserCredential: browser, Prompt: "consent"}

		req.ResponseType = "code"
		step, err := svc.StartAuthorization(ctx, req)
		if err != nil || step.Kind != StepNeedConsent {
			t.Fatal(err)
		}
		flow := FlowInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser}
		view, err := svc.InspectAuthorization(ctx, flow)
		if err != nil {
			t.Fatal(err)
		}
		// 仅改变准入条件，保留会话以覆盖确认期间最后一次策略复核。
		env.execTestSQL(t, "UPDATE users SET role='user',policy_id='shared'")
		bad := flow
		bad.FlowCookie = strings.Repeat("A", 43)
		if _, err := svc.InspectAuthorization(ctx, bad); !errors.Is(err, ErrFlowUnavailable) {
			t.Fatal(err)
		}
		var denied AuthorizationStep
		if post {
			denied, err = svc.DecideConsent(ctx, ConsentInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser, Decision: "allow", SnapshotScope: view.RequestedScope, SnapshotRevision: view.ConsentRevision, SnapshotPolicyVer: view.PolicyVersion, SnapshotNoticeVer: view.NoticeVersion})
		} else {
			v, e := svc.InspectAuthorization(ctx, flow)
			if e != nil || v.Denial == nil {
				t.Fatal(e)
			}
			denied = *v.Denial
		}
		if err != nil || denied.Kind != StepRedirectError || denied.ErrorCode != "access_denied" || denied.Code != "" || !denied.ClearFlowCookie || denied.State != req.State || denied.RedirectURI != req.RedirectURI {
			t.Fatal(post, denied, err)
		}
		if _, err := svc.InspectAuthorization(ctx, flow); !errors.Is(err, ErrFlowUnavailable) {
			t.Fatal("拒绝后仍可使用流程", err)
		}
	}
}
