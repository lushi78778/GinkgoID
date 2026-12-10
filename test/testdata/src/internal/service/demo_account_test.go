package service

import (
	"context"
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func TestDemoAccountLocksCredentialsButAllowsTOTP(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	accounts := env.svcs.Account
	const username, password = "sample-demo", "original-demo-password"
	sub, err := accounts.CreateUser(ctx, CreateUserInput{Username: username, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	user, err := env.st.UserBySubject(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.UpsertUserEmail(ctx, model.UserEmail{
		UserID: user.ID, BindingID: [16]byte{1}, Address: "demo@example.org", Domain: "example.org",
		PolicyVersion: "p1", VerifiedAt: env.clock.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	browser, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	login := LoginInput{Username: username, Password: password, BrowserCredential: browser.NewCredential, RateLimitKey: "demo-login"}
	session, err := accounts.Login(ctx, login)
	if err != nil || session.SetupOnly {
		t.Fatalf("无法登录测试账号: %v", err)
	}
	settings := LoginMethodInput{Session: session.NewCredential, Browser: browser.NewCredential, Password: password, RateKey: "demo-settings"}
	settings.Action = "recovery-generate"
	codes, err := accounts.ChangeLoginMethod(ctx, settings)
	if err != nil || len(codes.RecoveryCodes) == 0 {
		t.Fatalf("测试恢复码创建失败: %v", err)
	}
	if err := accounts.SetDemoAccount(ctx, username, true); err != nil {
		t.Fatal(err)
	}
	fresh, err := env.svcs.Session.ResolveSession(ctx, session.NewCredential, browser.NewCredential, false)
	if err != nil || !fresh.IsDemo || fresh.IsAdmin || fresh.Subject != sub {
		t.Fatalf("现有会话未感知演示类型或身份被改变: %v", err)
	}
	if err := accounts.ChangeUsername(ctx, ChangeUsernameInput{
		SessionCredential: session.NewCredential, BrowserCredential: browser.NewCredential,
		CurrentUsername: username, NewUsername: "changed-demo", CurrentPassword: password, RateLimitKey: "demo-rename",
	}); !errors.Is(err, ErrDemoCredentialsLocked) {
		t.Fatalf("演示账号改名未被拒绝: %v", err)
	}
	if err := accounts.ChangePassword(ctx, ChangePasswordInput{
		Session: session.NewCredential, Browser: browser.NewCredential,
		Current: password, New: "changed-demo-password", RateKey: "demo-password",
	}); !errors.Is(err, ErrDemoCredentialsLocked) {
		t.Fatalf("演示账号改密未被拒绝: %v", err)
	}
	if err := accounts.ResetPassword(ctx, username, "changed-demo-password"); !errors.Is(err, ErrDemoCredentialsLocked) {
		t.Fatalf("演示账号 CLI 改密未被拒绝: %v", err)
	}
	if err := accounts.RecoverPassword(ctx, username, codes.RecoveryCodes[0], "changed-demo-password", "demo-recovery"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("演示账号可使用旧恢复码: %v", err)
	}
	if _, err := env.svcs.Email.SendBindEmail(ctx, SendEmailInput{
		SessionCredential: session.NewCredential, BrowserCredential: browser.NewCredential,
		FlowOrFormKey: "demo-form", CurrentPassword: password, Email: "other@example.org", RateLimitKey: "demo-email",
	}); !errors.Is(err, ErrDemoCredentialsLocked) {
		t.Fatalf("演示账号换绑邮箱未被拒绝: %v", err)
	}
	if err := env.svcs.Application.SubmitDeveloper(ctx, session.NewCredential, browser.NewCredential, model.DeveloperProfile{
		Kind: "individual", Name: "Demo Dev", ContactName: "Demo", Purpose: "Testing",
	}); !errors.Is(err, ErrDemoCredentialsLocked) {
		t.Fatalf("演示账号提交开发者认证未被拒绝: %v", err)
	}
	if _, err := env.st.UpdateUsername(ctx, user.ID, username, "changed-demo"); err == nil {
		t.Fatal("数据库未锁定演示用户名")
	}
	if _, err := env.st.SetUserAdmin(ctx, user.ID, true); err == nil {
		t.Fatal("演示账号被提升为管理员")
	}

	settings.Action = "totp-begin"
	start, err := accounts.ChangeLoginMethod(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := totpEncoding.DecodeString(start.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	settings.Action, settings.Challenge, settings.Password = "totp-finish", start.Challenge, ""
	settings.Code = totpCode(secret, env.clock.Now().Unix()/30)
	if _, err := accounts.ChangeLoginMethod(ctx, settings); err != nil {
		t.Fatal(err)
	}
	view, err := accounts.LoginMethods(ctx, settings.Session, settings.Browser)
	if err != nil || !view.IsDemo || !view.TOTP || view.RecoveryCount != 0 {
		t.Fatalf("演示账号动态验证码设置不符合预期: %v", err)
	}
}
