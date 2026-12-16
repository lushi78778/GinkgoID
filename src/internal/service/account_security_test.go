package service

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
)

func TestRegistrationChallengeBoundaries(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, true)
	rt := env.svcs.Account.rt
	rt.opts.RegisterLimit = 20
	in := RegisterInput{Username: "newuser", Password: "registration-test-123", AcceptTerms: true, AgeConfirm: true, RateLimitKey: "test", FlowOrFormKey: "form"}
	ch, err := env.svcs.Email.SendRegistrationEmail(ctx, SendEmailInput{Email: "new@example.org", FlowOrFormKey: in.FlowOrFormKey, RateLimitKey: in.RateLimitKey})
	if err != nil {
		t.Fatal(err)
	}
	in.EmailChallenge = ch.Challenge
	correct := env.lastCode(t)
	in.EmailCode = correct
	reject := func() {
		t.Helper()
		if err := env.svcs.Account.Register(ctx, in); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("无效挑战应拒绝注册 %v", err)
		}
	}
	in.FlowOrFormKey = "other"
	reject()
	in.FlowOrFormKey = "form"
	original := rt.opts.PrivacyPolicyVersion
	rt.opts.PrivacyPolicyVersion = "updated"
	reject()
	rt.opts.PrivacyPolicyVersion = original
	// 即使密码计算资源不可用，错误验证码也应正常扣减次数。
	for len(rt.bcryptSem) < cap(rt.bcryptSem) {
		rt.bcryptSem <- struct{}{}
	}
	in.EmailCode = "00000000"
	if in.EmailCode == correct {
		in.EmailCode = "11111111"
	}
	for range model.EmailChallengeMaxFailures {
		reject()
	}
	for len(rt.bcryptSem) > 0 {
		<-rt.bcryptSem
	}
	row, err := env.st.EmailChallengeByHash(ctx, model.HashCredential(ch.Challenge))
	if err != nil || row.FailedAttempts != model.EmailChallengeMaxFailures || row.UsedAt != nil {
		t.Fatalf("挑战失败次数未正确提交 %v", err)
	}
	in.EmailCode = correct
	reject()
	if _, err := env.st.UserByUsername(ctx, in.Username); !errors.Is(err, dao.ErrNotFound) {
		t.Fatal("超限后创建了账号")
	}
}

func TestBindEmailLogoutDuringDelivery(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	env.svcs.Email.rt.opts.SendMail = func(ctx context.Context, _ mailer.Message) error {
		return env.svcs.Session.Logout(ctx, LogoutInput{BrowserCredential: browser, ExpectedGen: 0})
	}
	sent, err := env.svcs.Email.SendBindEmail(ctx, SendEmailInput{Email: "replace@example.org", SessionCredential: session, BrowserCredential: browser, FlowOrFormKey: session, CurrentPassword: "owner-password-123", RateLimitKey: "bind"})
	if !errors.Is(err, ErrUnauthenticated) || sent.Challenge != "" {
		t.Fatalf("投递期间退出后仍签发挑战 %v", err)
	}
}

func TestPasswordEncodingAndAccountLimits(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	svc := env.svcs.Account
	password := strings.Repeat("密", 24)
	if _, err := svc.CreateUser(ctx, CreateUserInput{Username: "alice", Password: password}); err != nil {
		t.Fatal(err)
	}
	b, err := env.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	svc.rt.opts.LoginLimit = 2
	input := LoginInput{Username: "Alice", Password: password + "x", RateLimitKey: "first", BrowserCredential: b.NewCredential}
	if _, err := svc.Login(ctx, input); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("超长密码未拒绝 %v", err)
	}
	input.RateLimitKey = "second"
	input.Password = password + "\x00"
	if _, err := svc.Login(ctx, input); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("密码含 NUL 未拒绝 %v", err)
	}
	input.RateLimitKey = "third"
	input.Username = "alice"
	input.Password = password
	var limit *RateLimitError
	if _, err := svc.Login(ctx, input); !errors.As(err, &limit) || limit.Bucket != "login-password-account" || limit.RetryAfterSeconds < 1 {
		t.Fatalf("切换来源后账号限流不符 %v", err)
	}
	env.clock.Advance(time.Duration(limit.RetryAfterSeconds) * time.Second)
	if _, err := svc.Login(ctx, input); err != nil {
		t.Fatalf("窗口结束后合法的 72 字节密码登录失败 %v", err)
	}
	if err := svc.rt.checkRateLimit(ctx, "test", "key", 1, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("无效窗口未拒绝")
	}
}

func TestRecoveryAtomicReset(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	settings := LoginMethodInput{Action: "recovery-generate", Session: session, Browser: browser, Password: "owner-password-123", RateKey: "settings"}
	codes, err := a.ChangeLoginMethod(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	recoverOne := func(i int) error {
		return a.RecoverPassword(ctx, "owner", codes.RecoveryCodes[i], "new-owner-password-123", "recovery")
	}
	// 模拟密码写入未命中。恢复码消费、凭据撤销和密码变更必须一起回滚。
	env.execTestSQL(t, `CREATE TRIGGER skip_password BEFORE UPDATE OF password_hash ON user_passwords BEGIN SELECT RAISE(IGNORE); END`)
	if err := recoverOne(0); err == nil {
		t.Fatal("未写入密码却报告重置成功")
	}
	env.execTestSQL(t, "DROP TRIGGER skip_password")
	view, err := a.LoginMethods(ctx, session, browser)
	if err != nil || view.RecoveryCount != recoveryCodeCount {
		t.Fatalf("失败后旧会话或恢复码丢失 %v", err)
	}
	done := make(chan error, 2)
	start := make(chan struct{})
	for i := range 2 {
		go func() { <-start; done <- recoverOne(i) }()
	}
	close(start)
	first, second := <-done, <-done
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrInvalidCredentials) {
		t.Fatalf("两个不同恢复码并发重置必须只有一次成功 %v %v", first, second)
	}
	if _, err := a.LoginMethods(ctx, session, browser); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("重置后原会话仍可用")
	}
	if err := recoverOne(2); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("剩余恢复码仍可用")
	}
}

func TestRecoveryAccountLimit(t *testing.T) {
	env := newTestEnv(t, false, false)
	for i := range 11 {
		err := env.svcs.Account.RecoverPassword(context.Background(), "unknown", "AAAAAAAAAAAAAAAAAAAAAA", "replacement-password", strconv.Itoa(i))
		if i < 10 {
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("来源 %d 的恢复请求错误 %v", i, err)
			}
		} else {
			var limited *RateLimitError
			if !errors.As(err, &limited) || limited.Bucket != "recovery-account" {
				t.Fatalf("恢复限流未按用户名合并 %v", err)
			}
		}
	}
}

func TestPasskeyChallengeAndFrozenLimit(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	svc := env.svcs.Account
	in := LoginInput{Username: "owner", BrowserCredential: browser, RateLimitKey: "test"}
	start, err := svc.BeginPasskeyLogin(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	scope := passkeyLoginScope(in, in.Username)
	consume := func(key [32]byte) error {
		var data map[string]any
		return svc.rt.consumeLoginChallenge(ctx, key, "passkey-login", start.Challenge, &data)
	}
	in.ExpectedGen++
	if !errors.Is(consume(passkeyLoginScope(in, in.Username)), ErrInvalidCredentials) {
		t.Fatal("跨浏览器代次消费挑战")
	}
	env.clock.Advance(loginMethodTTL * time.Second)
	if !errors.Is(consume(scope), ErrInvalidCredentials) {
		t.Fatal("到期挑战仍能消费")
	}
	env.execTestSQL(t, `WITH RECURSIVE numbers(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM numbers WHERE n<10)
 INSERT INTO login_passkeys(id,user_id,credential,created_at,cloned_at)
 SELECT CAST(n AS BLOB),u.id,CAST('{}' AS BLOB),1,2 FROM numbers CROSS JOIN users u WHERE u.username='owner'`)
	view, err := svc.LoginMethods(ctx, session, browser)
	if err != nil || len(view.Passkeys) != maxPasskeys || view.CanAddPasskey {
		t.Fatalf("冻结设备管理列表 %v", err)
	}
	_, err = svc.ChangeLoginMethod(ctx, LoginMethodInput{Action: "passkey-register-begin", Session: session, Browser: browser, Password: "owner-password-123", RateKey: "test"})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("冻结设备未计入名额 %v", err)
	}
}

func TestAccountDeletionRollbackAndReservation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	owner, err := env.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	op := DeleteUserInput{Subject: owner.Subject, RequestID: "delete-test"}
	if err := a.DeleteUser(ctx, op); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("未保护最后一名管理员 %v", err)
	}
	if _, err := a.CreateUser(ctx, CreateUserInput{Username: "other", Password: "other-password-123"}); err != nil {
		t.Fatal(err)
	}
	env.execTestSQL(t, `UPDATE users SET role='admin' WHERE username='other';
 CREATE TRIGGER skip_delete BEFORE DELETE ON users BEGIN SELECT RAISE(IGNORE); END`)
	if err := a.DeleteUser(ctx, op); err == nil {
		t.Fatal("主记录未删除却报告成功")
	}
	if _, err := env.svcs.Session.ResolveSession(ctx, session, browser, false); err != nil {
		t.Fatalf("删除失败后关联数据未回滚 %v", err)
	}
	if _, err := env.st.UserEmailByUserID(ctx, owner.ID); err != nil {
		t.Fatal(err)
	}
	env.execTestSQL(t, "DROP TRIGGER skip_delete")
	if err := a.DeleteUser(ctx, op); err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.UserBySubject(ctx, owner.Subject); !errors.Is(err, dao.ErrNotFound) {
		t.Fatal("注销后用户主记录仍存在")
	}
	if _, err := env.st.UserEmailByUserID(ctx, owner.ID); !errors.Is(err, dao.ErrNotFound) {
		t.Fatal("注销后邮箱绑定仍存在")
	}
	if _, err := env.svcs.Session.ResolveSession(ctx, session, browser, false); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("注销后旧会话仍可用")
	}
	if _, err := a.CreateUser(ctx, CreateUserInput{Username: "Owner", Password: "another-password-123"}); !errors.Is(err, ErrUsernameUnavailable) {
		t.Fatalf("注销后用户名未保留 %v", err)
	}
	rows, err := a.rt.opts.Journal.ReadAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var states []string
	for _, row := range rows {
		if row.Action == "user_delete" {
			states = append(states, row.Status)
		}
	}
	if strings.Join(states, ",") != "pending,completed" {
		t.Fatalf("注销日志顺序 %v", states)
	}
}

func TestRegistrationRejectsEndedFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, true)
	_, browser, rp := env.setupVerifiedAdminAndRP(t)
	step, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: oidc.ComputeS256Challenge(strings.Repeat("a", 43)), CodeChallengeMethod: "S256",
		BrowserCredential: browser, State: "state", Nonce: "nonce", RateLimitKey: "test",
	})
	if err != nil || step.Kind != StepNeedLogin {
		t.Fatalf("初始化授权流程 %v", err)
	}
	sent, err := env.svcs.Email.SendRegistrationEmail(ctx, SendEmailInput{Email: "flow@example.org", FlowOrFormKey: step.FlowCookie, Tx: step.Tx, RateLimitKey: "register"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.WithTx(ctx, func(tx *dao.Store) error {
		flow, err := pendingFlow(ctx, tx, step.Tx, step.FlowCookie, env.clock.Now().Unix())
		if err != nil {
			return err
		}
		return finishPendingFlow(ctx, tx, flow.ID, env.clock.Now().Unix())
	}); err != nil {
		t.Fatal(err)
	}
	err = env.svcs.Account.Register(ctx, RegisterInput{Username: "flowuser", Password: "test-password-123", EmailChallenge: sent.Challenge, EmailCode: env.lastCode(t), AcceptTerms: true, AgeConfirm: true, Tx: step.Tx, FlowOrFormKey: step.FlowCookie, RateLimitKey: "register"})
	if !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("旧授权流程仍能完成注册 %v", err)
	}
}

func TestPasswordChangeAndOperatorReset(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	settings := LoginMethodInput{Action: "recovery-generate", Password: "owner-password-123", Session: session, Browser: browser, RateKey: "settings"}
	codes, err := a.ChangeLoginMethod(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	user, err := env.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	err = a.ChangePassword(ctx, ChangePasswordInput{Session: session, Browser: browser, Current: settings.Password, New: "owner-updated-123", RateKey: "change"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.LoginMethods(ctx, session, browser); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("改密后原会话仍可用")
	}
	if count, err := env.st.LoginRecoveryCount(ctx, user.ID); err != nil || count != recoveryCodeCount {
		t.Fatal("主动改密误删恢复码")
	}
	if err := a.ResetPassword(ctx, "owner", "operator-reset-123"); err != nil {
		t.Fatal(err)
	}
	if err := a.RecoverPassword(ctx, "owner", codes.RecoveryCodes[0], "different-password", "recovery"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("运维重置后恢复码仍可用 %v", err)
	}
}

func TestTOTPWindowAndReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	const now = 3000
	for _, tc := range []struct {
		step, last int64
		want       bool
	}{
		{98, -1, false}, {99, -1, true}, {100, 99, true}, {101, -1, false}, {99, 99, false}, {100, 100, false},
	} {
		got, ok := matchingTOTPStep(secret, totpCode(secret, tc.step), now, tc.last)
		if ok != tc.want || ok && got != tc.step {
			t.Errorf("时间步 %d，已使用 %d，匹配结果 %v", tc.step, tc.last, ok)
		}
	}
}

func TestProtectedAccountWrites(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	for _, q := range []string{"UPDATE users SET role='user',policy_id='protected'", "UPDATE users SET policy_id='shared'"} {
		env.execTestSQL(t, q)
		if _, err := a.LoginMethods(ctx, session, browser); err != nil {
			t.Fatal(err)
		}
		err := a.ChangePassword(ctx, ChangePasswordInput{Session: session, Browser: browser, Current: "owner-password-123", New: "owner-updated-123", RateKey: "protect"})
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("保护期间改密: %v", err)
		}
		_, err = a.ChangeLoginMethod(ctx, LoginMethodInput{Session: session, Browser: browser, Password: "owner-password-123", Action: "recovery-generate", RateKey: "settings"})
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("保护期间生成恢复码: %v", err)
		}
	}
}

func TestAdminPolicyAuditRollback(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	actor := AdminActor{SessionCredential: session, BrowserCredential: browser}
	sub, err := a.CreateUser(ctx, CreateUserInput{Username: "visitor", Password: "visitor-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	env.execTestSQL(t, "INSERT INTO user_emails(user_id,binding_id,address,domain,verified_at) SELECT id,randomblob(16),'visitor@example.org','example.org',1 FROM users WHERE username='visitor'")
	address, err := a.RevealEmail(ctx, actor, sub, "身份核对", "owner-password-123")
	if err != nil || address != "visitor@example.org" {
		t.Fatal("核对邮箱失败", err)
	}
	manage := func(action string, rev int64) error {
		return a.ManageAccount(ctx, actor, sub, action, "测试", "owner-password-123", rev)
	}
	if err := manage("disable", 0); err != nil {
		t.Fatal(err)
	}
	if err := manage("disable", 0); err != nil {
		t.Fatal("相同处置重试", err)
	}
	if err := manage("enable", 0); !errors.Is(err, ErrAccountChanged) {
		t.Fatal("过期版本被接受", err)
	}
	env.execTestSQL(t, "CREATE TRIGGER reject_audit BEFORE INSERT ON admin_audit_events BEGIN SELECT RAISE(ABORT,'audit'); END")
	if err := manage("enable", 1); err == nil {
		t.Fatal("审计故障未阻止操作")
	}
	rows, err := a.ManagedAccounts(ctx, actor, "visitor", "disabled", "", 1)
	if err != nil || len(rows) != 1 || rows[0].Revision != 1 {
		t.Fatal("禁用状态未回滚", err)
	}
	env.execTestSQL(t, "DROP TRIGGER reject_audit")
	if err := manage("enable", 1); err != nil {
		t.Fatal(err)
	}
	events, err := a.AuditLog(ctx, actor, "", sub, "", "", "")
	if err != nil || len(events) != 3 || events[0].Action != "enable" || events[2].Action != "reveal-email" {
		t.Fatal("审计记录不一致", err)
	}
}

// 演示账号按主体配置，白名单替换后旧会话不能继续授权。
func TestSetSharedPolicyBySubject(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	u, err := env.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetSharedPolicy(ctx, u.Subject, nil); !errors.Is(err, ErrForbidden) {
		t.Fatal("不应允许管理员转演示身份")
	}
	env.execTestSQL(t, "UPDATE users SET role='user'")
	if err := a.SetSharedPolicy(ctx, u.Subject, []string{rp.Client.ClientID}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.LoginMethods(ctx, session, browser); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("旧会话仍有效")
	}
	if ok, err := env.st.AccountClientAllowed(ctx, u.ID, rp.Client.ClientID); err != nil || !ok {
		t.Fatal("白名单未生效", err)
	}
	if err := a.SetSharedPolicy(ctx, u.Subject, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := env.st.AccountClientAllowed(ctx, u.ID, rp.Client.ClientID); err != nil || ok {
		t.Fatal("白名单未清空", err)
	}
}

func TestDisableWithOwnedClients(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	actor := AdminActor{SessionCredential: session, BrowserCredential: browser}
	sub, err := a.CreateUser(ctx, CreateUserInput{Username: "app-owner", Password: "visitor-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	env.execTestSQL(t, `INSERT INTO client_applications(id,applicant_id,domain,name,responsible_name,icp_record_number,psb_record_number,processing_address,redirect_uris_json,purpose,contact,privacy_policy_url,separate_handler,scope,status,dns_verified_at,reviewed_at,client_id,created_at)
 SELECT 'sample',u.id,'notes.example.org',c.name,'','','','',c.redirect_uris_json,'','','',0,'openid','approved',1,1,c.id,1 FROM users u,clients c WHERE u.username='app-owner'`)
	rows, err := a.ManagedAccounts(ctx, actor, "", "", sub, 1)
	if err != nil || len(rows) != 1 || len(rows[0].Owned) != 1 {
		t.Fatal("应用归属查询失败", err)
	}
	manage := func(action string, rev int64) error {
		return a.ManageAccount(ctx, actor, sub, action, "安全处置", "owner-password-123", rev)
	}
	if err := manage("disable-with-apps/stale", 0); !errors.Is(err, ErrAccountChanged) {
		t.Fatal("未拒绝旧应用清单", err)
	}
	if err := manage("disable-with-apps/"+rows[0].ClientRevision, 0); err != nil {
		t.Fatal(err)
	}
	u, err := env.st.UserBySubject(ctx, sub)
	if err != nil || u.DisabledAt == nil {
		t.Fatal("未禁用开发者", err)
	}
	if err := manage("enable", 1); err != nil {
		t.Fatal(err)
	}
	c, err := env.st.ClientByID(ctx, rp.Client.ClientID)
	if err != nil || c.DisabledAt == nil || !c.PausedByAdmin {
		t.Fatal("解禁后应用未保持暂停", err)
	}
}

func TestEmailResendBoundToTargetAndSession(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, true)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	email := env.svcs.Email
	in := SendEmailInput{Email: "new-target@example.org", Purpose: model.EmailPurposeBind, SessionCredential: session, BrowserCredential: browser, FlowOrFormKey: session, CurrentPassword: "owner-password-123", RateLimitKey: "resend"}
	v, err := email.SendBindEmail(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	first := env.lastCode(t)
	in.Email, in.CurrentPassword = "", ""
	if err = email.ResendEmail(ctx, in, v.Challenge); !errors.Is(err, ErrRateLimited) {
		t.Fatal(err)
	}
	env.clock.Advance(120 * time.Second)
	other := in
	other.Email = "another@example.org"
	if email.ResendEmail(ctx, other, v.Challenge) == nil {
		t.Fatal("重发目标可被替换")
	}
	other = in
	other.BrowserCredential = "other"
	if email.ResendEmail(ctx, other, v.Challenge) == nil {
		t.Fatal("跨浏览器重发")
	}
	if err = email.ResendEmail(ctx, in, v.Challenge); err != nil {
		t.Fatal(err)
	}
	last := env.lastCode(t)
	ch, err := env.st.EmailChallengeByHash(ctx, model.HashCredential(v.Challenge))
	if err != nil || ch.ExpiresAt != v.ExpiresAt {
		t.Fatal("重发改变有效期", err)
	}
	confirm := ConfirmBindEmailInput{RateLimitKey: "192.0.2.1", SessionCredential: session, BrowserCredential: browser, FlowOrFormKey: session, Challenge: v.Challenge, Code: first}
	if last != first {
		if _, err = email.ConfirmBindEmail(ctx, confirm); err == nil {
			t.Fatal("旧码通过")
		}
	}
	confirm.Code = last
	if _, err = email.ConfirmBindEmail(ctx, confirm); err != nil {
		t.Fatal(err)
	}
}

func TestAdminAccountLifecycle(t *testing.T) {
	for _, op := range []string{"promote", "delete", "expiry"} {
		t.Run(op, func(t *testing.T) {
			ctx := context.Background()
			env := newTestEnv(t, false, false)
			session, browser, _ := env.setupVerifiedAdminAndRP(t)
			a := env.svcs.Account
			actor := AdminActor{SessionCredential: session, BrowserCredential: browser}
			sub, err := a.CreateUser(ctx, CreateUserInput{Username: "visitor", Password: "visitor-password-123"})
			if err != nil {
				t.Fatal(err)
			}
			env.execTestSQL(t, "INSERT INTO user_emails(user_id,binding_id,address,domain,verified_at) SELECT id,randomblob(16),'visitor@example.org','example.org',1 FROM users WHERE username='visitor'")
			manage := func(action string, rev int64) error {
				return a.ManageAccount(ctx, actor, sub, action, "测试", "owner-password-123", rev)
			}
			apply := func(action string, rev int64) {
				t.Helper()
				if err := manage(action, rev); err != nil {
					t.Fatal(action, err)
				}
			}
			switch op {
			case "promote":
				apply("promote", 0)
				u, err := env.st.UserBySubject(ctx, sub)
				if err != nil || !u.IsAdmin {
					t.Fatal("提权失败", err)
				}
				for _, action := range []string{"disable", "close", "delete/"} {
					if err := manage(action, 1); !errors.Is(err, ErrForbidden) {
						t.Fatal("管理员应只读", action, err)
					}
				}
				return
			case "delete":
				apply("close", 0)
				apply("cancel-closure", 1)
				u, err := env.st.UserBySubject(ctx, sub)
				if err != nil || u.ClosureDue != 0 {
					t.Fatal("未撤销注销", err)
				}
				for _, tc := range []struct {
					action string
					rev    int64
				}{{"delete/", 1}, {"delete/stale", 2}} {
					if err := manage(tc.action, tc.rev); !errors.Is(err, ErrAccountChanged) {
						t.Fatal("未拒绝过期删除", err)
					}
				}
				env.execTestSQL(t, "CREATE TRIGGER reject_delete BEFORE INSERT ON admin_audit_events BEGIN SELECT RAISE(ABORT,'audit'); END")
				if err := manage("delete/", 2); err == nil {
					t.Fatal("审计失败仍允许删除")
				}
				env.execTestSQL(t, "DROP TRIGGER reject_delete")
				apply("delete/", 2)
				events, err := a.AuditLog(ctx, actor, "", "", "delete", "", "")
				if err != nil || len(events) != 1 || events[0].Target == sub || events[0].Reason != "" {
					t.Fatal("删除审计错误", err)
				}
			case "expiry":
				apply("protect", 0)
				apply("close", 1)
				env.clock.Advance(closureGrace * time.Second)
				if err := env.svcs.Maintenance.RunCleanup(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := env.st.UserBySubject(ctx, sub); !errors.Is(err, dao.ErrNotFound) {
				t.Fatal("账号未删除", err)
			}
		})
	}
}

func TestAdminTransferCheckpoint(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	env.setupVerifiedAdminAndRP(t)
	a := env.svcs.Account
	opts := a.rt.opts
	opts.EmailHMACKey = make([]byte, 31)
	if _, err := NewServices(ctx, env.st, opts); err == nil {
		t.Fatal("接受短密钥")
	}
	owner, err := env.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := a.CreateUser(ctx, CreateUserInput{Username: "visitor", Password: "visitor-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	env.execTestSQL(t, "INSERT INTO user_emails(user_id,binding_id,address,domain,verified_at) SELECT id,randomblob(16),'visitor@example.org','example.org',1 FROM users WHERE username='visitor'")
	snap := backupForRestoreTest(t, env.dbPath)
	in := TransferAdminInput{FromSubject: owner.Subject, ToSubject: sub, ActionID: "handover"}
	// 在 pending 已经落盘后让最后一条 SQL 失败，验证确认回滚与使用同一操作号重试。
	env.execTestSQL(t, "CREATE TRIGGER fail_transfer BEFORE INSERT ON admin_audit_events WHEN NEW.action='transfer-admin' BEGIN SELECT RAISE(ABORT,'rollback'); END")
	if err := a.TransferAdmin(ctx, in); err == nil {
		t.Fatal("交接应回滚")
	}
	env.execTestSQL(t, "DROP TRIGGER fail_transfer")
	ro, err := dao.OpenReadOnly(env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close(ctx)
	report, err := CheckAdminTransfers(ctx, ro, a.rt.opts)
	if err != nil || report.Aborted != 1 || report.Pending != 0 {
		t.Fatal(report, err)
	}
	if err := env.svcs.Maintenance.replayPendingJournal(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := a.TransferAdmin(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	report, err = CheckAdminTransfers(ctx, ro, a.rt.opts)
	if err != nil || report.Completed != 1 || report.Aborted != 1 {
		t.Fatal(report, err)
	}
	for _, subject := range []string{owner.Subject, sub} {
		u, err := env.st.UserBySubject(ctx, subject)
		if err != nil || u.IsAdmin != (subject == sub) || u.PolicyRevision != 1 {
			t.Fatal(subject, err)
		}
	}
	db, err := dao.Open(ctx, snap)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	report, err = CheckAdminTransfers(ctx, db, a.rt.opts)
	if err == nil || report.Conflicts != 1 {
		t.Fatal("旧快照诊断未发现冲突", report, err)
	}
	services, err := NewServices(ctx, db, a.rt.opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := services.Maintenance.RestoreBackup(ctx); err == nil || !strings.Contains(err.Error(), "管理员交接") {
		t.Fatal("旧快照未拦截", err)
	}
	// 模拟另一笔提交结果不明的交接。普通启动也必须保留冲突待办。
	entries, err := a.rt.opts.Journal.ReadAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var pending model.PrivacyJournalEntry
	for _, entry := range entries {
		if entry.Action == "admin_transfer" && entry.Status == "completed" {
			pending = entry
		}
	}
	pending.Status = "pending"
	pending.ActionID = "uncertain-transfer"
	pending.TargetRevision++
	if err := a.rt.opts.Journal.Append(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := env.svcs.Maintenance.RunStartupChecks(ctx); !errors.Is(err, errTransferConflict) {
		t.Fatal(err)
	}
	if rows, err := a.rt.opts.Journal.Pending(ctx); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
}

func TestOccupiedChallengeNeverRedeemable(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, true)
	e.setupVerifiedAdminAndRP(t)
	u, err := e.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	email, err := e.st.UserEmailByUserID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	in := SendEmailInput{Email: email.Address, Purpose: model.EmailPurposeRegister, FlowOrFormKey: "form", RateLimitKey: "192.0.2.30"}
	v, err := e.svcs.Email.SendRegistrationEmail(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	in.Email = ""
	if err = e.svcs.Email.ResendEmail(ctx, in, v.Challenge); !errors.Is(err, ErrRateLimited) {
		t.Fatal("重发冷却不一致", err)
	}
	e.clock.Advance(121 * time.Second)
	if err = e.svcs.Email.ResendEmail(ctx, in, v.Challenge); err != nil {
		t.Fatal(err)
	}
	hash := model.HashCredential(v.Challenge)
	ch, err := e.st.EmailChallengeByHash(ctx, hash)
	if err != nil || !ch.Placeholder {
		t.Fatal("重发后占位标记丢失", err)
	}
	if n, err := e.st.ConsumeEmailChallenge(ctx, hash, e.svcs.Account.rt.nowUnix()); err != nil || n != 0 {
		t.Fatal("占位挑战可核销", err)
	}
}

func TestMissingTransferBlocksStartup(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	e.setupVerifiedAdminAndRP(t)
	rt := e.svcs.Account.rt
	v, m := rt.journalSubjectMAC("099998")
	_, n := rt.journalSubjectMAC("099999")
	j := rt.opts.Journal
	if err := j.Append(ctx, model.PrivacyJournalEntry{ActionID: "unresolved", Status: "pending", Action: "admin_transfer", SubjectMAC: m, TransferTarget: n, PolicyRevision: 1, TargetRevision: 1, KeyVersion: v, OccurredAt: rt.nowUnix()}); err != nil {
		t.Fatal(err)
	}
	if err := e.svcs.Maintenance.RunStartupChecks(ctx); err == nil {
		t.Fatal("未阻止异常交接")
	}
	if rows, err := j.Pending(ctx); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
}

func TestAppCredentialsRequireProof(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	for _, action := range []string{"claim", "rotate", "delete", "update_paths"} {
		in := ApplicationAction{SessionCredential: session, BrowserCredential: browser, Action: action, ApplicationID: "missing"}
		if _, err := env.svcs.Application.ManageCredentials(ctx, in); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(action, err)
		}
	}
	in := ApplicationAction{SessionCredential: session, BrowserCredential: browser, Password: "owner-password-123", Action: "rotate", ApplicationID: "missing"}
	if _, err := env.svcs.Application.ManageCredentials(ctx, in); !errors.Is(err, ErrApplicationNotFound) {
		t.Fatal(err)
	}
}
