package service

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
)

// 在当前用例的临时库中让指定语句失败，检查之前已成功的写入是否一并回滚。
func (e *testEnv) execTestSQL(t *testing.T, statement string) {
	t.Helper()
	db, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement); err != nil {
		t.Fatal(err)
	}
}

func TestLogoutRollsBackWhenUnboundFlowFails(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, true, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	step, err := env.svcs.Authorization.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: oidc.ComputeS256Challenge(strings.Repeat("x", 43)), CodeChallengeMethod: "S256", State: "state", Nonce: "nonce",
	})
	if err != nil || step.Kind != StepNeedLogin {
		t.Fatalf("未创建待登录流程 %v %v", step.Kind, err)
	}
	in := LogoutInput{BrowserCredential: browser, UnboundFlows: []FlowPair{{Tx: step.Tx, FlowCookie: step.FlowCookie}}}
	env.execTestSQL(t, `CREATE TRIGGER fail_finish BEFORE UPDATE OF finished_at ON authorization_requests
 WHEN OLD.browser_id IS NULL BEGIN SELECT RAISE(ABORT,'test_finish_failed'); END`)
	if err := env.svcs.Session.Logout(ctx, in); err == nil || !strings.Contains(err.Error(), "test_finish_failed") {
		t.Fatalf("未保留结束流程的故障 %v", err)
	}
	if b, err := env.svcs.Session.ResolveBrowser(ctx, browser); err != nil || b.Generation != 0 {
		t.Fatalf("浏览器代数未回滚 %d %v", b.Generation, err)
	}
	if _, err := env.svcs.Session.ResolveSession(ctx, session, browser, false); err != nil {
		t.Fatalf("会话未回滚 %v", err)
	}
	env.execTestSQL(t, "DROP TRIGGER fail_finish")
	if err := env.svcs.Session.Logout(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := pendingFlow(ctx, env.st, step.Tx, step.FlowCookie, env.clock.Now().Unix()); !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("重试后流程仍可用 %v", err)
	}
}

func TestLookupErrorsRemainOperational(t *testing.T) {
	env := newTestEnv(t, true, false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw := strings.Repeat("A", 43)
	_, err := env.svcs.Authorization.InspectAuthorization(ctx, FlowInput{Tx: raw, FlowCookie: raw})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("查询取消被当成流程失效 %v", err)
	}
	if err := env.svcs.Session.Logout(ctx, LogoutInput{BrowserCredential: raw}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !errors.Is(emailPolicyError(context.Canceled, ErrInvalidGrant), context.Canceled) {
		t.Fatal("取消被当成邮箱拒绝")
	}
	for _, err := range []error{ErrEmailRequired, ErrEmailNotAllowed} {
		if !errors.Is(emailPolicyError(err, ErrInvalidGrant), ErrInvalidGrant) {
			t.Fatalf("邮箱策略错误映射失败 %v", err)
		}
	}
}

func TestFinishFlowRequiresOneRow(t *testing.T) {
	env := newTestEnv(t, true, false)
	ctx := context.Background()
	err := env.st.WithTx(ctx, func(tx *dao.Store) error { return finishPendingFlow(ctx, tx, 1, env.clock.Now().Unix()) })
	if !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("零行更新未被拦截 %v", err)
	}
	id := int64(1)
	if err := env.st.RevokeGrantTokens(ctx, model.TokenSelector{CodeID: &id}, env.clock.Now().Unix()); err == nil {
		t.Fatal("事务外不允许分步撤销")
	}

	if err := env.st.WithReadTx(ctx, func(tx *dao.Store) error {
		return tx.RevokeGrantTokens(ctx, model.TokenSelector{CodeID: &id}, env.clock.Now().Unix())
	}); err == nil {
		t.Fatal("只读事务不能报告撤销成功")
	}
}

func TestPolicyDenialRequiresCommittedFlow(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, true, false)
	session, browser, rp := env.setupVerifiedAdminAndRP(t)
	auth := env.svcs.Authorization
	step, err := auth.StartAuthorization(ctx, AuthorizationInput{
		ResponseType: "code", ClientID: rp.Client.ClientID, RedirectURI: "https://notes.example.org/callback",
		Scope: "openid", CodeChallenge: oidc.ComputeS256Challenge(strings.Repeat("x", 43)), CodeChallengeMethod: "S256",
		State: "state", Nonce: "nonce", Prompt: "consent", BrowserCredential: browser, SessionCredential: session,
	})
	if err != nil || step.Kind != StepNeedConsent {
		t.Fatalf("未进入同意页 %v %v", step.Kind, err)
	}
	// 流程剩余时长只有一秒，验证码不能取得全新的十分钟有效期。
	now := step.FlowExpiresAt - 1
	expires, hash, err := env.svcs.Email.emailChallengeWindow(ctx, step.Tx, step.FlowCookie, now)
	if err != nil || expires != step.FlowExpiresAt || len(hash) != 32 {
		t.Fatalf("挑战未受流程截止时间约束 %v", err)
	}
	if _, _, err := env.svcs.Email.emailChallengeWindow(ctx, step.Tx, step.FlowCookie, step.FlowExpiresAt); !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("过期流程仍能发起挑战 %v", err)
	}
	// 模拟展示同意页后邮箱准入策略变化。未能结束流程时不能通知 RP 拒绝成功。
	auth.rt.opts.EmailMode = config.EmailModeAllowedDomains
	auth.rt.opts.AllowedEmailDomains = []string{"other.invalid"}
	in := ConsentInput{Tx: step.Tx, FlowCookie: step.FlowCookie, SessionCredential: session, BrowserCredential: browser, Decision: "allow"}
	env.execTestSQL(t, `CREATE TRIGGER fail_denial BEFORE UPDATE OF finished_at ON authorization_requests BEGIN SELECT RAISE(ABORT,'test_denial_failed'); END`)
	result, err := auth.DecideConsent(ctx, in)
	if err == nil || !strings.Contains(err.Error(), "test_denial_failed") || result.ClearFlowCookie || result.RedirectURI != "" {
		t.Fatalf("提交失败仍产生回跳或吞掉错误 %v", err)
	}
	env.execTestSQL(t, "DROP TRIGGER fail_denial")
	result, err = auth.DecideConsent(ctx, in)
	if err != nil || result.Kind != StepRedirectError || result.ErrorCode != "access_denied" || !result.ClearFlowCookie {
		t.Fatalf("未正常返回拒绝结果 %v", err)
	}
	if _, err := auth.DecideConsent(ctx, in); !errors.Is(err, ErrFlowUnavailable) {
		t.Fatalf("拒绝后流程仍可用 %v", err)
	}
}

// 用测试时钟模拟拿到写锁时刚好过期，续期不得重新激活旧会话。
func TestSessionRenewalUsesTransactionTime(t *testing.T) {
	env := newTestEnv(t, true, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	env.execTestSQL(t, `UPDATE users SET role='user' WHERE username='owner';
 UPDATE sessions SET expires_at=auth_time+2 WHERE revoked_at IS NULL AND setup_only=0`)
	now := env.clock.Now()
	calls := 0
	env.svcs.Session.rt.opts.Clock = func() time.Time {
		calls++
		if calls == 1 {
			return now
		}
		return now.Add(2 * time.Second)
	}
	if _, err := env.svcs.Session.ResolveSession(context.Background(), session, browser, true); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("到期会话不应续期 %v", err)
	}
	row, err := env.st.SessionByHash(context.Background(), model.HashCredential(session))
	if err != nil || row.ExpiresAt != now.Unix()+2 {
		t.Fatalf("到期时间意外改变 %d %v", row.ExpiresAt, err)
	}
}

func TestCredentialRevisionBoundaries(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	e.setupVerifiedAdminAndRP(t)
	db, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	revision := func() int {
		var n int
		if err := db.QueryRow("SELECT security_revision FROM users WHERE username='owner'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	start := revision()
	e.execTestSQL(t, "CREATE TRIGGER fail_revoke BEFORE UPDATE OF revoked_at ON sessions BEGIN SELECT RAISE(ABORT,'rollback'); END")
	if err := e.svcs.Account.RevokeUserSessions(ctx, "owner"); err == nil || revision() != start {
		t.Fatal("撤销失败时版本必须回滚", err)
	}
	e.execTestSQL(t, "DROP TRIGGER fail_revoke")
	if err := e.svcs.Account.RevokeUserSessions(ctx, "owner"); err != nil || revision() != start+1 {
		t.Fatal("单账号撤销", err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM grant_sessions JOIN users ON users.id=user_id WHERE username='owner'").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if err := e.svcs.Maintenance.InvalidateCredentials(ctx); err != nil || revision() != start+2 {
		t.Fatal("全站撤销", err)
	}
}
