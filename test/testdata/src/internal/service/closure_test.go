package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
)

func TestClosureLifecycle(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	if err := a.SendClosureCode(ctx, session, browser, "", "192.0.2.1"); !errors.Is(err, ErrForbidden) {
		t.Fatal("管理员不能注销", err)
	}
	e.execTestSQL(t, "UPDATE users SET role='user'")
	snapshot := backupForRestoreTest(t, e.dbPath)
	st, err := dao.Open(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	restored, err := NewServices(ctx, st, a.rt.opts)
	if err != nil {
		t.Fatal(err)
	}
	const password = "owner-password-123"
	login := func(closing bool) string {
		b, err := e.svcs.Session.EnsureBrowser(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		browser = b.NewCredential
		res, err := a.Login(ctx, LoginInput{Username: "owner", Password: password, BrowserCredential: browser, RateLimitKey: "192.0.2.1"})
		if err != nil || res.Closing != closing || res.SetupOnly != closing {
			t.Fatal("登录权限错误", err)
		}
		return res.NewCredential
	}
	change := func(cancel bool) {
		proof := closureProofForTest(t, a, session, browser)
		if err := a.SendClosureCode(ctx, session, browser, proof, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		code := e.lastCode(t)
		if err := a.ChangeClosure(ctx, session, browser, proof, code, !cancel, "192.0.2.1"); err == nil {
			t.Fatal("操作方向混淆")
		}
		if err := a.ChangeClosure(ctx, session, browser, proof, code, cancel, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.ClosureState(ctx, session, browser); err == nil {
			t.Fatal("旧会话未撤销")
		}
		if err := restored.Maintenance.RestoreBackup(ctx); err != nil {
			t.Fatal(err)
		}
		u, err := st.UserByUsername(ctx, "owner")
		if err != nil || (u.ClosureDue == 0) != cancel {
			t.Fatal("旧快照未重放注销状态", err)
		}
	}
	change(false)
	session = login(true)
	if _, err := e.svcs.Session.ResolveSession(ctx, session, browser, true); err == nil {
		t.Fatal("冷静期获得普通会话")
	}
	if _, err := a.ExportData(ctx, session, browser, password, false, "", ""); err != nil {
		t.Fatal(err)
	}
	change(true)
	session = login(false)
	e.clock.Advance(time.Hour)
	change(false)
	session = login(true)
	due, _, err := a.ClosureState(ctx, session, browser)
	if err != nil || due != a.rt.nowUnix()+closureGrace {
		t.Fatal("截止时间错误", err)
	}
	if err := e.svcs.Maintenance.RunCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UserByUsername(ctx, "owner"); err != nil {
		t.Fatal("提前删除", err)
	}
	e.clock.Advance(closureGrace * time.Second)
	if _, _, err := a.ClosureState(ctx, session, browser); err == nil {
		t.Fatal("到期仍可访问")
	}
	for range 2 {
		if err := e.svcs.Maintenance.RunCleanup(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := restored.Maintenance.RestoreBackup(ctx); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*dao.Store{e.st, st} {
		if _, err := db.UserByUsername(ctx, "owner"); !errors.Is(err, dao.ErrNotFound) {
			t.Fatal("注销后账号恢复", err)
		}
	}
}

func TestClosureGuardsAndRetry(t *testing.T) {
	const password = "owner-password-123"
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	e.execTestSQL(t, "UPDATE users SET role='user',policy_id='protected',protected_at=1")
	if err := a.SendClosureCode(ctx, session, browser, "", "192.0.2.1"); !errors.Is(err, ErrForbidden) {
		t.Fatal("受保护账号发码", err)
	}
	e.execTestSQL(t, "UPDATE users SET policy_id='standard',protected_at=NULL")
	proof := closureProofForTest(t, a, session, browser)
	if err := a.SendClosureCode(ctx, session, browser, proof, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	code := e.lastCode(t)
	e.execTestSQL(t, "UPDATE users SET policy_revision=policy_revision+1")
	if err := a.ChangeClosure(ctx, session, browser, proof, code, false, "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("旧策略验证码被接受", err)
	}
	e.clock.Advance(120 * time.Second)
	proof = closureProofForTest(t, a, session, browser)
	if err := a.SendClosureCode(ctx, session, browser, proof, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	code = e.lastCode(t)
	if err := a.ChangeClosure(ctx, session, browser, "wrong", code, false, "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("错误密码被接受", err)
	}
	if err := a.ChangeClosure(ctx, session, browser, proof, code, false, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	u, err := e.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteUser(ctx, DeleteUserInput{Subject: u.Subject, RequestID: "early"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("提前清理", err)
	}
	if err := a.DisableUser(ctx, "owner"); !errors.Is(err, ErrForbidden) {
		t.Fatal("冷静期禁用", err)
	}
	e.execTestSQL(t, "CREATE TRIGGER simulate_failure BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT,'test'); END")
	e.clock.Advance(closureGrace * time.Second)
	if err := e.svcs.Maintenance.RunCleanup(ctx); err == nil {
		t.Fatal("清理失败未报告")
	}
	b, err := e.svcs.Session.EnsureBrowser(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Login(ctx, LoginInput{Username: "owner", Password: password, BrowserCredential: b.NewCredential, RateLimitKey: "192.0.2.2"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("清理失败后仍能登录", err)
	}
	e.execTestSQL(t, "DROP TRIGGER simulate_failure")
	if err := e.svcs.Maintenance.RunCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UserByUsername(ctx, "owner"); !errors.Is(err, dao.ErrNotFound) {
		t.Fatal("重试未删除", err)
	}
}

func TestClosureFailedResend(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	e.execTestSQL(t, "UPDATE users SET role='user'")
	a := e.svcs.Account
	const key = "192.0.2.1"
	proof := closureProofForTest(t, a, session, browser)
	send := func() error { return a.SendClosureCode(ctx, session, browser, proof, key) }
	if err := send(); err != nil {
		t.Fatal(err)
	}
	code := e.lastCode(t)
	e.clock.Advance(119 * time.Second)
	if err := send(); !errors.Is(err, ErrRateLimited) {
		t.Fatal("提前重发", err)
	}
	if wait, err := a.ClosureVerification(ctx, session, browser, proof); err != nil || wait != 1 {
		t.Fatal(wait, err)
	}
	e.clock.Advance(time.Second)
	a.rt.opts.SendMail = func(context.Context, mailer.Message) error {
		if err := send(); !errors.Is(err, ErrRateLimited) {
			t.Fatal("在途重发", err)
		}
		return mailer.ErrDeliveryRejected
	}
	if err := send(); !errors.Is(err, ErrMailerUnavailable) {
		t.Fatal(err)
	}
	if err := send(); !errors.Is(err, ErrRateLimited) {
		t.Fatal("未共享绑定邮箱额度", err)
	}
	if err := a.ChangeClosure(ctx, session, browser, proof, code, false, key); err != nil {
		t.Fatal(err)
	}
	u, err := e.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	now := a.rt.nowUnix()
	events, err := e.st.LoginEvents(ctx, u.ID, now, now+1, 0, 1)
	if err != nil || len(events) != 1 || events[0].Method != "closure-request" || events[0].Source != a.rt.authSource(key) {
		t.Fatal(events, err)
	}
}

func TestClosureQueueProgress(t *testing.T) {
	e := newTestEnv(t, false, false)
	e.setupVerifiedAdminAndRP(t)
	e.execTestSQL(t, `WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<33)
 INSERT INTO users(subject,username,created_at,policy_id,protected_at)
 SELECT printf('%06d',70000+i),'sample'||i,1,'protected',1 FROM ids; INSERT INTO account_closures SELECT id,'ticket'||id,1 FROM users WHERE policy_id='protected'`)
	ctx := context.Background()
	m := e.svcs.Maintenance
	for _, want := range []int64{32, 1, 32} {
		prev := m.afterID
		if err := m.RunCleanup(ctx); err == nil {
			t.Fatal("未报告受保护账号")
		}
		if want == 1 && m.afterID != prev+1 || want == 32 && m.afterID != 33 {
			t.Fatal("轮转顺序错误", m.afterID)
		}
	}
}

func closureProofForTest(t *testing.T, a *AccountService, session, browser string) string {
	t.Helper()
	proof, _, err := a.VerifyClosureIdentity(context.Background(), session, browser, "owner-password-123", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestClosureIdentityExpiry(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	env.execTestSQL(t, "UPDATE users SET role='user'")
	a := env.svcs.Account
	if _, _, err := a.VerifyClosureIdentity(ctx, session, browser, "wrong", "source"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	proof := closureProofForTest(t, a, session, browser)
	if err := a.SendClosureCode(ctx, session, browser, proof+"x", "source"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	env.clock.Advance(500 * time.Second)
	if err := a.SendClosureCode(ctx, session, browser, proof, "source"); err != nil {
		t.Fatal(err)
	}
	code := env.lastCode(t)
	env.clock.Advance(100 * time.Second)
	if err := a.ChangeClosure(ctx, session, browser, proof, code, false, "source"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("过期身份确认仍有效", err)
	}
}
