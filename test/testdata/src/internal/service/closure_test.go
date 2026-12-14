package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
)

func TestClosureLifecycle(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	if err := a.SendClosureCode(ctx, session, browser); !errors.Is(err, ErrForbidden) {
		t.Fatal("管理员不能注销", err)
	}
	e.execTestSQL(t, "UPDATE users SET is_admin=0")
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
		if err := a.SendClosureCode(ctx, session, browser); err != nil {
			t.Fatal(err)
		}
		code := e.lastCode(t)
		if err := a.ChangeClosure(ctx, session, browser, password, code, !cancel); err == nil {
			t.Fatal("操作方向混淆")
		}
		if err := a.ChangeClosure(ctx, session, browser, password, code, cancel); err != nil {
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
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	e.execTestSQL(t, "UPDATE users SET is_admin=0,protected_at=1")
	if err := a.SendClosureCode(ctx, session, browser); !errors.Is(err, ErrForbidden) {
		t.Fatal("受保护账号发码", err)
	}
	e.execTestSQL(t, "UPDATE users SET protected_at=NULL")
	if err := a.SendClosureCode(ctx, session, browser); err != nil {
		t.Fatal(err)
	}
	code := e.lastCode(t)
	e.execTestSQL(t, "UPDATE users SET policy_revision=policy_revision+1")
	const password = "owner-password-123"
	if err := a.ChangeClosure(ctx, session, browser, password, code, false); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("旧策略验证码被接受", err)
	}
	if err := a.SendClosureCode(ctx, session, browser); err != nil {
		t.Fatal(err)
	}
	code = e.lastCode(t)
	if err := a.ChangeClosure(ctx, session, browser, "wrong", code, false); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("错误密码被接受", err)
	}
	if err := a.ChangeClosure(ctx, session, browser, password, code, false); err != nil {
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
