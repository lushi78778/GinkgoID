package service

import (
	"context"
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func TestLoginEventPrivacyAndRetention(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	user, err := e.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	now := a.rt.nowUnix()
	for _, name := range []string{"owner", "owner", "unknown-user"} {
		_, err := a.Login(ctx, LoginInput{Username: name, Password: "wrong-secret", BrowserCredential: browser, RateLimitKey: "192.0.2.1/32"})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	rows, err := a.LoginHistory(ctx, session, browser, 0, 0)
	if err != nil || len(rows) < 2 || rows[0].Attempts != 2 || rows[0].Result != "invalid" || len(rows[0].Source) != 12 {
		t.Fatalf("失败合并或未知主体隔离错误 %+v %v", rows, err)
	}
	if _, err = a.LoginHistory(ctx, session, "wrong", 0, 0); err == nil {
		t.Fatal("未验证浏览器")
	}
	for i := 0; i < 23; i++ {
		if err := e.st.SaveLoginEvent(ctx, user.Subject, "passkey", "new", "test", now); err != nil {
			t.Fatal(err)
		}
	}
	rows, err = a.LoginHistory(ctx, session, browser, 0, 0)
	if err != nil || len(rows) != 21 {
		t.Fatal(len(rows), err)
	}
	next, err := a.LoginHistory(ctx, session, browser, rows[19].LastAt, rows[19].ID)
	if err != nil || len(next) == 0 || next[0] != rows[20] {
		t.Fatal("同秒翻页遗漏", err)
	}
	rows, err = e.st.LoginEvents(ctx, user.ID, now+30*86400, now+1, 0, 100)
	if err != nil || len(rows) < 23 {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Result == "invalid" {
			t.Fatal("过期失败仍可见")
		}
	}
	rows, err = e.st.LoginEvents(ctx, user.ID, now+90*86400, now+1, 0, 100)
	if err != nil || len(rows) != 0 {
		t.Fatal("过期成功仍可见", err)
	}
	e.execTestSQL(t, "UPDATE users SET role='user'")
	if err := a.DeleteUser(ctx, DeleteUserInput{Subject: user.Subject, RequestID: "test-closure"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveLoginEvent(ctx, user.Subject, "password", "invalid", "test", now); err != nil {
		t.Fatal(err)
	}
	rows, err = e.st.LoginEvents(ctx, user.ID, now, now+1, 0, 100)
	if err != nil || len(rows) != 0 {
		t.Fatal("注销后残留登录明细", err)
	}
}

func TestAuthReviewRequiresAdminAndAudit(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	session, browser, _ := e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	actor := AdminActor{SessionCredential: session, BrowserCredential: browser}
	const pw = "owner-password-123"
	u, err := e.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	filter := model.AuthFilter{Subject: u.Subject, Method: "password", Result: "new"}
	if _, err := a.ReviewAuthEvents(ctx, actor, "bad", filter); err == nil {
		t.Fatal("错误密码可读取")
	}
	rows, err := a.ReviewAuthEvents(ctx, actor, pw, filter)
	if err != nil || len(rows) != 1 || rows[0].Subject != u.Subject {
		t.Fatal(rows, err)
	}
	audits, err := a.AuditLog(ctx, actor, u.Subject, u.Subject, "review-auth", "", "")
	if err != nil || len(audits) != 1 {
		t.Fatal("缺少查阅审计", err)
	}
	e.execTestSQL(t, "CREATE TRIGGER fail_audit BEFORE INSERT ON admin_audit_events BEGIN SELECT RAISE(ABORT,'test'); END")
	if rows, err := a.ReviewAuthEvents(ctx, actor, pw, filter); err == nil || len(rows) != 0 {
		t.Fatal("审计失败仍返回数据")
	}
	e.execTestSQL(t, "UPDATE users SET role='user'")
	if _, err := a.ReviewAuthEvents(ctx, actor, pw, filter); !errors.Is(err, ErrForbidden) {
		t.Fatal("普通用户查阅", err)
	}
}
