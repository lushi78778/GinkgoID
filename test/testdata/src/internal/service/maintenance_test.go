package service

// 通过临时快照和独立日志测试启动、恢复及撤销。
// 恢复到较早数据库后检查日志的效果，理解为何旧快照需要单独的处置记录。

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// TestRestoreBackupReplaysPrivacyActions 用旧业务快照和后来的处置记录验证恢复结果。
func TestRestoreBackupReplaysPrivacyActions(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	account := env.svcs.Account
	journal := account.rt.opts.Journal
	if err := env.svcs.Maintenance.RestoreBackup(ctx); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("恢复缺少处置日志时应失败，实际 %v", err)
	}
	owner, err := env.st.UserByUsername(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	deletedSub, err := account.CreateUser(ctx, CreateUserInput{Username: "deleted", Password: "test-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	pendingSub, err := account.CreateUser(ctx, CreateUserInput{Username: "pending", Password: "test-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	snapshotA := backupForRestoreTest(t, env.dbPath)

	const newAddress = "new-owner@example.org"
	const formKey = "owner-form-key"
	const password = "owner-password-123"
	challenge, err := env.svcs.Email.SendBindEmail(ctx, SendEmailInput{
		Email: newAddress, FlowOrFormKey: formKey, CurrentPassword: password,
		SessionCredential: session, BrowserCredential: browser, RateLimitKey: "198.51.100.11/32",
	})
	if err != nil {
		t.Fatal(err)
	}
	code := env.lastCode(t)
	in := ConfirmBindEmailInput{RateLimitKey: "192.0.2.1",
		SessionCredential: session, BrowserCredential: browser, FlowOrFormKey: formKey,
		Challenge: challenge.Challenge, Code: "00000000",
	}
	if code == in.Code {
		in.Code = "11111111"
	}
	if _, err := env.svcs.Email.ConfirmBindEmail(ctx, in); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("错误验证码应拒绝换绑，实际 %v", err)
	}
	if entries, err := journal.Pending(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("错误验证码留下了可重放的处置，err=%v", err)
	}
	in.Code = code
	journalFailure := errors.New("处置卷写入失败")
	account.rt.opts.Journal = failingJournal{JournalPort: journal, status: "pending", err: journalFailure}
	if _, err := env.svcs.Email.ConfirmBindEmail(ctx, in); !errors.Is(err, journalFailure) {
		t.Fatalf("处置意图写入失败时应回滚换绑，实际 %v", err)
	}
	if _, err := env.svcs.Session.ResolveSession(ctx, session, browser, false); err != nil {
		t.Fatalf("回滚换绑不应撤销旧会话: %v", err)
	}
	account.rt.opts.Journal = failingJournal{JournalPort: journal, status: "completed", err: journalFailure}
	if changed, err := env.svcs.Email.ConfirmBindEmail(ctx, in); err != nil || !changed {
		t.Fatalf("处置意图已持久化后应允许换绑提交，err=%v", err)
	}
	account.rt.opts.Journal = journal
	if entries, err := journal.Pending(ctx); err != nil || len(entries) != 1 || entries[0].Action != "email_rebind" {
		t.Fatalf("完成标记失败后应保留换绑意图: %v, %v", entries, err)
	}
	// 旧绑定仍在时，常规启动不能把数据库提交前的崩溃误判为成功换绑。
	startupCopy := backupForRestoreTest(t, snapshotA)
	startupDB, err := dao.Open(ctx, startupCopy)
	if err != nil {
		t.Fatal(err)
	}
	defer startupDB.Close(ctx)
	startup, err := NewServices(ctx, startupDB, account.rt.opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := startup.Maintenance.RunStartupChecks(ctx); err != nil {
		t.Fatal(err)
	}
	if binding, err := startupDB.UserEmailByUserID(ctx, owner.ID); err != nil || binding.Address == newAddress {
		t.Fatalf("普通启动应保留未换绑的原地址: %v, %v", binding, err)
	}
	if entries, err := journal.Pending(ctx); err != nil || len(entries) != 1 {
		t.Fatalf("原绑定仍在时应保留恢复所需意图: %v, %v", entries, err)
	}

	newSession, err := account.Login(ctx, LoginInput{
		Username: "owner", Password: password, BrowserCredential: browser, RateLimitKey: "198.51.100.11/32",
	})
	if err != nil || newSession.SetupOnly {
		t.Fatalf("换绑后登录失败，err=%v", err)
	}
	snapshotB := backupForRestoreTest(t, env.dbPath)
	if err := account.DeleteUser(ctx, DeleteUserInput{Subject: deletedSub, RequestID: "closed"}); err != nil {
		t.Fatal(err)
	}
	subVer, subMAC := account.rt.journalSubjectMAC(pendingSub)
	nameVer, nameMAC := account.rt.usernameMACActive("pending")
	intent := model.PrivacyJournalEntry{
		ActionID: "user_delete:pending", Action: "user_delete", Status: "pending",
		KeyVersion: subVer, SubjectMAC: subMAC, RequestID: "pending",
		UsernameKeyVersion: nameVer, UsernameMAC: hex.EncodeToString(nameMAC[:]), OccurredAt: env.clock.Now().Unix(),
	}
	if err := journal.Append(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if err := env.svcs.Maintenance.RunStartupChecks(ctx); err == nil {
		t.Fatal("启动误处理未知删除")
	}
	if err := env.svcs.Maintenance.RestoreBackup(ctx); err == nil {
		t.Fatal("恢复误处理未知删除")
	}
	if _, err := env.st.UserBySubject(ctx, pendingSub); err != nil {
		t.Fatal(err)
	}
	// 模拟从独立日志补齐已提交的终态后再恢复两份旧快照。
	intent.Status = "completed"
	if err := journal.Append(ctx, intent); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path, credential, email string
	}{
		{name: "换绑前快照", path: snapshotA, credential: session},
		{name: "换绑后快照", path: snapshotB, credential: newSession.NewCredential, email: newAddress},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := dao.Open(ctx, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close(ctx)
			restored, err := NewServices(ctx, st, account.rt.opts)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := restored.Maintenance.RestoreBackup(ctx); err != nil {
					t.Fatal(err)
				}
			}
			binding, err := st.UserEmailByUserID(ctx, owner.ID)
			if tc.email == "" && !errors.Is(err, dao.ErrNotFound) {
				t.Fatalf("恢复后旧邮箱应失效，实际 %v", err)
			}
			if tc.email != "" && (err != nil || binding.Address != tc.email) {
				t.Fatalf("恢复后新邮箱应保留，实际 %v", err)
			}
			for _, id := range []string{deletedSub, pendingSub} {
				if _, err := st.UserBySubject(ctx, id); !errors.Is(err, dao.ErrNotFound) {
					t.Fatalf("恢复后注销用户不应可用，实际 %v", err)
				}
			}
			if _, err := restored.Session.ResolveSession(ctx, tc.credential, browser, false); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("恢复后旧会话仍有效，实际 %v", err)
			}
			if _, err := restored.Account.CreateUser(ctx, CreateUserInput{Username: "pending", Password: "test-password-123"}); !errors.Is(err, ErrUsernameUnavailable) {
				t.Fatalf("恢复后应保留注销用户名冷却期，实际 %v", err)
			}
		})
	}
}

type failingJournal struct {
	JournalPort
	status string
	err    error
}

func (j failingJournal) Append(ctx context.Context, entry model.PrivacyJournalEntry) error {
	if entry.Status == j.status {
		return j.err
	}
	return j.JournalPort.Append(ctx, entry)
}

func backupForRestoreTest(t *testing.T, source string) string {
	t.Helper()
	db, err := sql.Open("sqlite", source)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if _, err := db.Exec("VACUUM INTO ?", path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRestoreQuarantinesStaleAccountPolicy(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	session, browser, _ := env.setupVerifiedAdminAndRP(t)
	account := env.svcs.Account
	sub, err := account.CreateUser(ctx, CreateUserInput{Username: "restore-user", Password: "restore-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := backupForRestoreTest(t, env.dbPath)
	if err := account.ManageAccount(ctx, AdminActor{SessionCredential: session, BrowserCredential: browser}, sub, "disable", "测试", "owner-password-123", 0); err != nil {
		t.Fatal(err)
	}
	st, err := dao.Open(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	services, err := NewServices(ctx, st, account.rt.opts)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := services.Maintenance.RestoreBackup(ctx); err != nil {
			t.Fatal(err)
		}
		u, err := st.UserBySubject(ctx, sub)
		if err != nil || u.DisabledAt == nil || !u.AccountProtected() || u.PolicyRevision != 1 {
			t.Fatal("恢复旧快照未隔离过期账号策略", err)
		}
	}
}

func TestDeletionReceiptRecovery(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t, false, false)
	e.setupVerifiedAdminAndRP(t)
	a := e.svcs.Account
	sub, err := a.CreateUser(ctx, CreateUserInput{Username: "eraseme", Password: "visitor-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	op := DeleteUserInput{Subject: sub, RequestID: "retry"}
	e.execTestSQL(t, "CREATE TRIGGER receipt_failure BEFORE INSERT ON deletion_receipts BEGIN SELECT RAISE(ABORT,'rollback'); END")
	if err := a.DeleteUser(ctx, op); err == nil {
		t.Fatal("未回滚")
	}
	e.execTestSQL(t, "DROP TRIGGER receipt_failure")
	if err := e.svcs.Maintenance.replayPendingJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UserBySubject(ctx, sub); err != nil {
		t.Fatal(err)
	}
	j := a.rt.opts.Journal
	a.rt.opts.Journal = failingJournal{JournalPort: j, status: "completed", err: errors.New("断电")}
	if err := a.DeleteUser(ctx, op); err != nil {
		t.Fatal(err)
	}
	a.rt.opts.Journal = j
	if rows, err := j.Pending(ctx); err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err := e.svcs.Maintenance.replayPendingJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err := j.Pending(ctx); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
}
