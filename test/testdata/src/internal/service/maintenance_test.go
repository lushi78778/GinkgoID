package service

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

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
	in := ConfirmBindEmailInput{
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
	if changed, err := env.svcs.Email.ConfirmBindEmail(ctx, in); err != nil || !changed {
		t.Fatalf("换绑失败，err=%v", err)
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
	if err := journal.Append(ctx, model.PrivacyJournalEntry{
		ActionID: "user_delete:pending", Action: "user_delete", Status: "pending",
		KeyVersion: subVer, SubjectMAC: subMAC, RequestID: "pending",
		UsernameKeyVersion: nameVer, UsernameMAC: hex.EncodeToString(nameMAC[:]), OccurredAt: env.clock.Now().Unix(),
	}); err != nil {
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
			st, err := store.Open(ctx, tc.path)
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
			if tc.email == "" && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("恢复后旧邮箱应失效，实际 %v", err)
			}
			if tc.email != "" && (err != nil || binding.Address != tc.email) {
				t.Fatalf("恢复后新邮箱应保留，实际 %v", err)
			}
			for _, id := range []string{deletedSub, pendingSub} {
				if _, err := st.UserBySubject(ctx, id); !errors.Is(err, store.ErrNotFound) {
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
