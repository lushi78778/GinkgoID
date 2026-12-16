package identity

import (
	"context"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
	"testing"
	"time"
)

func TestClosureBoundary(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := newTestStore(t, d)
		now := time.Now().Unix()
		u := registerUser(t, s, testHasher(t), "closing", "closing@example.org", "local", now)
		apply := func() (string, int64) {
			b := NewBrowserToken()
			var r LoginResult
			v := securityVersion(t, s, u.ID)
			if err := s.WithTx(ctx, func(tx *storage.Store) error {
				var err error
				r, err = issueVerifiedSession(ctx, tx, factorProof{id: u.ID, browser: digestKey(b), version: v}, now)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			key := NewBrowserToken()
			due, err := (Operator{r.Token, b}).RequestClosure(ctx, s, key, "test")
			if err != nil || due < now+coolingSeconds {
				t.Fatal(due, err)
			}
			if _, err := SessionUser(ctx, s, r.Token, b, now); err == nil {
				t.Fatal("普通会话未失效")
			}
			return key, due
		}
		key, due := apply()
		fail := errors.New("邮件中断")
		if err := RunPrivacyJobs(ctx, s, func(context.Context, mailer.Message) error { return fail }, due-coolingSeconds); !errors.Is(err, fail) {
			t.Fatal(err)
		}
		if got, err := ClosureDeadline(ctx, s, key); err != nil || got != due {
			t.Fatal(err)
		}
		old := digestKey(key)
		if err := resolveClosure(ctx, s, u.ID, old[:], func() time.Time { return time.Unix(due-1, 0) }, true); err == nil {
			t.Fatal("提前删除")
		}
		if err := CancelClosure(ctx, s, key); err != nil {
			t.Fatal(err)
		}
		key, due = apply()
		clock := func() time.Time { return time.Unix(due, 0) }
		if err := resolveClosure(ctx, s, u.ID, old[:], clock, true); err == nil {
			t.Fatal("旧任务误删")
		}
		h := digestKey(key)
		// 故意阻断最终审计，确认匿名化与申请消费一起回滚。
		if _, err := s.Exec(ctx, "ALTER TABLE privacy_events RENAME TO hidden_events"); err != nil {
			t.Fatal(err)
		}
		if err := resolveClosure(ctx, s, u.ID, h[:], clock, true); err == nil {
			t.Fatal("审计不可写仍完成")
		}
		if _, err := s.Exec(ctx, "ALTER TABLE hidden_events RENAME TO privacy_events"); err != nil {
			t.Fatal(err)
		}
		if got, err := UserByID(ctx, s, u.ID); err != nil || got.Username != u.Username || got.Status != string(StatusClosing) {
			t.Fatal(err)
		}
		done := make(chan error, 3)
		for _, execute := range []bool{false, true, true} {
			go func() {
				err := resolveClosure(ctx, s, u.ID, h[:], clock, execute)
				if !execute && err == nil {
					t.Error("截止点可撤销")
				}
				done <- err
			}()
		}
		ok := 0
		for range 3 {
			if err := <-done; err == nil {
				ok++
			} else if !errors.Is(err, ErrInvalidState) {
				t.Fatal(err)
			}
		}
		got, err := UserByID(ctx, s, u.ID)
		if ok != 1 || err != nil || got.Status != string(StatusDeleted) || got.Username != "" || got.Subject == u.Subject {
			t.Fatal(ok, err)
		}
		for _, table := range []string{"user_emails", "user_passwords", "login_credentials", "privacy_outbox", "closures"} {
			var n int
			if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM "+table+" WHERE user_id=?", u.ID).Scan(&n); err != nil || n != 0 {
				t.Fatal(table, n, err)
			}
		}
	})
}
