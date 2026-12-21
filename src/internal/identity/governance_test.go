package identity

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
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
		if _, err := DeliverPrivacyNotice(ctx, s, func(context.Context, mailer.Message) error { return fail }, due-coolingSeconds); !errors.Is(err, fail) {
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

func TestRunPrivacyJobs_ClockAndHeadOfLine(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := newTestStore(t, d)
		now := time.Now().Unix()
		u1 := registerUser(t, s, testHasher(t), "stuckuser", "stuck@example.org", "local", now)
		u2 := registerUser(t, s, testHasher(t), "gooduser", "good@example.org", "local", now)
		u3 := registerUser(t, s, testHasher(t), "mailuser", "mail@example.org", "local", now)

		request := func(uid int64) int64 {
			b := NewBrowserToken()
			var r LoginResult
			v := securityVersion(t, s, uid)
			if err := s.WithTx(ctx, func(tx *storage.Store) error {
				var err error
				r, err = issueVerifiedSession(ctx, tx, factorProof{id: uid, browser: digestKey(b), version: v}, now)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			due, err := (Operator{r.Token, b}).RequestClosure(ctx, s, NewBrowserToken(), "test")
			if err != nil {
				t.Fatal(err)
			}
			return due
		}

		due1 := request(u1.ID)
		due2 := request(u2.ID)
		_ = request(u3.ID)
		// 人为制造第一条注销记录状态不一致（用户已变为 active），模拟队头异常记录。
		if _, err := s.Exec(ctx, "UPDATE users SET status='active' WHERE id=?", u1.ID); err != nil {
			t.Fatal(err)
		}
		futureNow := max(due1, due2) + 60
		// 填满一轮的处理额度，再验证下一轮会从队头异常记录之后继续。
		for i := range 7 {
			name := fmt.Sprintf("stuckuser%d", i)
			u := registerUser(t, s, testHasher(t), name, name+"@example.org", "local", now)
			request(u.ID)
			if _, err := s.Exec(ctx, "UPDATE users SET status='active' WHERE id=?", u.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Exec(ctx, "UPDATE closures SET due_at=? WHERE user_id=?", due2-1, u.ID); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Exec(ctx, "UPDATE closures SET due_at=? WHERE user_id=?", due2-1, u1.ID); err != nil {
			t.Fatal(err)
		}
		// 仅保留 u3 的通知在队列中，且确保 available_at <= futureNow < expires_at。
		if _, err := s.Exec(ctx, "DELETE FROM privacy_outbox WHERE user_id<>?", u3.ID); err != nil {
			t.Fatal(err)
		}
		// 让 u3 仍处于冷静期内，其隐私通知应在本轮正常投递。
		if _, err := s.Exec(ctx, "UPDATE closures SET due_at=? WHERE user_id=?", futureNow+3600, u3.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Exec(ctx, "UPDATE privacy_outbox SET available_at=?, expires_at=? WHERE user_id=?", futureNow-10, futureNow+3600, u3.ID); err != nil {
			t.Fatal(err)
		}

		sent := 0
		var jobs PrivacyJobs
		if err := jobs.Run(ctx, s, futureNow); err != nil {
			t.Fatal(err)
		}
		if _, err := DeliverPrivacyNotice(ctx, s, func(_ context.Context, m mailer.Message) error {
			if m.To == "mail@example.org" {
				sent++
			}
			return nil
		}, futureNow); err != nil {
			t.Fatalf("队列包含非致命状态不一致记录时不应阻塞后续任务: %v", err)
		}
		got2, err := UserByID(ctx, s, u2.ID)
		if err != nil || got2.Status != string(StatusClosing) {
			t.Fatalf("第一轮应达到批次上限: status=%q err=%v", got2.Status, err)
		}
		if err := jobs.Run(ctx, s, futureNow); err != nil {
			t.Fatal(err)
		}
		got2, err = UserByID(ctx, s, u2.ID)
		if err != nil || got2.Status != string(StatusDeleted) {
			t.Fatalf("u2 应在传入 futureNow 时完成匿名化，实际 status=%q err=%v", got2.Status, err)
		}
		if sent != 1 {
			t.Fatalf("u3 隐私通知应正常投递，实际 sent=%d", sent)
		}
		if _, err := s.Exec(ctx, "UPDATE users SET status='closing' WHERE id=?", u1.ID); err != nil {
			t.Fatal(err)
		}
		if err := jobs.Run(ctx, s, futureNow); err != nil {
			t.Fatal(err)
		}
		got1, err := UserByID(ctx, s, u1.ID)
		if err != nil || got1.Status != string(StatusDeleted) {
			t.Fatalf("队尾之后应复查已修复的申请: status=%q err=%v", got1.Status, err)
		}
	})
}

func TestCleanupExpired_BudgetsAndUnlinkCap(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := newTestStore(t, d)
		now := time.Now().Unix()
		u := registerUser(t, s, testHasher(t), "cleanuser", "clean@example.org", "local", now)

		expiredKey := digestKey("expired-budget")
		liveKey := digestKey("live-budget")
		if _, err := s.Exec(ctx, "INSERT INTO security_budgets(bucket,key_digest,window_start,window_end,count) VALUES('test',?,?,?,1)", expiredKey[:], now-200, now-10); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Exec(ctx, "INSERT INTO security_budgets(bucket,key_digest,window_start,window_end,count) VALUES('test',?,?,?,1)", liveKey[:], now-10, now+200); err != nil {
			t.Fatal(err)
		}
		var bindingID []byte
		if err := s.QueryRow(ctx, "SELECT binding_id FROM user_emails WHERE user_id=?", u.ID).Scan(&bindingID); err != nil {
			t.Fatal(err)
		}
		ev := digestKey("stuck-unlink")
		if _, err := s.Exec(ctx, "INSERT INTO unlink_notices(event_id,binding_id,provider,available_at,attempts) VALUES(?,?,'github',?,?)", ev[:], bindingID, now-10, maxUnlinkNoticeAttempts); err != nil {
			t.Fatal(err)
		}
		sent, err := DeliverUnlinkNotice(ctx, s, func(context.Context, mailer.Message) error {
			t.Fatal("超过重试上限的通知不应再投递")
			return nil
		}, now)
		if err != nil || sent {
			t.Fatalf("超限通知应被跳过: sent=%v err=%v", sent, err)
		}
		if _, err := CleanupExpired(ctx, s, now, 64); err != nil {
			t.Fatal(err)
		}
		var budgets, notices int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM security_budgets WHERE bucket='test'").Scan(&budgets); err != nil || budgets != 1 {
			t.Fatalf("应仅保留未过期预算，实际 %d err=%v", budgets, err)
		}
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM unlink_notices").Scan(&notices); err != nil || notices != 0 {
			t.Fatalf("超限解绑通知应被清理，实际 %d err=%v", notices, err)
		}
	})
}

// 上轮进程异常退出留下的导出记录分批核对，不覆盖刚完成的交付或仍有时间写回的记录。
func TestPrivacyJobAuditBatch(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s := t.Context(), newTestStore(t, d)
		const now int64 = 1000
		if err := s.WithTx(ctx, func(tx *storage.Store) error {
			for i := range 131 {
				created, outcome := now-121, "generated"
				switch i {
				case 129:
					created = now - 120
				case 130:
					outcome = "delivered"
				}
				id := digestKey(fmt.Sprint(i))
				if _, err := tx.Exec(ctx, "INSERT INTO privacy_events VALUES(?,1,'personal_export',?,?)", id[:], outcome, created); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var jobs PrivacyJobs
		for _, want := range []int{128, 129, 129} {
			if err := jobs.Run(ctx, s, now); err != nil {
				t.Fatal(err)
			}
			var unknown, delivered int
			if err := s.QueryRow(ctx, "SELECT COUNT(CASE WHEN outcome='unknown' THEN 1 END),COUNT(CASE WHEN outcome='delivered' THEN 1 END) FROM privacy_events").Scan(&unknown, &delivered); err != nil || unknown != want || delivered != 1 {
				t.Fatal(unknown, delivered, err)
			}
		}
	})
}

func TestCleanupLargeTokenFamily(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := newTestStore(t, d)
		now := time.Now().Unix()
		storagetest.Synthetic(t, s, NewBrowserToken(), NewBrowserToken(), NewBrowserToken())
		g := digestKey("family")
		if err := s.WithTx(ctx, func(tx *storage.Store) error {
			if _, err := tx.Exec(ctx, "INSERT INTO op_grants(grant_hash,client_id,user_id,security_version,browser_hash,session_hash,redirect_uri,scope,nonce,rp_state,challenge,auth_time,phase,expires_at) VALUES(?,'alpha',1,0,?,?,'https://alpha.example.org/cb','openid','','','',1,'issued',?)", g[:], g[:], g[:], now); err != nil {
				return err
			}
			for i := range 257 {
				key := digestKey(fmt.Sprint(i))
				if _, err := tx.Exec(ctx, "INSERT INTO op_tokens(token_hash,grant_hash,kind,expires_at) VALUES(?,?,'access',?)", key[:], g[:], now-1); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for i, want := range []int{257, 129, 1, 0} {
			cutoff := now
			if i == 0 {
				cutoff--
			}
			if _, err := CleanupExpired(ctx, s, cutoff, 128); err != nil {
				t.Fatal(err)
			}
			var tokens, grants int
			if err := s.QueryRow(ctx, "SELECT (SELECT COUNT(*) FROM op_tokens WHERE grant_hash=?),(SELECT COUNT(*) FROM op_grants WHERE grant_hash=?)", g[:], g[:]).Scan(&tokens, &grants); err != nil || tokens != want || grants != min(1, want) {
				t.Fatal(i, tokens, grants, err)
			}
		}
	})
}
