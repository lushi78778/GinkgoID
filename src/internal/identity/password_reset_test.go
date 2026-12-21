package identity

import (
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestPasswordResetSnapshot(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), fixedNow().Unix()
		const address = "alice@example.org"
		u := registerUser(t, s, h, "alice", address, "source", now)
		issue := func() emailChallenge {
			t.Helper()
			req, err := requestPasswordReset(ctx, s, testCodeKey(), DefaultBudgetLimits(), "Alice@example.org", "source", now)
			if err != nil || req.Placeholder {
				t.Fatal("签发失败", err)
			}
			return req
		}
		reset := func(req emailChallenge, clock func() int64) error {
			return ConfirmPasswordReset(ctx, s, h, testCodeKey(), req.Challenge, address, req.Code, "replacement-password", ResetAgreement{}, clock)
		}
		// 地址和账号都相同，但换回原邮箱会产生全新的绑定。
		old := issue()
		if _, err := s.Exec(ctx, "UPDATE user_emails SET binding_id=? WHERE user_id=?", make([]byte, 16), u.ID); err != nil {
			t.Fatal(err)
		}
		if err := reset(old, atUnix(now)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("旧绑定仍可重置", err)
		}
		a, b := issue(), issue()
		if err := reset(a, advancingClock(now, a.ExpiresAt)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("等待期间过期", err)
		}
		before := securityVersion(t, s, u.ID)
		// 两封不同邮件仅能完成一次重置。第一次提交会使另一封的安全版本失效。
		done := make(chan error, 2)
		for _, msg := range []emailChallenge{a, b} {
			go func() { done <- reset(msg, atUnix(now+1)) }()
		}
		success := 0
		for range 2 {
			if err := <-done; err == nil {
				success++
			} else if !errors.Is(err, ErrInvalidCode) {
				t.Fatal(err)
			}
		}
		if success != 1 || securityVersion(t, s, u.ID) != before+1 {
			t.Fatal("重置提交次数错误", success)
		}
		for _, msg := range []emailChallenge{a, b} {
			if err := reset(msg, atUnix(now+2)); !errors.Is(err, ErrInvalidCode) {
				t.Fatal("验证码重用", err)
			}
		}
		if ok, err := CheckPassword(ctx, s, h, u.ID, "replacement-password"); err != nil || !ok {
			t.Fatal(err)
		}
		checkRecoveryNotice(t, s, address, now+1)
	})
}

func TestPasswordResetPlaceholder(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), fixedNow().Unix()
		const addr = "new@example.org"
		msg, err := requestPasswordReset(ctx, s, testCodeKey(), DefaultBudgetLimits(), addr, "source", now)
		if err != nil || !msg.Placeholder {
			t.Fatal(err)
		}
		registerUser(t, s, h, "alice", addr, "source", now)
		err = ConfirmPasswordReset(ctx, s, h, testCodeKey(), msg.Challenge, addr, msg.Code, "replacement-password", ResetAgreement{}, atUnix(now))
		if !errors.Is(err, ErrInvalidCode) {
			t.Fatal("占位挑战不应随注册生效", err)
		}
	})
}

// 即使邮箱证明按读到的旧快照校验成功，锁内也不能覆盖同期提交的账号安全变更。
func TestPasswordResetRechecksVersion(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), fixedNow().Unix()
		const addr = "alice@example.org"
		u := registerUser(t, s, h, "alice", addr, "source", now)
		msg, err := requestPasswordReset(ctx, s, testCodeKey(), DefaultBudgetLimits(), addr, "source", now)
		if err != nil {
			t.Fatal(err)
		}
		// 第一次读时间时已取得目标快照，尚未开启重置写事务。
		changed := false
		clock := func() int64 {
			if !changed {
				changed = true
				if err := s.WithTx(ctx, func(tx *storage.Store) error {
					if err := tx.LockUser(ctx, u.ID); err != nil {
						return err
					}
					return bumpSecurityVersion(ctx, tx, u.ID)
				}); err != nil {
					t.Fatal(err)
				}
			}
			return now
		}
		err = ConfirmPasswordReset(ctx, s, h, testCodeKey(), msg.Challenge, addr, msg.Code, "replacement-password", ResetAgreement{}, clock)
		if !changed || !errors.Is(err, ErrInvalidCode) {
			t.Fatal("安全版本已变化，旧快照仍被接受", err)
		}
		if ok, err := CheckPassword(ctx, s, h, u.ID, "user-password-123"); err != nil || !ok {
			t.Fatal("拒绝重置后密码发生变化", err)
		}
	})
}
