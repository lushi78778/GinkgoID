package identity

// 验证注册邮箱挑战、占位挑战、错码计数、并发确认、唯一性冲突与持久化安全预算。
// 全部用例在 SQLite 与真实 MySQL 上运行。

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func wrongCode(code string) string {
	if code == "00000000" {
		return "11111111"
	}
	return "00000000"
}

func challengeFailures(t *testing.T, st *storage.Store, challenge string) int {
	t.Helper()
	hash := digestKey(challenge)
	var n int
	if err := st.QueryRow(context.Background(), `SELECT failed_attempts FROM email_challenges WHERE challenge_hash = ?`, hash[:]).Scan(&n); err != nil {
		t.Fatalf("读取挑战失败次数: %v", err)
	}
	return n
}

func TestRegistrationFlow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		// 输入边界。
		if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "not-an-email", "src-1", now); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("非法邮箱应拒绝，实际 %v", err)
		}
		if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "a@example.org", "  ", now); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("空来源应拒绝，实际 %v", err)
		}
		if _, err := requestRegistrationEmail(ctx, st, []byte("short"), DefaultBudgetLimits(), "a@example.org", "src-1", now); err == nil {
			t.Fatal("过短验证码密钥应拒绝")
		}

		req, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "Alice@Example.ORG", "src-1", now)
		if err != nil {
			t.Fatalf("请求验证码失败: %v", err)
		}
		if req.Placeholder || len(req.Challenge) != 43 || !validCodeFormat(req.Code) || req.ExpiresAt != now+EmailChallengeTTL {
			t.Fatalf("挑战结果不符: %+v", req)
		}

		// 错码计数提交后返回错误。
		if _, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req.Challenge, wrongCode(req.Code), "alice", "user-password-123", now); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("错误验证码应返回 ErrInvalidCode，实际 %v", err)
		}
		if n := challengeFailures(t, st, req.Challenge); n != 1 {
			t.Fatalf("错码应累计失败次数，实际 %d", n)
		}
		for i := 0; i < EmailChallengeMaxFailures-1; i++ {
			if _, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req.Challenge, wrongCode(req.Code), "alice", "user-password-123", now); !errors.Is(err, ErrInvalidCode) {
				t.Fatalf("第 %d 次错码应返回 ErrInvalidCode，实际 %v", i+2, err)
			}
		}
		// 达到上限后即使提交正确验证码也不可核销。
		if _, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req.Challenge, req.Code, "alice", "user-password-123", now); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("失败次数耗尽后正确码也不可核销，实际 %v", err)
		}

		// 新挑战正常完成注册。
		req2, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "Alice@example.org", "src-1", now)
		if err != nil {
			t.Fatal(err)
		}
		user, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req2.Challenge, req2.Code, "Alice", "user-password-123", now)
		if err != nil {
			t.Fatalf("确认注册失败: %v", err)
		}
		if user.Status != string(StatusActive) || !ValidateSubject(user.Subject) || user.Username != "alice" {
			t.Fatalf("注册结果不符: %+v", user)
		}
		if ok, err := CheckPassword(ctx, st, hasher, user.ID, "user-password-123"); err != nil || !ok {
			t.Fatalf("注册后密码应可校验: ok=%v err=%v", ok, err)
		}
		policy, err := PolicyOf(ctx, st, user.ID)
		expected := DefaultPolicy()
		expected.UpdatedAt = policy.UpdatedAt
		if err != nil || policy != expected {
			t.Fatalf("注册应写入默认策略: %+v err=%v", policy, err)
		}
		if login, err := LoginPassword(ctx, st, hasher, user.Username, "user-password-123", "src", NewBrowserToken(), now); err != nil || login.FirstOnly {
			t.Fatal("注册后应取得正式会话", err)
		}
		// 邮箱按规范保存：本地部分保留大小写，域名小写；键为全小写。
		var address, addressKey string
		if err := st.QueryRow(ctx, `SELECT address, address_key FROM user_emails WHERE user_id = ?`, user.ID).Scan(&address, &addressKey); err != nil {
			t.Fatal(err)
		}
		if address != "Alice@example.org" || addressKey != "alice@example.org" {
			t.Fatalf("邮箱规范化不符: address=%q key=%q", address, addressKey)
		}
		// 同一挑战重放失败。
		if _, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req2.Challenge, req2.Code, "alice2", "user-password-123", now); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("已消费挑战重放应失败，实际 %v", err)
		}
		// 过期挑战不可核销。
		req3, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "alice@example.org", "src-1", now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req3.Challenge, req3.Code, "alice3", "user-password-123", now+EmailChallengeTTL+1); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("过期挑战应失败，实际 %v", err)
		}
	})
}

func TestRegistrationOccupiedAddressSameSemantics(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		registerUser(t, st, hasher, "alice", "alice@example.org", "src-1", now)
		// 已占用地址（大小写不同）返回同样形态的挑战，但标记为占位。
		req, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "ALICE@example.org", "src-2", now)
		if err != nil {
			t.Fatalf("占用地址请求应返回同形态结果: %v", err)
		}
		if !req.Placeholder || len(req.Challenge) != 43 || !validCodeFormat(req.Code) {
			t.Fatalf("占用地址应得到占位挑战: %+v", req)
		}
		// 占位挑战即使提交返回的验证码也不可核销，错误统一为 ErrInvalidCode，不泄露占用状态。
		if _, err := confirmTestSignup(ctx, st, hasher, "alice@example.org", req.Challenge, req.Code, "alice2", "user-password-123", now); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("占位挑战应返回 ErrInvalidCode，实际 %v", err)
		}
		var users, emails int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM user_emails`).Scan(&emails); err != nil {
			t.Fatal(err)
		}
		if users != 1 || emails != 1 {
			t.Fatalf("占位确认不得创建账号: users=%d emails=%d", users, emails)
		}
	})
}

func TestRegistrationUsernameTakenKeepsChallenge(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		registerUser(t, st, hasher, "alice", "alice@example.org", "src-1", now)
		req, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "bob@example.org", "src-2", now)
		if err != nil {
			t.Fatal(err)
		}
		// 用户名冲突返回 ErrUsernameTaken，且挑战回滚为未消费，可更换用户名后重试。
		if _, err := confirmTestSignup(ctx, st, hasher, "bob@example.org", req.Challenge, req.Code, "alice", "user-password-123", now); !errors.Is(err, ErrUsernameTaken) {
			t.Fatalf("重复用户名应返回 ErrUsernameTaken，实际 %v", err)
		}
		user, err := confirmTestSignup(ctx, st, hasher, "bob@example.org", req.Challenge, req.Code, "bob", "user-password-123", now)
		if err != nil || user.Username != "bob" {
			t.Fatalf("更换用户名后应成功: %+v err=%v", user, err)
		}
	})
}

func TestRegistrationBudgetSourceWindow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		now := fixedNow().Unix()
		limits := BudgetLimits{SourceLimit: 2, SourceWindow: 600, AddressLimit: 100, AddressWindow: 3600, GlobalLimit: 100, GlobalWindow: 86400}
		for i, addr := range []string{"a@example.org", "b@example.org"} {
			if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, addr, "src-A", now+int64(i)); err != nil {
				t.Fatalf("第 %d 次请求应成功: %v", i+1, err)
			}
		}
		_, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "c@example.org", "src-A", now+2)
		var budgetErr *BudgetExceededError
		if !errors.As(err, &budgetErr) || budgetErr.Bucket != "email-source" || budgetErr.RetryAfter <= 0 {
			t.Fatalf("来源超限应返回 email-source 预算错误，实际 %v", err)
		}
		// 同一来源的密码找回单独计数，两个用途不能相互耗尽预算。
		for i := 0; i < limits.SourceLimit; i++ {
			if _, err := requestPasswordReset(ctx, st, testCodeKey(), limits, "a@example.org", "src-A", now+2); err != nil {
				t.Fatalf("注册预算不应影响找回密码: %v", err)
			}
		}
		_, err = requestPasswordReset(ctx, st, testCodeKey(), limits, "a@example.org", "src-A", now+2)
		if !errors.As(err, &budgetErr) || budgetErr.Bucket != "reset-source" {
			t.Fatalf("重置来源超限应返回 reset-source，实际 %v", err)
		}
		// 其他来源不受影响。
		if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "c@example.org", "src-B", now+2); err != nil {
			t.Fatalf("其他来源应可发送: %v", err)
		}
		// 跨窗口后同一来源恢复。
		if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "d@example.org", "src-A", now+600); err != nil {
			t.Fatalf("新窗口应允许发送: %v", err)
		}
	})
}

func TestRegistrationBudgetAddressWindow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		now := fixedNow().Unix()
		limits := BudgetLimits{SourceLimit: 100, SourceWindow: 600, AddressLimit: 2, AddressWindow: 3600, GlobalLimit: 100, GlobalWindow: 86400}
		for i, source := range []string{"src-1", "src-2"} {
			if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "target@example.org", source, now+int64(i)); err != nil {
				t.Fatalf("第 %d 次地址请求应成功: %v", i+1, err)
			}
		}
		_, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "TARGET@example.org", "src-3", now+2)
		var budgetErr *BudgetExceededError
		if !errors.As(err, &budgetErr) || budgetErr.Bucket != "email-address" {
			t.Fatalf("地址超限应返回 email-address 预算错误，实际 %v", err)
		}
		// 大小写不同的同一地址共享预算。
		if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "other@example.org", "src-3", now+2); err != nil {
			t.Fatalf("其他地址应不受影响: %v", err)
		}
	})
}

func TestRegistrationBudgetGlobalWindow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		now := fixedNow().Unix()
		limits := BudgetLimits{SourceLimit: 100, SourceWindow: 600, AddressLimit: 100, AddressWindow: 3600, GlobalLimit: 3, GlobalWindow: 86400}
		for i := 0; i < 3; i++ {
			addr := string(rune('a'+i)) + "@example.org"
			src := string(rune('a'+i)) + "-src"
			if _, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, addr, src, now+int64(i)); err != nil {
				t.Fatalf("第 %d 次全站请求应成功: %v", i+1, err)
			}
		}
		_, err := requestRegistrationEmail(ctx, st, testCodeKey(), limits, "d@example.org", "d-src", now+3)
		var budgetErr *BudgetExceededError
		if !errors.As(err, &budgetErr) || budgetErr.Bucket != "email-global" {
			t.Fatalf("全站超限应返回 email-global 预算错误，实际 %v", err)
		}
	})
}

func TestRegistrationConcurrentConfirm(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()
		req, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "race@example.org", "src-1", now)
		if err != nil {
			t.Fatal(err)
		}
		const workers = 6
		var success atomic.Int64
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, err := confirmTestSignup(ctx, st, hasher, "race@example.org", req.Challenge, req.Code, "racer"+string(rune('a'+idx)), "user-password-123", now)
				if err == nil {
					success.Add(1)
					return
				}
				errs[idx] = err
			}(i)
		}
		wg.Wait()
		if success.Load() != 1 {
			t.Fatalf("同一挑战并发确认应恰好成功一次，实际 %d，错误: %v", success.Load(), errs)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, ErrInvalidCode) {
				t.Fatalf("失败方应返回 ErrInvalidCode，实际 %v", err)
			}
		}
		var users int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil || users != 1 {
			t.Fatalf("应只创建一个账号: users=%d err=%v", users, err)
		}
	})
}

func TestRegistrationConcurrentEmailConflict(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()
		req1, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "shared@example.org", "src-1", now)
		if err != nil {
			t.Fatal(err)
		}
		req2, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), "shared@example.org", "src-2", now)
		if err != nil {
			t.Fatal(err)
		}
		results := make([]error, 2)
		var wg sync.WaitGroup
		for i, req := range []emailChallenge{req1, req2} {
			wg.Add(1)
			go func(idx int, r emailChallenge) {
				defer wg.Done()
				_, results[idx] = confirmTestSignup(ctx, st, hasher, "shared@example.org", r.Challenge, r.Code, "user"+string(rune('a'+idx)), "user-password-123", now)
			}(i, req)
		}
		wg.Wait()
		successes := 0
		for _, err := range results {
			if err == nil {
				successes++
			} else if !errors.Is(err, ErrEmailTaken) {
				t.Fatalf("并发同邮箱失败方应返回 ErrEmailTaken，实际 %v", err)
			}
		}
		if successes != 1 {
			t.Fatalf("同一邮箱并发注册应恰好成功一次，实际 %d（%v）", successes, results)
		}
	})
}

// 测试只固定站点协议版本和时钟，邮箱、协议校验及落库均经过网页注册入口。
func confirmTestSignup(ctx context.Context, st *storage.Store, h *Hasher, email, challenge, code, name, password string, now int64) (User, error) {
	in := SignupInput{Email: email, Username: name, Password: password, Code: code, AcceptedTerms: true, AcceptedPrivacy: true}
	return ConfirmWebRegistration(ctx, st, h, testCodeKey(), challenge, "terms-v1", "privacy-v1", in, atUnix(now))
}

func TestSignupConsentAndChallenge(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx, st, h, now := t.Context(), newTestStore(t, driver), testHasher(t), fixedNow().Unix()
		const email = "signup@example.org"
		msg, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), email, "source", now)
		if err != nil {
			t.Fatal(err)
		}
		submit := func(addr string, terms, privacy bool, clock func() int64) error {
			in := SignupInput{Username: "newuser", Email: addr, Password: "user-password-123", Code: msg.Code, AcceptedTerms: terms, AcceptedPrivacy: privacy}
			_, err := ConfirmWebRegistration(ctx, st, h, testCodeKey(), msg.Challenge, "T1", "P1", in, clock)
			return err
		}
		for _, accepted := range [][2]bool{{true, false}, {false, true}} {
			if err := submit(email, accepted[0], accepted[1], atUnix(now)); !errors.Is(err, ErrInvalidInput) {
				t.Fatal("未接受全部协议", err)
			}
		}
		if err := submit("other@example.org", true, true, atUnix(now)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("邮箱与验证码不匹配", err)
		}
		if err := submit(email, true, true, advancingClock(now, msg.ExpiresAt)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("写锁等待期间过期", err)
		}
		var users, agreements int
		if err := st.QueryRow(ctx, "SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM signup_agreements)").Scan(&users, &agreements); err != nil || users != 0 || agreements != 0 {
			t.Fatal(users, agreements, err)
		}
		if err := submit(email, true, true, atUnix(now)); err != nil {
			t.Fatal(err)
		}
		var terms, privacy string
		if err := st.QueryRow(ctx, "SELECT terms_version,privacy_version FROM signup_agreements a JOIN users u ON a.user_id=u.id WHERE u.username_key='newuser'").Scan(&terms, &privacy); err != nil || terms != "T1" || privacy != "P1" {
			t.Fatal(terms, privacy, err)
		}
	})
}
