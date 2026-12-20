package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestStepWindow(t *testing.T) {
	key := []byte("12345678901234567890")
	if model.TOTPCode(key, 1) != "287082" {
		t.Fatal("标准向量不一致")
	}
	for _, step := range []int64{99, 100, 101} {
		code := model.TOTPCode(key, step)
		if matchStep(key, code, 3000, -1) != step || matchStep(key, code, 3000, step) != -1 {
			t.Fatal(step)
		}
	}
	if matchStep(key, model.TOTPCode(key, 102), 3000, -1) != -1 {
		t.Fatal("超出窗口")
	}
	if _, err := NewMFA(nil); err == nil {
		t.Fatal("空密钥")
	}
}

func TestMFAFlow(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		m, err := NewMFA(testCodeKey())
		if err != nil {
			t.Fatal(err)
		}
		bootstrapPasswordAdmin(t, st, h, "siteadmin", "root@example.org", now)
		u := registerUser(t, st, h, "visitor", "visitor@example.org", "src", now)
		browser := NewBrowserToken()
		login := func(admin bool) LoginResult {
			t.Helper()
			name, pw := "visitor", "user-password-123"
			if admin {
				name, pw = "siteadmin", "admin-password-123"
			}
			r, err := LoginPassword(ctx, st, h, name, pw, "src", browser, now)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		enroll := func(r LoginResult) (Enrollment, []byte) {
			t.Helper()
			e, err := m.BeginEnrollment(ctx, st, r.Token, browser, now)
			if err != nil {
				t.Fatal(err)
			}
			key, err := factorEncoding.DecodeString(e.Secret)
			if err != nil {
				t.Fatal(err)
			}
			code := model.TOTPCode(key, now/30)
			if _, err := m.ActivateAndRenew(ctx, st, r.Token, browser, e.Packet, "wrong", e.Codes[0], atUnix(now)); !errors.Is(err, ErrInvalidCode) {
				t.Fatal(err)
			}
			renewed, err := m.ActivateAndRenew(ctx, st, r.Token, browser, e.Packet, code, e.Codes[0], atUnix(now))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := SessionUser(ctx, st, r.Token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal("启用动态码后旧凭据仍可用", err)
			}
			if r.FirstOnly {
				if renewed.Token != "" {
					t.Fatal("首验不能直接换取正式会话")
				}
			} else if _, err := SessionUser(ctx, st, renewed.Token, browser, now); err != nil {
				t.Fatal("启用动态码后应换发正式会话", err)
			}
			return e, key
		}
		_, adminKey := enroll(login(true))
		admin := login(true)
		for range 5 {
			if _, err := m.VerifyTOTP(ctx, st, admin.Token, browser, "00000", atUnix(now)); !errors.Is(err, ErrInvalidCode) {
				t.Fatal(err)
			}
		}
		var limit *BudgetExceededError
		if _, err := m.VerifyTOTP(ctx, st, admin.Token, browser, "00000", atUnix(now+1)); !errors.As(err, &limit) || limit.RetryAfter != 899 {
			t.Fatal(err)
		}
		now += 900
		admin = login(true)
		a, err := m.VerifyTOTP(ctx, st, admin.Token, browser, model.TOTPCode(adminKey, now/30), atUnix(now))
		if err != nil || a.ExpiresAt != now+30*86400 {
			t.Fatal(err)
		}
		if _, err := m.VerifyTOTP(ctx, st, admin.Token, browser, model.TOTPCode(adminKey, now/30+1), atUnix(now)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		initial := login(false)
		if _, err := m.VerifyTOTP(ctx, st, initial.Token, browser, "123456", atUnix(now)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		e, key := enroll(initial)
		first, other := login(false), login(false)
		if !first.FirstOnly {
			t.Fatal("个人启用 MFA 后必须验证第二因素")
		}
		if _, err := m.BeginEnrollment(ctx, st, first.Token, browser, now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		code := model.TOTPCode(key, now/30+1)
		if _, err := m.VerifyTOTP(ctx, st, first.Token, NewBrowserToken(), code, atUnix(now)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		race := func(fn func(string) (LoginResult, error)) LoginResult {
			t.Helper()
			type answer struct {
				r   LoginResult
				err error
			}
			ch := make(chan answer, 2)
			for _, r := range []LoginResult{first, other} {
				go func() { v, err := fn(r.Token); ch <- answer{v, err} }()
			}
			x, y := <-ch, <-ch
			if x.err != nil {
				x, y = y, x
			}
			if x.err != nil || (!errors.Is(y.err, ErrInvalidCode) && !errors.Is(y.err, ErrInvalidCredentials)) {
				t.Fatalf("并发核销: %v / %v", x.err, y.err)
			}
			return x.r
		}
		session := race(func(token string) (LoginResult, error) {
			return m.VerifyTOTP(ctx, st, token, browser, code, atUnix(now))
		})
		if id, err := SessionUser(ctx, st, session.Token, browser, now); id != u.ID || err != nil {
			t.Fatal(err)
		}
		first, other = login(false), login(false)
		if _, err := m.Recover(ctx, st, first.Token, browser, e.Codes[0], atUnix(now)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		// 模拟丢失设备同时登记的公钥，恢复必须同步撤销。
		if _, err := st.Exec(ctx, "INSERT INTO login_passkeys(key_hash,user_id,credential,created_at) VALUES(?,?,?,?)", make([]byte, 32), u.ID, []byte("{}"), now); err != nil {
			t.Fatal(err)
		}
		recovery := race(func(token string) (LoginResult, error) {
			return m.Recover(ctx, st, token, browser, e.Codes[1], atUnix(now))
		})
		checkRecoveryNotice(t, st, "visitor@example.org", now)
		var remaining int
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM login_passkeys WHERE user_id=?", u.ID).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("恢复后通行密钥残留 %d: %v", remaining, err)
		}
		for _, r := range []LoginResult{session, recovery} {
			if _, err := SessionUser(ctx, st, r.Token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal(err)
			}
		}
		if _, err := m.Recover(ctx, st, recovery.Token, browser, e.Codes[2], atUnix(now)); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		now += 300
		fresh := login(false)
		if !fresh.FirstOnly {
			t.Fatal("中断恢复不得降级")
		}
		if _, err := m.Recover(ctx, st, fresh.Token, browser, e.Codes[1], atUnix(now)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		replacement, err := m.Recover(ctx, st, fresh.Token, browser, e.Codes[2], atUnix(now))
		if err != nil {
			t.Fatal(err)
		}
		enroll(replacement)
	})
}

func TestFactorProofExpiresWhileWaiting(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), fixedNow().Unix()
		u := registerUser(t, s, h, "alice", "alice@example.org", "source", now)
		const password = "user-password-123"
		e := enrollTestFactor(t, s, h, u.Username, password, now)
		m, err := NewMFA(testCodeKey())
		if err != nil {
			t.Fatal(err)
		}
		b := NewBrowserToken()
		now += 30
		first, err := LoginPassword(ctx, s, h, u.Username, password, "source", b, now)
		if err != nil || !first.FirstOnly {
			t.Fatal(err)
		}
		if _, err := m.Recover(ctx, s, first.Token, b, e.Codes[1], advancingClock(now, first.ExpiresAt)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("首验在等待写锁时过期仍可恢复", err)
		}
		session, err := m.VerifyTOTP(ctx, s, first.Token, b, enrollmentCode(t, e, now), atUnix(now))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DisableTOTPAndRenew(ctx, s, h, session.Token, b, password, advancingClock(now+299, now+300)); !errors.Is(err, ErrForbidden) {
			t.Fatal("近期认证过期仍可停用动态码", err)
		}
		if view, err := (Operator{session.Token, b}).Account(ctx, s, now+300, nil); err != nil || !view.HasTOTP {
			t.Fatal("过期认证拒绝后动态码状态错误", err)
		}
	})
}

// 近期认证要求本地正式会话，不能把普通首验、第三方会话或时间异常的凭据当作本地验证。
func TestRecentVerified(t *testing.T) {
	const now int64 = 1000
	for _, tc := range []struct {
		method string
		first  bool
		age    int64
		want   bool
	}{
		{"verified", false, 0, true}, {"verified", false, 299, true}, {"verified", false, 300, false},
		{"verified", false, -1, false}, {"verified", true, 1, false}, {"password", true, 1, false}, {"external", false, 1, false},
	} {
		p := factorProof{method: tc.method, first: tc.first, issued: now - tc.age}
		if got := p.recentVerified(now); got != tc.want {
			t.Errorf("method=%s first=%v age=%d: got %v", tc.method, tc.first, tc.age, got)
		}
	}
}
