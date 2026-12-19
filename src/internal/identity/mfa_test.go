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
			if err := m.Activate(ctx, st, r.Token, browser, e.Packet, "wrong", e.Codes[0], now); !errors.Is(err, ErrInvalidCode) {
				t.Fatal(err)
			}
			if err := m.Activate(ctx, st, r.Token, browser, e.Packet, code, e.Codes[0], now); err != nil {
				t.Fatal(err)
			}
			if r.FirstOnly {
				if _, err := SessionUser(ctx, st, r.Token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal(err)
				}
			} else {
				if _, err := SessionUser(ctx, st, r.Token, browser, now); err != nil {
					t.Fatalf("正式会话启用 TOTP 后应保持登录: %v", err)
				}
			}
			return e, key
		}
		adminCodes, adminKey := enroll(login(true))
		admin := login(true)
		if _, err := m.Recover(ctx, st, admin.Token, browser, adminCodes.Codes[1], now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		for range 5 {
			if _, err := m.VerifyTOTP(ctx, st, admin.Token, browser, "00000", now); !errors.Is(err, ErrInvalidCode) {
				t.Fatal(err)
			}
		}
		var limit *BudgetExceededError
		if _, err := m.VerifyTOTP(ctx, st, admin.Token, browser, "00000", now+1); !errors.As(err, &limit) || limit.RetryAfter != 899 {
			t.Fatal(err)
		}
		now += 900
		admin = login(true)
		a, err := m.VerifyTOTP(ctx, st, admin.Token, browser, model.TOTPCode(adminKey, now/30), now)
		if err != nil || a.ExpiresAt != now+28800 {
			t.Fatal(err)
		}
		if _, err := m.VerifyTOTP(ctx, st, admin.Token, browser, model.TOTPCode(adminKey, now/30+1), now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		initial := login(false)
		if _, err := m.VerifyTOTP(ctx, st, initial.Token, browser, "123456", now); !errors.Is(err, ErrInvalidCredentials) {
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
		if _, err := m.VerifyTOTP(ctx, st, first.Token, NewBrowserToken(), code, now); !errors.Is(err, ErrInvalidCredentials) {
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
		session := race(func(token string) (LoginResult, error) { return m.VerifyTOTP(ctx, st, token, browser, code, now) })
		if id, err := SessionUser(ctx, st, session.Token, browser, now); id != u.ID || err != nil {
			t.Fatal(err)
		}
		first, other = login(false), login(false)
		if _, err := m.Recover(ctx, st, first.Token, browser, e.Codes[0], now); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		// 模拟丢失设备同时登记的公钥，恢复必须同步撤销。
		if _, err := st.Exec(ctx, "INSERT INTO login_passkeys(key_hash,user_id,credential,created_at) VALUES(?,?,?,?)", make([]byte, 32), u.ID, []byte("{}"), now); err != nil {
			t.Fatal(err)
		}
		recovery := race(func(token string) (LoginResult, error) { return m.Recover(ctx, st, token, browser, e.Codes[1], now) })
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
		if _, err := m.Recover(ctx, st, recovery.Token, browser, e.Codes[2], now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		now += 300
		fresh := login(false)
		if !fresh.FirstOnly {
			t.Fatal("中断恢复不得降级")
		}
		if _, err := m.Recover(ctx, st, fresh.Token, browser, e.Codes[1], now); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		replacement, err := m.Recover(ctx, st, fresh.Token, browser, e.Codes[2], now)
		if err != nil {
			t.Fatal(err)
		}
		enroll(replacement)
	})
}
