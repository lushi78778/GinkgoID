package identity

import (
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestLastAdminTransfer(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		admin, _ := bootstrapPasswordAdmin(t, s, h, "siteowner", "owner@example.org", now)
		target := registerUser(t, s, h, "successor", "successor@example.org", "source", now)
		const pw = "admin-password-123"
		const pw2 = "user-password-123"
		a := enrollTestFactor(t, s, h, admin.Username, pw, now)
		b := enrollTestFactor(t, s, h, target.Username, pw2, now)
		now += 30
		m, err := NewMFA(testCodeKey())
		if err != nil {
			t.Fatal(err)
		}
		login := func(u User, password string, e Enrollment) (string, string) {
			t.Helper()
			browser := NewBrowserToken()
			first, err := LoginPassword(ctx, s, h, u.Username, password, "src", browser, now)
			if err != nil {
				t.Fatal(err)
			}
			result, err := m.VerifyTOTP(ctx, s, first.Token, browser, enrollmentCode(t, e, now), atUnix(now))
			if err != nil {
				t.Fatal(err)
			}
			return result.Token, browser
		}
		token, browser := login(admin, pw, a)
		if _, err := s.Exec(ctx, "DELETE FROM login_credentials WHERE user_id=?", target.ID); err != nil {
			t.Fatal(err)
		}
		in := AdminTransfer{Token: token, Browser: browser, Action: NewBrowserToken(), Subject: target.Subject}
		run := func(x AdminTransfer) error { return transferAdmin(ctx, s, x, func() int64 { return now }) }
		if err := run(in); !errors.Is(err, ErrForbidden) {
			t.Fatal("接任人未验证", err)
		}
		targetToken, targetBrowser := login(target, pw2, b)
		for _, state := range []string{"closing", "disabled", "active"} {
			if _, err := s.Exec(ctx, "UPDATE users SET status=? WHERE id=?", state, target.ID); err != nil {
				t.Fatal(err)
			}
			if state != "active" && !errors.Is(run(in), ErrForbidden) {
				t.Fatal("接受非活动账号")
			}
		}
		now += 300
		if err := run(in); !errors.Is(err, ErrForbidden) {
			t.Fatal("接受过时强认证", err)
		}
		now -= 300
		competing := in
		competing.Action = NewBrowserToken()
		start := make(chan struct{})
		type answer struct {
			input AdminTransfer
			err   error
		}
		done := make(chan answer, 3)
		for _, x := range []AdminTransfer{in, in, competing} {
			go func() { <-start; done <- answer{x, run(x)} }()
		}
		close(start)
		var winner AdminTransfer
		for range 3 {
			r := <-done
			if r.err != nil {
				if !errors.Is(r.err, ErrInvalidCredentials) && !errors.Is(r.err, ErrForbidden) {
					t.Error(r.err)
				}
				continue
			}
			if winner.Action != "" && winner.Action != r.input.Action {
				t.Error("不同交接均生效")
			}
			winner = r.input
		}
		if winner.Action == "" || run(winner) != nil {
			t.Fatal("原请求未能幂等重放")
		}
		other := winner
		other.Subject = admin.Subject
		if !errors.Is(run(other), ErrForbidden) {
			t.Fatal("同编号更换目标")
		}
		var count int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM admin_transfers").Scan(&count); err != nil || count != 1 {
			t.Fatal(count, err)
		}
		if err := s.QueryRow(ctx, "SELECT COUNT(DISTINCT address) FROM security_notices WHERE kind='role'").Scan(&count); err != nil || count != 2 {
			t.Fatal("交接双方通知缺失", count, err)
		}
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM security_notices WHERE kind='role'").Scan(&count); err != nil || count != 2 {
			t.Fatal("幂等请求重复通知", count, err)
		}
		if n, err := CountUsableAdmins(ctx, s); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		if ok, err := IsUsableAdmin(ctx, s, target.ID); err != nil || !ok {
			t.Fatal(err)
		}
		for token, browser := range map[string]string{token: browser, targetToken: targetBrowser} {
			if _, err := SessionUser(ctx, s, token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal("交接后旧会话有效", err)
			}
		}
		now += 30
		login(target, pw2, b)
		if err := RevokeAdmin(ctx, s, target.ID, target.ID); !errors.Is(err, ErrLastAdmin) {
			t.Fatal(err)
		}
	})
}
