package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestLoginBoundaries(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		ctx := context.Background()
		bootstrapUsableAdmin(t, st, h, "siteadmin", "root@example.org", now)
		u := registerUser(t, st, h, "visitor", "visitor@example.org", "src", now)
		a, b := NewBrowserToken(), NewBrowserToken()
		login := func(name, password, browser string) LoginResult {
			t.Helper()
			r, err := LoginPassword(ctx, st, h, name, password, "src", browser, now)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		check := func(r LoginResult, browser string, at, want int64) {
			t.Helper()
			id, err := SessionUser(ctx, st, r.Token, browser, at)
			if id != want || want == 0 && !errors.Is(err, ErrInvalidCredentials) || want != 0 && err != nil {
				t.Fatalf("id=%d want=%d err=%v", id, want, err)
			}
		}
		admin := login("siteadmin", "admin-password-123", a)
		if !admin.FirstOnly || admin.ExpiresAt != now+600 {
			t.Fatal("管理员不能直接建立会话")
		}
		check(admin, a, now, 0)
		firstOnly := Operator{admin.Token, a}
		if _, err := firstOnly.Account(ctx, st, now, nil); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("首验凭据可读取账号资料", err)
		}
		if _, err := firstOnly.Privacy(ctx, st, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("首验凭据可读取隐私设置", err)
		}
		for _, name := range []string{"visitor", "missing"} {
			if _, err := LoginPassword(ctx, st, h, name, "bad-password", "src", a, now); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal(err)
			}
		}
		const pw = "user-password-123"
		first, second, other := login("visitor", pw, a), login("visitor", pw, a), login("visitor", pw, b)
		check(first, a, now, u.ID)
		check(first, b, now, 0)
		check(first, a, first.ExpiresAt, 0)
		for range 2 {
			if err := LogoutBrowser(ctx, st, a); err != nil {
				t.Fatal(err)
			}
		}
		check(first, a, now, 0)
		check(second, a, now, 0)
		check(other, b, now, u.ID)
		another := login("visitor", pw, a)
		changed, err := ChangeSessionPasswordAndRenew(ctx, st, h, other.Token, b, pw, "next-password-123", atUnix(now+1))
		if err != nil {
			t.Fatal(err)
		}
		check(other, b, now+1, 0)
		check(another, a, now+1, 0)
		check(changed, b, now+1, u.ID)
		check(changed, a, now+1, 0)
	})
}

func TestPasswordBudget(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		browser := NewBrowserToken()
		for i := 0; i < 11; i++ {
			_, err := LoginPassword(context.Background(), st, h, "unknownuser", "bad-password", NewBrowserToken(), browser, now)
			var limit *BudgetExceededError
			if i < 10 && !errors.Is(err, ErrInvalidCredentials) || i == 10 && (!errors.As(err, &limit) || limit.Bucket != "password-account") {
				t.Fatalf("尝试 %d: %v", i+1, err)
			}
		}
		ctx := t.Context()
		const source = "new-source"
		for i := range 31 {
			_, err := LoginPassword(ctx, st, h, "unknownuser", "bad-password", source, browser, now)
			want := "password-account"
			if i == 30 {
				want = "password-source"
			}
			var limit *BudgetExceededError
			if !errors.As(err, &limit) || limit.Bucket != want {
				t.Fatalf("第 %d 次应命中 %s: %v", i+1, want, err)
			}
		}
		key := digestKey(source)
		var count int
		if err := st.QueryRow(ctx, "SELECT count FROM security_budgets WHERE bucket='password-source' AND key_digest=?", key[:]).Scan(&count); err != nil || count != 30 {
			t.Fatalf("账号拒绝仍应扣来源额度，满额后保持上限: %d, %v", count, err)
		}
	})
}

func TestPasswordSessionGuard(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		ctx := t.Context()
		bootstrapUsableAdmin(t, st, h, "siteadmin", "root@example.org", now)
		registerUser(t, st, h, "visitor", "visitor@example.org", "src", now)
		const current, next = "user-password-123", "next-password-456"
		change := func(name, pw, attempt string, at int64) error {
			browser := NewBrowserToken()
			login, err := LoginPassword(ctx, st, h, name, pw, "src", browser, at)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ChangeSessionPasswordAndRenew(ctx, st, h, login.Token, browser, attempt, next, atUnix(now))
			return err
		}
		if err := change("siteadmin", "admin-password-123", "admin-password-123", now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if err := change("visitor", current, current, now-301); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		browser := NewBrowserToken()
		session, err := LoginPassword(ctx, st, h, "visitor", current, "src", browser, now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ChangeSessionPasswordAndRenew(ctx, st, h, session.Token, browser, current, next, advancingClock(now, now+300))
		if !errors.Is(err, ErrForbidden) {
			t.Fatal("提交时未拒绝过期会话", err)
		}
		for range 4 {
			if err := change("visitor", current, "wrong", now); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal(err)
			}
		}
		var limited *BudgetExceededError
		if err := change("visitor", current, current, now); !errors.As(err, &limited) || limited.Bucket != "change-password" {
			t.Fatal(err)
		}
	})
}
