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
		if err := ChangePassword(ctx, st, h, u.ID, pw, "next-password-123", now+1); err != nil {
			t.Fatal(err)
		}
		check(other, b, now+1, 0)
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
	})
}
