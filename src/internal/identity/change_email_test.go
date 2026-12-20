package identity

import (
	"context"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
	"testing"
	"time"
)

func TestEmailChangeRace(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		bootstrapUsableAdmin(t, st, h, "owner", "root@example.org", now)
		const pw = "user-password-123"
		login := func(name string) EmailChange {
			b := NewBrowserToken()
			r, err := LoginPassword(ctx, st, h, name, pw, "source", b, now)
			if err != nil {
				t.Fatal(err)
			}
			return EmailChange{r.Token, b, testCodeKey()}
		}
		a := registerUser(t, st, h, "firstuser", "first@example.org", "src", now)
		registerUser(t, st, h, "seconduser", "second@example.org", "src", now)
		c1, c2 := login("firstuser"), login("seconduser")
		req := func(c EmailChange, address string) RegistrationEmail {
			r, err := c.Request(ctx, st, address, "source")
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		for range 2 {
			r := req(c1, "SECOND@example.org")
			if _, err := c1.ConfirmAndRenew(ctx, st, h, "SECOND@example.org", r.Challenge, r.Code, pw); !r.Placeholder || !errors.Is(err, ErrInvalidCode) {
				t.Fatal("占位证明不可使用")
			}
		}
		const target = "shared@example.org"
		x, y := req(c1, target), req(c2, target)
		if _, err := c2.ConfirmAndRenew(ctx, st, h, target, x.Challenge, x.Code, pw); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("串用挑战", err)
		}
		if _, err := c1.ConfirmAndRenew(ctx, st, h, target, x.Challenge, x.Code, "wrong"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		reg, err := RequestRegistrationEmail(ctx, st, nil, testCodeKey(), DefaultBudgetLimits(), target, "other", now)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		done := make(chan error, 3)
		for c, r := range map[int]RegistrationEmail{0: x, 1: y} {
			go func() {
				<-start
				_, err := []EmailChange{c1, c2}[c].ConfirmAndRenew(ctx, st, h, target, r.Challenge, r.Code, pw)
				done <- err
			}()
		}
		go func() {
			<-start
			_, err := ConfirmRegistration(ctx, st, h, testCodeKey(), reg.Challenge, reg.Code, "thirduser", pw, now)
			done <- err
		}()
		close(start)
		wins := 0
		for range 3 {
			err := <-done
			if err == nil {
				wins++
			} else if !errors.Is(err, ErrInvalidCode) && !errors.Is(err, ErrEmailTaken) {
				t.Fatal(err)
			}
		}
		if wins != 1 {
			t.Fatal("竞争胜者数量", wins)
		}
		var count int
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM user_emails WHERE address_key=?", target).Scan(&count); err != nil || count != 1 {
			t.Fatal(count, err)
		}
		c := login("firstuser")
		var old string
		if err := st.QueryRow(ctx, "SELECT address FROM user_emails WHERE user_id=?", a.ID).Scan(&old); err != nil {
			t.Fatal(err)
		}
		r := req(c, "fresh@example.org")
		renewed, err := c.ConfirmAndRenew(ctx, st, h, "fresh@example.org", r.Challenge, r.Code, pw)
		if err != nil {
			t.Fatal(err)
		}
		if id, err := SessionUser(ctx, st, renewed.Token, c.Browser, time.Now().Unix()); id != a.ID || err != nil {
			t.Fatal("换绑未续签", err)
		}
		if _, err := SessionUser(ctx, st, c.Token, c.Browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM security_notices WHERE address=? AND kind='email_change'", old).Scan(&count); err != nil || count != 1 {
			t.Fatal(count, err)
		}
	})
}
