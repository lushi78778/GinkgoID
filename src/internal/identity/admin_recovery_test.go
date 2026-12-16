package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func enrollmentCode(t *testing.T, e Enrollment, now int64) string {
	t.Helper()
	secret, err := factorEncoding.DecodeString(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return model.TOTPCode(secret, now/30)
}
func enrollTestFactor(t *testing.T, s *storage.Store, h *Hasher, name, password string, now int64) Enrollment {
	t.Helper()
	ctx := context.Background()
	browser := NewBrowserToken()
	r, err := LoginPassword(ctx, s, h, name, password, "enroll", browser, now)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMFA(testCodeKey())
	if err != nil {
		t.Fatal(err)
	}
	e, err := m.BeginEnrollment(ctx, s, r.Token, browser, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Activate(ctx, s, r.Token, browser, e.Packet, enrollmentCode(t, e, now), e.Codes[0], now); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAdminRecovery(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		admin, _ := bootstrapPasswordAdmin(t, st, h, "owner", "owner@example.org", now)
		if _, err := ApproveAdminRecovery(ctx, st, admin.Subject, now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		const pw = "admin-password-123"
		old := enrollTestFactor(t, st, h, admin.Username, pw, now)
		m, err := NewMFA(testCodeKey())
		if err != nil {
			t.Fatal(err)
		}
		browser := NewBrowserToken()
		password := func() string {
			t.Helper()
			r, err := LoginPassword(ctx, st, h, admin.Username, pw, "test", browser, now)
			if err != nil || !r.FirstOnly {
				t.Fatal(err)
			}
			return r.Token
		}
		approve := func() string {
			t.Helper()
			p, err := ApproveAdminRecovery(ctx, st, admin.Subject, now)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		now += 30
		session, err := m.VerifyTOTP(ctx, st, password(), browser, enrollmentCode(t, old, now), now)
		if err != nil {
			t.Fatal(err)
		}
		expired := approve()
		now += 900
		first := password()
		if _, err := m.BeginAdminRecovery(ctx, st, first, browser, expired, old.Codes[1], now); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		permit := approve()
		if _, err := m.BeginAdminRecovery(ctx, st, first, browser, permit, old.Codes[0], now); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		abandoned, err := m.BeginAdminRecovery(ctx, st, first, browser, permit, old.Codes[1], now)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := CountUsableAdmins(ctx, st); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		permit = approve()
		if err := m.Activate(ctx, st, first, browser, abandoned.Packet, enrollmentCode(t, abandoned, now), abandoned.Codes[0], now); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		first = password()
		next, err := m.BeginAdminRecovery(ctx, st, first, browser, permit, old.Codes[1], now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.BeginAdminRecovery(ctx, st, password(), browser, permit, old.Codes[1], now); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		if err := m.Activate(ctx, st, first, browser, next.Packet, "wrong", next.Codes[0], now); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		if _, err := SessionUser(ctx, st, session.Token, browser, now); err != nil {
			t.Fatal(err)
		}
		code := enrollmentCode(t, next, now)
		done := make(chan error, 2)
		for range 2 {
			go func() { done <- m.Activate(ctx, st, first, browser, next.Packet, code, next.Codes[0], now) }()
		}
		a, b := <-done, <-done
		if a != nil {
			a, b = b, a
		}
		if a != nil || !errors.Is(b, ErrInvalidCredentials) {
			t.Fatalf("重复恢复 %v / %v", a, b)
		}
		if _, err := SessionUser(ctx, st, session.Token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		checkRecoveryNotice(t, st, "owner@example.org", now)
		var n int
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM admin_recoveries WHERE completed_at IS NOT NULL AND verified_at IS NOT NULL").Scan(&n); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		now += 30
		if _, err := m.VerifyTOTP(ctx, st, password(), browser, enrollmentCode(t, next, now), now); err != nil {
			t.Fatal(err)
		}
		if err := RevokeAdmin(ctx, st, admin.ID, admin.ID); !errors.Is(err, ErrLastAdmin) {
			t.Fatal(err)
		}
	})
}
