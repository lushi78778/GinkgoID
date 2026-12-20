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
	if _, err := m.ActivateAndRenew(ctx, s, r.Token, browser, e.Packet, enrollmentCode(t, e, now), e.Codes[0], atUnix(now)); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAdminRecovery(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		admin, _ := bootstrapPasswordAdmin(t, st, h, "owner", "owner@example.org", now)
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
		now += 30
		session, err := m.VerifyTOTP(ctx, st, password(), browser, enrollmentCode(t, old, now), atUnix(now))
		if err != nil {
			t.Fatal(err)
		}
		// 管理员与普通用户使用相同的恢复码重置流程，无需离线批准。
		rec, err := m.Recover(ctx, st, password(), browser, old.Codes[1], atUnix(now))
		if err != nil || !rec.FirstOnly {
			t.Fatalf("管理员应可直接通过恢复码重置 MFA: %v", err)
		}
		if _, err := SessionUser(ctx, st, session.Token, browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("恢复后旧会话应立即失效")
		}
		if n, err := CountUsableAdmins(ctx, st); err != nil || n != 0 {
			t.Fatal("恢复期间不能接管站点", n, err)
		}
		next, err := m.BeginEnrollment(ctx, st, rec.Token, browser, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.ActivateAndRenew(ctx, st, rec.Token, browser, next.Packet, enrollmentCode(t, next, now), next.Codes[0], atUnix(now)); err != nil {
			t.Fatal(err)
		}
		if _, err := m.VerifyTOTP(ctx, st, password(), browser, enrollmentCode(t, next, now+30), atUnix(now+30)); err != nil {
			t.Fatalf("新验证器应可正常登录: %v", err)
		}
		if n, err := CountUsableAdmins(ctx, st); err != nil || n != 1 {
			t.Fatal("恢复后管理资格未恢复", n, err)
		}
	})
}
