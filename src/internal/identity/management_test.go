package identity

import (
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// 从网页实际调用的 ManageUser 进入，验证角色变更与账号注销共用的管理锁。
func TestManagementHandover(t *testing.T) {
	for _, scenario := range []string{"demote", "disable", "closure"} {
		t.Run(scenario, func(t *testing.T) {
			storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
				ctx := t.Context()
				s, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
				owner, _ := bootstrapPasswordAdmin(t, s, h, "owner", "owner@example.org", now)
				next := registerUser(t, s, h, "successor", "next@example.org", "source", now)
				login := func(u User, password string) Operator {
					t.Helper()
					b := NewBrowserToken()
					r, err := LoginPassword(ctx, s, h, u.Username, password, "source", b, now)
					if err != nil || r.FirstOnly {
						t.Fatal(err)
					}
					return Operator{r.Token, b}
				}
				a := login(owner, "admin-password-123")
				promote := func() error {
					return a.ManageUser(ctx, s, next.Subject, securityVersion(t, s, next.ID), "promote", "交接", "")
				}
				if promote() == nil {
					t.Fatal("接任者还未登录")
				}
				before := login(next, "user-password-123")
				if err := promote(); err != nil {
					t.Fatal(err)
				}
				if _, err := before.Users(ctx, s, 0); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal("晋升前会话仍有效", err)
				}
				closeOwner := func() error {
					_, err := a.RequestClosure(ctx, s, NewBrowserToken(), "test")
					return err
				}
				if err := closeOwner(); !errors.Is(err, ErrLastAdmin) {
					t.Fatal("接任者未重新验证前原管理员可以注销", err)
				}
				b := login(next, "user-password-123")
				av, bv := securityVersion(t, s, owner.ID), securityVersion(t, s, next.ID)
				start, done := make(chan struct{}), make(chan error, 2)
				go func() {
					<-start
					if scenario == "closure" {
						done <- closeOwner()
						return
					}
					done <- a.ManageUser(ctx, s, next.Subject, bv, scenario, "测试并发", "")
				}()
				go func() {
					<-start
					target, version, actor, op := owner, av, b, scenario
					if scenario == "closure" {
						target, version, actor, op = next, bv, a, "disable"
					}
					done <- actor.ManageUser(ctx, s, target.Subject, version, op, "测试并发", "")
				}()
				close(start)
				successes := 0
				for range 2 {
					if err := <-done; err == nil {
						successes++
					} else if !errors.Is(err, ErrInvalidCredentials) && !errors.Is(err, ErrLastAdmin) && !errors.Is(err, ErrForbidden) {
						t.Fatal(err)
					}
				}
				if n, err := CountUsableAdmins(ctx, s); err != nil || n != 1 || successes != 1 {
					t.Fatal(n, successes, err)
				}
			})
		})
	}
}

// 停用不能把恢复中的管理员永久挡在登录入口外，重新启用也不能提前恢复管理资格。
func TestEnableDuringAdminRecovery(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), time.Now().Unix()
		owner, _ := bootstrapPasswordAdmin(t, s, h, "owner", "owner@example.org", now)
		next := registerUser(t, s, h, "successor", "next@example.org", "source", now)
		b := NewBrowserToken()
		r, err := LoginPassword(ctx, s, h, owner.Username, "admin-password-123", "source", b, now)
		if err != nil {
			t.Fatal(err)
		}
		actor := Operator{r.Token, b}
		if err := GrantAdmin(ctx, s, owner.ID, next.ID, now); err != nil {
			t.Fatal(err)
		}
		e := enrollTestFactor(t, s, h, next.Username, "user-password-123", now)
		m, err := NewMFA(testCodeKey())
		if err != nil {
			t.Fatal(err)
		}
		browser := NewBrowserToken()
		first, err := LoginPassword(ctx, s, h, next.Username, "user-password-123", "source", browser, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Recover(ctx, s, first.Token, browser, e.Codes[1], atUnix(now)); err != nil {
			t.Fatal(err)
		}
		for _, op := range []string{"disable", "enable"} {
			if err := actor.ManageUser(ctx, s, next.Subject, securityVersion(t, s, next.ID), op, "恢复测试", ""); err != nil {
				t.Fatal(op, err)
			}
		}
		if ready, err := IsUsableAdmin(ctx, s, next.ID); err != nil || ready {
			t.Fatal(ready, err)
		}
		first, err = LoginPassword(ctx, s, h, next.Username, "user-password-123", "source", browser, now)
		if err != nil || !first.FirstOnly {
			t.Fatal("恢复中只能获得首验凭据", err)
		}
		if _, err := m.Recover(ctx, s, first.Token, browser, e.Codes[2], atUnix(now)); err != nil {
			t.Fatal(err)
		}
	})
}
