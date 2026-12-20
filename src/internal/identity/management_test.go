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
				a := loginOperator(t, s, h, owner, "admin-password-123")
				promote := func() error {
					return a.ManageUser(ctx, s, next.Subject, securityVersion(t, s, next.ID), "promote", "交接", "")
				}
				if promote() == nil {
					t.Fatal("接任者还未登录")
				}
				before := loginOperator(t, s, h, next, "user-password-123")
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
				b := loginOperator(t, s, h, next, "user-password-123")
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
		actor := loginOperator(t, s, h, owner, "admin-password-123")
		loginOperator(t, s, h, next, "user-password-123")
		if err := actor.ManageUser(ctx, s, next.Subject, securityVersion(t, s, next.ID), "promote", "测试恢复", ""); err != nil {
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

// 管理入口用完整密码登录拿到浏览器绑定的正式会话，避免直接插入凭据跳过登录策略。
func loginOperator(t *testing.T, s *storage.Store, h *Hasher, u User, password string) Operator {
	t.Helper()
	b := NewBrowserToken()
	r, err := LoginPassword(t.Context(), s, h, u.Username, password, "management", b, time.Now().Unix())
	if err != nil || r.FirstOnly {
		t.Fatalf("未获得正式会话: first=%v err=%v", r.FirstOnly, err)
	}
	return Operator{r.Token, b}
}

// 同一版管理表单只能提交一次，失败请求不得重复写审计或角色通知。
func TestManagementPromotionReplay(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), time.Now().Unix()
		owner, _ := bootstrapPasswordAdmin(t, s, h, "owner", "owner@example.org", now)
		next := registerUser(t, s, h, "successor", "next@example.org", "source", now)
		a := loginOperator(t, s, h, owner, "admin-password-123")
		b := loginOperator(t, s, h, next, "user-password-123")
		for _, op := range []string{"disable", "demote", "restrict", "revoke"} {
			if err := a.ManageUser(ctx, s, owner.Subject, securityVersion(t, s, owner.ID), op, "本人", ""); !errors.Is(err, ErrForbidden) {
				t.Fatal(op, err)
			}
		}
		if err := b.ManageUser(ctx, s, owner.Subject, securityVersion(t, s, owner.ID), "demote", "越权", ""); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		v := securityVersion(t, s, next.ID)
		promote := func(actor Operator) error { return actor.ManageUser(ctx, s, next.Subject, v, "promote", "交接", "") }
		if err := promote(Operator{a.Token, NewBrowserToken()}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		stale := loginOperator(t, s, h, owner, "admin-password-123")
		hash := digestKey(stale.Token)
		if _, err := s.Exec(ctx, "UPDATE login_credentials SET issued_at=? WHERE token_hash=?", now-300, hash[:]); err != nil {
			t.Fatal(err)
		}
		if err := promote(stale); !errors.Is(err, ErrForbidden) {
			t.Fatal("过期认证可提升", err)
		}
		start, done := make(chan struct{}), make(chan error, 2)
		for range 2 {
			go func() { <-start; done <- promote(a) }()
		}
		close(start)
		first, second := <-done, <-done
		if first != nil {
			first, second = second, first
		}
		if first != nil || !errors.Is(second, ErrInvalidState) || securityVersion(t, s, next.ID) != v+1 {
			t.Fatal(first, second)
		}
		if _, err := b.Users(ctx, s, 0); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("旧会话仍有效", err)
		}
		var notices, recipients int
		if err := s.QueryRow(ctx, "SELECT COUNT(*),COUNT(DISTINCT address) FROM security_notices WHERE kind='role'").Scan(&notices, &recipients); err != nil || notices != 2 || recipients != 2 {
			t.Fatal(notices, recipients, err)
		}
		events, err := a.ManagementEvents(ctx, s)
		if err != nil || len(events) != 1 || events[0].Target != next.Subject || events[0].Operation != "promote" {
			t.Fatal("交接审计不一致", err)
		}
	})
}
