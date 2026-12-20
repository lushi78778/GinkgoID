package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// 用真实授权流程创建待办。锁定账号和客户端的事务模拟正在提交的管理操作，
// 在它释放前必须能查看已提交的快照。授权写操作仍需重新核对，不得沿用本次结果。
func TestConsentReadWhileLocked(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := storagetest.Open(t, d)
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		rand := identity.NewBrowserToken
		b := identity.Operator{Token: rand(), Browser: rand()}
		storagetest.Synthetic(t, s, b.Token, b.Browser, rand())
		r := Request{Client: "alpha", Redirect: "https://alpha.example.org/cb", Scope: "openid profile", State: "saved", Challenge: oidc.ComputeS256Challenge(rand())}
		begin := func() string {
			t.Helper()
			key, err := startInteractive(ctx, s, r, b)
			if err != nil || key == "" {
				t.Fatal("创建待办失败", err)
			}
			return key
		}
		handle := begin()
		other := begin()
		now := time.Now().Unix()
		plan := storagetest.Explain(t, s, pendingConsentSQL, now, hash(handle), hash(b.Browser), hash(b.Token), now)
		if d == storage.DriverSQLite && !strings.Contains(plan, "SEARCH g USING") ||
			d == storage.DriverMySQL && strings.Contains(plan, "table=g type=ALL") {
			t.Error("授权待办未按唯一句柄定位")
		}
		for _, wrong := range []identity.Operator{{Token: rand(), Browser: b.Browser}, {Token: b.Token, Browser: rand()}} {
			if _, err := Decide(ctx, s, wrong, handle, "", "policy"); !errors.Is(err, ErrGrant) {
				t.Fatal("错配会话读取待办", err)
			}
		}
		err := s.WithTx(ctx, func(tx *storage.Store) error {
			if err := tx.LockUser(ctx, 1); err != nil {
				return err
			}
			if err := tx.LockClient(ctx, r.Client); err != nil {
				return err
			}
			// 故意通过根 Store 模拟另一条请求，读取必须能在写事务结束前完成。
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := Withdraw(probe, s, identity.Operator{Token: rand(), Browser: b.Browser}, r.Client); !errors.Is(err, identity.ErrInvalidCredentials) {
				return errors.New("无效会话撤回应在申请写锁之前返回")
			}
			start := time.Now()
			view, err := Decide(probe, s, b, handle, "", "policy")
			t.Logf("测量 授权页持锁并发读取 %s", time.Since(start))
			if err != nil {
				return err
			}
			if view.Code != "" || view.Denied || view.Title != r.Client || view.Redirect != r.Redirect || view.State != r.State || view.Scope != r.Scope {
				return errors.New("授权页只应返回可展示的当前待办")
			}
			// 模拟管理员在页面停留期间推进应用说明修订。
			_, err = tx.Exec(ctx, "UPDATE op_clients SET notice_revision=notice_revision+1 WHERE client_id=?", r.Client)
			return err
		})
		if err != nil {
			t.Fatal("并发读取有效授权页失败", err)
		}
		for _, tc := range []struct{ handle, decision string }{{handle, "allow"}, {other, ""}} {
			view, err := Decide(ctx, s, b, tc.handle, tc.decision, "policy")
			if err != nil || !view.Denied || view.Code != "" || view.State != r.State {
				t.Fatal("修订变化应结束旧流程并拒绝签码", err)
			}
			if _, err := Decide(ctx, s, b, tc.handle, "", "policy"); !errors.Is(err, ErrGrant) {
				t.Fatal("已拒绝流程未结束", err)
			}
		}
		h := begin()
		if err := Withdraw(ctx, s, b, r.Client); err != nil {
			t.Fatal(err)
		}
		view, err := Decide(ctx, s, b, h, "", "policy")
		if err != nil || !view.Denied || view.Redirect != r.Redirect {
			t.Fatal("已撤回待办未返回拒绝", err)
		}
		if _, err := Decide(ctx, s, b, h, "allow", "policy"); !errors.Is(err, ErrGrant) {
			t.Fatal("拒绝后仍可确认", err)
		}

		// 人工变更登记地址模拟读完确认页后回调路径被修改。两种引擎都必须区分大小写。
		stale := begin()
		if _, err := s.Exec(ctx, "UPDATE op_clients SET redirect_uri=? WHERE client_id=?", "https://alpha.example.org/CB", r.Client); err != nil {
			t.Fatal(err)
		}
		for _, decision := range []string{"", "allow", "deny"} {
			if out, err := Decide(ctx, s, b, stale, decision, "policy"); !errors.Is(err, ErrGrant) || out.Redirect != "" || out.Code != "" {
				t.Fatal("回调不一致仍回跳或签码", err)
			}
		}
		if _, err := s.Exec(ctx, "UPDATE op_clients SET redirect_uri=? WHERE client_id=?", r.Redirect, r.Client); err != nil {
			t.Fatal(err)
		}
		lost := begin()
		// 自然过期的会话可被后台独立清理，待办仍应准确返回拒绝。
		if _, err := s.Exec(ctx, "DELETE FROM login_credentials WHERE token_hash=?", hash(b.Token)); err != nil {
			t.Fatal(err)
		}
		if out, err := Decide(ctx, s, b, lost, "", "policy"); err != nil || !out.Denied || out.Code != "" {
			t.Fatal("会话丢失后未拒绝", err)
		}
	})
}
