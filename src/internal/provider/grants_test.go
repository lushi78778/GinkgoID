package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestGrantLifecycle(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := storagetest.Open(t, d)
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		rand := identity.NewBrowserToken
		b := identity.Operator{Token: rand(), Browser: rand()}
		secret, verifier := rand(), rand()
		storagetest.Synthetic(t, s, b.Token, b.Browser, secret)
		client := func(id string) Client {
			c, err := Authenticate(ctx, s, id, secret+id)
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		a, other := client("alpha"), client("beta")
		begin := func(c Client) string {
			t.Helper()
			h, err := startInteractive(ctx, s, Request{Client: c.ID, Redirect: c.Redirect, Scope: "openid profile offline_access", Challenge: oidc.ComputeS256Challenge(verifier)}, b)
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		code := func(c Client) string {
			t.Helper()
			r, err := Decide(ctx, s, b, begin(c), "allow", "policy")
			if err != nil || r.Code == "" {
				t.Fatal("授权失败", err)
			}
			return r.Code
		}
		issue := func(c Client) Tokens {
			t.Helper()
			r, err := Exchange(ctx, s, c, code(c), c.Redirect, verifier)
			if err != nil || r.Refresh == "" {
				t.Fatal(err)
			}
			return r
		}
		active := func(token string, c Client, want bool) {
			t.Helper()
			_, err := Inspect(ctx, s, token, &c)
			if (err == nil) != want || err != nil && !errors.Is(err, ErrGrant) {
				t.Fatal("内省状态不符", err)
			}
		}
		race := func(fn func() (Tokens, error)) Tokens {
			t.Helper()
			type result struct {
				r   Tokens
				err error
			}
			done := make(chan result, 2)
			start := make(chan struct{})
			for range 2 {
				go func() { <-start; r, e := fn(); done <- result{r, e} }()
			}
			close(start)
			x, y := <-done, <-done
			if x.err != nil {
				x, y = y, x
			}
			if x.err != nil || !errors.Is(y.err, ErrGrant) {
				t.Fatal(x.err, y.err)
			}
			active(x.r.Access, a, false)
			return x.r
		}
		k := code(a)
		for _, bad := range []struct {
			c      Client
			uri, v string
		}{{other, a.Redirect, verifier}, {a, other.Redirect, verifier}, {a, a.Redirect, rand()}} {
			if _, err := Exchange(ctx, s, bad.c, k, bad.uri, bad.v); !errors.Is(err, ErrGrant) {
				t.Fatal(err)
			}
		}
		race(func() (Tokens, error) { return Exchange(ctx, s, a, k, a.Redirect, verifier) })
		k = code(a)
		r, err := Exchange(ctx, s, a, k, a.Redirect, verifier)
		if err != nil {
			t.Fatal(err)
		}
		active(r.Access, a, true)
		if _, err := Exchange(ctx, s, a, k, "wrong", "wrong"); !errors.Is(err, ErrGrant) {
			t.Fatal(err)
		}
		active(r.Access, a, false)
		r = issue(a)
		child := race(func() (Tokens, error) { return Refresh(ctx, s, a, r.Refresh) })
		if _, err := Refresh(ctx, s, a, child.Refresh); !errors.Is(err, ErrGrant) {
			t.Fatal(err)
		}
		r = issue(a)
		if _, err := s.Exec(ctx, "UPDATE op_tokens SET expires_at=1 WHERE token_hash=?", hash(r.Refresh)); err != nil {
			t.Fatal(err)
		}
		if _, err := Refresh(ctx, s, a, r.Refresh); !errors.Is(err, ErrGrant) {
			t.Fatal(err)
		}
		keep := issue(other)
		active(keep.Access, a, false)
		if err := Revoke(ctx, s, a, keep.Refresh); err != nil {
			t.Fatal(err)
		}
		active(keep.Access, other, true)
		pending := begin(a)
		if err := Withdraw(ctx, s, b, a.ID); err != nil {
			t.Fatal(err)
		}
		active(r.Access, a, false)
		active(keep.Access, other, true)
		if result, err := Decide(ctx, s, b, pending, "allow", "policy"); err != nil || !result.Denied {
			t.Fatal(err)
		}
		// 保持会话不变，独立验证共享策略会拦截旧表单和非白名单授权。
		if _, err := s.Exec(ctx, "INSERT INTO account_allowed_clients(user_id,client_id,created_at) VALUES(1,?,?)", other.ID, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Exec(ctx, "UPDATE account_policies SET can_edit_identity=0,client_mode='allowlist' WHERE user_id=1"); err != nil {
			t.Fatal(err)
		}
		if err := Withdraw(ctx, s, b, other.ID); !errors.Is(err, identity.ErrForbidden) {
			t.Fatal("受限账号可撤回授权", err)
		}
		if h, err := startInteractive(ctx, s, Request{Client: a.ID, Redirect: a.Redirect, Scope: "openid", Challenge: oidc.ComputeS256Challenge(verifier)}, b); !errors.Is(err, ErrAccessDenied) || h != "" {
			t.Fatal("白名单外授权未拒绝", err)
		}
		if _, err := startInteractive(ctx, s, Request{Client: other.ID, Redirect: other.Redirect, Scope: "openid offline_access", Challenge: oidc.ComputeS256Challenge(verifier)}, b); !errors.Is(err, ErrAccessDenied) {
			t.Fatal("受限账号离线授权未拒绝", err)
		}
		// 受限账号允许对白名单内的客户端进行非离线授权。
		hNoOffline, err := startInteractive(ctx, s, Request{Client: other.ID, Redirect: other.Redirect, Scope: "openid profile", Challenge: oidc.ComputeS256Challenge(verifier)}, b)
		if err != nil {
			t.Fatal(err)
		}
		rNoOffline, err := Decide(ctx, s, b, hNoOffline, "allow", "policy")
		if err != nil || rNoOffline.Denied || rNoOffline.Code == "" {
			t.Fatal("白名单内普通授权应成功", err)
		}
		tNoOffline, err := Exchange(ctx, s, other, rNoOffline.Code, other.Redirect, verifier)
		if err != nil || tNoOffline.Refresh != "" {
			t.Fatal("普通授权不应签发刷新令牌", err)
		}
		active(tNoOffline.Access, other, true)
		// 验证 max_age：超过或恰好等于 max_age 的会话无法发起授权，有效期内授权过期时间受 max_age 约束。
		now := time.Now().Unix()
		if _, err := s.Exec(ctx, "UPDATE login_credentials SET issued_at=? WHERE token_hash=?", now-120, hash(b.Token)); err != nil {
			t.Fatal(err)
		}
		// 受限个人/共享账号可以正常证明会话，访问哪个应用仍由授权事务判定。
		if info, err := b.Session(ctx, s, now); err != nil || info.UserID != 1 || info.IssuedAt != now-120 {
			t.Fatal("正式会话摘要错误", err)
		}
		checkLogin := func(actor identity.Operator) {
			t.Helper()
			out, err := Start(ctx, s, Request{Client: other.ID, Redirect: other.Redirect, Scope: "openid", Silent: true, Challenge: oidc.ComputeS256Challenge(verifier)}, actor)
			if !errors.Is(err, ErrLogin) || out != (Authorization{}) {
				t.Fatal("非正式会话进入静默授权", err)
			}
		}
		checkLogin(identity.Operator{Token: b.Token, Browser: rand()})
		checkLogin(identity.Operator{Token: "bad", Browser: b.Browser})
		// 单独改变用途模拟尚未完成二次验证，验证用户和浏览器相同也不能替代正式会话。
		if _, err := s.Exec(ctx, "UPDATE login_credentials SET purpose='first' WHERE token_hash=?", hash(b.Token)); err != nil {
			t.Fatal(err)
		}
		checkLogin(b)
		if _, err := s.Exec(ctx, "UPDATE login_credentials SET purpose='session' WHERE token_hash=?", hash(b.Token)); err != nil {
			t.Fatal(err)
		}
		shortAge := int64(30)
		if _, err := startInteractive(ctx, s, Request{Client: other.ID, Redirect: other.Redirect, Scope: "openid", Challenge: oidc.ComputeS256Challenge(verifier), MaxAge: &shortAge}, b); !errors.Is(err, ErrLogin) {
			t.Fatalf("超过 max_age 应返回 ErrLogin，实际 %v", err)
		}
		exactAge := int64(120)
		if r := (Request{MaxAge: &exactAge}); !r.requiresReauth(now-120, now) || r.requiresReauth(now-119, now) {
			t.Fatal("授权入口与数据库必须使用相同的到期边界")
		}
		if _, err := startInteractive(ctx, s, Request{Client: other.ID, Redirect: other.Redirect, Scope: "openid", Challenge: oidc.ComputeS256Challenge(verifier), MaxAge: &exactAge}, b); !errors.Is(err, ErrLogin) {
			t.Fatalf("恰好达到 max_age 边界应返回 ErrLogin，实际 %v", err)
		}
		longAge := int64(300)
		hAged, err := startInteractive(ctx, s, Request{Client: other.ID, Redirect: other.Redirect, Scope: "openid", Challenge: oidc.ComputeS256Challenge(verifier), MaxAge: &longAge}, b)
		if err != nil {
			t.Fatalf("未超过 max_age 应允许发起授权: %v", err)
		}
		var authTime, expiresAt int64
		if err := s.QueryRow(ctx, "SELECT auth_time,expires_at FROM op_grants WHERE grant_hash=?", hash(hAged)).Scan(&authTime, &expiresAt); err != nil || expiresAt > authTime+longAge {
			t.Fatalf("op_grants.expires_at 应受 max_age 约束: auth=%d exp=%d err=%v", authTime, expiresAt, err)
		}
		pending = hAged
		if _, err := s.Exec(ctx, "UPDATE users SET status='disabled',security_version=security_version+1 WHERE id=1"); err != nil {
			t.Fatal(err)
		}
		active(tNoOffline.Access, other, false)
		if result, err := Decide(ctx, s, b, pending, "allow", "policy"); err != nil || !result.Denied {
			t.Fatal(err)
		}
	})
}

// 令牌族测试每次显式发起新的同意，避免复用掩盖一次性授权挑战。
func startInteractive(ctx context.Context, s *storage.Store, r Request, b identity.Operator) (string, error) {
	r.ForceConsent = true
	result, err := Start(ctx, s, r, b)
	return result.Handle, err
}
