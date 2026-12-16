package provider

import (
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
		b := Session{rand(), rand()}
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
			h, err := Begin(ctx, s, Request{Client: c.ID, Redirect: c.Redirect, Scope: "openid profile offline_access", Challenge: oidc.ComputeS256Challenge(verifier)}, b)
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		code := func(c Client) string {
			t.Helper()
			r, err := Decide(ctx, s, b, begin(c), "allow")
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
		if result, err := Decide(ctx, s, b, pending, "allow"); err != nil || !result.Denied {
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
		if result, err := Decide(ctx, s, b, begin(a), "allow"); err != nil || !result.Denied || result.Code != "" {
			t.Fatal("白名单外授权未拒绝", err)
		}
		active(issue(other).Access, other, true)
		pending = begin(other)
		if _, err := s.Exec(ctx, "UPDATE users SET status='disabled',security_version=security_version+1 WHERE id=1"); err != nil {
			t.Fatal(err)
		}
		active(keep.Access, other, false)
		if result, err := Decide(ctx, s, b, pending, "allow"); err != nil || !result.Denied {
			t.Fatal(err)
		}
	})
}
