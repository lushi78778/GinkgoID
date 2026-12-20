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

func TestAuthorizationRevisionLifecycle(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx, s := t.Context(), storagetest.Open(t, driver)
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		b := identity.Operator{Token: identity.NewBrowserToken(), Browser: identity.NewBrowserToken()}
		secret, verifier := identity.NewBrowserToken(), identity.NewBrowserToken()
		storagetest.Synthetic(t, s, b.Token, b.Browser, secret)
		request := func(id, scope string) (Client, Request) {
			t.Helper()
			c, err := Authenticate(ctx, s, id, secret+id)
			if err != nil {
				t.Fatal(err)
			}
			return c, Request{Client: id, Redirect: c.Redirect, Scope: scope, Challenge: oidc.ComputeS256Challenge(verifier)}
		}
		pending := func(r Request) string {
			t.Helper()
			out, err := Start(ctx, s, r, b)
			if err != nil || out.Handle == "" {
				t.Fatal("预期进入授权确认", err)
			}
			return out.Handle
		}
		approve := func(handle string) string {
			t.Helper()
			out, err := Decide(ctx, s, b, handle, "allow", "privacy-1")
			if err != nil || out.Code == "" {
				t.Fatal("预期获批", err)
			}
			return out.Code
		}
		exchange := func(c Client, code string) Tokens {
			t.Helper()
			out, err := Exchange(ctx, s, c, code, c.Redirect, verifier)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		wantConsent := func(r Request) {
			t.Helper()
			r.Silent, r.Scope = true, "openid"
			if _, err := Start(ctx, s, r, b); !errors.Is(err, ErrConsentRequired) {
				t.Fatal("修订变更后必须重新同意", err)
			}
		}
		wantOldFamilyRejected := func(c Client, old Tokens) {
			t.Helper()
			for _, caller := range []*Client{nil, &c} {
				if _, err := Inspect(ctx, s, old.Access, caller); !errors.Is(err, ErrGrant) {
					t.Fatal("旧访问令牌应同时失去 UserInfo 与内省权限", err)
				}
			}
			if _, err := Refresh(ctx, s, c, old.Refresh); !errors.Is(err, ErrGrant) {
				t.Fatal("离线刷新不能延续旧修订", err)
			}
		}
		alpha, r := request("alpha", "openid offline_access")
		old := exchange(alpha, approve(pending(r)))
		leftoverCode, leftoverForm := approve(pending(r)), pending(r)
		if err := AdvanceAuthorizationRevision(ctx, s, 2); err != nil {
			t.Fatal(err)
		}
		if err := AdvanceAuthorizationRevision(ctx, s, 1); err == nil {
			t.Fatal("拒绝恢复旧授权修订配置")
		}
		if _, err := Exchange(ctx, s, alpha, leftoverCode, alpha.Redirect, verifier); !errors.Is(err, ErrGrant) {
			t.Fatal("全站修订后旧授权码不能兑换", err)
		}
		if out, err := Decide(ctx, s, b, leftoverForm, "allow", "privacy-2"); err != nil || !out.Denied {
			t.Fatal("旧确认页不能签发授权", err)
		}
		wantOldFamilyRejected(alpha, old)
		wantConsent(r)

		a := exchange(alpha, approve(pending(r)))
		beta, other := request("beta", r.Scope)
		keep := exchange(beta, approve(pending(other)))
		if err := AdvanceAuthorizationRevision(ctx, s, 2); err != nil {
			t.Fatal(err)
		}
		// 同一修订重启不吊销。应用单独修订只结束该应用的授权。
		if _, err := Inspect(ctx, s, a.Access, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Exec(ctx, "UPDATE op_clients SET notice_revision=notice_revision+1 WHERE client_id='alpha'"); err != nil {
			t.Fatal(err)
		}
		wantOldFamilyRejected(alpha, a)
		wantConsent(r)
		if _, err := Refresh(ctx, s, beta, keep.Refresh); err != nil {
			t.Fatal("另一客户端的授权不应失效", err)
		}
		if apps, err := Applications(ctx, s, 1); err != nil || len(apps) != 1 || apps[0] != "beta" {
			t.Fatal("账户页只应列出有效修订", apps, err)
		}
	})
}
