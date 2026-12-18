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

func TestOnlineConsentLifecycle(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := storagetest.Open(t, d)
		now := time.Now().Unix()
		if err := storage.Init(ctx, s, "https://id.example.org", time.Unix(now, 0)); err != nil {
			t.Fatal(err)
		}
		b := Session{identity.NewBrowserToken(), identity.NewBrowserToken()}
		peer := Session{identity.NewBrowserToken(), identity.NewBrowserToken()}
		secret, verifier := identity.NewBrowserToken(), identity.NewBrowserToken()
		storagetest.Synthetic(t, s, b.Token, b.Browser, secret)
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := s.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec("INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) VALUES(?,?,1,0,'session',?,?)", hash(peer.Token), hash(peer.Browser), now-10, now+3600)
		exec("INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason) VALUES('alpha',1,1,'示例','alpha.example.org','https://alpha.example.org/terms','https://alpha.example.org/cb','https://alpha.example.org/logout',1,1,'active','',0,'')")
		r := Request{Client: "alpha", Redirect: "https://alpha.example.org/cb", Scope: "openid", Challenge: oidc.ComputeS256Challenge(verifier), State: "first", Nonce: "first"}
		initial, err := Start(ctx, s, r, b, "policy-1")
		if err != nil || initial.Handle == "" || initial.Code != "" {
			t.Fatal("首次请求应当等待同意", err)
		}
		denied, err := Decide(ctx, s, b, initial.Handle, "deny", "policy-1")
		if err != nil || !denied.Denied || denied.Code != "" {
			t.Fatal("拒绝应终止本次申请", err)
		}
		var loggedConsent bool
		if err := s.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM op_grants WHERE grant_hash=? AND consent_at IS NOT NULL)", hash(initial.Handle)).Scan(&loggedConsent); err != nil || loggedConsent {
			t.Fatal("拒绝不应登记 consent_at", err)
		}
		wantConsent := func(req Request, session Session, version string) {
			t.Helper()
			req.Silent = true
			if out, err := Start(ctx, s, req, session, version); !errors.Is(err, ErrConsentRequired) || out != (Authorization{}) {
				t.Fatal("静默请求应返回 consent_required", err)
			}
		}
		allow := func(req Request, session Session, version string) string {
			t.Helper()
			req.ForceConsent, req.Silent = true, false
			out, err := Start(ctx, s, req, session, version)
			if err != nil || out.Handle == "" || out.Code != "" {
				t.Fatal("强制同意未展示", err)
			}
			approved, err := Decide(ctx, s, session, out.Handle, "allow", version)
			if err != nil || approved.Code == "" || approved.Denied || approved.Title != "示例" || approved.Privacy != "https://alpha.example.org/terms" {
				t.Fatal("同意未生效", err)
			}
			return approved.Code
		}
		wantConsent(r, b, "policy-1")
		first := allow(r, b, "policy-1")
		r.State, r.Nonce, r.Silent = "second", "second", true
		out, err := Start(ctx, s, r, peer, "policy-1")
		if err != nil || out.Code == "" || out.Code == first || out.Handle != "" {
			t.Fatal("有效同意应在另一正式会话重用，并生成新码", err)
		}
		c, err := Authenticate(ctx, s, "alpha", secret+"alpha")
		if err != nil {
			t.Fatal(err)
		}
		tok, err := Exchange(ctx, s, c, out.Code, r.Redirect, verifier)
		if err != nil || tok.Nonce != r.Nonce || tok.Scope != r.Scope || tok.Refresh != "" {
			t.Fatal("复用后的新授权码应绑定本次请求", err)
		}
		exec("UPDATE op_grants SET expires_at=? WHERE user_id=1", now-1)
		apps, err := Applications(ctx, s, 1, "policy-1")
		if err != nil || len(apps) != 1 || apps[0] != "alpha" {
			t.Fatal("令牌过期不应移除已同意应用", apps, err)
		}
		expanded := r
		expanded.Scope = "openid profile"
		wantConsent(expanded, b, "policy-1")
		wantConsent(r, b, "policy-2")
		offline := r
		offline.Scope = "openid offline_access"
		wantConsent(offline, b, "policy-1")
		exec("UPDATE portal_apps SET privacy_uri='https://alpha.example.org/new' WHERE app_id='alpha'")
		wantConsent(r, b, "policy-1")
		exec("UPDATE portal_apps SET privacy_uri='https://alpha.example.org/terms' WHERE app_id='alpha'")
		exec("UPDATE account_policies SET can_edit_identity=0 WHERE user_id=1")
		if err := Withdraw(ctx, s, b, "alpha"); err != nil {
			t.Fatal("受保护个人账号仍可撤回", err)
		}
		wantConsent(r, peer, "policy-1")
		exec("UPDATE account_policies SET client_mode='allowlist',can_edit_identity=0 WHERE user_id=1")
		exec("INSERT INTO account_allowed_clients(user_id,client_id,created_at) VALUES(1,'alpha',?)", now)
		allow(r, b, "policy-1")
		if out, err := Start(ctx, s, r, b, "policy-1"); err != nil || out.Code == "" {
			t.Fatal("共享账号只能复用本会话同意", err)
		}
		wantConsent(r, peer, "policy-1")
		if err := identity.LogoutBrowser(ctx, s, b.Browser); err != nil {
			t.Fatal(err)
		}
		if _, err := Start(ctx, s, r, b, "policy-1"); !errors.Is(err, ErrLogin) {
			t.Fatal("退出后不得继续静默登录", err)
		}
		var remain int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM op_consents WHERE user_id=1").Scan(&remain); err != nil || remain != 0 {
			t.Fatal("共享会话退出后同意仍留存", remain, err)
		}
	})
}
