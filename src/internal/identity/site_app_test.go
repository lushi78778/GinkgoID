package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestSiteAppProvisioning(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		root, _ := bootstrapUsableAdmin(t, s, h, "owner", "owner@example.org", now)
		a, err := PrepareSiteApp(ctx, s, root.Username, Application{Title: "Demo", Domain: "demo.example.org", Privacy: "https://demo.example.org/terms", Redirect: "https://demo.example.org/callback", Logout: "https://demo.example.org/"}, now)
		if err != nil || a.Stage != "dns" || a.Owner != root.ID || a.Proof == "" {
			t.Fatal(a, err)
		}
		lookup := func(_ context.Context, name string) ([]string, error) {
			if name != "_ginkgoid.demo.example.org." {
				t.Fatal(name)
			}
			return []string{"ginkgoid=" + a.Proof}, nil
		}
		activate := func(name string, dns TXTLookup) (string, error) {
			return ActivateSiteApp(ctx, s, h, root.Username, a.ID, name, "public-password-123", dns)
		}
		if secret, err := activate("demo", func(context.Context, string) ([]string, error) { return nil, nil }); err == nil || secret != "" {
			t.Fatal("未核验 DNS 就启用")
		}
		if secret, err := activate(root.Username, lookup); err == nil || secret != "" {
			t.Fatal("同名账号未回滚")
		}
		secret, err := activate("demo", lookup)
		if err != nil || len(secret) != 43 {
			t.Fatal(err)
		}
		if secret, err := activate("demo", lookup); err == nil || secret != "" {
			t.Fatal("重复启用仍签发凭据")
		}
		var id int64
		if err := s.QueryRow(ctx, "SELECT id FROM users WHERE username_key='demo'").Scan(&id); err != nil {
			t.Fatal(err)
		}
		var emails int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM user_emails WHERE user_id=?", id).Scan(&emails); err != nil || emails != 0 {
			t.Fatal("共享账号写入虚假的邮箱验证记录", err)
		}
		policy, err := PolicyOf(ctx, s, id)
		allowed, err2 := AllowedClients(ctx, s, id)
		if err != nil || err2 != nil || len(allowed) != 1 || !policy.AllowsClient(a.ID, allowed) || policy.AllowsClient("other", allowed) || policy.CanEditIdentity || policy.CanCloseAccount || policy.CanBindExternal || policy.CanExportData {
			t.Fatal(policy, allowed, err, err2)
		}
		browser := NewBrowserToken()
		login, err := LoginPassword(ctx, s, h, "demo", "public-password-123", "test", browser, now)
		if err != nil || login.FirstOnly {
			t.Fatal(err)
		}
		if _, err := (Operator{login.Token, browser}).Apps(ctx, s, false); !errors.Is(err, ErrForbidden) {
			t.Fatal("共享账号进入开发者门户", err)
		}
		var adminSession LoginResult
		adminBrowser := NewBrowserToken()
		adminVersion := securityVersion(t, s, root.ID)
		if err := s.WithTx(ctx, func(tx *storage.Store) error {
			p := factorProof{id: root.ID, version: adminVersion, browser: digestKey(adminBrowser), admin: true}
			var e error
			adminSession, e = issueVerifiedSession(ctx, tx, p, now)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		admin := Operator{adminSession.Token, adminBrowser}
		users, err := admin.Users(ctx, s, 0)
		if err != nil || len(users) != 2 || users[1].Name != "demo" || users[1].Email != "" {
			t.Fatal(users, err)
		}
		u, err := UserByID(ctx, s, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []string{"standard", "restrict", "promote"} {
			if err := admin.ManageUser(ctx, s, u.Subject, securityVersion(t, s, id), op, "test", a.ID); err == nil {
				t.Fatal("无邮箱共享账号策略被放宽", op)
			}
		}
		manual, err := PrepareSiteApp(ctx, s, root.Username, Application{Title: "Demo 2", Domain: "other.example.org", Privacy: "https://other.example.org/terms", Redirect: "https://other.example.org/callback", Logout: "https://other.example.org/"}, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ActivateSiteApp(ctx, s, h, root.Username, manual.ID, "example2", "public-password-123", nil); err != nil {
			t.Fatal(err)
		}
		var reason string
		if err := s.QueryRow(ctx, "SELECT reason FROM management_events WHERE target=? AND operation='site_approve'", manual.ID).Scan(&reason); err != nil || reason != "本地运维人工确认自有域名后启用应用" {
			t.Fatal("人工确认被错误记录为 DNS 核验", reason, err)
		}
	})
}
