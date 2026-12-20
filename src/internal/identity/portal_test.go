package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestPortalManagement(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		root, _ := bootstrapUsableAdmin(t, s, h, "owner", "owner@example.org", now)
		dev := registerUser(t, s, h, "developer", "dev@example.org", "src", now)
		demo := registerUser(t, s, h, "sample", "sample@example.org", "src", now)
		operator := func(u User, admin bool) Operator {
			b := NewBrowserToken()
			var r LoginResult
			err := s.WithTx(ctx, func(tx *storage.Store) error {
				p := factorProof{id: u.ID, browser: digestKey(b), admin: admin}
				if err := tx.QueryRow(ctx, "SELECT security_version FROM users WHERE id=?", u.ID).Scan(&p.version); err != nil {
					return err
				}
				var err error
				r, err = issueVerifiedSession(ctx, tx, p, now)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			return Operator{r.Token, b}
		}
		owner, admin := operator(dev, false), operator(root, true)
		draft := Application{Title: "示例", Domain: "app.example.org", Privacy: "https://app.example.org/privacy", Redirect: "https://app.example.org/cb", Logout: "https://app.example.org/logout"}
		id, err := owner.Apply(ctx, s, draft, "save", nil)
		if err != nil {
			t.Fatal(err)
		}
		current := func() Application {
			t.Helper()
			a, err := loadApp(ctx, s, id)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		apply := func(op string) {
			t.Helper()
			a := current()
			if _, err := owner.Apply(ctx, s, a, op, func(context.Context, string) ([]string, error) { return []string{"ginkgoid=" + a.Proof}, nil }); err != nil {
				t.Fatal(op, err)
			}
		}
		apply("submit")
		old := current()
		_, err = owner.Apply(ctx, s, old, "verify", func(context.Context, string) ([]string, error) {
			apply("save")
			return []string{"ginkgoid=" + old.Proof}, nil
		})
		if !errors.Is(err, ErrInvalidState) || current().Proof != "" {
			t.Fatal("旧证明仍有效", err)
		}
		apply("submit")
		apply("verify")
		if _, err := owner.Apply(ctx, s, current(), "save", nil); err == nil {
			t.Fatal("审核中直接修改")
		}
		a := current()
		a.Reason = "请修正"
		if _, err := admin.Apply(ctx, s, a, "return", nil); err != nil {
			t.Fatal(err)
		}
		apply("save")
		apply("submit")
		apply("verify")
		a = current()
		done := make(chan error, 2)
		for range 2 {
			go func() { _, err := admin.Apply(ctx, s, a, "approve", nil); done <- err }()
		}
		x, y := <-done, <-done
		if x != nil {
			x, y = y, x
		}
		if x != nil || !errors.Is(y, ErrInvalidState) {
			t.Fatal(x, y)
		}
		a = current()
		secret, err := owner.ManageClient(ctx, s, a, "claim", false)
		if err != nil || len(secret) != 43 {
			t.Fatal(err)
		}
		if replay, err := owner.ManageClient(ctx, s, a, "claim", false); err == nil || replay != "" {
			t.Fatal("重复领取")
		}
		if _, err := admin.ManageClient(ctx, s, current(), "pause", true); err != nil {
			t.Fatal(err)
		}
		for _, op := range []string{"resume", "delete", "rotate", "paths"} {
			if _, err := owner.ManageClient(ctx, s, current(), op, false); err == nil {
				t.Fatal("管理员暂停被绕过", op)
			}
		}
		if _, err := admin.ManageClient(ctx, s, current(), "resume", true); err != nil {
			t.Fatal(err)
		}
		if next, err := owner.ManageClient(ctx, s, current(), "rotate", false); err != nil || next == secret {
			t.Fatal(err)
		}
		manage := func(op string) error {
			return admin.ManageUser(ctx, s, demo.Subject, securityVersion(t, s, demo.ID), op, "测试", id)
		}
		if err := manage("shared"); !errors.Is(err, ErrForbidden) {
			t.Fatal("不能把个人密码变成共享凭据", err)
		}
		for _, op := range []string{"restrict", "standard"} {
			if err := manage(op); err != nil {
				t.Fatal(op, err)
			}
		}
		// 模拟升级前有邮箱的共享账号。换 RP 可以继续使用，个人能力不能再开放。
		if _, err := s.Exec(ctx, "UPDATE account_policies SET client_mode='allowlist', can_edit_identity=0,can_bind_external=0,can_close_account=0,can_export_data=0 WHERE user_id=?", demo.ID); err != nil {
			t.Fatal(err)
		}
		if err := manage("shared"); err != nil {
			t.Fatal(err)
		}
		shared := operator(demo, false)
		if _, err := shared.Apps(ctx, s, false); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if err := manage("promote"); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if err := GrantAdmin(ctx, s, root.ID, demo.ID, now); err == nil {
			t.Fatal("共享账号提升")
		}
		for _, op := range []string{"standard", "restrict"} {
			if err := manage(op); !errors.Is(err, ErrForbidden) {
				t.Fatal("共享密码获得个人权限", op, err)
			}
		}
		if ids, err := AllowedClients(ctx, s, demo.ID); err != nil || len(ids) != 1 || ids[0] != id {
			t.Fatal(ids, err)
		}
		for _, op := range []string{"disable", "enable", "revoke"} {
			if err := manage(op); err != nil {
				t.Fatal(op, err)
			}
		}
		if _, err := SessionUser(ctx, s, shared.Token, shared.Browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("旧凭据复活")
		}
	})
}
