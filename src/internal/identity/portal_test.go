package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestPortalManagement(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		root, _ := bootstrapPasswordAdmin(t, s, h, "owner", "owner@example.org", now)
		dev := registerUser(t, s, h, "developer", "dev@example.org", "src", now)
		demo := registerUser(t, s, h, "sample", "sample@example.org", "src", now)
		owner := loginOperator(t, s, h, dev, "user-password-123")
		admin := loginOperator(t, s, h, root, "admin-password-123")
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
		shared := loginOperator(t, s, h, demo, "user-password-123")
		if _, err := shared.Apps(ctx, s, false, ApplicationQuery{}); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if err := manage("promote"); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		for _, op := range []string{"standard", "restrict"} {
			if err := manage(op); !errors.Is(err, ErrForbidden) {
				t.Fatal("共享密码获得个人权限", op, err)
			}
		}
		if err := admin.ManageUser(ctx, s, demo.Subject, securityVersion(t, s, demo.ID), "shared", "测试无效客户端", "missing"); err == nil {
			t.Fatal("接受无效客户端")
		}
		assertOnlyAllowedClient(t, s, demo.ID, id)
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

// 历史记录不占用配额，但重新送审与并发创建必须共享同一业务上限。
func TestPortalApplicationQuota(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		root, _ := bootstrapPasswordAdmin(t, s, h, "owner", "owner@example.org", now)
		dev := registerUser(t, s, h, "developer", "dev@example.org", "src", now)
		owner := loginOperator(t, s, h, dev, "user-password-123")
		admin := loginOperator(t, s, h, root, "admin-password-123")
		draft := Application{Title: "配额测试", Domain: "app.example.org", Privacy: "https://app.example.org/privacy", Redirect: "https://app.example.org/cb", Logout: "https://app.example.org/logout"}
		id, err := owner.Apply(ctx, s, draft, "save", nil)
		if err != nil {
			t.Fatal(err)
		}
		get := func(id string) Application {
			t.Helper()
			a, err := loadApp(ctx, s, id)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		if _, err := owner.Apply(ctx, s, get(id), "submit", nil); err != nil {
			t.Fatal(err)
		}
		pending := get(id)
		if _, err := owner.Apply(ctx, s, pending, "verify", func(_ context.Context, _ string) ([]string, error) {
			return []string{"ginkgoid=" + pending.Proof}, nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Apply(ctx, s, get(id), "approve", nil); err != nil {
			t.Fatal(err)
		}

		// 模拟历史记录及已有应用，不用真实发起数十次 DNS 请求来制造配额边界。
		seed := func(stage string, count int) {
			t.Helper()
			for i := range count {
				_, err := s.Exec(ctx, `INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason)
 VALUES(?,?,1,?,?,?,?,?,0,0,?,'',0,'')`, fmt.Sprintf("%s-%d", stage, i), dev.ID, draft.Title, draft.Domain, draft.Privacy, draft.Redirect, draft.Logout, stage)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		seed("active", 48)
		seed("deleted", 55)
		seed("rejected", 1)
		seed("returned", 1)
		seed("withdrawn", 1)
		// 站点自有应用可由已交接角色的历史登记人持有，仍属于管理域。
		seed("dns", 1)
		if _, err := s.Exec(ctx, "INSERT INTO site_owned_apps(app_id) VALUES('dns-0')"); err != nil {
			t.Fatal(err)
		}
		quota := FieldError("有效应用及待处理申请数量已达上限")
		done := make(chan error, 2)
		for range 2 {
			go func() { _, err := owner.Apply(ctx, s, draft, "save", nil); done <- err }()
		}
		x, y := <-done, <-done
		if x != nil {
			x, y = y, x
		}
		if x != nil || !errors.Is(y, quota) {
			t.Fatal("并发申请越过额度", x, y)
		}
		for _, stage := range []string{"returned", "withdrawn"} {
			if _, err := owner.Apply(ctx, s, get(stage+"-0"), "submit", nil); !errors.Is(err, quota) {
				t.Fatal("重提越过额度", stage, err)
			}
		}

		// 走真实删除入口，保留原应用与审计，并允许一条历史申请重新送审。
		if _, err := owner.ManageClient(ctx, s, get(id), "delete", false); err != nil {
			t.Fatal(err)
		}
		if get(id).Stage != "deleted" {
			t.Fatal("删除后历史记录丢失")
		}
		var audit int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM management_events WHERE target=? AND operation='delete'", id).Scan(&audit); err != nil || audit != 1 {
			t.Fatal(audit, err)
		}
		if _, err := owner.Apply(ctx, s, get("returned-0"), "submit", nil); err != nil {
			t.Fatal("删除后未释放额度", err)
		}
		if _, err := owner.Apply(ctx, s, draft, "save", nil); !errors.Is(err, quota) {
			t.Fatal("重提后额度未占用", err)
		}

		// 降低有效应用数量，同时填满待办，验证独立的十条上限。
		if _, err := s.Exec(ctx, "UPDATE portal_apps SET stage='deleted' WHERE owner_id=? AND stage='active'", dev.ID); err != nil {
			t.Fatal(err)
		}
		seed("draft", 8)
		if _, err := owner.Apply(ctx, s, draft, "save", nil); !errors.Is(err, FieldError("待处理应用数量已达上限")) {
			t.Fatal(err)
		}
		if _, err := owner.Apply(ctx, s, get("withdrawn-0"), "submit", nil); !errors.Is(err, FieldError("待处理应用数量已达上限")) {
			t.Fatal(err)
		}
	})
}

// 同一套查询必须在两库保持字面检索、审核可见范围及分页语义。
func TestPortalApplicationSearch(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s, h, now := newTestStore(t, d), testHasher(t), time.Now().Unix()
		root, _ := bootstrapPasswordAdmin(t, s, h, "owner", "owner@example.org", now)
		dev := registerUser(t, s, h, "developer", "dev@example.org", "src", now)
		admin := loginOperator(t, s, h, root, "admin-password-123")
		owner := loginOperator(t, s, h, dev, "user-password-123")
		seed := func(id, title, stage string, uid int64) {
			t.Helper()
			_, err := s.Exec(ctx, `INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason)
 VALUES(?,?,1,?,'app.example.org','https://app.example.org/privacy','https://app.example.org/cb','https://app.example.org/logout',0,0,?,'',0,'')`, id, uid, title, stage)
			if err != nil {
				t.Fatal(err)
			}
		}
		for i := range 32 {
			seed(fmt.Sprintf("app-%02d", i), "普通历史", "deleted", dev.ID)
		}
		seed("zreview", "待审应用", "review", dev.ID)
		seed("hidden", "私有草稿", "draft", dev.ID)
		seed("literal", "Mixed%_测试", "active", root.ID)
		seed("site", "站点应用", "dns", dev.ID)
		if _, err := s.Exec(ctx, "INSERT INTO site_owned_apps VALUES('site')"); err != nil {
			t.Fatal(err)
		}
		first, err := admin.Apps(ctx, s, true, ApplicationQuery{})
		if err != nil || len(first) != ManagedAppsPageSize+1 || first[0].ID != "zreview" {
			t.Fatal(len(first), err)
		}
		last, err := admin.Apps(ctx, s, true, ApplicationQuery{Offset: ManagedAppsPageSize})
		if err != nil || len(last) != 5 || last[0].ID != first[ManagedAppsPageSize].ID {
			t.Fatal(last, err)
		}
		for _, q := range []ApplicationQuery{{Search: "%_", Stage: "active"}, {Search: "LITERAL"}, {Search: "Mixed%_测试"}} {
			rows, err := admin.Apps(ctx, s, true, q)
			if err != nil || len(rows) != 1 || rows[0].ID != "literal" {
				t.Fatal(q, rows, err)
			}
		}
		for _, q := range []ApplicationQuery{{Search: "私有草稿"}, {Search: "mixed%_"}, {Search: "不存在"}} {
			rows, err := admin.Apps(ctx, s, true, q)
			if err != nil || len(rows) != 0 {
				t.Fatal(q, rows, err)
			}
		}
		rows, err := owner.Apps(ctx, s, false, ApplicationQuery{Stage: "draft"})
		if err != nil || len(rows) != 1 || rows[0].ID != "hidden" {
			t.Fatal(rows, err)
		}
		for _, q := range []ApplicationQuery{{Search: "literal"}, {Stage: "dns", Search: "site"}} {
			rows, err := owner.Apps(ctx, s, false, q)
			if err != nil || len(rows) != 0 {
				t.Fatal(q, rows, err)
			}
		}
		if _, err := owner.Apps(ctx, s, true, ApplicationQuery{Search: "literal"}); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		for _, q := range []ApplicationQuery{{Stage: "unknown"}, {Offset: -1}, {Search: strings.Repeat("a", 254)}} {
			if _, err := admin.Apps(ctx, s, true, q); !errors.Is(err, ErrInvalidInput) {
				t.Fatal(q, err)
			}
		}
	})
}
