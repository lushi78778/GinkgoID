package identity

// 验证账号生命周期状态机、策略判定、管理员引导与最后管理员保护、角色授予与撤销、密码变更与安全版本。
// 全部用例在 SQLite 与真实 MySQL 上运行。

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func testCodeKey() []byte { return bytes.Repeat([]byte{0x5a}, 32) }

func newTestStore(t *testing.T, driver storage.Driver) *storage.Store {
	t.Helper()
	st := storagetest.Open(t, driver)
	if err := storage.Init(context.Background(), st, "https://id.example.org", fixedNow()); err != nil {
		t.Fatalf("初始化失败: %v", err)
	}
	return st
}

func registerUser(t *testing.T, st *storage.Store, hasher *Hasher, username, email, source string, now int64) User {
	t.Helper()
	ctx := context.Background()
	req, err := RequestRegistrationEmail(ctx, st, nil, testCodeKey(), DefaultBudgetLimits(), email, source, now)
	if err != nil {
		t.Fatalf("请求注册验证码失败: %v", err)
	}
	user, err := ConfirmRegistration(ctx, st, hasher, testCodeKey(), req.Challenge, req.Code, username, "user-password-123", now)
	if err != nil {
		t.Fatalf("确认注册失败: %v", err)
	}
	return user
}

func bootstrapPasswordAdmin(t *testing.T, st *storage.Store, hasher *Hasher, username, email string, now int64) (User, string) {
	t.Helper()
	ctx := context.Background()
	token, _, err := BootstrapAdmin(ctx, st, nil, username, now)
	if err != nil {
		t.Fatalf("引导管理员失败: %v", err)
	}
	user, err := finishSetup(t, ctx, st, hasher, token, email, "admin-password-123", now)
	if err != nil {
		t.Fatalf("完成管理员设置失败: %v", err)
	}
	return user, token
}

func bootstrapUsableAdmin(t *testing.T, st *storage.Store, h *Hasher, name, email string, now int64) (User, string) {
	t.Helper()
	u, token := bootstrapPasswordAdmin(t, st, h, name, email, now)
	enrollTestFactor(t, st, h, name, "admin-password-123", now)
	return u, token
}

func securityVersion(t *testing.T, st *storage.Store, userID int64) int64 {
	t.Helper()
	var v int64
	if err := st.QueryRow(context.Background(), `SELECT security_version FROM users WHERE id = ?`, userID).Scan(&v); err != nil {
		t.Fatalf("读取安全版本失败: %v", err)
	}
	return v
}

func TestStatusStateMachine(t *testing.T) {
	allowed := map[[2]Status]bool{
		{StatusPending, StatusActive}:  true,
		{StatusActive, StatusDisabled}: true, {StatusActive, StatusClosing}: true,
		{StatusDisabled, StatusActive}: true, {StatusDisabled, StatusClosing}: true,
		{StatusClosing, StatusActive}: true, {StatusClosing, StatusDeleted}: true,
	}
	all := []Status{StatusPending, StatusActive, StatusDisabled, StatusClosing, StatusDeleted}
	for _, from := range all {
		for _, to := range all {
			if got := from.CanTransitionTo(to); got != allowed[[2]Status{from, to}] {
				t.Errorf("迁移 %s → %s 期望 %v，实际 %v", from, to, allowed[[2]Status{from, to}], got)
			}
		}
		if from.CanAuthenticate() != (from == StatusActive) {
			t.Errorf("只有 active 允许认证，%s 判定不符", from)
		}
	}
}

func TestPolicyValidationAndClientAccess(t *testing.T) {
	if err := DefaultPolicy().Validate(); err != nil {
		t.Fatalf("默认策略应有效: %v", err)
	}
	bad := DefaultPolicy()
	bad.ClientMode = "unknown"
	if !errors.Is(bad.Validate(), ErrPolicyInvalid) {
		t.Fatal("未知客户端模式必须被拒绝")
	}
	all := DefaultPolicy()
	if !all.AllowsClient("any-client", nil) {
		t.Fatal("all 模式应允许任意客户端")
	}
	allow := DefaultPolicy()
	allow.ClientMode = ClientModeAllowlist
	if allow.AllowsClient("c1", nil) {
		t.Fatal("白名单为空时应拒绝全部客户端")
	}
	if !allow.AllowsClient("c1", []string{"c2", "c1"}) || allow.AllowsClient("c3", []string{"c2", "c1"}) {
		t.Fatal("白名单模式只允许名单内客户端")
	}
	unknown := Policy{ClientMode: "bogus"}
	if unknown.AllowsClient("c1", []string{"c1"}) {
		t.Fatal("未知客户端模式必须拒绝")
	}
}

func TestAdminBootstrapAndSetup(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		token, expiresAt, err := BootstrapAdmin(ctx, st, nil, "Owner", now)
		if err != nil {
			t.Fatalf("引导管理员失败: %v", err)
		}
		if !ValidateSubject(mustSubject(t, st, "owner")) || len(token) != 43 || expiresAt != now+BootstrapTokenTTL {
			t.Fatalf("引导结果不符: token长度=%d expiresAt=%d", len(token), expiresAt)
		}
		// 未完成设置的待定管理员：有角色但不可用，不能执行管理动作，也不能认证。
		var adminID int64
		if err := st.QueryRow(ctx, `SELECT id FROM users WHERE username_key = 'owner'`).Scan(&adminID); err != nil {
			t.Fatal(err)
		}
		if usable, err := IsUsableAdmin(ctx, st, adminID); err != nil || usable {
			t.Fatalf("待定管理员不应可用: usable=%v err=%v", usable, err)
		}
		if count, err := CountUsableAdmins(ctx, st); err != nil || count != 0 {
			t.Fatalf("可用管理员数应为 0: count=%d err=%v", count, err)
		}
		if err := DisableUser(ctx, st, adminID, adminID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("待定管理员不能执行管理动作，实际 %v", err)
		}
		policy, err := PolicyOf(ctx, st, adminID)
		if err != nil || policy.RequireMFA || !policy.CanEditIdentity {
			t.Fatalf("引导管理员策略不符: %+v err=%v", policy, err)
		}
		if allowed, reason, err := CheckAccountAction(ctx, st, adminID, ActionAuthenticate); err != nil || allowed || reason != DenyAccountPending {
			t.Fatalf("待定管理员认证应被生命周期拒绝: allowed=%v reason=%s err=%v", allowed, reason, err)
		}

		// 令牌格式错误与过期均拒绝。
		if _, err := finishSetup(t, ctx, st, hasher, "bad-token", "owner@example.org", "admin-password-123", now); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("非法令牌应返回 ErrInvalidToken，实际 %v", err)
		}
		if _, err := finishSetup(t, ctx, st, hasher, token, "owner@example.org", "short", now); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("弱密码应被拒绝，实际 %v", err)
		}

		// 邮箱已被占用时失败且不消费令牌，换可用邮箱后可重试成功。
		other := registerUser(t, st, hasher, "alice", "taken@example.org", "src-1", now)
		_ = other
		if _, err := finishSetup(t, ctx, st, hasher, token, "taken@example.org", "admin-password-123", now); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("占用邮箱与错误码保持一致，实际 %v", err)
		}
		admin, err := finishSetup(t, ctx, st, hasher, token, "Owner@Example.ORG", "admin-password-123", now)
		if err != nil {
			t.Fatalf("完成管理员设置失败: %v", err)
		}
		if admin.Status != string(StatusActive) || !ValidateSubject(admin.Subject) || admin.ID != adminID {
			t.Fatalf("管理员激活结果不符: %+v", admin)
		}
		if usable, err := IsUsableAdmin(ctx, st, adminID); err != nil || !usable {
			t.Fatalf("完成邮箱与密码设置后即应成为可用管理员: usable=%v err=%v", usable, err)
		}
		enrollTestFactor(t, st, hasher, admin.Username, "admin-password-123", now)
		if usable, err := IsUsableAdmin(ctx, st, adminID); err != nil || !usable {
			t.Fatalf("登记动态码后仍应保持可用管理员: usable=%v err=%v", usable, err)
		}
		if allowed, reason, err := CheckAccountAction(ctx, st, adminID, ActionAuthenticate); err != nil || !allowed || reason != "" {
			t.Fatalf("激活后应允许认证: allowed=%v reason=%s err=%v", allowed, reason, err)
		}
		// 令牌一次性。
		if _, err := finishSetup(t, ctx, st, hasher, token, "owner2@example.org", "admin-password-123", now); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("重复使用令牌应失败，实际 %v", err)
		}
		if _, _, err := BootstrapAdmin(ctx, st, nil, "owner2", now); !errors.Is(err, ErrAdminExists) {
			t.Fatalf("已有管理员时再次引导应失败，实际 %v", err)
		}
	})

	// 令牌过期：单独库验证。
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		now := fixedNow().Unix()
		token, _, err := BootstrapAdmin(ctx, st, nil, "owner", now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := finishSetup(t, ctx, st, testHasher(t), token, "owner@example.org", "admin-password-123", now+BootstrapTokenTTL+1); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("过期令牌应返回 ErrInvalidToken，实际 %v", err)
		}
	})
}

func mustSubject(t *testing.T, st *storage.Store, usernameKey string) string {
	t.Helper()
	var raw []byte
	if err := st.QueryRow(context.Background(), `SELECT subject FROM users WHERE username_key = ?`, usernameKey).Scan(&raw); err != nil {
		t.Fatalf("读取主体失败: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestAdminGrantRevokeAndLastAdmin(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		admin1, _ := bootstrapUsableAdmin(t, st, hasher, "owner", "owner@example.org", now)
		user2 := registerUser(t, st, hasher, "alice", "alice@example.org", "src-1", now)
		if usable, _ := IsUsableAdmin(ctx, st, user2.ID); usable {
			t.Fatal("普通用户不应是可用管理员")
		}
		if err := GrantAdmin(ctx, st, user2.ID, admin1.ID, now); !errors.Is(err, ErrForbidden) {
			t.Fatalf("非管理员授予角色应被拒绝，实际 %v", err)
		}
		// 提升前必须已完成邮箱与密码设置。
		pending, err := CreateUser(ctx, st, nil, "bob", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := GrantAdmin(ctx, st, admin1.ID, pending.ID, now); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("提升待定账号应返回 ErrInvalidState，实际 %v", err)
		}
		before := securityVersion(t, st, user2.ID)
		if err := GrantAdmin(ctx, st, admin1.ID, user2.ID, now); err != nil {
			t.Fatalf("授予管理员失败: %v", err)
		}
		if securityVersion(t, st, user2.ID) <= before {
			t.Fatal("角色变更应抬高安全版本")
		}
		if policy, err := PolicyOf(ctx, st, user2.ID); err != nil || policy.RequireMFA {
			t.Fatalf("管理员不应被强制改写 RequireMFA: %+v err=%v", policy, err)
		}
		if count, _ := CountUsableAdmins(ctx, st); count != 2 {
			t.Fatalf("应有 2 名可用管理员，实际 %d", count)
		}
		// 幂等授予不重复抬高版本。
		versionAfterGrant := securityVersion(t, st, user2.ID)
		if err := GrantAdmin(ctx, st, admin1.ID, user2.ID, now); err != nil || securityVersion(t, st, user2.ID) != versionAfterGrant {
			t.Fatalf("重复授予应幂等: err=%v", err)
		}

		// 两名管理员时可撤销其中一名。
		if err := RevokeAdmin(ctx, st, admin1.ID, admin1.ID); err != nil {
			t.Fatalf("撤销管理员失败: %v", err)
		}
		if usable, _ := IsUsableAdmin(ctx, st, admin1.ID); usable {
			t.Fatal("撤销后不应仍是可用管理员")
		}
		// 最后一名可用管理员不可撤销、不可停用。
		if err := RevokeAdmin(ctx, st, user2.ID, user2.ID); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("撤销最后管理员应返回 ErrLastAdmin，实际 %v", err)
		}
		if err := DisableUser(ctx, st, user2.ID, user2.ID); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("停用最后管理员应返回 ErrLastAdmin，实际 %v", err)
		}
		// 停用普通用户抬高安全版本；重新启用再次抬高且不恢复旧状态。
		v0 := securityVersion(t, st, admin1.ID)
		if err := DisableUser(ctx, st, user2.ID, admin1.ID); err != nil {
			t.Fatalf("停用用户失败: %v", err)
		}
		v1 := securityVersion(t, st, admin1.ID)
		if v1 <= v0 {
			t.Fatal("停用应抬高安全版本")
		}
		if allowed, reason, _ := CheckAccountAction(ctx, st, admin1.ID, ActionAuthenticate); allowed || reason != DenyAccountDisabled {
			t.Fatalf("停用账号认证应被拒绝: allowed=%v reason=%s", allowed, reason)
		}
		if err := DisableUser(ctx, st, user2.ID, admin1.ID); err != nil || securityVersion(t, st, admin1.ID) != v1 {
			t.Fatalf("重复停用应幂等: err=%v", err)
		}
		if err := EnableUser(ctx, st, user2.ID, admin1.ID); err != nil {
			t.Fatalf("启用用户失败: %v", err)
		}
		if securityVersion(t, st, admin1.ID) <= v1 {
			t.Fatal("重新启用应抬高安全版本")
		}
		if err := EnableUser(ctx, st, user2.ID, admin1.ID); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("对已激活账号启用应返回 ErrInvalidState，实际 %v", err)
		}
		if allowed, _, _ := CheckAccountAction(ctx, st, admin1.ID, ActionAuthenticate); !allowed {
			t.Fatal("重新启用后应允许认证")
		}
	})
}

func TestPolicyAndAllowedClients(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		admin, _ := bootstrapUsableAdmin(t, st, hasher, "owner", "owner@example.org", now)
		user := registerUser(t, st, hasher, "alice", "alice@example.org", "src-1", now)
		for _, id := range []string{"client-a", "client-b"} {
			if _, err := st.Exec(ctx, `INSERT INTO clients(client_id, secret_digest, created_at) VALUES(?, ?, ?)`, id, bytes.Repeat([]byte{7}, 32), now); err != nil {
				t.Fatal(err)
			}
		}

		restricted := Policy{
			CanEditIdentity: false, CanBindExternal: false, CanCloseAccount: false, CanExportData: false,
			ClientMode: ClientModeAll, RequireMFA: false,
		}
		if err := SetPolicy(ctx, st, user.ID, user.ID, restricted, now); !errors.Is(err, ErrForbidden) {
			t.Fatalf("非管理员设置策略应被拒绝，实际 %v", err)
		}
		bad := restricted
		bad.ClientMode = "weird"
		if err := SetPolicy(ctx, st, admin.ID, user.ID, bad, now); !errors.Is(err, ErrPolicyInvalid) {
			t.Fatalf("非法策略应被拒绝，实际 %v", err)
		}
		v0 := securityVersion(t, st, user.ID)
		if err := SetPolicy(ctx, st, admin.ID, user.ID, restricted, now); err != nil {
			t.Fatalf("设置策略失败: %v", err)
		}
		got, err := PolicyOf(ctx, st, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !policiesEqual(got, restricted) {
			t.Fatalf("策略读取不一致: %+v", got)
		}
		v1 := securityVersion(t, st, user.ID)
		if v1 <= v0 {
			t.Fatal("策略变化应抬高安全版本")
		}
		// 相同策略重复设置不重复抬高版本。
		if err := SetPolicy(ctx, st, admin.ID, user.ID, restricted, now+1); err != nil || securityVersion(t, st, user.ID) != v1 {
			t.Fatalf("重复设置相同策略应幂等: err=%v", err)
		}
		// 生命周期允许（active）但策略拒绝编辑；认证仍允许。
		if allowed, reason, _ := CheckAccountAction(ctx, st, user.ID, ActionEditIdentity); allowed || reason != DenyPolicyRestricted {
			t.Fatalf("受限策略应拒绝编辑: allowed=%v reason=%s", allowed, reason)
		}
		if allowed, reason, _ := CheckAccountAction(ctx, st, user.ID, ActionAuthenticate); !allowed || reason != "" {
			t.Fatalf("受限策略不应阻止认证: allowed=%v reason=%s", allowed, reason)
		}

		// 已有共享账号的白名单独立维护，普通策略更新不得把个人账号转为共享。
		restricted.ClientMode = ClientModeAllowlist
		if err := SetPolicy(ctx, st, admin.ID, user.ID, restricted, now); !errors.Is(err, ErrForbidden) {
			t.Fatal("策略写入跨越账号类型", err)
		}
		if _, err := st.Exec(ctx, "UPDATE account_policies SET client_mode='allowlist' WHERE user_id=?", user.ID); err != nil {
			t.Fatal(err)
		}
		got, err = PolicyOf(ctx, st, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetPolicy(ctx, st, admin.ID, user.ID, DefaultPolicy(), now); !errors.Is(err, ErrForbidden) {
			t.Fatal("共享策略被解除", err)
		}
		if err := SetAllowedClients(ctx, st, admin.ID, user.ID, []string{"client-a"}, now); err != nil {
			t.Fatalf("设置白名单失败: %v", err)
		}
		ids, err := AllowedClients(ctx, st, user.ID)
		if err != nil || len(ids) != 1 || ids[0] != "client-a" {
			t.Fatalf("白名单读取不符: %v err=%v", ids, err)
		}
		if !got.AllowsClient("client-a", ids) || got.AllowsClient("client-b", ids) {
			t.Fatal("白名单模式客户端判定不符")
		}
		if err := SetAllowedClients(ctx, st, admin.ID, user.ID, []string{"missing-client"}, now); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("不存在的客户端应被拒绝，实际 %v", err)
		}
		if err := SetAllowedClients(ctx, st, admin.ID, user.ID, []string{"client-a", "client-a"}, now); err != nil {
			t.Fatalf("重复客户端应去重后幂等: %v", err)
		}
		// 策略记录缺失按未知策略拒绝。
		if _, err := st.Exec(ctx, `DELETE FROM account_policies WHERE user_id = ?`, user.ID); err != nil {
			t.Fatal(err)
		}
		if allowed, reason, err := CheckAccountAction(ctx, st, user.ID, ActionExportData); err != nil || allowed || reason != DenyPolicyRestricted {
			t.Fatalf("缺失策略应拒绝: allowed=%v reason=%s err=%v", allowed, reason, err)
		}
	})
}

func TestPasswordChangeAndSecurityVersion(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := fixedNow().Unix()

		admin, _ := bootstrapUsableAdmin(t, st, hasher, "owner", "owner@example.org", now)
		user := registerUser(t, st, hasher, "alice", "alice@example.org", "src-1", now)

		if ok, err := CheckPassword(ctx, st, hasher, user.ID, "user-password-123"); err != nil || !ok {
			t.Fatalf("正确密码应通过: ok=%v err=%v", ok, err)
		}
		if ok, err := CheckPassword(ctx, st, hasher, user.ID, "wrong-password-123"); err != nil || ok {
			t.Fatalf("错误密码应失败: ok=%v err=%v", ok, err)
		}
		// 不存在的账号走虚拟摘要，返回 false 而非错误。
		if ok, err := CheckPassword(ctx, st, hasher, 999999, "whatever-password"); err != nil || ok {
			t.Fatalf("不存在账号应返回 false: ok=%v err=%v", ok, err)
		}

		v0 := securityVersion(t, st, user.ID)
		if err := ChangePassword(ctx, st, hasher, user.ID, "wrong-current-123", "new-password-456", now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("当前密码错误应拒绝，实际 %v", err)
		}
		if securityVersion(t, st, user.ID) != v0 {
			t.Fatal("失败的改密不得改变安全版本")
		}
		if err := ChangePassword(ctx, st, hasher, user.ID, "user-password-123", "user-password-123", now); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("新旧密码相同应拒绝，实际 %v", err)
		}
		if err := ChangePassword(ctx, st, hasher, user.ID, "user-password-123", "new-password-456", now); err != nil {
			t.Fatalf("改密失败: %v", err)
		}
		if securityVersion(t, st, user.ID) <= v0 {
			t.Fatal("改密应抬高安全版本")
		}
		if ok, _ := CheckPassword(ctx, st, hasher, user.ID, "user-password-123"); ok {
			t.Fatal("旧密码不应再通过")
		}
		if ok, _ := CheckPassword(ctx, st, hasher, user.ID, "new-password-456"); !ok {
			t.Fatal("新密码应通过")
		}

		// 停用账号拒绝设置密码。
		if err := DisableUser(ctx, st, admin.ID, user.ID); err != nil {
			t.Fatal(err)
		}
		if err := ChangePassword(ctx, st, hasher, user.ID, "new-password-456", "another-password-789", now); !errors.Is(err, ErrInvalidState) {
			t.Fatal(err)
		}
		pending, err := CreateUser(ctx, st, nil, "bob", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := DisableUser(ctx, st, admin.ID, pending.ID); !errors.Is(err, ErrInvalidState) {
			t.Fatal("待定账号不能通过停用再启用跳过设置", err)
		}
		if allowed, reason, _ := CheckAccountAction(ctx, st, pending.ID, ActionAuthenticate); allowed || reason != DenyAccountPending {
			t.Fatalf("待定账号仍不能认证: allowed=%v reason=%s", allowed, reason)
		}
		if strings.TrimSpace(user.Subject) == "" || !ValidateSubject(user.Subject) {
			t.Fatalf("注册主体格式不符: %q", user.Subject)
		}
	})
}

func finishSetup(t *testing.T, ctx context.Context, st *storage.Store, h *Hasher, token, email, password string, now int64) (User, error) {
	t.Helper()
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}
	msg, err := RequestSetupEmail(ctx, st, testCodeKey(), token, email, "local", now)
	if err != nil {
		return User{}, err
	}
	return CompleteAdminSetup(ctx, st, h, token, email, password, SetupProof{testCodeKey(), msg.Challenge, msg.Code}, atUnix(now))
}

func TestBootstrapRecovery(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, d)
		now := fixedNow().Unix()
		h := testHasher(t)
		old, _, err := BootstrapAdmin(ctx, st, nil, "owner", now)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := RequestSetupEmail(ctx, st, testCodeKey(), old, "owner@example.org", "local", now)
		if err != nil {
			t.Fatal(err)
		}
		next, err := ReissueBootstrap(ctx, st, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateBootstrap(ctx, st, old, now); !errors.Is(err, ErrInvalidToken) {
			t.Fatal("补发后旧令牌仍然有效")
		}
		if _, err := CompleteAdminSetup(ctx, st, h, next, "owner@example.org", "administrator-password", SetupProof{testCodeKey(), msg.Challenge, msg.Code}, atUnix(now)); !errors.Is(err, ErrInvalidCode) {
			t.Fatal("引导证明未绑定票据", err)
		}
		next, err = ReissueBootstrap(ctx, st, now+BootstrapTokenTTL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := finishSetup(t, ctx, st, h, next, "owner@example.org", "administrator-password", now+BootstrapTokenTTL); err != nil {
			t.Fatal(err)
		}
		if _, err := ReissueBootstrap(ctx, st, now+BootstrapTokenTTL); !errors.Is(err, ErrInvalidState) {
			t.Fatal("已激活管理员仍能补发")
		}
	})
}

func TestConcurrentAdminChanges(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, d)
		now := fixedNow().Unix()
		h := testHasher(t)
		first, _ := bootstrapUsableAdmin(t, st, h, "owner", "owner@example.org", now)
		second := registerUser(t, st, h, "user2", "second@example.org", "test", now)
		enrollTestFactor(t, st, h, second.Username, "user-password-123", now)
		if err := GrantAdmin(ctx, st, first.ID, second.ID, now); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 2)
		start := make(chan struct{})
		go func() { <-start; done <- DisableUser(ctx, st, first.ID, first.ID) }()
		go func() { <-start; done <- RevokeAdmin(ctx, st, second.ID, second.ID) }()
		close(start)
		var rejected int
		for range 2 {
			err := <-done
			if errors.Is(err, ErrLastAdmin) {
				rejected++
			} else if err != nil {
				t.Fatal(err)
			}
		}
		if count, err := CountUsableAdmins(ctx, st); err != nil || count != 1 || rejected != 1 {
			t.Fatal("管理员集合违反约束", count, rejected, err)
		}
	})
}

func TestConcurrentChangePassword(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, d)
		now := fixedNow().Unix()
		h := testHasher(t)
		u := registerUser(t, st, h, "account", "account@example.org", "test", now)
		start := make(chan struct{})
		done := make(chan error, 2)
		for _, pw := range []string{"first-change-pass", "second-change-pass"} {
			go func() { <-start; done <- ChangePassword(ctx, st, h, u.ID, "user-password-123", pw, now) }()
		}
		close(start)
		a, b := <-done, <-done
		if !(a == nil && errors.Is(b, ErrInvalidCredentials) || b == nil && errors.Is(a, ErrInvalidCredentials)) {
			t.Fatal(a, b)
		}
	})
}

func TestConcurrentBootstrap(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, d)
		start := make(chan struct{})
		done := make(chan error, 2)
		for _, username := range []string{"ownerone", "ownertwo"} {
			go func() { <-start; _, _, err := BootstrapAdmin(ctx, st, nil, username, fixedNow().Unix()); done <- err }()
		}
		close(start)
		a, b := <-done, <-done
		if !(a == nil && errors.Is(b, ErrAdminExists) || b == nil && errors.Is(a, ErrAdminExists)) {
			t.Fatal(a, b)
		}
	})
}

func atUnix(now int64) func() int64 { return func() int64 { return now } }

// advancingClock 模拟只读预检通过，随后在密码计算或等待写锁时跨过有效期。
func advancingClock(start, after int64) func() int64 {
	return func() int64 { at := start; start = after; return at }
}

func TestSetupExpiresAfterHash(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s, h, now := t.Context(), newTestStore(t, d), testHasher(t), fixedNow().Unix()
		ticket, _, err := BootstrapAdmin(ctx, s, nil, "owner", now)
		if err != nil {
			t.Fatal(err)
		}
		const addr = "owner@example.org"
		msg, err := RequestSetupEmail(ctx, s, testCodeKey(), ticket, addr, "source", now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = CompleteAdminSetup(ctx, s, h, ticket, addr, "admin-password-123", SetupProof{testCodeKey(), msg.Challenge, msg.Code}, advancingClock(now, msg.ExpiresAt))
		if !errors.Is(err, ErrInvalidCode) {
			t.Fatal("锁后已过期的邮箱证明被接受", err)
		}
		if err := validateBootstrap(ctx, s, ticket, now); err != nil {
			t.Fatal("拒绝过期验证码不应消费引导票据", err)
		}
	})
}
