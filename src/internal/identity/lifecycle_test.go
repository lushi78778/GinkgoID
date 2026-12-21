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
	"time"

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
	req, err := requestRegistrationEmail(ctx, st, testCodeKey(), DefaultBudgetLimits(), email, source, now)
	if err != nil {
		t.Fatalf("请求注册验证码失败: %v", err)
	}
	user, err := confirmTestSignup(ctx, st, hasher, email, req.Challenge, req.Code, username, "user-password-123", now)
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

	}
}

func TestPolicyValidation(t *testing.T) {
	if err := DefaultPolicy().Validate(); err != nil {
		t.Fatalf("默认策略应有效: %v", err)
	}
	bad := DefaultPolicy()
	bad.ClientMode = "unknown"
	if !errors.Is(bad.Validate(), ErrPolicyInvalid) {
		t.Fatal("未知客户端模式必须被拒绝")
	}
	if err := (Policy{ClientMode: ClientModeAllowlist}).Validate(); err != nil {
		t.Fatal(err)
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
		policy, err := PolicyOf(ctx, st, adminID)
		if err != nil || policy.RequireMFA || !policy.CanEditIdentity {
			t.Fatalf("引导管理员策略不符: %+v err=%v", policy, err)
		}
		if _, err := LoginPassword(ctx, st, hasher, "owner", "admin-password-123", "login", NewBrowserToken(), now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("登录状态不符", err)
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
		if login, err := LoginPassword(ctx, st, hasher, "owner", "admin-password-123", "login", NewBrowserToken(), now); err != nil || !login.FirstOnly {
			t.Fatal("登录状态不符", err)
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

func TestManagedAccountPolicy(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, st, h, now := t.Context(), newTestStore(t, d), testHasher(t), time.Now().Unix()
		owner, _ := bootstrapPasswordAdmin(t, st, h, "owner", "owner@example.org", now)
		user := registerUser(t, st, h, "alice", "alice@example.org", "source", now)
		admin := loginOperator(t, st, h, owner, "admin-password-123")
		before := loginOperator(t, st, h, user, "user-password-123")
		version := securityVersion(t, st, user.ID)
		change := func(op string, v int64) error {
			return admin.ManageUser(ctx, st, user.Subject, v, op, "策略测试", "")
		}
		if err := change("restrict", version); err != nil {
			t.Fatal(err)
		}
		if err := change("standard", version); !errors.Is(err, ErrInvalidState) {
			t.Fatal("旧表单覆盖策略", err)
		}
		p, err := PolicyOf(ctx, st, user.ID)
		if err != nil || p.CanEditIdentity || p.CanBindExternal || p.CanCloseAccount || p.CanExportData || p.ClientMode != ClientModeAll {
			t.Fatal(p, err)
		}
		if _, err := SessionUser(ctx, st, before.Token, before.Browser, now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		limited := loginOperator(t, st, h, user, "user-password-123")
		if _, err := limited.Apps(ctx, st, false, ApplicationQuery{}); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if err := change("promote", version+1); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if err := change("standard", version+1); err != nil {
			t.Fatal(err)
		}
		if err := change("disable", version+2); err != nil {
			t.Fatal(err)
		}
		if err := change("promote", version+3); !errors.Is(err, ErrInvalidState) {
			t.Fatal(err)
		}
		if err := change("enable", version+3); err != nil {
			t.Fatal(err)
		}
		if err := change("enable", version+4); !errors.Is(err, ErrInvalidState) {
			t.Fatal(err)
		}
		active := loginOperator(t, st, h, user, "user-password-123")
		if _, err := active.Apps(ctx, st, false, ApplicationQuery{}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, "DELETE FROM account_policies WHERE user_id=?", user.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := active.Apps(ctx, st, false, ApplicationQuery{}); !errors.Is(err, ErrForbidden) {
			t.Fatal("策略缺失时必须拒绝", err)
		}
	})
}

func TestPasswordChangeAndSecurityVersion(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, driver)
		hasher := testHasher(t)
		now := time.Now().Unix()

		admin, _ := bootstrapPasswordAdmin(t, st, hasher, "owner", "owner@example.org", now)
		actor := loginOperator(t, st, hasher, admin, "admin-password-123")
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

		session := loginOperator(t, st, hasher, user, "user-password-123")
		now = time.Now().Unix()
		change := func(current, next string) error {
			_, err := ChangeSessionPasswordAndRenew(ctx, st, hasher, session.Token, session.Browser, current, next, atUnix(now))
			return err
		}
		v0 := securityVersion(t, st, user.ID)
		if err := change("wrong-current-123", "new-password-456"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("当前密码错误应拒绝，实际 %v", err)
		}
		if securityVersion(t, st, user.ID) != v0 {
			t.Fatal("失败的改密不得改变安全版本")
		}
		if err := change("user-password-123", "user-password-123"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("新旧密码相同应拒绝，实际 %v", err)
		}
		if err := change("user-password-123", "new-password-456"); err != nil {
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
		session = loginOperator(t, st, hasher, user, "new-password-456")
		now = time.Now().Unix()
		if err := actor.ManageUser(ctx, st, user.Subject, securityVersion(t, st, user.ID), "disable", "测试停用", ""); err != nil {
			t.Fatal(err)
		}
		if err := change("new-password-456", "another-password-789"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		// 构造尚未设置凭据的待激活行，验证管理操作不能跳过设置。
		var pending User
		if err := st.WithTx(ctx, func(tx *storage.Store) error {
			var err error
			pending, err = insertAccount(ctx, tx, nil, "bob", StatusPending, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := actor.ManageUser(ctx, st, pending.Subject, securityVersion(t, st, pending.ID), "disable", "测试停用", ""); !errors.Is(err, ErrInvalidState) {
			t.Fatal("待定账号不能通过停用再启用跳过设置", err)
		}
		if _, err := LoginPassword(ctx, st, hasher, pending.Username, "user-password-123", "login", NewBrowserToken(), now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("登录状态不符", err)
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
	msg, err := requestSetupEmail(ctx, st, testCodeKey(), token, email, "local", now)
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
		msg, err := requestSetupEmail(ctx, st, testCodeKey(), old, "owner@example.org", "local", now)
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

func TestConcurrentChangePassword(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st := newTestStore(t, d)
		now := fixedNow().Unix()
		h := testHasher(t)
		u := registerUser(t, st, h, "account", "account@example.org", "test", now)
		session := loginOperator(t, st, h, u, "user-password-123")
		now = time.Now().Unix()
		start := make(chan struct{})
		done := make(chan error, 2)
		for _, pw := range []string{"first-change-pass", "second-change-pass"} {
			go func() {
				<-start
				_, err := ChangeSessionPasswordAndRenew(ctx, st, h, session.Token, session.Browser, "user-password-123", pw, atUnix(now))
				done <- err
			}()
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
		msg, err := requestSetupEmail(ctx, s, testCodeKey(), ticket, addr, "source", now)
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
