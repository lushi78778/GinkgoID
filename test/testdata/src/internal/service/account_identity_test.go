package service

// 检验稳定主体编号与账号活动处理。
// 读取持久化结果，理解改名、旧账号迁移和备份恢复中的主体约束。

import (
	"context"
	"errors"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

func TestAccountService_MigrateLegacyTestSubject(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, false)
	account := env.svcs.Account
	now := env.clock.Now().Unix()
	const oldSubject = "legacy-test-account-sub"
	userID, err := env.st.CreateUser(ctx, model.User{
		Subject: oldSubject, Username: "owner", IsAdmin: true, PasswordHash: []byte("test"),
		TermsVersion: "v1", TermsAcceptedAt: now, CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	var bindingID [16]byte
	bindingID[0] = 1
	if err := env.st.UpsertUserEmail(ctx, model.UserEmail{
		UserID: userID, BindingID: bindingID, Address: "owner@example.org", Domain: "example.org",
		PolicyVersion: "p1", VerifiedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		got, err := account.MigrateTestSubject(ctx, "owner")
		if err != nil || got != "066001" {
			t.Fatalf("迁移后的 sub = %q, err = %v", got, err)
		}
	}
	u, err := env.st.UserBySubject(ctx, "066001")
	if err != nil || u.ID != userID || !u.IsAdmin || u.PrivacySubject != oldSubject {
		t.Fatalf("账号关联未保留: %+v, err = %v", u, err)
	}
	if _, err := env.st.UserBySubject(ctx, oldSubject); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("旧 sub 仍可查询: %v", err)
	}
	if email, err := env.st.UserEmailByUserID(ctx, userID); err != nil || email.BindingID != bindingID {
		t.Fatalf("邮箱绑定未保留: err = %v", err)
	}
	got, err := account.CreateUser(ctx, CreateUserInput{Username: "next-user", Password: "test-password-123"})
	if err != nil || got != "066002" {
		t.Fatalf("下一个 sub = %q, err = %v", got, err)
	}

	rollback := errors.New("模拟 SQLite 提交前失败")
	err = env.st.WithTx(ctx, func(tx *store.Store) error {
		n, err := account.allocateSubject(ctx, tx)
		if err != nil || n != "066003" {
			t.Fatalf("回滚前分配 sub = %q, err = %v", n, err)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("预期 SQLite 回滚, err = %v", err)
	}
	got, err = account.CreateUser(ctx, CreateUserInput{Username: "after-rollback", Password: "test-password-123"})
	if err != nil || got != "066004" {
		t.Fatalf("回滚后分配 sub = %q, err = %v", got, err)
	}
}

func TestAccountService_RegistrationAssignsSubjectAfterEmailVerification(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, true)
	const formKey = "registration-form-key"
	const rateKey = "198.51.100.11/32"
	const address = "new-user@example.org"
	challenge, err := env.svcs.Email.SendRegistrationEmail(ctx, SendEmailInput{
		Email: address, FlowOrFormKey: formKey, RateLimitKey: rateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	code := env.lastCode(t)
	wrongCode := "00000000"
	if code == wrongCode {
		wrongCode = "11111111"
	}
	in := RegisterInput{
		Username: "new-user", Password: "test-password-123", EmailChallenge: challenge.Challenge,
		EmailCode: wrongCode, AcceptTerms: true, AgeConfirm: true, FlowOrFormKey: formKey, RateLimitKey: rateKey,
	}
	if err := env.svcs.Account.Register(ctx, in); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("错误验证码应拒绝注册, err = %v", err)
	}
	if _, err := env.st.UserByUsername(ctx, in.Username); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未验证邮箱不应建号, err = %v", err)
	}
	in.EmailCode = code
	if err := env.svcs.Account.Register(ctx, in); err != nil {
		t.Fatal(err)
	}
	user, err := env.st.UserBySubject(ctx, "066001")
	if err != nil || user.Username != in.Username || user.IsAdmin {
		t.Fatalf("注册账户应获取首个数字标识, err = %v", err)
	}
	email, err := env.st.UserEmailByUserID(ctx, user.ID)
	if err != nil || email.Address != address || email.VerifiedAt == 0 {
		t.Fatalf("注册账户应绑定已验证邮箱, err = %v", err)
	}
}
