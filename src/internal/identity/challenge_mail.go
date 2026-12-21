package identity

import (
	"context"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// SendMail 由装配层注入 SMTP 发信方法。网页只接收成功投递的挑战句柄。
type SendMail func(context.Context, mailer.Message) error

// emailChallenge 仅在账号模块内传递。投递和入库使用同一份规范化地址。
type emailChallenge struct {
	address, addressKey string
	Challenge           string
	Code                string `json:"-"`
	ExpiresAt           int64
	Placeholder         bool `json:"-"`
}

func (emailChallenge) String() string   { return "<redacted>" }
func (emailChallenge) GoString() string { return "<redacted>" }

func newEmailChallenge(rawAddress, source string, now int64) (emailChallenge, error) {
	address, _, err := model.NormalizeEmail(rawAddress)
	if err != nil || strings.TrimSpace(source) == "" {
		return emailChallenge{}, ErrInvalidInput
	}
	code, err := newNumericCode()
	if err != nil {
		return emailChallenge{}, err
	}
	return emailChallenge{address: address, addressKey: lowerASCII(address), Challenge: NewBrowserToken(), Code: code, ExpiresAt: now + EmailChallengeTTL}, nil
}

// 注册与重置沿用各自的预算名称和摘要输入，避免升级时重置正在计数的窗口。
func (l BudgetLimits) reserveMail(ctx context.Context, tx *storage.Store, purpose, source, address string, now int64) error {
	if err := reserveBudget(ctx, tx, purpose+"-source", digestKey(source), l.SourceLimit, l.SourceWindow, now); err != nil {
		return err
	}
	if err := reserveBudget(ctx, tx, purpose+"-address", digestKey(address), l.AddressLimit, l.AddressWindow, now); err != nil {
		return err
	}
	return reserveBudget(ctx, tx, purpose+"-global", digestKey("global"), l.GlobalLimit, l.GlobalWindow, now)
}

// 各入口用独立派生密钥绑定用途和上下文。预算与挑战同事务提交，SMTP 在提交后执行。
func (c emailChallenge) save(ctx context.Context, tx *storage.Store, key []byte, now int64) error {
	hash := digestKey(c.Challenge)
	mac := emailCodeMAC(key, hash, "register", c.address, c.Code)
	_, err := tx.Exec(ctx, `INSERT INTO email_challenges
        (challenge_hash, purpose, address, address_key, code_mac, placeholder, failed_attempts, issued_at, expires_at)
        VALUES (?, 'register', ?, ?, ?, ?, 0, ?, ?)`,
		hash[:], c.address, c.addressKey, mac[:], boolInt(c.Placeholder), now, c.ExpiresAt)
	return err
}

// 占位挑战只向邮箱发送提醒。投递失败不返回新句柄，避免覆盖仍可使用的旧挑战。
func (c emailChallenge) deliver(ctx context.Context, send SendMail, subject, body, notice string) (string, error) {
	if c.Placeholder {
		body = notice
	}
	if err := send(ctx, mailer.Message{To: c.address, Subject: subject, Body: body}); err != nil {
		return "", err
	}
	return c.Challenge, nil
}

// Registration 发出本地注册验证邮件。
func (send SendMail) Registration(ctx context.Context, st *storage.Store, key []byte, address, source string, now int64) (string, error) {
	if send == nil {
		return "", ErrInvalidInput
	}
	c, err := requestRegistrationEmail(ctx, st, key, DefaultBudgetLimits(), address, source, now)
	if err != nil {
		return "", err
	}
	return c.deliver(ctx, send, "GinkgoID 注册验证", "GinkgoID 注册验证码为 "+c.Code+"，有效期 10 分钟。请勿转发。", "该邮箱已关联现有账号，不能重复注册。")
}

// PasswordReset 只向可自助重置密码的账号发送有效验证码。
func (send SendMail) PasswordReset(ctx context.Context, st *storage.Store, key []byte, address, source string, now int64) (string, error) {
	if send == nil {
		return "", ErrInvalidInput
	}
	c, err := requestPasswordReset(ctx, st, key, DefaultBudgetLimits(), address, source, now)
	if err != nil {
		return "", err
	}
	return c.deliver(ctx, send, "GinkgoID 密码重置验证", "GinkgoID 密码重置验证码为 "+c.Code+"，有效期 10 分钟。如非本人操作请忽略。", "该邮箱未关联可自助重置密码的账号。如非本人操作请忽略。")
}

// AdminSetup 校验引导票据并投递与它绑定的验证码。
func (send SendMail) AdminSetup(ctx context.Context, st *storage.Store, key []byte, ticket, address, source string, now int64) (string, error) {
	if send == nil {
		return "", ErrInvalidInput
	}
	c, err := requestSetupEmail(ctx, st, key, ticket, address, source, now)
	if err != nil {
		return "", err
	}
	return c.deliver(ctx, send, "GinkgoID 管理员邮箱验证", "GinkgoID 管理员设置验证码为 "+c.Code+"，有效期最多 10 分钟。请勿转发。", "该邮箱已关联现有账号，无法用于初始化。")
}

// ChangeEmail 核对近期认证后向新邮箱发送换绑证明。
func (send SendMail) ChangeEmail(ctx context.Context, st *storage.Store, change EmailChange, address, source string) (string, error) {
	if send == nil {
		return "", ErrInvalidInput
	}
	c, err := change.request(ctx, st, address, source)
	if err != nil {
		return "", err
	}
	return c.deliver(ctx, send, "GinkgoID 邮箱换绑验证", "您的换绑验证码为 "+c.Code+"，请在登录后五分钟内完成。请勿转发。", "该地址已关联账号，无法用于换绑。如非本人操作请忽略。")
}
