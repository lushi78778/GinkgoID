package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// SendMail 由装配层注入 SMTP 发信方法，测试无需连接真实邮箱。
type SendMail func(context.Context, mailer.Message) error

// ExternalSignup 只在站点开放注册时装配，协议版本由服务端提供。
type ExternalSignup struct {
	provider       *External
	terms, privacy string
	key            []byte
	send           SendMail
}

func (*ExternalSignup) String() string   { return "<redacted>" }
func (*ExternalSignup) GoString() string { return "<redacted>" }

// NewExternalSignup 注册不使用上游提供的邮箱。版本变化后旧流程不能继续。
func NewExternalSignup(e *External, terms, privacy string, key []byte, send SendMail) (*ExternalSignup, error) {
	if e == nil || send == nil || len(key) < 32 || strings.TrimSpace(terms) == "" || strings.TrimSpace(privacy) == "" || len(terms) > 64 || len(privacy) > 64 {
		return nil, ErrInvalidInput
	}
	return &ExternalSignup{e, terms, privacy, append([]byte(nil), key...), send}, nil
}

func (s *ExternalSignup) context(browser string) ExternalContext {
	versions, _ := json.Marshal([]string{s.terms, s.privacy})
	return ExternalContext{Browser: browser, signup: string(versions)}
}

// Begin 单独发起注册，不得将未绑定的普通登录自动转为注册。
func (s *ExternalSignup) Begin(ctx context.Context, browser, source string) (string, error) {
	return s.provider.Begin(ctx, s.context(browser), source)
}

// Callback 换码完成后只签发注册确认句柄，不建立会话。
func (s *ExternalSignup) Callback(ctx context.Context, browser, state, code string) (string, error) {
	return s.provider.Callback(ctx, s.context(browser), state, code)
}

type signupFlow struct {
	scope, handle               [32]byte
	email                       []byte
	upstream, expires, revision int64
}

func (s *ExternalSignup) load(ctx context.Context, browser, handle string) (signupFlow, error) {
	e := s.provider
	f := signupFlow{scope: e.scope(s.context(browser)), handle: digestKey(handle)}
	if _, ok := decodeToken32(handle); !ok {
		return f, ErrInvalidCredentials
	}
	err := e.st.QueryRow(ctx, `SELECT upstream_id,expires_at,email_hash,mail_revision FROM external_flows
 WHERE scope_hash=? AND handle_hash=? AND stage='signup' AND expires_at>?`, f.scope[:], f.handle[:], e.now()).Scan(&f.upstream, &f.expires, &f.email, &f.revision)
	if storage.IsNoRows(err) {
		return f, ErrInvalidCredentials
	}
	if err != nil {
		return f, storage.Classify(err)
	}
	return f, nil
}

// 按父流程派生密钥，即使子挑战句柄泄露，也不能在普通注册入口核销。
func (s *ExternalSignup) emailKey(f signupFlow) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("external-signup:v1"))
	mac.Write(f.scope[:])
	mac.Write(f.handle[:])
	return mac.Sum(nil)
}

// SendCode 先扣持久化预算，在事务外发信。只有发送成功且父流程仍有效才能替换旧验证码。
func (s *ExternalSignup) SendCode(ctx context.Context, browser, handle, email, source string) error {
	f, err := s.load(ctx, browser, handle)
	if err != nil {
		return err
	}
	e := s.provider
	addr, _, err := model.NormalizeEmail(email)
	if err != nil {
		return ErrInvalidInput
	}
	req, err := RequestRegistrationEmail(ctx, e.st, nil, s.emailKey(f), DefaultBudgetLimits(), addr, source, e.now())
	if err != nil {
		return err
	}
	remaining := min(req.ExpiresAt, f.expires) - e.now()
	if remaining <= 0 {
		return ErrInvalidCredentials
	}
	msg := mailer.Message{To: addr, Subject: "GinkgoID 注册验证", Body: fmt.Sprintf("注册验证码为 %s，有效期最多 %d 秒。请勿转发。", req.Code, remaining)}
	if req.Placeholder {
		msg.Body = "该邮箱已关联现有账号，不能重复注册。如非本人操作，请忽略此邮件。"
	}
	if err := s.send(ctx, msg); err != nil {
		return err
	}
	hash := digestKey(req.Challenge)
	res, err := e.st.Exec(ctx, `UPDATE external_flows SET email_hash=?,mail_revision=mail_revision+1
 WHERE scope_hash=? AND handle_hash=? AND stage='signup' AND mail_revision=? AND expires_at>?`, hash[:], f.scope[:], f.handle[:], f.revision, e.now())
	if err != nil {
		return err
	}
	return requireOne(res.RowsAffected())
}

// SignupInput 仅接收用户的本地注册信息，平台身份和协议版本从服务端上下文获得。
type SignupInput struct {
	Email, Username                string
	Password, Code                 string `json:"-"`
	AcceptedTerms, AcceptedPrivacy bool
}

func (SignupInput) String() string   { return "<redacted>" }
func (SignupInput) GoString() string { return "<redacted>" }

// Confirm 同一事务核销邮箱和父流程，创建本地账号、平台绑定和协议记录。
func (s *ExternalSignup) Confirm(ctx context.Context, browser, handle string, in SignupInput) (User, error) {
	if !in.AcceptedTerms || !in.AcceptedPrivacy {
		return User{}, ErrInvalidInput
	}
	f, err := s.load(ctx, browser, handle)
	if err != nil {
		return User{}, err
	}
	if len(f.email) != 32 {
		return User{}, ErrInvalidCode
	}
	addr, _, err := model.NormalizeEmail(in.Email)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	e := s.provider
	hash := [32]byte(f.email)
	return confirmRegistration(ctx, e.st, e.hasher, s.emailKey(f), hash, lowerASCII(addr), in.Code, in.Username, in.Password, e.now, func(tx *storage.Store, id, now int64) error {
		res, err := tx.Exec(ctx, `DELETE FROM external_flows WHERE scope_hash=? AND handle_hash=? AND stage='signup'
 AND email_hash=? AND upstream_id=? AND expires_at>?`, f.scope[:], f.handle[:], hash[:], f.upstream, now)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO external_links(provider,upstream_id,user_id,bound_at) VALUES(?,?,?,?)`, e.provider, f.upstream, id, now)
		if errors.Is(err, storage.ErrConflict) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO signup_agreements(user_id,terms_version,privacy_version,accepted_at) VALUES(?,?,?,?)`, id, s.terms, s.privacy, now)
		return err
	})
}
