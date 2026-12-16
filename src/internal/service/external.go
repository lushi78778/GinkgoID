package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ExternalStep 只向页面传递确认所需信息，平台 ID 和已验证地址以服务端挑战为准。
type ExternalStep struct {
	Provider, Login, Email, Handle, Tx, Challenge string
	Binding, Known, Admin, SecondFactor           bool
}

func (s *AccountService) externalKeys(in LoginInput, provider, handle string) ([32]byte, [32]byte) {
	scope := s.externalScope(in, provider)
	return loginChallengeScope("external-browser", in.BrowserCredential), loginChallengeScope(string(scope[:]), handle)
}

func (s *AccountService) readExternal(ctx context.Context, in LoginInput, p, handle, purpose string, final bool, f *externalFlow) error {
	if !model.ValidateBase64URL32(handle) || in.BrowserCredential == "" {
		return ErrFlowUnavailable
	}
	slot, scope := s.externalKeys(in, p, handle)
	var payload []byte
	var err error
	if final {
		payload, err = s.rt.root.TakeLoginChallenge(ctx, slot, scope, purpose, s.rt.nowUnix())
	} else {
		payload, err = s.rt.root.ClaimExternal(ctx, slot, scope, purpose, s.rt.nowUnix())
	}
	if errors.Is(err, dao.ErrNotFound) {
		return ErrFlowUnavailable
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, f)
}

func (s *AccountService) issueExternal(ctx context.Context, in LoginInput, previous string, f externalFlow) (ExternalStep, error) {
	step := ExternalStep{Provider: f.Provider, Login: f.Identity.Login, Email: f.Email, Binding: f.Binding, Tx: f.Tx}
	f.Verifier = ""
	var uid *int64
	if f.Binding {
		_, u, _, err := s.rt.verifyEditableSession(ctx, s.rt.root, in.CurrentSession, in.BrowserCredential, s.rt.nowUnix(), false)
		if err != nil {
			return step, ErrForbidden
		}
		uid = &u.ID
	} else {
		owner, err := s.rt.root.ExternalOwner(ctx, f.Provider, f.Identity.ID)
		if err == nil {
			step.Known = true
			step.Admin, f.Admin = owner.IsAdmin, owner.IsAdmin
			step.SecondFactor, err = requiresSecondFactor(ctx, s.rt.root, owner)
			if err != nil {
				return step, err
			}
			f.Owner = owner.Subject
			uid = &owner.ID
		} else if !errors.Is(err, dao.ErrNotFound) {
			return step, err
		} else if !s.rt.opts.AllowRegistration {
			return step, ErrRegistrationClosed
		}
	}
	f.Known = step.Known
	handle, err := s.rt.randBase64URL(32)
	if err != nil {
		return step, err
	}
	payload, err := json.Marshal(f)
	if err != nil {
		return step, err
	}
	slot, prev := s.externalKeys(in, f.Provider, previous)
	_, scope := s.externalKeys(in, f.Provider, handle)
	now := s.rt.nowUnix()
	err = s.rt.root.ConfirmExternal(ctx, slot, prev, scope, payload, uid, now, now+loginMethodTTL)
	step.Handle = handle
	return step, err
}

// ReceiveExternal 换码之前独立消费 state，网络错误也不能重复使用。
func (s *AccountService) ReceiveExternal(ctx context.Context, in LoginInput, p, state, code string) (ExternalStep, error) {
	var f externalFlow
	if s.rt.opts.External[p].ID == "" || in.BrowserCredential == "" {
		return ExternalStep{}, ErrForbidden
	}
	if err := s.readExternal(ctx, in, p, state, "external-state", false, &f); err != nil {
		return ExternalStep{}, err
	}
	if code == "" || len(code) > 2048 {
		return ExternalStep{}, ErrFlowUnavailable
	}
	x, email, err := s.exchange(ctx, f, code)
	if err != nil {
		return ExternalStep{}, err
	}
	f.Identity = x
	f.Email = email
	return s.issueExternal(ctx, in, state, f)
}

// SendExternalEmail 邮箱挑战与本次待注册身份绑定，不能从常规注册表单移用。
func (s *AccountService) SendExternalEmail(ctx context.Context, in LoginInput, p, handle, address string) (ExternalStep, error) {
	var f externalFlow
	if err := s.readExternal(ctx, in, p, handle, "external-confirm", false, &f); err != nil {
		return ExternalStep{}, err
	}
	if f.Binding || f.Known || f.Email != "" {
		return ExternalStep{}, ErrForbidden
	}
	step, err := s.issueExternal(ctx, in, handle, f)
	if err != nil || step.Known {
		return ExternalStep{}, ErrFlowUnavailable
	}
	res, err := (&EmailVerificationService{rt: s.rt}).SendRegistrationEmail(ctx, SendEmailInput{Email: address, FlowOrFormKey: step.Handle, RateLimitKey: in.RateLimitKey})
	step.Challenge = res.Challenge
	return step, err
}

// ExternalConfirmation 不接受外部账号标识或可信邮箱。
type ExternalConfirmation struct {
	Provider, Handle, Challenge, Code, Password, Method, Response string
	Terms, Age                                                    bool
}

// FinishExternal 由服务端挑战确定绑定、登录或注册，禁止客户端切换用途。
func (s *AccountService) FinishExternal(ctx context.Context, in LoginInput, q ExternalConfirmation) (SessionResult, error) {
	var f externalFlow
	var empty SessionResult
	rt := s.rt
	if err := s.readExternal(ctx, in, q.Provider, q.Handle, "external-confirm", true, &f); err != nil {
		return empty, err
	}
	if f.Tx != in.Tx || rt.opts.External[f.Provider].ID == "" {
		return empty, ErrInvalidInput
	}
	if f.Binding {
		return empty, s.changeExternal(ctx, in, f.Identity, q.Password, false)
	}
	if !f.Known {
		if !rt.opts.AllowRegistration {
			return empty, ErrRegistrationClosed
		}
		if !q.Terms || !q.Age {
			return empty, ErrInvalidInput
		}
		if err := rt.checkRateLimit(ctx, "register", in.RateLimitKey, rt.opts.RegisterLimit, rt.opts.RegisterWindowSec); err != nil {
			return empty, err
		}
		if err := s.registerExternal(ctx, in, f, q); err != nil {
			return empty, err
		}
	}
	u, err := rt.root.ExternalOwner(ctx, f.Provider, f.Identity.ID)
	if err != nil {
		return empty, err
	}
	if f.Known && (f.Owner != u.Subject || f.Admin != u.IsAdmin) {
		return empty, ErrFlowUnavailable
	}
	in.Username = u.Username
	in.Method = f.Provider
	second, err := requiresSecondFactor(ctx, rt.root, u)
	if err != nil {
		return empty, err
	}
	if second {
		if !f.Known || (q.Method != "totp" && q.Method != "passkey") {
			return empty, ErrInvalidCredentials
		}
		in.Method, in.Code, in.Challenge, in.Response = q.Method, q.Code, q.Challenge, q.Response
	}
	return s.login(ctx, in, &f.Identity, q.Handle)
}

func (s *AccountService) registerExternal(ctx context.Context, in LoginInput, f externalFlow, q ExternalConfirmation) error {
	rt := s.rt
	binding, err := rt.randBytes16()
	if err != nil {
		return err
	}
	event, err := rt.randBytes16()
	if err != nil {
		return err
	}
	name, _ := model.NormalizeUsername(f.Identity.Login)
	if q.Password == "" && rt.opts.SendMail == nil {
		return ErrMailerUnavailable
	}
	var hash []byte
	if q.Password != "" {
		if model.ValidatePassword(q.Password) != nil {
			return ErrInvalidInput
		}
		hash, err = rt.hashPassword(ctx, q.Password, true)
		if err != nil {
			return err
		}
	}
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		b, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if err != nil || b.Generation != in.ExpectedGen || b.ExpiresAt <= now {
			return ErrFlowUnavailable
		}
		if f.Tx != "" {
			flow, err := pendingFlow(ctx, tx, f.Tx, in.FlowCookie, now)
			if err != nil || flow.BrowserID != nil && *flow.BrowserID != b.ID {
				return ErrFlowUnavailable
			}
		}
		var ch model.EmailChallenge
		if f.Email != "" {
			addr, domain, err := model.NormalizeEmail(f.Email)
			if err != nil || !rt.isDomainAllowedGlobal(domain) {
				return ErrEmailNotAllowed
			}
			ch = model.EmailChallenge{Address: addr, Domain: domain, PolicyVersion: rt.opts.PrivacyPolicyVersion}
		} else {
			proof := emailProof{hash: model.HashCredential(q.Challenge), purpose: model.EmailPurposeRegister, key: q.Handle, code: q.Code}
			ch, err = rt.readEmailChallenge(ctx, tx, proof, now)
			if err != nil || !rt.emailCodeMatches(ch, proof) {
				return ErrInvalidCredentials
			}
			n, err := tx.ConsumeEmailChallenge(ctx, proof.hash, now)
			if err != nil || n != 1 {
				return ErrInvalidCredentials
			}
		}
		occupied, err := tx.UserEmailExistsByAddress(ctx, ch.Address)
		if err != nil {
			return err
		}
		if occupied {
			return ErrExternalConflict
		}
		for _, candidate := range []string{name, fmt.Sprintf("gid_%x", binding[:8])} {
			if candidate == "" {
				continue
			}
			reserved, err := rt.isUsernameReserved(ctx, tx, candidate, now)
			if err != nil {
				return err
			}
			if reserved {
				continue
			}
			_, err = tx.UserByUsername(ctx, candidate)
			if err == nil {
				continue
			}
			if !errors.Is(err, dao.ErrNotFound) {
				return err
			}
			return s.createRegistered(ctx, tx, candidate, hash, binding, event, ch, now, &f.Identity)
		}
		return ErrUsernameUnavailable
	})
}

// ErrExternalConflict 已有归属时必须登录原账号后主动绑定。
var ErrExternalConflict = errors.New("请先登录已有账号并在账户页绑定")

// ExternalLinks 查询本人的绑定关系和首次设置密码状态。
func (s *AccountService) ExternalLinks(ctx context.Context, session, browser string) ([]model.ExternalIdentity, bool, error) {
	var links []model.ExternalIdentity
	var first bool
	err := s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		_, u, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, s.rt.nowUnix(), false)
		if err != nil {
			return err
		}
		auth, err := tx.UserAuthByID(ctx, u.ID)
		if err != nil {
			return err
		}
		first = len(auth.PasswordHash) == 0
		links, err = tx.ExternalLinks(ctx, u.ID)
		return err
	})
	return links, first, err
}

// UnbindExternal 要求保留本地密码并撤销已有凭据。
func (s *AccountService) UnbindExternal(ctx context.Context, in LoginInput, p string, id int64, password string) error {
	return s.changeExternal(ctx, in, model.ExternalIdentity{Provider: p, ID: id}, password, true)
}

func (s *AccountService) changeExternal(ctx context.Context, in LoginInput, x model.ExternalIdentity, password string, remove bool) error {
	rt := s.rt
	sess, u, _, err := rt.verifyEditableSession(ctx, rt.root, in.CurrentSession, in.BrowserCredential, rt.nowUnix(), false)
	if err != nil {
		return ErrForbidden
	}
	if err := rt.checkRateLimit(ctx, "external-edit", rt.accountRateKey(u.Subject), 5, 600); err != nil {
		return err
	}
	auth, err := rt.root.UserAuthByID(ctx, u.ID)
	if err != nil {
		return err
	}
	if len(auth.PasswordHash) == 0 {
		return ErrForbidden
	}
	if password != "" || !recentPasskey(sess, rt.nowUnix()) {
		if err := rt.comparePassword(ctx, auth.PasswordHash, password); err != nil {
			return err
		}
	}
	var address string
	err = rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		active, current, _, err := rt.verifyEditableSession(ctx, tx, in.CurrentSession, in.BrowserCredential, now, false)
		if err != nil || current.Subject != u.Subject || current.IsAdmin != u.IsAdmin || password == "" && !recentPasskey(active, now) {
			return ErrForbidden
		}
		fresh, err := tx.UserAuthByID(ctx, current.ID)
		if err != nil || !bytes.Equal(fresh.PasswordHash, auth.PasswordHash) {
			return ErrForbidden
		}
		email, err := tx.UserEmailByUserID(ctx, current.ID)
		if err != nil {
			return err
		}
		address = email.Address
		method := "bind-" + x.Provider
		if remove {
			method = "unbind-" + x.Provider
			err = tx.UnbindExternal(ctx, current.ID, x.Provider, x.ID)
		} else {
			err = tx.BindExternal(ctx, current.ID, x, now)
		}
		if errors.Is(err, dao.ErrConflict) {
			return ErrExternalConflict
		}
		if err != nil {
			return err
		}
		if err = tx.SaveLoginEvent(ctx, u.Subject, method, "ok", rt.authSource(in.RateLimitKey), now); err != nil {
			return err
		}
		if current.IsAdmin {
			if err := rt.auditManagement(ctx, tx, current.Subject, method, current.Subject, now); err != nil {
				return err
			}
		}
		if remove {
			return revokeUserCredentialsInTx(ctx, tx, current.ID, now)
		}
		return nil
	})
	if err == nil && rt.opts.SendMail != nil {
		action := "绑定"
		if remove {
			action = "解除绑定"
		}
		notify, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		msg := mailer.Message{To: address, Subject: "GinkgoID 第三方登录变更", Body: fmt.Sprintf("你的账号已%s %s。若非本人操作，请尽快检查登录方式并联系管理员。", action, x.Provider)}
		if e := (&EmailVerificationService{rt: rt}).sendTriggeredMail(notify, msg); e != nil {
			rt.opts.Logger.Warn("第三方登录变更提醒未送达")
		}
	}
	return err
}

// SendFirstPassword 仅向当前绑定邮箱发送首次设置密码的验证码。
func (s *AccountService) SendFirstPassword(ctx context.Context, in LoginInput) (string, error) {
	rt := s.rt
	_, u, _, err := rt.verifyEditableSession(ctx, rt.root, in.CurrentSession, in.BrowserCredential, rt.nowUnix(), false)
	if err != nil || u.IsAdmin {
		return "", ErrForbidden
	}
	auth, err := rt.root.UserAuthByID(ctx, u.ID)
	if err != nil || len(auth.PasswordHash) != 0 {
		return "", ErrForbidden
	}
	if rt.opts.SendMail == nil {
		return "", ErrMailerUnavailable
	}
	email, err := rt.root.UserEmailByUserID(ctx, u.ID)
	if err != nil {
		return "", err
	}
	if err = rt.limitMailSource(ctx, in.RateLimitKey); err != nil {
		return "", err
	}
	if err = rt.limitMailAddress(ctx, email.Address); err != nil {
		return "", err
	}
	code, err := rt.randEightDigits()
	if err != nil {
		return "", err
	}
	scope := s.externalScope(in, "first-password")
	mac := rt.computeEmailCodeMAC(scope, "first-password", email.Address, code)
	if err = (&EmailVerificationService{rt: rt}).sendVerificationCode(ctx, email.Address, code, "首次设置本地密码", loginMethodTTL); err != nil {
		return "", err
	}
	return rt.saveLoginChallenge(ctx, rt.root, scope, "first-password", mac, rt.nowUnix(), &u.ID)
}

// SetFirstPassword 验证码只能尝试一次，已有密码不能通过此入口重置。
func (s *AccountService) SetFirstPassword(ctx context.Context, in LoginInput, handle, code, password string) error {
	rt := s.rt
	if model.ValidatePassword(password) != nil {
		return ErrInvalidInput
	}
	scope := s.externalScope(in, "first-password")
	var mac [32]byte
	if err := rt.consumeLoginChallenge(ctx, scope, "first-password", handle, &mac); err != nil {
		return err
	}
	_, pre, _, err := rt.verifyEditableSession(ctx, rt.root, in.CurrentSession, in.BrowserCredential, rt.nowUnix(), false)
	if err != nil || pre.IsAdmin {
		return ErrForbidden
	}
	addr, err := rt.root.UserEmailByUserID(ctx, pre.ID)
	if err != nil {
		return err
	}
	expected := rt.computeEmailCodeMAC(scope, "first-password", addr.Address, code)
	if !hmac.Equal(expected[:], mac[:]) {
		return ErrInvalidCredentials
	}
	hash, err := rt.hashPassword(ctx, password, true)
	if err != nil {
		return err
	}
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		_, u, _, err := rt.verifyEditableSession(ctx, tx, in.CurrentSession, in.BrowserCredential, now, false)
		if err != nil || u.IsAdmin {
			return ErrForbidden
		}
		auth, err := tx.UserAuthByID(ctx, u.ID)
		if err != nil || len(auth.PasswordHash) != 0 {
			return ErrForbidden
		}
		email, err := tx.UserEmailByUserID(ctx, u.ID)
		if err != nil || u.Subject != pre.Subject || email.BindingID != addr.BindingID || email.Address != addr.Address {
			return ErrInvalidCredentials
		}
		if _, err = tx.UpdateUserPassword(ctx, u.ID, hash); err != nil {
			return err
		}
		if err = tx.SaveLoginEvent(ctx, u.Subject, "change-password", "ok", rt.authSource(in.RateLimitKey), now); err != nil {
			return err
		}
		return clearRevokedCredentialsInTx(ctx, tx, u.ID, now)
	})
}
