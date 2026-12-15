package service

import (
	"context"
	"crypto/hmac"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const closureGrace = 15 * 86400

func checkClosureApps(ctx context.Context, tx *dao.Store, id int64) error {
	blocked, err := tx.ClosureBlocked(ctx, id)
	if err != nil {
		return err
	}
	if blocked {
		return ErrApplicationState
	}
	return nil
}

// ClosureState 只公开截止时间与退出所需的浏览器代数，申请资格在提交时重新判断。
func (s *AccountService) ClosureState(ctx context.Context, session, browser string) (int64, int64, error) {
	u, gen, err := s.closureUser(ctx, session, browser)
	return u.ClosureDue, gen, err
}
func (s *AccountService) closureUser(ctx context.Context, session, browser string) (model.User, int64, error) {
	_, u, b, err := s.rt.sessionState(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false, true)
	if err != nil {
		return model.User{}, 0, err
	}
	if u.IsAdmin || u.IsDemo || u.ProtectedAt != nil {
		return model.User{}, 0, ErrForbidden
	}
	if u.ClosureDue == 0 {
		err = checkClosureApps(ctx, s.rt.root, u.ID)
	}
	return u, b.Generation, err
}

// closureMAC 同时绑定邮箱绑定版本、用户会话、浏览器、策略版本和申请。撤销码不能用于新申请。
func (rt *sharedRuntime) closureMAC(session, browser string, u model.User, email model.UserEmail, code string) [32]byte {
	purpose := fmt.Sprintf("closure:%d:%s:%x:%x", u.PolicyRevision, u.ClosureID, email.BindingID, model.HashCredential(browser))
	return rt.computeEmailCodeMAC(model.HashCredential(session), purpose, email.Address, code)
}

const closureCodeTTL = 600
const closureResendDelay = 120

// 身份确认凭据只含截止时间与带密钥摘要，不保存密码。改密、换绑、策略变化和会话切换均使其失效。
func (rt *sharedRuntime) closureProof(session, browser string, u model.User, email model.UserEmail, expires int64) string {
	stamp := strconv.FormatInt(expires, 10)
	mac := rt.closureMAC(session, browser, u, email, "identity:"+stamp+":"+string(u.PasswordHash))
	return fmt.Sprintf("%s.%x", stamp, mac)
}

func (rt *sharedRuntime) validClosureProof(session, browser, proof string, u model.User, email model.UserEmail, now int64) bool {
	stamp, _, ok := strings.Cut(proof, ".")
	expires, err := strconv.ParseInt(stamp, 10, 64)
	return ok && err == nil && expires > now && hmac.Equal([]byte(proof), []byte(rt.closureProof(session, browser, u, email, expires)))
}

// VerifyClosureIdentity 先确认当前密码或近期通行密钥，再允许进入邮箱验证步骤。
func (s *AccountService) VerifyClosureIdentity(ctx context.Context, session, browser, password, rateKey string) (string, int64, error) {
	rt := s.rt
	sess, u, _, err := rt.sessionState(ctx, rt.root, session, browser, rt.nowUnix(), false, true)
	if err != nil {
		return "", 0, err
	}
	if u.IsAdmin || u.IsDemo || u.ProtectedAt != nil {
		return "", 0, ErrForbidden
	}
	if err = rt.checkRateLimit(ctx, "closure-identity", rt.accountRateKey(u.Subject), 5, 600); err != nil {
		return "", 0, err
	}
	auth, err := rt.root.UserAuthByID(ctx, u.ID)
	if err != nil {
		return "", 0, err
	}
	if password != "" || !recentPasskey(sess, rt.nowUnix()) {
		if err = rt.comparePassword(ctx, auth.PasswordHash, password); err != nil {
			rt.recordOperationFailure(ctx, &u.Subject, "closure-identity", rt.authSource(rateKey), &err)
			return "", 0, err
		}
	}
	email, err := rt.root.UserEmailByUserID(ctx, u.ID)
	if err != nil {
		return "", 0, err
	}
	expiry := rt.nowUnix() + closureCodeTTL
	return rt.closureProof(session, browser, auth, email, expiry), expiry, nil
}

// ClosureVerification 返回服务端倒计时。验证码与身份确认分别到期。
func (s *AccountService) ClosureVerification(ctx context.Context, session, browser, proof string) (int64, error) {
	u, _, err := s.closureUser(ctx, session, browser)
	if err != nil {
		return 0, err
	}
	return s.closureWait(ctx, session, browser, proof, u.ID)
}

func (s *AccountService) closureWait(ctx context.Context, session, browser, proof string, id int64) (int64, error) {
	rt := s.rt
	auth, err := rt.root.UserAuthByID(ctx, id)
	if err != nil {
		return 0, err
	}
	email, err := rt.root.UserEmailByUserID(ctx, id)
	if err != nil {
		return 0, err
	}
	now := rt.nowUnix()
	if !rt.validClosureProof(session, browser, proof, auth, email, now) {
		return 0, ErrInvalidCredentials
	}
	expires, err := rt.root.ClosureCodeExpiry(ctx, id)
	return max(0, expires-closureCodeTTL+closureResendDelay-now), err
}

// SendClosureCode 只向已绑定邮箱发信，网络调用在写事务之外。
func (s *AccountService) SendClosureCode(ctx context.Context, session, browser, proof, rateKey string) error {
	rt := s.rt
	if rt.opts.SendMail == nil {
		return ErrMailerUnavailable
	}
	u, _, err := s.closureUser(ctx, session, browser)
	if err != nil {
		return err
	}
	if _, busy := rt.closureSending.LoadOrStore(u.Subject, struct{}{}); busy {
		return &RateLimitError{Bucket: "closure-mail", RetryAfterSeconds: 5}
	}
	defer rt.closureSending.Delete(u.Subject)
	wait, err := s.closureWait(ctx, session, browser, proof, u.ID)
	if err != nil {
		return err
	}
	if wait > 0 {
		return &RateLimitError{Bucket: "closure-mail", RetryAfterSeconds: wait}
	}
	if err := rt.limitMailSource(ctx, rateKey); err != nil {
		return err
	}
	if err := rt.checkRateLimit(ctx, "closure-mail", rt.accountRateKey(u.Subject), 3, 600); err != nil {
		return err
	}
	email, err := rt.root.UserEmailByUserID(ctx, u.ID)
	if err != nil {
		return err
	}
	if err := rt.limitMailAddress(ctx, email.Address); err != nil {
		return err
	}
	code, err := rt.randEightDigits()
	if err != nil {
		return err
	}
	purpose := "申请注销账号（15 天后正式注销）"
	if u.ClosureDue != 0 {
		purpose = "撤销注销申请"
	}
	mac := rt.closureMAC(session, browser, u, email, code)
	expires := rt.nowUnix() + closureCodeTTL
	if err := (&EmailVerificationService{rt: rt}).sendVerificationCode(ctx, email.Address, code, purpose); err != nil {
		return err
	}
	// 投递期间可能已撤销会话、换绑或改变申请，不能覆盖新状态下的挑战。
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		_, fresh, _, err := rt.sessionState(ctx, tx, session, browser, now, false, true)
		if err != nil {
			return err
		}
		if fresh.Subject != u.Subject || fresh.ID != u.ID || fresh.IsAdmin || fresh.IsDemo || fresh.ProtectedAt != nil || now >= expires {
			return ErrForbidden
		}
		addr, err := tx.UserEmailByUserID(ctx, fresh.ID)
		if err != nil {
			return err
		}
		expected := rt.closureMAC(session, browser, fresh, addr, code)
		if !hmac.Equal(expected[:], mac[:]) {
			return ErrForbidden
		}
		auth, err := tx.UserAuthByID(ctx, u.ID)
		if err != nil {
			return err
		}
		if !rt.validClosureProof(session, browser, proof, auth, addr, now) {
			return ErrInvalidCredentials
		}
		return tx.SetClosureCode(ctx, u.ID, mac, now+closureCodeTTL)
	})
}

// ChangeClosure 在提交事务内复核当前会话、密码版本、邮箱、申请方向和截止时间。
func (s *AccountService) ChangeClosure(ctx context.Context, session, browser, proof, code string, cancel bool, rateKey string) (eventErr error) {
	var subject string
	source := s.rt.authSource(rateKey)
	method := "closure-request"
	if cancel {
		method = "closure-cancel"
	}
	defer s.rt.recordOperationFailure(ctx, &subject, method, source, &eventErr)
	rt := s.rt
	_, u, _, err := rt.sessionState(ctx, rt.root, session, browser, rt.nowUnix(), false, true)
	if err == nil {
		subject = u.Subject
	}
	if err != nil {
		return err
	}
	if len(code) != 8 {
		return ErrInvalidInput
	}
	if err := rt.checkRateLimit(ctx, "closure-confirm", rt.accountRateKey(u.Subject), 5, 600); err != nil {
		return err
	}
	ticket, err := rt.randBase64URL(24)
	if err != nil {
		return err
	}
	var entry model.PrivacyJournalEntry
	err = rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		_, current, _, err := rt.sessionState(ctx, tx, session, browser, now, false, true)
		if err != nil {
			return err
		}
		if current.Subject != u.Subject || current.IsAdmin || current.IsDemo || current.ProtectedAt != nil || cancel != (current.ClosureDue != 0) {
			return ErrForbidden
		}
		if !cancel {
			if err := checkClosureApps(ctx, tx, current.ID); err != nil {
				return err
			}
		}
		email, err := tx.UserEmailByUserID(ctx, current.ID)
		if err != nil {
			return err
		}
		fresh, err := tx.UserAuthByID(ctx, current.ID)
		if err != nil {
			return err
		}
		if !rt.validClosureProof(session, browser, proof, fresh, email, now) {
			return ErrInvalidCredentials
		}
		ok, err := tx.ConsumeClosureCode(ctx, current.ID, rt.closureMAC(session, browser, current, email, code), now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrInvalidCredentials
		}
		if err := tx.SaveLoginEvent(ctx, current.Subject, method, "ok", source, now); err != nil {
			return err
		}
		return rt.applyClosure(ctx, tx, current, ticket, cancel, now, &entry)
	})
	if err != nil {
		return err
	}
	jctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	rt.completePolicyCheckpoint(jctx, entry)
	return nil
}

// 自助和管理员发起的注销共用截止时间、凭据撤销和恢复记录。
func (rt *sharedRuntime) applyClosure(ctx context.Context, tx *dao.Store, current model.User, ticket string, cancel bool, now int64, entry *model.PrivacyJournalEntry) error {
	id, due := ticket, now+closureGrace
	if cancel {
		id = ""
		due = 0
	}
	if err := tx.SetClosure(ctx, current, id, due, current.PolicyRevision+1); err != nil {
		return err
	}
	if err := revokeUserCredentialsInTx(ctx, tx, current.ID, now); err != nil {
		return err
	}
	if _, err := tx.ClearUserConsents(ctx, current.ID); err != nil {
		return err
	}
	if rt.opts.Journal == nil {
		return nil
	}
	v, mac := rt.journalSubjectMAC(current.PrivacySubject)
	*entry = model.PrivacyJournalEntry{ActionID: "closure:" + ticket, Action: "closure", Status: "pending", RequestID: ticket, ClosureDue: due, OccurredAt: now, PolicyRevision: current.PolicyRevision + 1, KeyVersion: v, SubjectMAC: mac}
	return rt.opts.Journal.Append(ctx, *entry)
}
