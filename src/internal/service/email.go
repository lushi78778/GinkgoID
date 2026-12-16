package service

// 发起和确认注册或绑定邮箱的验证码挑战。
// 先核对浏览器、用途和发送额度，再按挑战校验验证码。替换已有绑定时，还要留下恢复旧备份所需的处置记录。

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const (
	emailSendIPLimit     = 10
	emailSendIPWindowSec = 600
	emailSendAddrLimit   = 3
	emailSendAddrWinSec  = 3600
)

// EmailVerificationService 编排注册与账户侧的必需邮箱验证码发送、校验与换绑处置。
type EmailVerificationService struct {
	rt *sharedRuntime
}

// CurrentUserEmail 读取当前登录账户的已验证邮箱掩码展示信息。
func (s *EmailVerificationService) CurrentUserEmail(ctx context.Context, sessCred, browserCred string) (UserEmailView, error) {
	now := s.rt.nowUnix()
	sess, _, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, sessCred, browserCred, now, true)
	if err != nil {
		return UserEmailView{}, err
	}
	email, err := s.rt.root.UserEmailByUserID(ctx, sess.UserID)
	if errors.Is(err, dao.ErrNotFound) {
		return UserEmailView{Bound: false}, nil
	}
	if err != nil {
		return UserEmailView{}, err
	}
	return UserEmailView{
		Bound:      true,
		MaskedAddr: model.MaskEmail(email.Address),
		VerifiedAt: email.VerifiedAt,
	}, nil
}

// SendRegistrationEmail 校验注册开关、来源/邮箱限流与允许域，生成并发送注册验证码邮件。
func (s *EmailVerificationService) SendRegistrationEmail(ctx context.Context, in SendEmailInput) (SendEmailResult, error) {
	if !s.rt.opts.AllowRegistration {
		return SendEmailResult{}, ErrRegistrationClosed
	}
	if s.rt.opts.SendMail == nil {
		return SendEmailResult{}, ErrMailerUnavailable
	}
	if in.FlowOrFormKey == "" {
		return SendEmailResult{}, ErrInvalidInput
	}
	addr, domain, err := model.NormalizeEmail(in.Email)
	if err != nil {
		return SendEmailResult{}, ErrInvalidInput
	}
	if !s.rt.isDomainAllowedGlobal(domain) {
		return SendEmailResult{}, ErrEmailNotAllowed
	}
	if err := s.rt.limitMailSource(ctx, in.RateLimitKey); err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.limitMailAddress(ctx, addr); err != nil {
		return SendEmailResult{}, err
	}

	now := s.rt.nowUnix()
	expiresAt, flowTxHash, err := s.emailChallengeWindow(ctx, in.Tx, in.FlowOrFormKey, now)
	if err != nil {
		return SendEmailResult{}, err
	}

	occupied, err := s.rt.root.UserEmailExistsByAddress(ctx, addr)
	if err != nil {
		return SendEmailResult{}, err
	}
	handle, err := s.rt.randBase64URL(32)
	if err != nil {
		return SendEmailResult{}, err
	}
	code, err := s.rt.randEightDigits()
	if err != nil {
		return SendEmailResult{}, err
	}
	chHash := model.HashCredential(handle)
	browserHash := model.HashCredential(in.FlowOrFormKey)
	codeMAC := s.rt.computeEmailCodeMAC(chHash, model.EmailPurposeRegister, addr, code)

	if err := s.sendChallenge(ctx, occupied, addr, code, "注册账号"); err != nil {
		return SendEmailResult{}, err
	}

	if err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		txNow := s.rt.nowUnix()
		if expiresAt <= txNow {
			return ErrFlowUnavailable
		}
		if err := tx.DeletePendingChallengesForTarget(ctx, browserHash, model.EmailPurposeRegister, addr); err != nil {
			return err
		}
		return tx.InsertEmailChallenge(ctx, model.EmailChallenge{
			Placeholder: occupied, ChallengeHash: chHash,
			BrowserHash:   browserHash,
			Address:       addr,
			Domain:        domain,
			Purpose:       model.EmailPurposeRegister,
			PolicyVersion: s.rt.opts.PrivacyPolicyVersion,
			FlowTxHash:    flowTxHash,
			CodeMAC:       codeMAC,
			IssuedAt:      txNow,
			ExpiresAt:     expiresAt,
		})
	}); err != nil {
		return SendEmailResult{}, err
	}
	return SendEmailResult{Challenge: handle, ExpiresAt: expiresAt}, nil
}

// SendBindEmail 校验会话、当前密码与限流后，向目标邮箱发送首次绑定或换绑验证码。
func (s *EmailVerificationService) SendBindEmail(ctx context.Context, in SendEmailInput) (SendEmailResult, error) {
	if s.rt.opts.SendMail == nil {
		return SendEmailResult{}, ErrMailerUnavailable
	}
	if in.FlowOrFormKey == "" {
		return SendEmailResult{}, ErrInvalidInput
	}
	addr, domain, err := model.NormalizeEmail(in.Email)
	if err != nil {
		return SendEmailResult{}, ErrInvalidInput
	}
	if !s.rt.isDomainAllowedGlobal(domain) {
		return SendEmailResult{}, ErrEmailNotAllowed
	}
	if err := s.rt.limitMailSource(ctx, in.RateLimitKey); err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.checkRateLimit(ctx, "login", in.RateLimitKey, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return SendEmailResult{}, err
	}

	now := s.rt.nowUnix()
	sess, user, _, err := s.rt.verifyEditableSession(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, true)
	if err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.limitMailAddress(ctx, addr); err != nil {
		return SendEmailResult{}, err
	}
	authUser, err := s.rt.root.UserAuthByID(ctx, user.ID)
	if errors.Is(err, dao.ErrNotFound) {
		return SendEmailResult{}, ErrUnauthenticated
	}
	if err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.checkRateLimit(ctx, "email-account", strconv.FormatInt(user.ID, 10), 5, 600); err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.comparePassword(ctx, authUser.PasswordHash, in.CurrentPassword); err != nil {
		return SendEmailResult{}, err
	}

	expiresAt, flowTxHash, err := s.emailChallengeWindow(ctx, in.Tx, in.FlowOrFormKey, now)
	if err != nil {
		return SendEmailResult{}, err
	}

	var expectedBinding []byte
	var currentAddr string
	if curEmail, err := s.rt.root.UserEmailByUserID(ctx, user.ID); err == nil {
		expectedBinding = append([]byte(nil), curEmail.BindingID[:]...)
		currentAddr = curEmail.Address
	} else if !errors.Is(err, dao.ErrNotFound) {
		return SendEmailResult{}, err
	}
	if strings.EqualFold(currentAddr, addr) {
		return SendEmailResult{}, ErrInvalidInput
	}

	occupied, err := s.rt.root.UserEmailExistsByAddress(ctx, addr)
	if err != nil {
		return SendEmailResult{}, err
	}
	handle, err := s.rt.randBase64URL(32)
	if err != nil {
		return SendEmailResult{}, err
	}
	code, err := s.rt.randEightDigits()
	if err != nil {
		return SendEmailResult{}, err
	}
	chHash := model.HashCredential(handle)
	browserHash := model.HashCredential(in.FlowOrFormKey)
	codeMAC := s.rt.computeEmailCodeMAC(chHash, model.EmailPurposeBind, addr, code)

	if err := s.sendChallenge(ctx, occupied, addr, code, "绑定或更换邮箱"); err != nil {
		return SendEmailResult{}, err
	}

	if err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		txNow := s.rt.nowUnix()
		if expiresAt <= txNow {
			return ErrFlowUnavailable
		}
		// 邮件投递在事务外进行，期间用户可能已经退出或修改密码。
		current, _, _, err := s.rt.verifyEditableSession(ctx, tx, in.SessionCredential, in.BrowserCredential, txNow, true)
		if err != nil {
			return err
		}
		if current.ID != sess.ID || current.UserID != user.ID {
			return ErrUnauthenticated
		}
		if err := tx.DeletePendingChallengesForTarget(ctx, browserHash, model.EmailPurposeBind, addr); err != nil {
			return err
		}
		uID := user.ID
		sID := sess.ID
		return tx.InsertEmailChallenge(ctx, model.EmailChallenge{
			Placeholder: occupied, ChallengeHash: chHash,
			BrowserHash:       browserHash,
			Address:           addr,
			Domain:            domain,
			Purpose:           model.EmailPurposeBind,
			PolicyVersion:     s.rt.opts.PrivacyPolicyVersion,
			UserID:            &uID,
			SessionID:         &sID,
			ExpectedBindingID: expectedBinding,
			FlowTxHash:        flowTxHash,
			CodeMAC:           codeMAC,
			IssuedAt:          txNow,
			ExpiresAt:         expiresAt,
		})
	}); err != nil {
		return SendEmailResult{}, err
	}
	return SendEmailResult{Challenge: handle, ExpiresAt: expiresAt}, nil
}

// ConfirmBindEmail 原子消费邮箱验证码挑战并完成首次绑定或换绑处置，返回是否为换绑（换绑清除授权 tx）。
func (s *EmailVerificationService) ConfirmBindEmail(ctx context.Context, in ConfirmBindEmailInput) (rebound bool, eventErr error) {
	var subject string
	source := s.rt.authSource(in.RateLimitKey)
	if !model.ValidateBase64URL32(in.Challenge) || len(in.Code) != 8 || in.FlowOrFormKey == "" {
		return false, ErrInvalidInput
	}
	// 无会话或无效挑战先走只读路径，不为伪造请求争用写锁。写入时仍复核全部绑定。
	now := s.rt.nowUnix()
	sess, user, _, err := s.rt.verifyEditableSession(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, true)
	if err != nil {
		return false, err
	}
	pre, err := s.rt.readEmailChallenge(ctx, s.rt.root, emailProof{hash: model.HashCredential(in.Challenge), purpose: model.EmailPurposeBind, key: in.FlowOrFormKey, flow: in.Tx, code: in.Code}, now)
	if err != nil {
		return false, err
	}
	if pre.UserID == nil || pre.SessionID == nil || *pre.UserID != user.ID || *pre.SessionID != sess.ID {
		return false, ErrInvalidInput
	}
	subject = user.Subject
	defer s.rt.recordOperationFailure(ctx, &subject, "email", source, &eventErr)
	if err := s.rt.checkRateLimit(ctx, "bind-confirm-source", in.RateLimitKey, 30, 600); err != nil {
		return false, err
	}
	if err := s.rt.checkRateLimit(ctx, "bind-confirm-account", s.rt.accountRateKey(user.Subject), 10, 600); err != nil {
		return false, err
	}
	newBindingID, err := s.rt.randBytes16()
	if err != nil {
		return false, err
	}
	eventID, err := s.rt.randBytes16()
	if err != nil {
		return false, err
	}
	actionID, err := s.rt.randBase64URL(16)
	if err != nil {
		return false, err
	}

	var journalEntry *model.PrivacyJournalEntry

	chHash := model.HashCredential(in.Challenge)
	proof := emailProof{hash: chHash, purpose: model.EmailPurposeBind, key: in.FlowOrFormKey, flow: in.Tx, code: in.Code}
	var wrongCode bool
	var isRebind bool

	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		txNow := s.rt.nowUnix()
		txSess, txUser, _, err := s.rt.verifyEditableSession(ctx, tx, in.SessionCredential, in.BrowserCredential, txNow, true)
		if err == nil {
			subject = txUser.Subject
		}
		if err != nil {
			return err
		}
		ch, err := s.rt.readEmailChallenge(ctx, tx, proof, txNow)
		if err != nil {
			return err
		}
		if ch.UserID == nil || *ch.UserID != txUser.ID || ch.SessionID == nil || *ch.SessionID != txSess.ID {
			return ErrInvalidInput
		}

		// 复核原 binding_id 与发信时一致。
		var curBindingBytes []byte
		if cur, err := tx.UserEmailByUserID(ctx, txUser.ID); err == nil {
			curBindingBytes = cur.BindingID[:]
			isRebind = true
		} else if !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if !bytes.Equal(curBindingBytes, ch.ExpectedBindingID) {
			return ErrInvalidInput
		}

		if !s.rt.emailCodeMatches(ch, proof) {
			wrongCode = true
			return recordEmailFailure(ctx, tx, chHash, txNow)
		}

		n, err := tx.ConsumeEmailChallenge(ctx, chHash, txNow)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrInvalidInput
		}

		if err := tx.UpsertUserEmail(ctx, model.UserEmail{
			UserID:        txUser.ID,
			BindingID:     newBindingID,
			Address:       ch.Address,
			Domain:        ch.Domain,
			PolicyVersion: ch.PolicyVersion,
			VerifiedAt:    txNow,
		}); err != nil {
			if errors.Is(err, dao.ErrConflict) {
				return ErrInvalidInput
			}
			return err
		}

		if isRebind {
			// 换绑撤销该用户在全部浏览器的会话、未消费码、派生令牌、待办流程与在线同意。
			if _, err := tx.ClearUserConsents(ctx, txUser.ID); err != nil {
				return err
			}
			if err := revokeUserCredentialsInTx(ctx, tx, txUser.ID, txNow); err != nil {
				return err
			}
		} else {
			// 首次绑定撤销该用户全部验证用会话，用户重新完整登录。
			if _, err := tx.RevokeSetupSessions(ctx, txUser.ID, txNow); err != nil {
				return err
			}
			if _, err := tx.RevokeSession(ctx, txSess.ID, txNow); err != nil {
				return err
			}
		}

		keyVer, subMAC := s.rt.subjectMACActive(txUser.PrivacySubject)
		if err := tx.InsertConsentEvent(ctx, model.ConsentEvent{
			ID:                    eventID,
			KeyVersion:            keyVer,
			SubjectMAC:            subMAC,
			EventType:             model.ConsentEventEmailBind,
			PolicyVersion:         ch.PolicyVersion,
			NoticeSnapshotJSON:    buildConsentSnapshotJSON(map[string]any{"rebind": isRebind}),
			RetainOnAccountDelete: true,
			OccurredAt:            txNow,
			RetainUntil:           txNow + model.ConsentEventRetainLong,
		}); err != nil {
			return err
		}
		if err := tx.SaveLoginEvent(ctx, txUser.Subject, "email", "ok", source, txNow); err != nil {
			return err
		}
		if isRebind && s.rt.opts.Journal != nil {
			subVer, subMAC := s.rt.journalSubjectMAC(txUser.PrivacySubject)
			journalEntry = &model.PrivacyJournalEntry{
				ActionID:   "email_rebind:" + actionID,
				Action:     "email_rebind",
				Status:     "pending",
				KeyVersion: subVer,
				SubjectMAC: subMAC,
				BindingID:  hex.EncodeToString(curBindingBytes),
				OccurredAt: txNow,
			}
			// 先持久化旧绑定的处置意图。日志不可写时，换绑与验证码消费一起回滚。
			jctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			// 独立日志记录旧绑定的标识。恢复时只处置该绑定，保留后来重新验证过的绑定。
			return s.rt.opts.Journal.Append(jctx, *journalEntry)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if wrongCode {
		return false, ErrInvalidInput
	}
	if journalEntry != nil && s.rt.opts.Journal != nil {
		// 数据库已经提交。即使完成标记暂时写不进去，独立日志也已保留可恢复的意图。
		jctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		journalEntry.Status = "completed"
		if err := s.rt.opts.Journal.Append(jctx, *journalEntry); err != nil {
			s.rt.opts.Logger.Error("写入邮箱换绑完成标记失败", "action_id", journalEntry.ActionID, "err", err)
		}
	}
	return isRebind, nil
}

func (s *EmailVerificationService) sendVerificationCode(ctx context.Context, to, code, purposeText string, ttlSeconds int64) error {
	return s.sendTriggeredMail(ctx, mailer.Message{
		To:      to,
		Subject: "GinkgoID 邮箱验证码",
		Body:    fmt.Sprintf("您正在 GinkgoID 进行%s操作。\n\n验证码：%s\n有效期：%d 分钟。\n\n如非本人操作，请忽略此邮件。", purposeText, code, ttlSeconds/60),
	})
}

func (s *EmailVerificationService) sendSecurityNotice(ctx context.Context, to string) error {
	return s.sendTriggeredMail(ctx, mailer.Message{
		To:      to,
		Subject: "GinkgoID 安全提醒",
		Body:    "有人尝试使用此邮箱在 GinkgoID 注册或绑定，如非本人操作请忽略。",
	})
}

// sendTriggeredMail 为验证码和安全提醒共用发信预算，按主通道结果决定是否启用兜底。
func (s *EmailVerificationService) sendTriggeredMail(ctx context.Context, msg mailer.Message) error {
	opts := s.rt.opts
	if err := s.reserveMailBudget(ctx, true, opts.PrimaryMailIsAliyun); err != nil {
		return err
	}
	// 只记录实际调用的结果，不把预算拒绝计作投递失败。兜底单独计数。
	deliver := func(send func(context.Context, mailer.Message) error) error {
		err := send(ctx, msg)
		if err != nil {
			s.rt.mailFailed.Add(1)
		} else {
			s.rt.mailSent.Add(1)
		}
		return err
	}
	err := deliver(opts.SendMail)
	if err == nil {
		return nil
	}
	if opts.SendFallbackMail == nil || ctx.Err() != nil || errors.Is(err, mailer.ErrDeliveryUnknown) ||
		errors.Is(err, mailer.ErrDeliveryRejected) || errors.Is(err, mailer.ErrBusy) || errors.Is(err, mailer.ErrInvalidMessage) {
		return ErrMailerUnavailable
	}
	if err := s.reserveMailBudget(ctx, false, true); err != nil {
		return err
	}
	opts.Logger.Warn("Resend 发信失败，转由阿里云发送")
	if err := deliver(opts.SendFallbackMail); err != nil {
		opts.Logger.Warn("阿里云兜底发信失败")
		return ErrMailerUnavailable
	}
	return nil
}

// reserveMailBudget 在调用 SMTP 前原子占用次数。网络失败也占用额度，进程重启后按同一数据库继续计数。
func (s *EmailVerificationService) reserveMailBudget(ctx context.Context, primary, aliyun bool) error {
	now := s.rt.nowUnix()
	const day = 86400
	const offset = 8 * 3600
	dayStart := now - (now+offset)%day
	burstStart := now - now%600
	opts := s.rt.opts
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		for _, budget := range []struct {
			key        string
			start, end int64
			limit      int
			apply      bool
		}{
			{"mail-budget:burst", burstStart, burstStart + 600, 30, primary},
			{"mail-budget:daily", dayStart, dayStart + day, opts.MailDailyLimit, primary},
			{"mail-budget:aliyun-daily", dayStart, dayStart + day, opts.AliyunMailDailyLimit, aliyun},
			{"mail-budget:aliyun-total", 0, math.MaxInt64, opts.AliyunMailTotalLimit, aliyun},
		} {
			if !budget.apply || budget.limit <= 0 {
				continue
			}
			count, err := tx.IncrementRateLimit(ctx, budget.key, budget.start, budget.end)
			if err != nil {
				return err
			}
			if count <= int64(budget.limit) {
				continue
			}
			if budget.end == math.MaxInt64 {
				return ErrMailerUnavailable
			}
			return &RateLimitError{Bucket: "email-budget", RetryAfterSeconds: budget.end - now}
		}
		return nil
	})
}

// emailChallengeWindow 注册和绑邮箱共用同一时限。附属于授权流程的验证码不能比流程存活更久。
func (s *EmailVerificationService) emailChallengeWindow(ctx context.Context, handle, cookie string, now int64) (int64, []byte, error) {
	expiresAt := now + model.EmailChallengeTTL
	if handle == "" {
		return expiresAt, nil, nil
	}
	flow, err := pendingFlow(ctx, s.rt.root, handle, cookie, now)
	if err != nil {
		return 0, nil, err
	}
	return min(expiresAt, flow.ExpiresAt), flow.TxHash[:], nil
}

// emailProof 只在当前请求内使用。
type emailProof struct {
	hash                     [32]byte
	purpose, key, flow, code string
}

// 注册预检、注册提交与绑定确认共用用途、浏览器、规则版本和到期检查。
// 关联授权时还要确认交易没有被退出或取消，单独匹配交易摘要不足以证明流程仍可用。
func (rt *sharedRuntime) readEmailChallenge(ctx context.Context, st *dao.Store, p emailProof, now int64) (model.EmailChallenge, error) {
	ch, err := st.EmailChallengeByHash(ctx, p.hash)
	if errors.Is(err, dao.ErrNotFound) {
		return model.EmailChallenge{}, ErrInvalidInput
	}
	if err != nil {
		return model.EmailChallenge{}, err
	}
	if ch.Purpose != p.purpose || ch.PolicyVersion != rt.opts.PrivacyPolicyVersion || ch.UsedAt != nil || ch.ExpiresAt <= now ||
		ch.FailedAttempts >= model.EmailChallengeMaxFailures || ch.BrowserHash != model.HashCredential(p.key) {
		return model.EmailChallenge{}, ErrInvalidInput
	}
	if p.flow != "" {
		h := model.HashCredential(p.flow)
		if !bytes.Equal(ch.FlowTxHash, h[:]) {
			return model.EmailChallenge{}, ErrInvalidInput
		}
		if _, err := pendingFlow(ctx, st, p.flow, p.key, now); err != nil {
			return model.EmailChallenge{}, err
		}
	} else if len(ch.FlowTxHash) != 0 {
		return model.EmailChallenge{}, ErrInvalidInput
	}
	if !rt.isDomainAllowedGlobal(ch.Domain) {
		return model.EmailChallenge{}, ErrEmailNotAllowed
	}
	return ch, nil
}

func (rt *sharedRuntime) emailCodeMatches(ch model.EmailChallenge, p emailProof) bool {
	expected := rt.computeEmailCodeMAC(p.hash, p.purpose, ch.Address, p.code)
	return subtle.ConstantTimeCompare(expected[:], ch.CodeMAC[:]) == 1 && !ch.Placeholder
}

// 错码计数必须提交成功，外层才向调用方返回校验失败。
func recordEmailFailure(ctx context.Context, tx *dao.Store, hash [32]byte, now int64) error {
	n, err := tx.IncrementEmailChallengeFailure(ctx, hash, now)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidInput
	}
	return nil
}

func (rt *sharedRuntime) limitMailSource(ctx context.Context, key string) error {
	return rt.checkRateLimit(ctx, "email-ip", key, emailSendIPLimit, emailSendIPWindowSec)
}
func (rt *sharedRuntime) limitMailAddress(ctx context.Context, addr string) error {
	return rt.checkRateLimit(ctx, "email-addr", rt.emailRateLimitKey(addr), emailSendAddrLimit, emailSendAddrWinSec)
}

// ResendEmail 只使用已确认过的原目标，重发不能更改邮箱、延长验证窗口或重置错误次数。
func (s *EmailVerificationService) ResendEmail(ctx context.Context, in SendEmailInput, handle string) error {
	rt := s.rt
	if !model.ValidateBase64URL32(handle) || in.FlowOrFormKey == "" || in.Email != "" {
		return ErrInvalidInput
	}
	if rt.opts.SendMail == nil {
		return ErrMailerUnavailable
	}
	if err := rt.limitMailSource(ctx, in.RateLimitKey); err != nil {
		return err
	}
	proof := emailProof{hash: model.HashCredential(handle), key: in.FlowOrFormKey, purpose: in.Purpose, flow: in.Tx}
	if _, busy := rt.emailResending.LoadOrStore(proof.hash, struct{}{}); busy {
		return ErrInvalidInput
	}
	defer rt.emailResending.Delete(proof.hash)
	check := func(tx *dao.Store, now int64) (model.EmailChallenge, error) {
		ch, err := rt.readEmailChallenge(ctx, tx, proof, now)
		if err != nil {
			return ch, err
		}
		switch in.Purpose {
		case model.EmailPurposeBind:
			sess, user, _, err := rt.verifyEditableSession(ctx, tx, in.SessionCredential, in.BrowserCredential, now, true)
			if err != nil {
				return ch, err
			}
			if ch.UserID == nil || ch.SessionID == nil || *ch.UserID != user.ID || *ch.SessionID != sess.ID {
				return ch, ErrInvalidInput
			}
			var current []byte
			addr, err := tx.UserEmailByUserID(ctx, user.ID)
			if err == nil {
				current = addr.BindingID[:]
			} else if !errors.Is(err, dao.ErrNotFound) {
				return ch, err
			}
			if !bytes.Equal(current, ch.ExpectedBindingID) {
				return ch, ErrInvalidInput
			}
		case model.EmailPurposeRegister:
			if !rt.opts.AllowRegistration {
				return ch, ErrRegistrationClosed
			}
		default:
			return ch, ErrInvalidInput
		}
		return ch, nil
	}
	now := rt.nowUnix()
	ch, err := check(rt.root, now)
	if err != nil {
		return err
	}
	if wait := ch.IssuedAt + 120 - now; wait > 0 {
		return &RateLimitError{Bucket: "email-resend", RetryAfterSeconds: wait}
	}
	if err = rt.limitMailAddress(ctx, ch.Address); err != nil {
		return err
	}
	purpose := "注册账号"
	if in.Purpose == model.EmailPurposeBind {
		if err = rt.checkRateLimit(ctx, "email-account", strconv.FormatInt(*ch.UserID, 10), 5, 600); err != nil {
			return err
		}
		purpose = "绑定或更换邮箱"
	}
	code, err := rt.randEightDigits()
	if err != nil {
		return err
	}
	if ch.Placeholder {
		err = s.sendSecurityNotice(ctx, ch.Address)
	} else {
		err = s.sendTriggeredMail(ctx, mailer.Message{To: ch.Address, Subject: "GinkgoID 邮箱验证码", Body: fmt.Sprintf("您正在 GinkgoID 进行%s操作。\n\n验证码：%s\n请在首次发码后 10 分钟内完成验证，重发不会延长有效时间。", purpose, code)})
	}
	if err != nil {
		return err
	}
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		if _, err := check(tx, now); err != nil {
			return err
		}
		return tx.ReplaceEmailCode(ctx, ch, rt.computeEmailCodeMAC(proof.hash, in.Purpose, ch.Address, code), now)
	})
}

// 已占用地址也记录相同生命周期的挑战，首次与重发只发送提醒，永不允许核销。
func (s *EmailVerificationService) sendChallenge(ctx context.Context, placeholder bool, address, code, purpose string) error {
	if placeholder {
		return s.sendSecurityNotice(ctx, address)
	}
	return s.sendVerificationCode(ctx, address, code, purpose, model.EmailChallengeTTL)
}
