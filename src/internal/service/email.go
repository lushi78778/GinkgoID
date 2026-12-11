package service

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

const (
	emailSendIPLimit     = 10
	emailSendIPWindowSec = 600
	emailSendAddrLimit   = 3
	emailSendAddrWinSec  = 3600
)

// EmailVerificationService 编排注册与账户侧的必需邮箱验证码发送、校验与换绑处置，见技术文档 §18.4。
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
	if errors.Is(err, store.ErrNotFound) {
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

// SendRegistrationEmail 校验注册开关、来源/邮箱限流与允许域，生成并发送注册验证码邮件，见技术文档 §18.4。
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
	if err := s.rt.checkRateLimit(ctx, "email-ip", in.RateLimitKey, emailSendIPLimit, emailSendIPWindowSec); err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.checkRateLimit(ctx, "email-addr", s.rt.emailRateLimitKey(addr), emailSendAddrLimit, emailSendAddrWinSec); err != nil {
		return SendEmailResult{}, err
	}

	now := s.rt.nowUnix()
	expiresAt := now + model.EmailChallengeTTL
	var flowTxHash []byte
	if in.Tx != "" {
		if !model.ValidateBase64URL32(in.Tx) || !model.ValidateBase64URL32(in.FlowOrFormKey) {
			return SendEmailResult{}, ErrFlowUnavailable
		}
		txH := model.HashCredential(in.Tx)
		flow, err := s.rt.root.FlowByHash(ctx, txH, model.HashCredential(in.FlowOrFormKey))
		if errors.Is(err, store.ErrNotFound) || flow.FinishedAt != nil || flow.ExpiresAt <= now {
			return SendEmailResult{}, ErrFlowUnavailable
		}
		if err != nil {
			return SendEmailResult{}, err
		}
		if flow.ExpiresAt < expiresAt {
			expiresAt = flow.ExpiresAt
		}
		flowTxHash = txH[:]
	}

	occupied, err := s.rt.root.UserEmailExistsByAddress(ctx, addr)
	if err != nil {
		return SendEmailResult{}, err
	}
	handle, err := s.rt.randBase64URL(32)
	if err != nil {
		return SendEmailResult{}, err
	}
	if occupied {
		// 已占用邮箱发送安全提醒并返回同格式占位句柄，消除枚举侧信道。
		if err := s.sendSecurityNotice(ctx, addr); err != nil {
			return SendEmailResult{}, ErrMailerUnavailable
		}
		return SendEmailResult{Challenge: handle, ExpiresAt: expiresAt}, nil
	}

	code, err := s.rt.randEightDigits()
	if err != nil {
		return SendEmailResult{}, err
	}
	chHash := model.HashCredential(handle)
	browserHash := model.HashCredential(in.FlowOrFormKey)
	codeMAC := s.rt.computeEmailCodeMAC(chHash, model.EmailPurposeRegister, addr, code)

	if err := s.sendVerificationCode(ctx, addr, code, "注册账号"); err != nil {
		return SendEmailResult{}, ErrMailerUnavailable
	}

	if err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		txNow := s.rt.nowUnix()
		if expiresAt <= txNow {
			return ErrFlowUnavailable
		}
		if err := tx.DeletePendingChallengesForTarget(ctx, browserHash, model.EmailPurposeRegister, addr); err != nil {
			return err
		}
		return tx.InsertEmailChallenge(ctx, model.EmailChallenge{
			ChallengeHash: chHash,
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

// SendBindEmail 校验会话、当前密码与限流后，向目标邮箱发送首次绑定或换绑验证码，见技术文档 §18.4。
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
	if err := s.rt.checkRateLimit(ctx, "email-ip", in.RateLimitKey, emailSendIPLimit, emailSendIPWindowSec); err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.checkRateLimit(ctx, "login", in.RateLimitKey, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return SendEmailResult{}, err
	}

	now := s.rt.nowUnix()
	sess, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, true)
	if err != nil {
		return SendEmailResult{}, err
	}
	if err := s.rt.checkRateLimit(ctx, "email-addr", s.rt.emailRateLimitKey(addr), emailSendAddrLimit, emailSendAddrWinSec); err != nil {
		return SendEmailResult{}, err
	}
	authUser, err := s.rt.root.UserAuthByID(ctx, user.ID)
	if err != nil {
		return SendEmailResult{}, ErrUnauthenticated
	}
	if err := s.rt.comparePassword(ctx, authUser.PasswordHash, in.CurrentPassword); err != nil {
		if errors.Is(err, ErrBcryptBusy) {
			return SendEmailResult{}, ErrBcryptBusy
		}
		return SendEmailResult{}, ErrInvalidCredentials
	}

	expiresAt := now + model.EmailChallengeTTL
	var flowTxHash []byte
	if in.Tx != "" {
		if !model.ValidateBase64URL32(in.Tx) || !model.ValidateBase64URL32(in.FlowOrFormKey) {
			return SendEmailResult{}, ErrFlowUnavailable
		}
		txH := model.HashCredential(in.Tx)
		flow, err := s.rt.root.FlowByHash(ctx, txH, model.HashCredential(in.FlowOrFormKey))
		if errors.Is(err, store.ErrNotFound) || flow.FinishedAt != nil || flow.ExpiresAt <= now {
			return SendEmailResult{}, ErrFlowUnavailable
		}
		if err != nil {
			return SendEmailResult{}, err
		}
		if flow.ExpiresAt < expiresAt {
			expiresAt = flow.ExpiresAt
		}
		flowTxHash = txH[:]
	}

	var expectedBinding []byte
	var currentAddr string
	if curEmail, err := s.rt.root.UserEmailByUserID(ctx, user.ID); err == nil {
		expectedBinding = append([]byte(nil), curEmail.BindingID[:]...)
		currentAddr = curEmail.Address
	} else if !errors.Is(err, store.ErrNotFound) {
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
	if occupied {
		if err := s.sendSecurityNotice(ctx, addr); err != nil {
			return SendEmailResult{}, ErrMailerUnavailable
		}
		return SendEmailResult{Challenge: handle, ExpiresAt: expiresAt}, nil
	}

	code, err := s.rt.randEightDigits()
	if err != nil {
		return SendEmailResult{}, err
	}
	chHash := model.HashCredential(handle)
	browserHash := model.HashCredential(in.FlowOrFormKey)
	codeMAC := s.rt.computeEmailCodeMAC(chHash, model.EmailPurposeBind, addr, code)

	if err := s.sendVerificationCode(ctx, addr, code, "绑定或更换邮箱"); err != nil {
		return SendEmailResult{}, ErrMailerUnavailable
	}

	if err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		txNow := s.rt.nowUnix()
		if expiresAt <= txNow {
			return ErrFlowUnavailable
		}
		if err := tx.DeletePendingChallengesForTarget(ctx, browserHash, model.EmailPurposeBind, addr); err != nil {
			return err
		}
		uID := user.ID
		sID := sess.ID
		return tx.InsertEmailChallenge(ctx, model.EmailChallenge{
			ChallengeHash:     chHash,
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

// ConfirmBindEmail 原子消费邮箱验证码挑战并完成首次绑定或换绑处置，返回是否为换绑（换绑清除授权 tx），见技术文档 §18.4。
func (s *EmailVerificationService) ConfirmBindEmail(ctx context.Context, in ConfirmBindEmailInput) (bool, error) {
	if !model.ValidateBase64URL32(in.Challenge) || len(in.Code) != 8 || in.FlowOrFormKey == "" {
		return false, ErrInvalidInput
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
	browserHash := model.HashCredential(in.FlowOrFormKey)
	legacyHash := model.HashCredential(in.LegacyFormKey)
	var wrongCode bool
	var isRebind bool

	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		txNow := s.rt.nowUnix()
		txSess, txUser, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, txNow, true)
		if err != nil {
			return err
		}
		ch, err := tx.EmailChallengeByHash(ctx, chHash)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		matchesBrowser := ch.BrowserHash == browserHash ||
			(in.Tx == "" && in.LegacyFormKey != "" && ch.BrowserHash == legacyHash)
		if ch.Purpose != model.EmailPurposeBind || ch.UsedAt != nil || ch.ExpiresAt <= txNow ||
			ch.FailedAttempts >= model.EmailChallengeMaxFailures || !matchesBrowser ||
			ch.UserID == nil || *ch.UserID != txUser.ID || ch.SessionID == nil || *ch.SessionID != txSess.ID {
			return ErrInvalidInput
		}
		if in.Tx != "" {
			txH := model.HashCredential(in.Tx)
			if !bytes.Equal(ch.FlowTxHash, txH[:]) {
				return ErrInvalidInput
			}
		} else if len(ch.FlowTxHash) > 0 {
			return ErrInvalidInput
		}
		if !s.rt.isDomainAllowedGlobal(ch.Domain) {
			return ErrEmailNotAllowed
		}

		// 复核原 binding_id 与发信时一致。
		var curBindingBytes []byte
		if cur, err := tx.UserEmailByUserID(ctx, txUser.ID); err == nil {
			curBindingBytes = cur.BindingID[:]
			isRebind = true
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !bytes.Equal(curBindingBytes, ch.ExpectedBindingID) {
			return ErrInvalidInput
		}

		expectedMAC := s.rt.computeEmailCodeMAC(chHash, model.EmailPurposeBind, ch.Address, in.Code)
		if subtle.ConstantTimeCompare(expectedMAC[:], ch.CodeMAC[:]) != 1 {
			if _, incErr := tx.IncrementEmailChallengeFailure(ctx, chHash, txNow); incErr != nil {
				return incErr
			}
			wrongCode = true
			return nil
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
			if errors.Is(err, store.ErrConflict) {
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

func (s *EmailVerificationService) sendVerificationCode(ctx context.Context, to, code, purposeText string) error {
	return s.rt.opts.SendMail(ctx, mailer.Message{
		To:      to,
		Subject: "GinkgoID 邮箱验证码",
		Body:    fmt.Sprintf("您正在 GinkgoID 进行%s操作。\n\n验证码：%s\n有效期：10 分钟。\n\n如非本人操作，请忽略此邮件。", purposeText, code),
	})
}

func (s *EmailVerificationService) sendSecurityNotice(ctx context.Context, to string) error {
	return s.rt.opts.SendMail(ctx, mailer.Message{
		To:      to,
		Subject: "GinkgoID 安全提醒",
		Body:    "有人尝试使用此邮箱在 GinkgoID 注册或绑定，如非本人操作请忽略。",
	})
}
