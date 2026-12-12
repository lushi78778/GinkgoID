package service

// 处理账号注册、登录和管理员生命周期操作。
// 一次登录先校验身份材料，再在写事务里复核当前账号并创建会话。账号安全事件也在事务里撤销关联凭据。

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

// AccountService 管理账户注册、登录、改名、管理员密码确认及本地 CLI 账户运维，见技术文档 §9 与 §14.3。
type AccountService struct {
	rt *sharedRuntime
}

// Register 校验注册开关、来源限流、邮箱挑战与用户凭据，成功时原子创建普通账户并绑定已验证邮箱，见技术文档 §5.2 与 §18.4。
func (s *AccountService) Register(ctx context.Context, in RegisterInput) error {
	if !s.rt.opts.AllowRegistration {
		return ErrRegistrationClosed
	}
	if err := s.rt.checkRateLimit(ctx, "register", in.RateLimitKey, s.rt.opts.RegisterLimit, s.rt.opts.RegisterWindowSec); err != nil {
		return err
	}
	if !in.AcceptTerms || !in.AgeConfirm {
		return ErrInvalidInput
	}
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return ErrInvalidInput
	}
	if err := model.ValidatePassword(in.Password); err != nil {
		return ErrInvalidInput
	}
	if !model.ValidateBase64URL32(in.EmailChallenge) || len(in.EmailCode) != 8 || in.FlowOrFormKey == "" {
		return ErrInvalidInput
	}

	chHash := model.HashCredential(in.EmailChallenge)
	browserHash := model.HashCredential(in.FlowOrFormKey)
	// 先只读预检邮箱挑战有效性，避免伪造挑战请求消耗全局 bcrypt 并发信号量。
	preNow := s.rt.nowUnix()
	preCh, err := s.rt.root.EmailChallengeByHash(ctx, chHash)
	if errors.Is(err, store.ErrNotFound) {
		return ErrInvalidInput
	}
	if err != nil {
		return err
	}
	if preCh.Purpose != model.EmailPurposeRegister || preCh.UsedAt != nil || preCh.ExpiresAt <= preNow ||
		preCh.FailedAttempts >= model.EmailChallengeMaxFailures || preCh.BrowserHash != browserHash {
		return ErrInvalidInput
	}
	if in.Tx != "" {
		txHash := model.HashCredential(in.Tx)
		if !bytes.Equal(preCh.FlowTxHash, txHash[:]) {
			return ErrInvalidInput
		}
	} else if len(preCh.FlowTxHash) > 0 {
		return ErrInvalidInput
	}
	if !s.rt.isDomainAllowedGlobal(preCh.Domain) {
		return ErrEmailNotAllowed
	}

	// bcrypt 运算放在写事务之外并受进程并发信号量约束。
	pwHash, err := s.rt.hashPassword(ctx, in.Password, true)
	if err != nil {
		return err
	}
	bindingID, err := s.rt.randBytes16()
	if err != nil {
		return err
	}
	eventID, err := s.rt.randBytes16()
	if err != nil {
		return err
	}

	var wrongCode bool

	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		ch, err := tx.EmailChallengeByHash(ctx, chHash)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if ch.Purpose != model.EmailPurposeRegister || ch.UsedAt != nil || ch.ExpiresAt <= now ||
			ch.FailedAttempts >= model.EmailChallengeMaxFailures || ch.BrowserHash != browserHash {
			return ErrInvalidInput
		}
		if in.Tx != "" {
			txHash := model.HashCredential(in.Tx)
			if !bytes.Equal(ch.FlowTxHash, txHash[:]) {
				return ErrInvalidInput
			}
		} else if len(ch.FlowTxHash) > 0 {
			return ErrInvalidInput
		}
		if !s.rt.isDomainAllowedGlobal(ch.Domain) {
			return ErrEmailNotAllowed
		}

		expectedMAC := s.rt.computeEmailCodeMAC(chHash, model.EmailPurposeRegister, ch.Address, in.EmailCode)
		if subtle.ConstantTimeCompare(expectedMAC[:], ch.CodeMAC[:]) != 1 {
			// 错误尝试在当前事务提交计数，避免回滚后无限猜测。
			if _, incErr := tx.IncrementEmailChallengeFailure(ctx, chHash, now); incErr != nil {
				return incErr
			}
			wrongCode = true
			return nil
		}

		reserved, err := s.rt.isUsernameReserved(ctx, tx, username, now)
		if err != nil {
			return err
		}
		if reserved {
			return ErrUsernameUnavailable
		}

		n, err := tx.ConsumeEmailChallenge(ctx, chHash, now)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrInvalidInput
		}

		subject, err := s.allocateSubject(ctx, tx)
		if err != nil {
			return err
		}
		userID, err := tx.CreateUser(ctx, model.User{
			Subject:         subject,
			Username:        username,
			PasswordHash:    pwHash,
			IsAdmin:         false,
			TermsVersion:    s.rt.opts.TermsVersion,
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if errors.Is(err, store.ErrConflict) {
			return ErrUsernameUnavailable
		}
		if err != nil {
			return err
		}

		if err := tx.UpsertUserEmail(ctx, model.UserEmail{
			UserID:        userID,
			BindingID:     bindingID,
			Address:       ch.Address,
			Domain:        ch.Domain,
			PolicyVersion: ch.PolicyVersion,
			VerifiedAt:    now,
		}); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return ErrInvalidInput
			}
			return err
		}

		keyVer, subMAC := s.rt.subjectMACActive(subject)
		return tx.InsertConsentEvent(ctx, model.ConsentEvent{
			ID:                    eventID,
			KeyVersion:            keyVer,
			SubjectMAC:            subMAC,
			EventType:             model.ConsentEventEmailBind,
			PolicyVersion:         ch.PolicyVersion,
			NoticeSnapshotJSON:    buildConsentSnapshotJSON(map[string]any{"purpose": "register_email_verify"}),
			RetainOnAccountDelete: true,
			OccurredAt:            now,
			RetainUntil:           now + model.ConsentEventRetainLong,
		})
	})
	if err != nil {
		return err
	}
	if wrongCode {
		return ErrInvalidInput
	}
	return nil
}

// Login 校验凭据并按浏览器、授权流程和邮箱验证状态建立或沿用会话，见技术文档 §6.5 与 §13.1。
func (s *AccountService) Login(ctx context.Context, in LoginInput) (SessionResult, error) {
	if in.BrowserCredential == "" {
		return SessionResult{}, ErrInvalidInput
	}
	if err := s.rt.checkRateLimit(ctx, "login", in.RateLimitKey, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return SessionResult{}, err
	}
	passwordLogin := in.Method == "" || in.Method == "password"
	if !passwordLogin && in.Method != "totp" && in.Method != "passkey" {
		return SessionResult{}, ErrInvalidCredentials
	}
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		if passwordLogin {
			_ = s.rt.comparePassword(ctx, s.rt.dummyHash, in.Password)
		}
		return SessionResult{}, ErrInvalidCredentials
	}
	if in.Method == "totp" {
		key := fmt.Sprintf("%x", model.HashCredential(username))
		if err := s.rt.checkRateLimit(ctx, "login-totp-account", key, 5, 900); err != nil {
			return SessionResult{}, err
		}
	}

	// 通行密钥登录前先独立提交消费一次性 WebAuthn 挑战，避免验签失败或用户不存在回滚导致挑战被重放。
	var passkeySession *webauthn.SessionData
	if in.Method == "passkey" {
		var sessData webauthn.SessionData
		if err := s.rt.consumeLoginChallenge(ctx, passkeyLoginScope(in, username), "passkey-login", in.Challenge, s.rt.nowUnix(), &sessData); err != nil {
			return SessionResult{}, err
		}
		passkeySession = &sessData
	}

	user, err := s.rt.root.UserByUsername(ctx, username)
	userExists := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return SessionResult{}, err
	}
	if passwordLogin {
		// 未找到账号时也执行密码比较，减少通过耗时猜测账号是否存在的机会。
		hashToCheck := s.rt.dummyHash
		if userExists {
			hashToCheck = user.PasswordHash
		}
		cmpErr := s.rt.comparePassword(ctx, hashToCheck, in.Password)
		if errors.Is(cmpErr, ErrBcryptBusy) {
			return SessionResult{}, ErrBcryptBusy
		}
		if cmpErr != nil {
			return SessionResult{}, ErrInvalidCredentials
		}
	}
	if !userExists || user.DisabledAt != nil {
		return SessionResult{}, ErrInvalidCredentials
	}

	newSessCred, err := s.rt.randBase64URL(32)
	if err != nil {
		return SessionResult{}, err
	}

	var res SessionResult
	var bizErr error
	var loginIP string
	if in.ClientIP.IsValid() {
		loginIP = in.ClientIP.Unmap().WithZone("").String()
	}
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		browser, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if browser.ExpiresAt <= now {
			return ErrInvalidInput
		}
		if browser.Generation != in.ExpectedGen {
			return ErrConsentChanged
		}

		// 事务内重读用户状态、密码摘要与规范化用户名，防止改密/改名并发绕过。
		fresh, err := tx.UserAuthByID(ctx, user.ID)
		if errors.Is(err, store.ErrNotFound) || fresh.DisabledAt != nil ||
			fresh.Username != username || !bytes.Equal(fresh.PasswordHash, user.PasswordHash) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return err
		}

		if !passwordLogin {
			commitReject, altErr := s.rt.checkAlternativeLogin(ctx, tx, fresh, in, passkeySession, now)
			if altErr != nil {
				if commitReject {
					bizErr = altErr
					return nil
				}
				return altErr
			}
			// 通行密钥登录成功后同步解除 TOTP 连续失败锁定，避免未认证 TOTP 爆破永久锁死。
			if in.Method == "passkey" {
				if err := tx.ResetLoginTOTPFailures(ctx, fresh.ID); err != nil {
					return err
				}
			}
		} else {
			if err := tx.ResetLoginTOTPFailures(ctx, fresh.ID); err != nil {
				return err
			}
		}

		var flow *model.AuthorizationRequest
		if in.Tx != "" {
			if !model.ValidateBase64URL32(in.Tx) || !model.ValidateBase64URL32(in.FlowCookie) {
				return ErrFlowUnavailable
			}
			f, err := tx.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
			if errors.Is(err, store.ErrNotFound) || f.FinishedAt != nil || f.ExpiresAt <= now {
				return ErrFlowUnavailable
			}
			if err != nil {
				return err
			}
			if f.BrowserID == nil {
				if _, err := tx.BindFlowBrowser(ctx, f.ID, browser.ID, now); err != nil {
					return err
				}
			} else if *f.BrowserID != browser.ID {
				return ErrFlowUnavailable
			}
			flow = &f
		}

		// 检查是否具备满足当前全局域名策略的已验证邮箱；不满足者仅颁发 10 分钟 setup_only 会话用于换绑或验证。
		hasEmail := false
		if emailErr := s.rt.checkUserEmailForClient(ctx, tx, fresh.ID, nil); emailErr == nil {
			hasEmail = true
		} else if !errors.Is(emailErr, ErrEmailRequired) && !errors.Is(emailErr, ErrEmailNotAllowed) {
			return emailErr
		}

		// 处理请求携带的旧会话（切换账户、强制重认证或沿用）。
		var existingSess *model.Session
		if in.CurrentSession != "" {
			es, err := tx.SessionByHash(ctx, model.HashCredential(in.CurrentSession))
			if err == nil && es.BrowserID == browser.ID && es.RevokedAt == nil && es.ExpiresAt > now {
				existingSess = &es
			}
		}

		forceNew := flow == nil || !hasEmail
		if flow != nil {
			prompts, _ := parsePromptTokens(flow.Prompt)
			if prompts["login"] || (flow.MaxAge != nil && *flow.MaxAge == 0) {
				forceNew = true
			}
		}

		// 同账户无强制重认证要求且满足 max_age 时，沿用有效正式会话，避免并发页签互相吊销。
		if !forceNew && existingSess != nil && !existingSess.SetupOnly && existingSess.UserID == fresh.ID {
			ageOK := flow.MaxAge == nil || (now-existingSess.AuthTime) <= *flow.MaxAge
			if ageOK {
				res = SessionResult{
					SessionID:         existingSess.ID,
					UserID:            fresh.ID,
					Subject:           fresh.Subject,
					Username:          fresh.Username,
					IsAdmin:           fresh.IsAdmin,
					SetupOnly:         false,
					AuthTime:          existingSess.AuthTime,
					ExpiresAt:         existingSess.ExpiresAt,
					BrowserID:         browser.ID,
					BrowserGeneration: browser.Generation,
					BrowserExpiresAt:  browser.ExpiresAt,
					HasVerifiedEmail:  true,
				}
				return tx.RecordLogin(ctx, fresh.ID, now, loginIP)
			}
		}

		if existingSess != nil {
			if _, err := tx.RevokeSession(ctx, existingSess.ID, now); err != nil {
				return err
			}
			// 切换至不同账户时，立即撤销被切换旧会话的未消费码及派生凭据，见技术文档 §13.1。
			if existingSess.UserID != fresh.ID {
				if _, err := tx.InvalidateSessionCodes(ctx, existingSess.ID, now); err != nil {
					return err
				}
				sel := model.TokenSelector{SessionID: &existingSess.ID}
				if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
					return err
				}
				if _, err := tx.RevokeRefreshTokens(ctx, sel, now); err != nil {
					return err
				}
			}
		}

		var expiresAt int64
		setupOnly := !hasEmail
		switch {
		case setupOnly:
			expiresAt = now + model.SetupSessionTTL
		case fresh.IsAdmin:
			expiresAt = now + model.AdminSessionTTL
		default:
			expiresAt = now + model.NormalSessionTTL
		}

		sessID, err := tx.InsertSession(ctx, model.Session{
			SessionHash: model.HashCredential(newSessCred),
			UserID:      fresh.ID,
			BrowserID:   browser.ID,
			SetupOnly:   setupOnly,
			AuthTime:    now,
			ExpiresAt:   expiresAt,
		})
		if err != nil {
			return err
		}

		newBrowserExp := now + model.BrowserCookieTTL
		if !setupOnly {
			if _, err := tx.TouchBrowser(ctx, browser.ID, newBrowserExp); err != nil {
				return err
			}
		} else {
			newBrowserExp = browser.ExpiresAt
		}

		if flow != nil && !setupOnly {
			if _, err := tx.BindFlowSession(ctx, flow.ID, sessID, now); err != nil {
				return err
			}
		}

		res = SessionResult{
			SessionID:         sessID,
			UserID:            fresh.ID,
			Subject:           fresh.Subject,
			Username:          fresh.Username,
			IsAdmin:           fresh.IsAdmin,
			SetupOnly:         setupOnly,
			AuthTime:          now,
			ExpiresAt:         expiresAt,
			BrowserID:         browser.ID,
			BrowserGeneration: browser.Generation,
			BrowserExpiresAt:  newBrowserExp,
			NewCredential:     newSessCred,
			HasVerifiedEmail:  hasEmail,
		}
		if setupOnly {
			return nil
		}
		return tx.RecordLogin(ctx, fresh.ID, now, loginIP)
	})
	if err != nil {
		return SessionResult{}, err
	}
	if bizErr != nil {
		return SessionResult{}, bizErr
	}
	return res, nil
}

// ChangeUsername 校验当前密码后在单写事务内修改唯一用户名，保留 sub、会话与既有授权，见技术文档 §8.1。
func (s *AccountService) ChangeUsername(ctx context.Context, in ChangeUsernameInput) error {
	if err := s.rt.checkRateLimit(ctx, "login", in.RateLimitKey, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return err
	}
	newName, err := model.NormalizeUsername(in.NewUsername)
	if err != nil {
		return ErrInvalidInput
	}
	now := s.rt.nowUnix()
	sess, _, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, false)
	if err != nil {
		return err
	}
	authUser, err := s.rt.root.UserAuthByID(ctx, sess.UserID)
	if err != nil {
		return ErrUnauthenticated
	}
	if err := s.rt.comparePassword(ctx, authUser.PasswordHash, in.CurrentPassword); err != nil {
		if errors.Is(err, ErrBcryptBusy) {
			return ErrBcryptBusy
		}
		return ErrInvalidCredentials
	}

	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		txNow := s.rt.nowUnix()
		txSess, _, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, txNow, false)
		if err != nil {
			return err
		}
		fresh, err := tx.UserAuthByID(ctx, txSess.UserID)
		if err != nil || !bytes.Equal(fresh.PasswordHash, authUser.PasswordHash) {
			return ErrInvalidCredentials
		}
		if fresh.Username != in.CurrentUsername {
			return ErrConsentChanged
		}
		if newName == fresh.Username {
			return nil
		}
		reserved, err := s.rt.isUsernameReserved(ctx, tx, newName, txNow)
		if err != nil {
			return err
		}
		if reserved {
			return ErrUsernameUnavailable
		}
		n, err := tx.UpdateUsername(ctx, fresh.ID, fresh.Username, newName)
		if errors.Is(err, store.ErrConflict) {
			return ErrUsernameUnavailable
		}
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConsentChanged
		}
		return nil
	})
}

// BootstrapAdmin 在首位管理员尚未存在时通过本地 CLI 创建待验证邮箱的管理员账户，见技术文档 §14.3。
func (s *AccountService) BootstrapAdmin(ctx context.Context, in BootstrapInput) error {
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return ErrInvalidInput
	}
	if err := model.ValidatePassword(in.Password); err != nil {
		return ErrInvalidInput
	}
	pwHash, err := s.rt.hashPassword(ctx, in.Password, false)
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		exists, err := tx.AdminExists(ctx)
		if err != nil {
			return err
		}
		if exists {
			return ErrAdminExists
		}
		reserved, err := s.rt.isUsernameReserved(ctx, tx, username, now)
		if err != nil {
			return err
		}
		if reserved {
			return ErrUsernameUnavailable
		}
		subject, err := s.allocateSubject(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.CreateUser(ctx, model.User{
			Subject:         subject,
			Username:        username,
			PasswordHash:    pwHash,
			IsAdmin:         true,
			TermsVersion:    s.rt.opts.TermsVersion,
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if errors.Is(err, store.ErrConflict) {
			return ErrUsernameUnavailable
		}
		return err
	})
}

// CreateUser 通过本地 CLI 创建待验证邮箱的普通账户并记录协议接受版本，见技术文档 §14.3。
func (s *AccountService) CreateUser(ctx context.Context, in CreateUserInput) (string, error) {
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return "", ErrInvalidInput
	}
	if err := model.ValidatePassword(in.Password); err != nil {
		return "", ErrInvalidInput
	}
	pwHash, err := s.rt.hashPassword(ctx, in.Password, false)
	if err != nil {
		return "", err
	}
	var subject string
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		reserved, err := s.rt.isUsernameReserved(ctx, tx, username, now)
		if err != nil {
			return err
		}
		if reserved {
			return ErrUsernameUnavailable
		}
		subject, err = s.allocateSubject(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.CreateUser(ctx, model.User{
			Subject:         subject,
			Username:        username,
			PasswordHash:    pwHash,
			IsAdmin:         false,
			TermsVersion:    s.rt.opts.TermsVersion,
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if errors.Is(err, store.ErrConflict) {
			return ErrUsernameUnavailable
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return subject, nil
}

// ResetPassword 通过本地 CLI 重置指定用户密码并在同一事务撤销全部会话、未消费码与派生令牌，见技术文档 §14.3。
func (s *AccountService) ResetPassword(ctx context.Context, rawUsername, newPassword string) error {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return ErrInvalidInput
	}
	if err := model.ValidatePassword(newPassword); err != nil {
		return ErrInvalidInput
	}
	pwHash, err := s.rt.hashPassword(ctx, newPassword, false)
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if _, err := tx.UpdateUserPassword(ctx, u.ID, pwHash); err != nil {
			return err
		}
		if err := tx.ClearUserLoginMethods(ctx, u.ID); err != nil {
			return err
		}

		return revokeUserCredentialsInTx(ctx, tx, u.ID, now)
	})
}

// RevokeUserSessions 通过本地 CLI 撤销指定用户的全部会话、未消费码与派生令牌（保留密码），见技术文档 §14.3。
func (s *AccountService) RevokeUserSessions(ctx context.Context, rawUsername string) error {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return ErrInvalidInput
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		return revokeUserCredentialsInTx(ctx, tx, u.ID, now)
	})
}

// DisableUser 通过本地 CLI 停用账户并撤销其全部凭据，拒绝停用最后一位启用管理员，见技术文档 §14.3。
func (s *AccountService) DisableUser(ctx context.Context, rawUsername string) error {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return ErrInvalidInput
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if u.IsAdmin && u.DisabledAt == nil {
			cnt, err := tx.ActiveAdminCount(ctx)
			if err != nil {
				return err
			}
			if cnt <= 1 {
				return ErrLastAdmin
			}
		}
		if _, err := tx.DisableUser(ctx, u.ID, now); err != nil {
			return err
		}
		if err := s.rt.pauseOwnedClientsInTx(ctx, tx, u.ID, now); err != nil {
			return err
		}
		return revokeUserCredentialsInTx(ctx, tx, u.ID, now)
	})
}

// TransferAdmin 在单个写事务内将管理员权限从启用管理员交接给已验证邮箱的启用普通账户，并撤销双方旧凭据，见技术文档 §14.3。
func (s *AccountService) TransferAdmin(ctx context.Context, in TransferAdminInput) error {
	if in.FromSubject == "" || in.ToSubject == "" || in.FromSubject == in.ToSubject || in.ActionID == "" {
		return ErrInvalidInput
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		fromUser, err := tx.UserBySubject(ctx, in.FromSubject)
		if errors.Is(err, store.ErrNotFound) || !fromUser.IsAdmin || fromUser.DisabledAt != nil {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		toUser, err := tx.UserBySubject(ctx, in.ToSubject)
		if errors.Is(err, store.ErrNotFound) || toUser.IsAdmin || toUser.DisabledAt != nil {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, toUser.ID, nil); err != nil {
			return err
		}
		// 先授予再撤销，避免任何中间态无管理员。
		if n, err := tx.SetUserAdmin(ctx, toUser.ID, true); err != nil || n != 1 {
			return errors.New("授予新管理员权限失败")
		}
		if n, err := tx.SetUserAdmin(ctx, fromUser.ID, false); err != nil || n != 1 {
			return errors.New("撤销原管理员权限失败")
		}
		if err := revokeUserCredentialsInTx(ctx, tx, fromUser.ID, now); err != nil {
			return err
		}
		return revokeUserCredentialsInTx(ctx, tx, toUser.ID, now)
	})
}

// DeleteUser 先写入独立处置日志 pending 行，再事务清理业务数据并保留用户名冷却指纹，成功后追加 completed 行，见技术文档 §14.3 与 §18.6。
func (s *AccountService) DeleteUser(ctx context.Context, in DeleteUserInput) error {
	if in.Subject == "" || in.RequestID == "" {
		return ErrInvalidInput
	}
	var entry model.PrivacyJournalEntry
	if err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		target, err := tx.UserBySubject(ctx, in.Subject)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}

		unVer, unMAC := s.rt.usernameMACActive(target.Username)
		if err := tx.ReserveUsername(ctx, unVer, unMAC, now+model.UsernameReserveTTL, now); err != nil {
			return err
		}
		if err := s.rt.deleteUserInTx(ctx, tx, target, now, false); err != nil {
			return err
		}
		if s.rt.opts.Journal == nil {
			return nil
		}
		subVer, subMAC := s.rt.journalSubjectMAC(target.PrivacySubject)
		entry = model.PrivacyJournalEntry{
			ActionID:           "user_delete:" + in.RequestID,
			Action:             "user_delete",
			Status:             "pending",
			KeyVersion:         subVer,
			SubjectMAC:         subMAC,
			UsernameKeyVersion: unVer,
			UsernameMAC:        hex.EncodeToString(unMAC[:]),
			RequestID:          in.RequestID,
			OccurredAt:         now,
		}
		jctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		// 提交删除前先持久化准备记录。这样即使进程刚提交数据库就终止，恢复时仍可重放处置。
		return s.rt.opts.Journal.Append(jctx, entry)
	}); err != nil {
		return err
	}

	if s.rt.opts.Journal != nil {
		entry.Status = "completed"
		if err := s.rt.opts.Journal.Append(ctx, entry); err != nil {
			s.rt.opts.Logger.Error("写入注销完成日志失败", "request_id", in.RequestID, "err", err)
		}
	}
	return nil
}

func (rt *sharedRuntime) deleteUserInTx(ctx context.Context, tx *store.Store, target model.User, now int64, allowLastAdmin bool) error {
	if !allowLastAdmin && target.IsAdmin && target.DisabledAt == nil {
		n, err := tx.ActiveAdminCount(ctx)
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastAdmin
		}
	}
	for ver, key := range rt.opts.PrivacyKeys.Keys {
		mac := model.DerivePrivacyMAC(key, purposeConsentSubject, target.PrivacySubject)
		if _, err := tx.DeleteUserConsentEvents(ctx, ver, mac, now); err != nil {
			return err
		}
	}
	if err := rt.deleteOwnedClientsInTx(ctx, tx, target.ID, now); err != nil {
		return err
	}
	return tx.DeleteUser(ctx, target.ID)
}

func revokeUserCredentialsInTx(ctx context.Context, tx *store.Store, userID, now int64) error {
	if _, err := tx.RevokeUserSessions(ctx, userID, now); err != nil {
		return err
	}
	if _, err := tx.InvalidateUserCodes(ctx, userID, now); err != nil {
		return err
	}
	sel := model.TokenSelector{UserID: &userID}
	if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
		return err
	}
	if _, err := tx.RevokeRefreshTokens(ctx, sel, now); err != nil {
		return err
	}
	if _, err := tx.AbortUserFlows(ctx, userID, now); err != nil {
		return err
	}
	if err := tx.DeleteUserEmailChallenges(ctx, userID); err != nil {
		return err
	}
	if err := tx.DeleteLoginChallengesByUserID(ctx, userID); err != nil {
		return err
	}
	return nil
}

// ParseMaxAge 解析可选非负十进制整数 max_age 参数，拒绝过大或格式错误，见技术文档 §6.2。
func ParseMaxAge(raw string) (*int64, error) {
	if raw == "" {
		return nil, nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return nil, ErrInvalidInput
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 || v > 315360000 {
		return nil, ErrInvalidInput
	}
	return &v, nil
}
