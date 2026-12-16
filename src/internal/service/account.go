package service

// 处理账号注册、登录和改名。
// 一次登录先校验身份材料，再在写事务里复核当前账号并创建会话。账号安全事件也在事务里撤销关联凭据。

import (
	"bytes"
	"context"
	"errors"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// AccountService 管理账户注册、登录、改名、管理员密码确认及本地 CLI 账户运维。
type AccountService struct {
	rt *sharedRuntime
}

// Register 校验注册开关、来源限流、邮箱挑战与用户凭据，成功时原子创建普通账户并绑定已验证邮箱。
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
	proof := emailProof{hash: chHash, purpose: model.EmailPurposeRegister, key: in.FlowOrFormKey, flow: in.Tx, code: in.EmailCode}
	// 错码不占用 bcrypt 名额。事务内仍须复核挑战绑定并提交失败计数。
	pre, err := s.rt.readEmailChallenge(ctx, s.rt.root, proof, s.rt.nowUnix())
	if err != nil {
		return err
	}
	if !s.rt.emailCodeMatches(pre, proof) {
		err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
			now := s.rt.nowUnix()
			ch, err := s.rt.readEmailChallenge(ctx, tx, proof, now)
			if err != nil {
				return err
			}
			if s.rt.emailCodeMatches(ch, proof) {
				return ErrInvalidInput
			}
			return recordEmailFailure(ctx, tx, proof.hash, now)
		})
		if err != nil {
			return err
		}
		return ErrInvalidInput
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

	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		ch, err := s.rt.readEmailChallenge(ctx, tx, proof, now)
		if err != nil {
			return err
		}
		if !s.rt.emailCodeMatches(ch, proof) {
			return ErrInvalidInput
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

		return s.createRegistered(ctx, tx, username, pwHash, bindingID, eventID, ch, now, nil)
	})
}

func (s *AccountService) createRegistered(ctx context.Context, tx *dao.Store, username string, pwHash []byte, bindingID, eventID [16]byte, ch model.EmailChallenge, now int64, x *model.ExternalIdentity) error {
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
	if errors.Is(err, dao.ErrConflict) {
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
		if errors.Is(err, dao.ErrConflict) {
			return ErrInvalidInput
		}
		return err
	}

	if err := tx.SaveLoginEvent(ctx, subject, "registration", "ok", "", now); err != nil {
		return err
	}
	purpose := "register_email_verify"
	if x != nil {
		purpose = "register_" + x.Provider
		if err := tx.BindExternal(ctx, userID, *x, now); err != nil {
			return err
		}
	}
	keyVer, subMAC := s.rt.subjectMACActive(subject)
	return tx.InsertConsentEvent(ctx, model.ConsentEvent{
		ID:                    eventID,
		KeyVersion:            keyVer,
		SubjectMAC:            subMAC,
		EventType:             model.ConsentEventEmailBind,
		PolicyVersion:         ch.PolicyVersion,
		NoticeSnapshotJSON:    buildConsentSnapshotJSON(map[string]any{"purpose": purpose}),
		RetainOnAccountDelete: true,
		OccurredAt:            now,
		RetainUntil:           now + model.ConsentEventRetainLong,
	})
}

// Login 校验凭据并按浏览器、授权流程和邮箱验证状态建立或沿用会话。
func (s *AccountService) Login(ctx context.Context, in LoginInput) (result SessionResult, loginErr error) {
	return s.login(ctx, in, nil, "")
}

// 第三方凭据只能由服务端完成换码后传入，表单 method 无法构造。
func (s *AccountService) login(ctx context.Context, in LoginInput, external *model.ExternalIdentity, externalHandle string) (result SessionResult, loginErr error) {
	var subject string
	method, source := s.rt.loginLabels(in)
	if external != nil {
		method = external.Provider
	}
	event := model.LoginEvent{Method: method, Source: source, Device: in.Device}
	defer func() {
		if loginErr != nil {
			s.rt.recordRejectedLogin(ctx, subject, event, loginErr)
		}
	}()
	if in.BrowserCredential == "" {
		return SessionResult{}, ErrInvalidInput
	}
	if err := s.rt.checkRateLimit(ctx, "login", in.RateLimitKey, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return SessionResult{}, err
	}
	passwordLogin := in.Method == "" || in.Method == "password"
	if external == nil && !passwordLogin && in.Method != "totp" && in.Method != "passkey" {
		return SessionResult{}, ErrInvalidCredentials
	}
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		if passwordLogin {
			if err := s.rt.comparePassword(ctx, s.rt.dummyHash, in.Password); err != nil {
				return SessionResult{}, err
			}
		}
		return SessionResult{}, ErrInvalidCredentials
	}
	if passwordLogin {
		if err := s.rt.checkRateLimit(ctx, "login-password-account", s.rt.accountRateKey(username), s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
			return SessionResult{}, err
		}
	} else if in.Method == "totp" {
		if err := s.rt.checkRateLimit(ctx, "login-totp-account", s.rt.accountRateKey(username), 5, 900); err != nil {
			return SessionResult{}, err
		}
	}

	// 通行密钥登录前先独立提交消费一次性 WebAuthn 挑战，避免验签失败或用户不存在回滚导致挑战被重放。
	var passkeySession *webauthn.SessionData
	if in.Method == "passkey" {
		var sessData webauthn.SessionData
		scope := passkeyLoginScope(in, username)
		if external != nil {
			scope = externalPasskeyScope(in, external.Provider, externalHandle)
		}
		if err := s.rt.consumeLoginChallenge(ctx, scope, "passkey-login", in.Challenge, &sessData); err != nil {
			return SessionResult{}, err
		}
		passkeySession = &sessData
	}

	user, err := s.rt.root.UserByUsername(ctx, username)
	userExists := err == nil
	if userExists {
		subject = user.Subject
	}
	if err != nil && !errors.Is(err, dao.ErrNotFound) {
		return SessionResult{}, err
	}
	if passwordLogin {
		// 未找到账号时也执行密码比较，减少通过耗时猜测账号是否存在的机会。
		hashToCheck := s.rt.dummyHash
		if userExists {
			hashToCheck = user.PasswordHash
		}
		if err := s.rt.comparePassword(ctx, hashToCheck, in.Password); err != nil {
			return SessionResult{}, err
		}
	}
	if userExists && user.DisabledAt != nil {
		event.Result = "denied"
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
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		browser, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if errors.Is(err, dao.ErrNotFound) {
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
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || fresh.DisabledAt != nil ||
			fresh.Username != username || !bytes.Equal(fresh.PasswordHash, user.PasswordHash) {
			return ErrInvalidCredentials
		}

		// 同一事务只查一次邮箱。只有密码登录可进入补邮箱会话，其他方式不能降级。
		emailErr := s.rt.checkUserEmailForClient(ctx, tx, fresh.ID, nil)
		hasEmail := emailErr == nil
		if !hasEmail {
			if !errors.Is(emailErr, ErrEmailRequired) && !errors.Is(emailErr, ErrEmailNotAllowed) {
				return emailErr
			}
			if !passwordLogin {
				return ErrInvalidCredentials
			}
		}
		second := false
		if external != nil {
			second, err = requiresSecondFactor(ctx, tx, fresh)
			if err != nil {
				return err
			}
			if fresh.IsAdmin != user.IsAdmin || !fresh.Policy.Personal() || fresh.Subject != user.Subject {
				return ErrForbidden
			}
			// 平台身份不能单独建立特权会话。先复核绑定，再消费本站第二因素。
			if second {
				if len(fresh.PasswordHash) == 0 || (in.Method != "totp" && in.Method != "passkey") {
					return ErrInvalidCredentials
				}
				owner, err := tx.ExternalOwner(ctx, external.Provider, external.ID)
				if err != nil || owner.ID != fresh.ID {
					return ErrInvalidCredentials
				}
			}
		}
		if !passwordLogin && (external == nil || second) {
			commitReject, altErr := s.rt.checkAlternativeLogin(ctx, tx, fresh, in, passkeySession, now, external != nil)
			if altErr != nil {
				if commitReject {
					if in.Method == "passkey" {
						event.Result = "frozen"
					}
					bizErr = altErr
					return nil
				}
				return altErr
			}
		}
		if external != nil {
			if err := tx.UseExternal(ctx, fresh.ID, *external, now); err != nil {
				return ErrInvalidCredentials
			}
		}
		// 密码和通行密钥登录成功后解除 TOTP 连续失败锁定。TOTP 成功时由消费时间步的条件更新清零。
		if passwordLogin || in.Method == "passkey" {
			if err := tx.ResetLoginTOTPFailures(ctx, fresh.ID); err != nil {
				return err
			}
		}

		closing := fresh.ClosureDue != 0
		if closing && fresh.ClosureDue <= now {
			event.Result = "denied"
			return ErrInvalidCredentials
		}
		var flow *model.AuthorizationRequest
		if !closing && in.Tx != "" {
			f, err := pendingFlow(ctx, tx, in.Tx, in.FlowCookie, now)
			if err != nil {
				return err
			}
			if f.BrowserID == nil {
				if n, err := tx.BindFlowBrowser(ctx, f.ID, browser.ID, now); err != nil {
					return err
				} else if n != 1 {
					return ErrFlowUnavailable
				}
			} else if *f.BrowserID != browser.ID {
				return ErrFlowUnavailable
			}
			flow = &f
			event.ClientID = f.ClientID
		}

		// 处理请求携带的旧会话（切换账户、强制重认证或沿用）。
		var existingSess *model.Session
		if in.CurrentSession != "" {
			es, err := tx.SessionByHash(ctx, model.HashCredential(in.CurrentSession))
			if err != nil && !errors.Is(err, dao.ErrNotFound) {
				return err
			}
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
					SessionID: existingSess.ID,
					UserID:    fresh.ID,
					Subject:   fresh.Subject,
					Username:  fresh.Username,
					IsAdmin:   fresh.IsAdmin, Policy: fresh.Policy, Closing: fresh.ClosureDue != 0,
					SetupOnly:         false,
					AuthTime:          existingSess.AuthTime,
					ExpiresAt:         existingSess.ExpiresAt,
					BrowserID:         browser.ID,
					BrowserGeneration: browser.Generation,
					BrowserExpiresAt:  browser.ExpiresAt,
					HasVerifiedEmail:  true,
				}
				if err := tx.RecordLogin(ctx, fresh.ID, now, loginIP); err != nil {
					return err
				}
				event.Result = "reuse"
				return tx.SaveAuthEvent(ctx, fresh.Subject, event, now)
			}
		}

		if existingSess != nil {
			if _, err := tx.RevokeSession(ctx, existingSess.ID, now); err != nil {
				return err
			}
			// 切换至不同账户时，立即撤销被切换旧会话的未消费码及派生凭据。
			if existingSess.UserID != fresh.ID {
				if _, err := tx.InvalidateSessionCodes(ctx, existingSess.ID, now); err != nil {
					return err
				}
				sel := model.TokenSelector{SessionID: &existingSess.ID}
				if err := tx.RevokeGrantTokens(ctx, sel, now); err != nil {
					return err
				}
			}
		}

		var expiresAt int64
		setupOnly := !hasEmail || closing
		switch {
		case setupOnly:
			expiresAt = now + model.SetupSessionTTL
		case fresh.IsAdmin:
			expiresAt = now + model.AdminSessionTTL
		default:
			expiresAt = now + model.NormalSessionTTL
		}

		// 只有经过 WebAuthn 用户验证的新会话可以用于短时确认，续期不会重置时间。
		var verified *int64
		if closing {
			expiresAt = min(expiresAt, fresh.ClosureDue)
		}
		if in.Method == "passkey" && (!setupOnly || closing) {
			verified = &now
		}
		sessID, err := tx.InsertSession(ctx, model.Session{
			PasskeyVerifiedAt: verified,
			SessionHash:       model.HashCredential(newSessCred),
			UserID:            fresh.ID,
			BrowserID:         browser.ID,
			SetupOnly:         setupOnly,
			AuthTime:          now,
			ExpiresAt:         expiresAt,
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
			if n, err := tx.BindFlowSession(ctx, flow.ID, sessID, now); err != nil {
				return err
			} else if n != 1 {
				return ErrFlowUnavailable
			}
		}

		res = SessionResult{
			SessionID: sessID,
			UserID:    fresh.ID,
			Subject:   fresh.Subject,
			Username:  fresh.Username,
			IsAdmin:   fresh.IsAdmin, Policy: fresh.Policy, Closing: fresh.ClosureDue != 0,
			SetupOnly:         setupOnly,
			AuthTime:          now,
			ExpiresAt:         expiresAt,
			BrowserID:         browser.ID,
			BrowserGeneration: browser.Generation,
			BrowserExpiresAt:  newBrowserExp,
			NewCredential:     newSessCred,
			HasVerifiedEmail:  hasEmail,
		}
		if closing {
			res.Closing = true
			event.Result = "restricted"
			return tx.SaveAuthEvent(ctx, fresh.Subject, event, now)
		}
		if setupOnly {
			event.Result = "setup"
			return tx.SaveAuthEvent(ctx, fresh.Subject, event, now)
		}
		if err := tx.RecordLogin(ctx, fresh.ID, now, loginIP); err != nil {
			return err
		}
		event.Result = "new"
		return tx.SaveAuthEvent(ctx, fresh.Subject, event, now)
	})
	if err != nil {
		return SessionResult{}, err
	}
	if bizErr != nil {
		return SessionResult{}, bizErr
	}
	return res, nil
}

// ChangeUsername 校验当前密码后在单写事务内修改唯一用户名，保留 sub、会话与既有授权。
func (s *AccountService) ChangeUsername(ctx context.Context, in ChangeUsernameInput) (eventErr error) {
	if err := s.rt.checkRateLimit(ctx, "login", in.RateLimitKey, s.rt.opts.LoginLimit, s.rt.opts.LoginWindowSec); err != nil {
		return err
	}
	newName, err := model.NormalizeUsername(in.NewUsername)
	if err != nil {
		return ErrInvalidInput
	}
	now := s.rt.nowUnix()
	sess, _, _, err := s.rt.verifyEditableSession(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, false)
	if err != nil {
		return err
	}
	authUser, err := s.rt.root.UserAuthByID(ctx, sess.UserID)
	if errors.Is(err, dao.ErrNotFound) {
		return ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	subject := authUser.Subject
	source := s.rt.authSource(in.RateLimitKey)
	defer s.rt.recordOperationFailure(ctx, &subject, "change-username", source, &eventErr)
	if err := s.rt.checkRateLimit(ctx, "username-confirm", s.rt.accountRateKey(subject), 5, 600); err != nil {
		return err
	}
	if err := s.rt.comparePassword(ctx, authUser.PasswordHash, in.CurrentPassword); err != nil {
		return err
	}

	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		txNow := s.rt.nowUnix()
		txSess, _, _, err := s.rt.verifyEditableSession(ctx, tx, in.SessionCredential, in.BrowserCredential, txNow, false)
		if err != nil {
			return err
		}
		fresh, err := tx.UserAuthByID(ctx, txSess.UserID)
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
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
		if errors.Is(err, dao.ErrConflict) {
			return ErrUsernameUnavailable
		}
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConsentChanged
		}
		return tx.SaveLoginEvent(ctx, fresh.Subject, "change-username", "ok", source, txNow)
	})
}
