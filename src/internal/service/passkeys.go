package service

// 衔接 WebAuthn 库与账号、浏览器、挑战及凭据的存储。
// Begin 产生挑战，设备在浏览器内完成验证，Finish 用同一份挑战状态验签。疑似克隆的凭据会被冻结。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

type passkeyUser struct {
	user        model.User
	credentials []webauthn.Credential
}

// WebAuthnID 用带服务前缀的稳定隐私主体作为 WebAuthn 用户句柄。
func (u passkeyUser) WebAuthnID() []byte { return []byte("ginkgoid:" + u.user.PrivacySubject) }

// WebAuthnName 向 WebAuthn 提供当前用户名。
func (u passkeyUser) WebAuthnName() string { return u.user.Username }

// WebAuthnDisplayName 将当前用户名用作设备界面可展示的名称。
func (u passkeyUser) WebAuthnDisplayName() string { return u.user.Username }

// WebAuthnCredentials 返回加载给 WebAuthn 验证的凭据集合。
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// 注册时冻结项仍占设备名额并列入排除列表；认证时仅加载未冻结凭据。
func loadPasskeyUser(ctx context.Context, tx *dao.Store, user model.User, registration bool) (passkeyUser, error) {
	result := passkeyUser{user: user}
	list := tx.LoginPasskeys
	if registration {
		list = tx.ListManagedPasskeys
	}
	rows, err := list(ctx, user.ID)
	if err != nil {
		return result, err
	}
	for _, row := range rows {
		var credential webauthn.Credential
		if err := json.Unmarshal(row.Credential, &credential); err != nil {
			return result, err
		}
		result.credentials = append(result.credentials, credential)
	}
	return result, nil
}

func (rt *sharedRuntime) passkeyRP() (*webauthn.WebAuthn, error) {
	issuer, err := url.Parse(rt.opts.Issuer)
	if err != nil {
		return nil, err
	}
	return webauthn.New(&webauthn.Config{
		RPID:          issuer.Hostname(),
		RPDisplayName: "GinkgoID",
		RPOrigins:     []string{rt.opts.Issuer},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
}

func (rt *sharedRuntime) registerPasskey(ctx context.Context, tx *dao.Store, in LoginMethodInput, user model.User,
	scope [32]byte, preConsumed *webauthn.SessionData, now int64, result *LoginMethodResult) error {
	rp, err := rt.passkeyRP()
	if err != nil {
		return err
	}
	account, err := loadPasskeyUser(ctx, tx, user, true)
	if err != nil {
		return err
	}
	if len(account.credentials) >= maxPasskeys {
		return ErrInvalidInput
	}
	if in.Action == "passkey-register-begin" {
		exclusions := make([]protocol.CredentialDescriptor, 0, len(account.credentials))
		for _, key := range account.credentials {
			exclusions = append(exclusions, key.Descriptor())
		}
		options, session, err := rp.BeginRegistration(account, webauthn.WithExclusions(exclusions))
		if err != nil {
			return err
		}
		uid := user.ID
		result.PublicOptions = options
		result.Challenge, err = rt.saveLoginChallenge(ctx, tx, scope, "passkey-register", session, now, &uid)
		return err
	}
	if preConsumed == nil {
		return ErrInvalidCredentials
	}
	session := *preConsumed
	parsed, err := protocol.ParseCredentialCreationResponseBytes([]byte(in.Response))
	if err != nil {
		return ErrInvalidCredentials
	}
	key, err := rp.CreateCredential(account, session, parsed)
	if err != nil || !key.Flags.UserVerified || len(key.ID) == 0 || len(key.ID) > 1023 {
		return ErrInvalidCredentials
	}
	payload, err := json.Marshal(key)
	if err != nil {
		return err
	}
	return tx.InsertLoginPasskey(ctx, user.ID, model.LoginPasskey{ID: key.ID, Credential: payload, CreatedAt: now})
}

func passkeyLoginScope(in LoginInput, username string) [32]byte {
	return loginChallengeScope(in.BrowserCredential, strconv.FormatInt(in.ExpectedGen, 10), in.Tx, in.FlowCookie, username)
}

// BeginPasskeyLogin 启动可发现凭据的通行密钥挑战，不通过开始响应公开用户名是否存在。
func (s *AccountService) BeginPasskeyLogin(ctx context.Context, in LoginInput) (LoginMethodResult, error) {
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return LoginMethodResult{}, ErrInvalidInput
	}
	return s.beginPasskey(ctx, in, passkeyLoginScope(in, username))
}

// 第三方二次验证必须绑定本次授权，不能复用普通登录或另一笔授权的挑战。
func externalPasskeyScope(in LoginInput, provider, handle string) [32]byte {
	return loginChallengeScope("external-passkey", provider, handle, in.BrowserCredential, strconv.FormatInt(in.ExpectedGen, 10), in.Tx, in.FlowCookie)
}

// BeginExternalPasskey 只签发设备挑战。完成时还会消费原平台确认并复核身份。
func (s *AccountService) BeginExternalPasskey(ctx context.Context, in LoginInput, provider, handle string) (LoginMethodResult, error) {
	if s.rt.opts.External[provider].ID == "" || !model.ValidateBase64URL32(handle) {
		return LoginMethodResult{}, ErrInvalidInput
	}
	return s.beginPasskey(ctx, in, externalPasskeyScope(in, provider, handle))
}

func (s *AccountService) beginPasskey(ctx context.Context, in LoginInput, scope [32]byte) (LoginMethodResult, error) {
	rt := s.rt
	if err := rt.checkRateLimit(ctx, "passkey-start", in.RateLimitKey, 20, 300); err != nil {
		return LoginMethodResult{}, err
	}
	rp, err := rt.passkeyRP()
	if err != nil {
		return LoginMethodResult{}, err
	}
	options, session, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return LoginMethodResult{}, err
	}
	result := LoginMethodResult{PublicOptions: options}
	err = rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		browser, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if errors.Is(err, dao.ErrNotFound) {
			return ErrUnauthenticated
		}
		if err != nil {
			return err
		}
		if browser.Generation != in.ExpectedGen || browser.ExpiresAt <= now {
			return ErrUnauthenticated
		}
		if in.Tx != "" {
			flow, err := pendingFlow(ctx, tx, in.Tx, in.FlowCookie, now)
			if err != nil {
				return err
			}
			if flow.BrowserID != nil && *flow.BrowserID != browser.ID {
				return ErrFlowUnavailable
			}
		}
		result.Challenge, err = rt.saveLoginChallenge(ctx, tx, scope, "passkey-login", session, now, nil)
		return err
	})
	return result, err
}

func (rt *sharedRuntime) verifyPasskeyLogin(ctx context.Context, tx *dao.Store, user model.User, in LoginInput, preConsumed *webauthn.SessionData, now int64) (bool, error) {
	if preConsumed == nil {
		return false, ErrInvalidCredentials
	}
	session := *preConsumed
	account, err := loadPasskeyUser(ctx, tx, user, false)
	if err != nil {
		return false, err
	}
	rp, err := rt.passkeyRP()
	if err != nil {
		return false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(in.Response))
	if err != nil {
		return false, ErrInvalidCredentials
	}
	_, key, err := rp.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(handle, account.WebAuthnID()) {
			return nil, ErrInvalidCredentials
		}
		return account, nil
	}, session, parsed)
	if err != nil || !key.Flags.UserVerified {
		return false, ErrInvalidCredentials
	}
	if key.Authenticator.CloneWarning {
		rt.opts.Logger.Warn("检测到通行密钥克隆告警，已冻结该凭据", "user_id", user.ID)
		if markErr := tx.MarkLoginPasskeyCloned(ctx, user.ID, key.ID, now); markErr != nil {
			return false, markErr
		}
		return true, ErrInvalidCredentials
	}
	payload, err := json.Marshal(key)
	if err != nil {
		return false, err
	}
	if err := tx.UpdateLoginPasskey(ctx, user.ID, key.ID, payload); errors.Is(err, dao.ErrNotFound) {
		return false, ErrInvalidCredentials
	} else if err != nil {
		return false, err
	}
	return false, nil
}
