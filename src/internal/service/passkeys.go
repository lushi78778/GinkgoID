package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

type passkeyUser struct {
	user        model.User
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return []byte("ginkgoid:" + u.user.PrivacySubject) }
func (u passkeyUser) WebAuthnName() string                       { return u.user.Username }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.user.Username }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func loadPasskeyUser(ctx context.Context, tx *store.Store, user model.User) (passkeyUser, error) {
	result := passkeyUser{user: user}
	rows, err := tx.LoginPasskeys(ctx, user.ID)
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

func (rt *sharedRuntime) registerPasskey(ctx context.Context, tx *store.Store, in LoginMethodInput, user model.User,
	scope [32]byte, now int64, result *LoginMethodResult) error {
	rp, err := rt.passkeyRP()
	if err != nil {
		return err
	}
	account, err := loadPasskeyUser(ctx, tx, user)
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
		result.PublicOptions = options
		result.Challenge, err = rt.saveLoginChallenge(ctx, tx, scope, "passkey-register", session, now)
		return err
	}
	var session webauthn.SessionData
	if err := takeLoginChallenge(ctx, tx, scope, "passkey-register", in.Challenge, now, &session); err != nil {
		return err
	}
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
	return tx.InsertLoginPasskey(ctx, user.ID, store.LoginPasskey{ID: key.ID, Credential: payload, CreatedAt: now})
}

func passkeyLoginScope(in LoginInput, username string) [32]byte {
	return loginChallengeScope(in.BrowserCredential, strconv.FormatInt(in.ExpectedGen, 10), in.Tx, in.FlowCookie, username)
}

// BeginPasskeyLogin creates a discoverable challenge without looking up whether the username exists.
func (s *AccountService) BeginPasskeyLogin(ctx context.Context, in LoginInput) (LoginMethodResult, error) {
	rt := s.rt
	if err := rt.checkRateLimit(ctx, "passkey-start", in.RateLimitKey, 20, 300); err != nil {
		return LoginMethodResult{}, err
	}
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return LoginMethodResult{}, ErrInvalidInput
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
	err = rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := rt.nowUnix()
		browser, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if errors.Is(err, store.ErrNotFound) {
			return ErrUnauthenticated
		}
		if err != nil {
			return err
		}
		if browser.Generation != in.ExpectedGen || browser.ExpiresAt <= now {
			return ErrUnauthenticated
		}
		if in.Tx != "" {
			flow, err := tx.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
			if errors.Is(err, store.ErrNotFound) {
				return ErrFlowUnavailable
			}
			if err != nil {
				return err
			}
			if flow.FinishedAt != nil || flow.ExpiresAt <= now || (flow.BrowserID != nil && *flow.BrowserID != browser.ID) {
				return ErrFlowUnavailable
			}
		}
		result.Challenge, err = rt.saveLoginChallenge(ctx, tx, passkeyLoginScope(in, username), "passkey-login", session, now)
		return err
	})
	return result, err
}

func (rt *sharedRuntime) verifyPasskeyLogin(ctx context.Context, tx *store.Store, user model.User, in LoginInput, now int64) error {
	var session webauthn.SessionData
	if err := takeLoginChallenge(ctx, tx, passkeyLoginScope(in, user.Username), "passkey-login", in.Challenge, now, &session); err != nil {
		return err
	}
	account, err := loadPasskeyUser(ctx, tx, user)
	if err != nil {
		return err
	}
	rp, err := rt.passkeyRP()
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(in.Response))
	if err != nil {
		return ErrInvalidCredentials
	}
	_, key, err := rp.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(handle, account.WebAuthnID()) {
			return nil, ErrInvalidCredentials
		}
		return account, nil
	}, session, parsed)
	if err != nil || !key.Flags.UserVerified || key.Authenticator.CloneWarning {
		return ErrInvalidCredentials
	}
	payload, err := json.Marshal(key)
	if err != nil {
		return err
	}
	return tx.UpdateLoginPasskey(ctx, user.ID, key.ID, payload)
}
