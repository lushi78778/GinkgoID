package service

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func (s *AuthorizationService) issueDirectCode(ctx context.Context, in AuthorizationInput, clientID, scope string, maxAge *int64) (string, int64, error) {
	rawCode, err := s.rt.randBase64URL(32)
	if err != nil {
		return "", 0, err
	}
	eventID, err := s.rt.randBytes16()
	if err != nil {
		return "", 0, err
	}
	var browserExp int64
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		client, err := tx.ClientByID(ctx, clientID)
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || client.DisabledAt != nil ||
			!hasRedirectURI(client.RedirectURIs, in.RedirectURI) || !s.rt.isRedirectHostAllowed(in.RedirectURI) || !allowsScope(client.AuthorizedScope, scope) {
			return ErrClientDisabled
		}
		sess, user, browser, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, now, false)
		if err != nil {
			return err
		}
		if authAgeExceeded(maxAge, sess.AuthTime, now) {
			return errAuthorizationReauthRequired
		}
		if err := checkAccountGrant(ctx, tx, user, client.ID, scope); err != nil {
			return err
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, user.ID, client.AllowedEmailDomains); err != nil {
			return err
		}
		needed, err := s.consentRequired(ctx, tx, user.ID, client, scope)
		if err != nil {
			return err
		}
		if needed {
			return ErrConsentChanged
		}
		if err := tx.SaveAuthEvent(ctx, user.Subject, model.LoginEvent{Method: "silent", Result: "ok", ClientID: client.ID}, now); err != nil {
			return err
		}
		if err := tx.InsertCode(ctx, model.AuthorizationCode{
			CodeHash:      model.HashCredential(rawCode),
			ClientID:      client.ID,
			UserID:        user.ID,
			SessionID:     sess.ID,
			RedirectURI:   in.RedirectURI,
			Scope:         scope,
			Nonce:         in.Nonce,
			CodeChallenge: in.CodeChallenge,
			AuthTime:      sess.AuthTime,
			CreatedAt:     now,
			ExpiresAt:     now + model.AuthorizationCodeTTL,
		}); err != nil {
			return err
		}
		// §9.4：向独立处理者 RP 复用已有在线同意签码时，同步写入当次提供记录以覆盖最近提供后 3 年。
		if client.SeparateHandler {
			if err := s.insertRPOnlineEvent(ctx, tx, eventID, user.PrivacySubject, client, scope, now); err != nil {
				return err
			}
		}
		browserExp = now + model.BrowserCookieTTL
		_, err = tx.TouchBrowser(ctx, browser.ID, browserExp)
		return err
	})
	if err != nil {
		return "", 0, err
	}
	return rawCode, browserExp, nil
}

func (s *AuthorizationService) consentRequired(ctx context.Context, st *dao.Store, userID int64, client model.Client, onlineScope string) (bool, error) {
	c, err := st.ConsentByPair(ctx, userID, client.ID)
	if errors.Is(err, dao.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if c.Scope == "" || c.NoticeVersion != client.NoticeVersion || c.PolicyVersion != s.rt.opts.PrivacyPolicyVersion {
		return true, nil
	}
	return !model.IsScopeSubset(onlineScope, c.Scope), nil
}

func (s *AuthorizationService) insertRPOnlineEvent(ctx context.Context, tx *dao.Store, id [16]byte, subject string, client model.Client, scope string, now int64) error {
	keyVer, subMAC := s.rt.subjectMACActive(subject)
	cid := client.ID
	nver := client.NoticeVersion
	retain := model.ConsentEventRetainShort
	if client.SeparateHandler {
		retain = model.ConsentEventRetainLong
	}
	return tx.InsertConsentEvent(ctx, model.ConsentEvent{
		ID:                    id,
		KeyVersion:            keyVer,
		SubjectMAC:            subMAC,
		EventType:             model.ConsentEventRPOnline,
		ClientID:              &cid,
		NoticeVersion:         &nver,
		PolicyVersion:         s.rt.opts.PrivacyPolicyVersion,
		NoticeSnapshotJSON:    buildConsentSnapshotJSON(map[string]any{"client_name": client.Name, "purpose": client.Purpose, "scope": scope, "separate_handler": client.SeparateHandler}),
		RetainOnAccountDelete: client.SeparateHandler,
		OccurredAt:            now,
		RetainUntil:           now + retain,
	})
}

func (s *AuthorizationService) insertRPOfflineEvent(ctx context.Context, tx *dao.Store, id [16]byte, subject string, client model.Client, scope string, now int64) error {
	keyVer, subMAC := s.rt.subjectMACActive(subject)
	cid := client.ID
	nver := client.NoticeVersion
	retain := model.ConsentEventRetainShort
	if client.SeparateHandler {
		retain = model.ConsentEventRetainLong
	}
	return tx.InsertConsentEvent(ctx, model.ConsentEvent{
		ID:                    id,
		KeyVersion:            keyVer,
		SubjectMAC:            subMAC,
		EventType:             model.ConsentEventRPOffline,
		ClientID:              &cid,
		NoticeVersion:         &nver,
		PolicyVersion:         s.rt.opts.PrivacyPolicyVersion,
		NoticeSnapshotJSON:    buildConsentSnapshotJSON(map[string]any{"client_name": client.Name, "purpose": client.Purpose, "scope": scope, "offline": true}),
		RetainOnAccountDelete: client.SeparateHandler,
		OccurredAt:            now,
		RetainUntil:           now + retain,
	})
}

// 授权与换码使用同一份主机策略，完整回调 URI 仍需逐字匹配登记值。
func (rt *sharedRuntime) isRedirectHostAllowed(rawURI string) bool {
	if len(rt.opts.RPRedirectHosts) == 0 {
		return true
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	return slices.Contains(rt.opts.RPRedirectHosts, strings.ToLower(u.Hostname()))
}

func flowNeedsReauth(flow model.AuthorizationRequest, sess model.Session, now int64) bool {
	prompts, _ := parsePromptTokens(flow.Prompt)
	needReauth := prompts["login"] || (flow.MaxAge != nil && *flow.MaxAge == 0)
	if needReauth && (flow.ReauthSessionID == nil || *flow.ReauthSessionID != sess.ID) {
		return true
	}
	return authAgeExceeded(flow.MaxAge, sess.AuthTime, now)
}

func authAgeExceeded(maxAge *int64, authTime, now int64) bool {
	return maxAge != nil && *maxAge > 0 && now-authTime > *maxAge
}

func redirectOrigin(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func localErrorStep(code, desc string) AuthorizationStep {
	return AuthorizationStep{
		Kind:             StepLocalError,
		ErrorCode:        code,
		ErrorDescription: desc,
		HTTPStatus:       400,
	}
}

func redirectErrorStep(uri, state, code, desc string) AuthorizationStep {
	return AuthorizationStep{
		Kind:             StepRedirectError,
		RedirectURI:      uri,
		State:            state,
		ErrorCode:        code,
		ErrorDescription: desc,
	}
}

// checkAccountGrant 在确定主体后和签码事务内分别核对，禁止共享身份获取离线授权。
func checkAccountGrant(ctx context.Context, st *dao.Store, u model.User, clientID, scope string) error {
	if u.Policy.Personal() {
		return nil
	}
	if !u.Policy.Shared() || !model.IsScopeSubset(scope, "openid profile") {
		return ErrForbidden
	}
	ok, err := st.AccountClientAllowed(ctx, u.ID, clientID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}
