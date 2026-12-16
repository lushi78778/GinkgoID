package service

import (
	"context"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// InspectAuthorization 读取已绑定浏览器的授权上下文及同意修订号，用于渲染登录、注册或同意页。
func (s *AuthorizationService) InspectAuthorization(ctx context.Context, in FlowInput) (FlowView, error) {
	now := s.rt.nowUnix()
	flow, err := pendingFlow(ctx, s.rt.root, in.Tx, in.FlowCookie, now)
	if err != nil {
		return FlowView{}, err
	}
	if flow.Prompt == "none" {
		return FlowView{}, ErrFlowUnavailable
	}
	client, err := s.flowClient(ctx, s.rt.root, flow)
	if err != nil {
		return FlowView{}, err
	}
	if client.NoticeVersion != flow.NoticeVersion || s.rt.opts.PrivacyPolicyVersion != flow.PolicyVersion {
		return FlowView{}, ErrFlowUnavailable
	}

	var revision int64
	if in.SessionCredential != "" || in.BrowserCredential != "" {
		sess, user, browser, sErr := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, false)
		if sErr != nil {
			return FlowView{}, sErr
		}
		if flow.BrowserID == nil || *flow.BrowserID != browser.ID {
			return FlowView{}, ErrFlowUnavailable
		}
		if flowNeedsReauth(flow, sess, now) {
			return FlowView{}, ErrUnauthenticated
		}
		if err := checkAccountGrant(ctx, s.rt.root, user, client.ID, flow.Scope); err != nil {
			if !errors.Is(err, ErrForbidden) {
				return FlowView{}, err
			}
			// 只将已绑定浏览器的准入拒绝回传，写事务内再次核对回调。
			step, err := s.finishFlowWithError(ctx, flow, "access_denied", "账号不满足目标站点准入策略")
			if err != nil {
				return FlowView{}, err
			}
			return FlowView{Denial: &step}, nil
		}
		if c, cErr := s.rt.root.ConsentByPair(ctx, user.ID, client.ID); cErr == nil {
			revision = c.Revision
		} else if !errors.Is(cErr, dao.ErrNotFound) {
			// 只有确实没有同意记录时，页面才可以使用初始修订号。
			return FlowView{}, cErr
		}
	}

	onlineScope := model.RemoveScope(flow.Scope, "offline_access")
	offerOffline := s.rt.opts.EnableOfflineAccess && model.HasScope(flow.Scope, "offline_access")
	return FlowView{
		Tx:               in.Tx,
		ClientID:         client.ID,
		ClientName:       client.Name,
		ClientPurpose:    client.Purpose,
		ClientContact:    client.Contact,
		ClientPrivacyURL: client.PrivacyPolicyURL,
		RedirectOrigin:   redirectOrigin(flow.RedirectURI),
		SeparateHandler:  client.SeparateHandler,
		NoticeVersion:    client.NoticeVersion,
		PolicyVersion:    flow.PolicyVersion,
		ConsentRevision:  revision,
		RequestedScope:   flow.Scope,
		OnlineScope:      onlineScope,
		OfferOffline:     offerOffline,
		ExpiresAt:        flow.ExpiresAt,
	}, nil
}

// DecideConsent 复核会话、版本与修订号，按用户决定记录同意证据并签发授权码，或拒绝并关闭流程。
func (s *AuthorizationService) DecideConsent(ctx context.Context, in ConsentInput) (AuthorizationStep, error) {
	if !model.ValidateBase64URL32(in.Tx) || !model.ValidateBase64URL32(in.FlowCookie) {
		return AuthorizationStep{}, ErrFlowUnavailable
	}
	if in.Decision != "allow" && in.Decision != "deny" {
		return AuthorizationStep{}, ErrInvalidInput
	}
	rawCode, err := s.rt.randBase64URL(32)
	if err != nil {
		return AuthorizationStep{}, err
	}
	onlineEventID, err := s.rt.randBytes16()
	if err != nil {
		return AuthorizationStep{}, err
	}
	offlineEventID, err := s.rt.randBytes16()
	if err != nil {
		return AuthorizationStep{}, err
	}

	var step AuthorizationStep
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		flow, err := pendingFlow(ctx, tx, in.Tx, in.FlowCookie, now)
		if err != nil {
			return err
		}
		if flow.Prompt == "none" {
			return ErrFlowUnavailable
		}
		client, err := s.flowClient(ctx, tx, flow)
		if err != nil {
			return err
		}
		sess, user, browser, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, now, false)
		if err != nil {
			return err
		}
		if flow.BrowserID == nil || *flow.BrowserID != browser.ID {
			return ErrFlowUnavailable
		}
		if flowNeedsReauth(flow, sess, now) {
			return ErrUnauthenticated
		}
		if err := checkAccountGrant(ctx, tx, user, client.ID, flow.Scope); err != nil {
			if errors.Is(err, ErrForbidden) {
				if err := finishPendingFlow(ctx, tx, flow.ID, now); err != nil {
					return err
				}
				step = redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "账号不满足目标站点准入策略")
				step.ClearFlowCookie = true
				return nil
			}
			return err
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, user.ID, client.AllowedEmailDomains); err != nil {
			if errors.Is(err, ErrEmailNotAllowed) {
				if err := finishPendingFlow(ctx, tx, flow.ID, now); err != nil {
					return err
				}
				step = redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "邮箱域不满足目标站点准入策略")
				step.ClearFlowCookie = true
				return nil
			}
			return err
		}

		// 复核告知版本、OP 规则版本与授权修订号，防旧表单重放。
		var curRevision int64
		var existingConsent *model.Consent
		if c, cErr := tx.ConsentByPair(ctx, user.ID, client.ID); cErr == nil {
			curRevision = c.Revision
			existingConsent = &c
		} else if !errors.Is(cErr, dao.ErrNotFound) {
			return cErr
		}
		if client.NoticeVersion != flow.NoticeVersion ||
			client.NoticeVersion != in.SnapshotNoticeVer ||
			s.rt.opts.PrivacyPolicyVersion != flow.PolicyVersion ||
			s.rt.opts.PrivacyPolicyVersion != in.SnapshotPolicyVer ||
			curRevision != in.SnapshotRevision ||
			flow.Scope != in.SnapshotScope {
			return ErrConsentChanged
		}

		if err := finishPendingFlow(ctx, tx, flow.ID, now); err != nil {
			return err
		}

		if in.Decision == "deny" {
			if err := tx.SaveAuthEvent(ctx, user.Subject, model.LoginEvent{Method: "consent", Result: "denied", ClientID: client.ID}, now); err != nil {
				return err
			}
			step = redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "用户拒绝了授权请求")
			step.ClearFlowCookie = true
			return nil
		}

		onlineScope := model.RemoveScope(flow.Scope, "offline_access")
		mergedOnline := onlineScope
		if existingConsent != nil && existingConsent.Scope != "" &&
			existingConsent.NoticeVersion == client.NoticeVersion &&
			existingConsent.PolicyVersion == flow.PolicyVersion && allowsScope(client.AuthorizedScope, existingConsent.Scope) {
			mergedOnline = model.MergeScopes(existingConsent.Scope, onlineScope)
		}
		grantedAt := now
		un, err := tx.UpsertConsent(ctx, model.Consent{
			UserID:        user.ID,
			ClientID:      client.ID,
			Scope:         mergedOnline,
			NoticeVersion: client.NoticeVersion,
			PolicyVersion: flow.PolicyVersion,
			GrantedAt:     &grantedAt,
		}, curRevision)
		if err != nil {
			return err
		}
		if un != 1 {
			return ErrConsentChanged
		}

		grantedScope := onlineScope
		var offlineEventRef []byte
		if s.rt.opts.EnableOfflineAccess && model.HasScope(flow.Scope, "offline_access") && in.OfflineDecision == "allow" {
			grantedScope = model.MergeScopes(onlineScope, "offline_access")
			offlineEventRef = offlineEventID[:]
			if err := s.insertRPOfflineEvent(ctx, tx, offlineEventID, user.PrivacySubject, client, grantedScope, now); err != nil {
				return err
			}
		}
		if err := s.insertRPOnlineEvent(ctx, tx, onlineEventID, user.PrivacySubject, client, onlineScope, now); err != nil {
			return err
		}

		if err := tx.SaveAuthEvent(ctx, user.Subject, model.LoginEvent{Method: "consent", Result: "ok", ClientID: client.ID}, now); err != nil {
			return err
		}
		if err := tx.InsertCode(ctx, model.AuthorizationCode{
			CodeHash:              model.HashCredential(rawCode),
			ClientID:              client.ID,
			UserID:                user.ID,
			SessionID:             sess.ID,
			RedirectURI:           flow.RedirectURI,
			Scope:                 grantedScope,
			Nonce:                 flow.Nonce,
			CodeChallenge:         flow.CodeChallenge,
			OfflineConsentEventID: offlineEventRef,
			AuthTime:              sess.AuthTime,
			CreatedAt:             now,
			ExpiresAt:             now + model.AuthorizationCodeTTL,
		}); err != nil {
			return err
		}

		browserExp := now + model.BrowserCookieTTL
		if _, err := tx.TouchBrowser(ctx, browser.ID, browserExp); err != nil {
			return err
		}
		step = AuthorizationStep{
			Kind:             StepRedirectCode,
			RedirectURI:      flow.RedirectURI,
			Code:             rawCode,
			State:            flow.State,
			ClearFlowCookie:  true,
			BrowserExpiresAt: browserExp,
		}
		return nil
	})
	if err != nil {
		return AuthorizationStep{}, err
	}
	return step, nil
}

// ListActiveConsents 列出当前会话用户已授权且仍有效的 RP 摘要，用于账户页展示。
func (s *AuthorizationService) ListActiveConsents(ctx context.Context, credential, browserCredential string) ([]UserConsentView, error) {
	now := s.rt.nowUnix()
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, credential, browserCredential, now, false)
	if err != nil {
		return nil, err
	}
	if !user.Policy.Personal() {
		return nil, nil
	}
	items, err := s.rt.root.ListActiveUserConsents(ctx, user.ID, now)
	if err != nil {
		return nil, err
	}
	out := make([]UserConsentView, 0, len(items))
	for _, it := range items {
		out = append(out, UserConsentView{
			ClientID:         it.ClientID,
			ClientName:       it.ClientName,
			OnlineScope:      it.OnlineScope,
			GrantedAt:        it.GrantedAt,
			HasActiveOffline: it.HasActiveOffline,
		})
	}
	return out, nil
}

// RevokeClientConsent 按在线会话或 CLI 办理编号撤回用户对指定 RP 的在线与离线授权，支持人工办理编号幂等重试。
func (s *AuthorizationService) RevokeClientConsent(ctx context.Context, in RevokeConsentInput) error {
	if in.ClientID == "" {
		return ErrInvalidInput
	}
	eventID, err := s.rt.randBytes16()
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		if in.RequestID != "" {
			done, err := tx.ConsentEventExistsByRequestID(ctx, in.RequestID)
			if err != nil {
				return err
			}
			if done {
				return nil
			}
		}

		var user model.User
		if in.Subject != "" {
			u, err := tx.UserBySubject(ctx, in.Subject)
			if errors.Is(err, dao.ErrNotFound) {
				return ErrInvalidInput
			}
			if err != nil {
				return err
			}
			user = u
		} else {
			_, u, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, now, false)
			if err != nil {
				return err
			}
			if !u.Policy.Personal() {
				return ErrForbidden
			}
			user = u
		}

		return s.revokePair(ctx, tx, user, in.ClientID, in.RequestID, eventID, now)
	})
}

// revokePair 在调用方事务内撤回同意和派生凭据，统一网页与运维处置语义。
func (s *AuthorizationService) revokePair(ctx context.Context, tx *dao.Store, user model.User, clientID, requestID string, eventID [16]byte, now int64) error {
	client, err := tx.ClientByID(ctx, clientID)
	if errors.Is(err, dao.ErrNotFound) {
		return ErrClientNotFound
	}
	if err != nil {
		return err
	}

	var curRev int64
	if c, cErr := tx.ConsentByPair(ctx, user.ID, client.ID); cErr == nil {
		curRev = c.Revision
	} else if !errors.Is(cErr, dao.ErrNotFound) {
		return cErr
	}
	if _, err := tx.UpsertConsent(ctx, model.Consent{
		UserID:        user.ID,
		ClientID:      client.ID,
		Scope:         "",
		NoticeVersion: client.NoticeVersion,
		PolicyVersion: s.rt.opts.PrivacyPolicyVersion,
		GrantedAt:     nil,
	}, curRev); err != nil {
		return err
	}
	if _, err := tx.InvalidateUserClientCodes(ctx, user.ID, client.ID, now); err != nil {
		return err
	}
	sel := model.TokenSelector{PairUserID: &user.ID, PairClientID: &client.ID}
	if err := tx.RevokeGrantTokens(ctx, sel, now); err != nil {
		return err
	}

	keyVer, subMAC := s.rt.subjectMACActive(user.PrivacySubject)
	cid := client.ID
	nver := client.NoticeVersion
	var reqID *string
	if requestID != "" {
		r := requestID
		reqID = &r
	}
	retain := model.ConsentEventRetainShort
	if client.SeparateHandler {
		retain = model.ConsentEventRetainLong
	}
	return tx.InsertConsentEvent(ctx, model.ConsentEvent{
		ID:                    eventID,
		KeyVersion:            keyVer,
		SubjectMAC:            subMAC,
		EventType:             model.ConsentEventRPWithdraw,
		ClientID:              &cid,
		NoticeVersion:         &nver,
		PolicyVersion:         s.rt.opts.PrivacyPolicyVersion,
		NoticeSnapshotJSON:    buildConsentSnapshotJSON(map[string]any{"action": "withdraw", "client_name": client.Name}),
		RequestID:             reqID,
		RetainOnAccountDelete: client.SeparateHandler,
		OccurredAt:            now,
		RetainUntil:           now + retain,
	})
}

var errAuthorizationReauthRequired = errors.New("签发授权码前需要重新认证")
