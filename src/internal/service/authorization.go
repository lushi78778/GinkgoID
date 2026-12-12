package service

// 决定一次 OIDC 授权接下来要登录、补邮箱、询问同意，还是返回授权结果。
// 先确认登记回调，再判断交互条件。跨请求的进度进入短期流程，最终签发前重新读取会话、策略和同意。

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

const maxConcurrentFlowCookies = 32

// AuthorizationService 实现 OIDC Authorization Code Flow 校验、交互流程编排、同意证据与授权撤回，见技术文档 §6.2、§9.4。
type AuthorizationService struct {
	rt *sharedRuntime
}

// StartAuthorization 验证授权请求；GET 可直接决策，POST 先创建短期流程再评估会话。
func (s *AuthorizationService) StartAuthorization(ctx context.Context, in AuthorizationInput) (AuthorizationStep, error) {
	now := s.rt.nowUnix()
	if in.ClientID == "" || in.RedirectURI == "" {
		return localErrorStep("invalid_request", "缺少 client_id 或 redirect_uri"), nil
	}
	// 回调地址来自外部输入。查到客户端并确认完整 URI 已登记后，才允许向该地址回传结果。
	client, err := s.rt.root.ClientByID(ctx, in.ClientID)
	if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil {
		return localErrorStep("invalid_request", "客户端不存在或已停用"), nil
	}
	if err != nil {
		return AuthorizationStep{}, err
	}
	if !hasRedirectURI(client.RedirectURIs, in.RedirectURI) || !s.isRedirectHostAllowed(in.RedirectURI) {
		return localErrorStep("invalid_request", "redirect_uri 未登记或不在允许主机清单内"), nil
	}
	// Core §3.1.2.6：不支持的 response_mode 禁止重定向回回调地址。
	if in.ResponseMode != "" && in.ResponseMode != "query" {
		return localErrorStep("invalid_request", "不支持的 response_mode"), nil
	}

	// 以下为可信回调上的协议校验。
	if in.RequestParam != "" {
		return redirectErrorStep(in.RedirectURI, in.State, "request_not_supported", "不支持 request 参数"), nil
	}
	if in.RequestURIParam != "" {
		return redirectErrorStep(in.RedirectURI, in.State, "request_uri_not_supported", "不支持 request_uri 参数"), nil
	}
	if in.RegistrationParam != "" {
		return redirectErrorStep(in.RedirectURI, in.State, "registration_not_supported", "不支持 registration 参数"), nil
	}
	if in.IDTokenHint != "" {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "不支持 id_token_hint 参数"), nil
	}
	if in.Display != "" && in.Display != "page" {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "不支持的 display 参数"), nil
	}
	if in.ResponseType != "code" {
		return redirectErrorStep(in.RedirectURI, in.State, "unsupported_response_type", "仅支持 response_type=code"), nil
	}
	if in.Scope == "" {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "缺少 scope 参数"), nil
	}
	rawScopes, err := model.ParseScopeList(in.Scope)
	if err != nil || !slices.Contains(rawScopes, "openid") {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_scope", "scope 格式错误或缺少 openid"), nil
	}
	if client.AuthorizedScope != "" && !model.IsScopeSubset(in.Scope, client.AuthorizedScope) {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_scope", "请求超出应用获批的授权范围"), nil
	}
	if in.CodeChallengeMethod != "S256" || !oidc.ValidateCodeChallenge(in.CodeChallenge) {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "必须使用合法的 PKCE S256 code_challenge"), nil
	}
	if in.State == "" || len(in.State) > 512 {
		return redirectErrorStep(in.RedirectURI, "", "invalid_request", "state 缺失或过长"), nil
	}
	if (s.rt.opts.RequireNonce && in.Nonce == "") || len(in.Nonce) > 512 {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "nonce 缺失或过长"), nil
	}
	prompts, err := parsePromptTokens(in.Prompt)
	if err != nil {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "prompt 参数非法"), nil
	}
	maxAge, err := ParseMaxAge(in.MaxAge)
	if err != nil {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "max_age 参数非法"), nil
	}

	// §6.2：离线能力关闭或未显式带 prompt=consent 时忽略 offline_access。
	allowOffline := s.rt.opts.EnableOfflineAccess && prompts["consent"]
	effectiveScope := model.FilterKnownScopes(rawScopes, allowOffline)
	if in.DeferSessionCheck {
		return s.createAuthorizationFlow(ctx, in, client, effectiveScope, maxAge, StepResume, now)
	}

	onlineScope := model.RemoveScope(effectiveScope, "offline_access")
	wantOffline := model.HasScope(effectiveScope, "offline_access")

	sess, user, _, sessErr := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, true)
	needLogin := false
	needEmail := false
	switch {
	case errors.Is(sessErr, ErrUnauthenticated):
		needLogin = true
	case sessErr != nil:
		return AuthorizationStep{}, sessErr
	case sess.SetupOnly && !prompts["none"]:
		needEmail = true
	case prompts["login"]:
		needLogin = true
	case maxAge != nil && (*maxAge == 0 || authAgeExceeded(maxAge, sess.AuthTime, now)):
		needLogin = true
	case sess.SetupOnly:
		needEmail = true
	}

	if !needLogin && !needEmail {
		emailErr := s.rt.checkUserEmailForClient(ctx, s.rt.root, user.ID, client.AllowedEmailDomains)
		switch {
		case errors.Is(emailErr, ErrEmailRequired):
			needEmail = true
		case errors.Is(emailErr, ErrEmailNotAllowed):
			return redirectErrorStep(in.RedirectURI, in.State, "access_denied", "邮箱域不满足目标站点准入策略"), nil
		case emailErr != nil:
			return AuthorizationStep{}, emailErr
		}
	}

	needConsent := prompts["consent"] || wantOffline
	if !needLogin && !needEmail && !needConsent {
		needConsent, err = s.consentRequired(ctx, s.rt.root, user.ID, client, onlineScope)
		if err != nil {
			return AuthorizationStep{}, err
		}
	}

	// GET 的 prompt=none 不创建流程，直接返回协议错误或当场签码。
	if prompts["none"] {
		if needLogin {
			return redirectErrorStep(in.RedirectURI, in.State, "login_required", "需要用户重新认证"), nil
		}
		if needEmail {
			return redirectErrorStep(in.RedirectURI, in.State, "interaction_required", "需要完成邮箱验证"), nil
		}
		if needConsent {
			return redirectErrorStep(in.RedirectURI, in.State, "consent_required", "需要用户授权同意"), nil
		}
	}

	// 已满足全部认证、邮箱与在线同意且无需离线确认时，直接单事务签发授权码。
	if !needLogin && !needEmail && !needConsent {
		code, browserExp, err := s.issueDirectCode(ctx, in, client.ID, onlineScope, maxAge)
		if errors.Is(err, errAuthorizationReauthRequired) || errors.Is(err, ErrUnauthenticated) {
			if prompts["none"] {
				return redirectErrorStep(in.RedirectURI, in.State, "login_required", "需要用户重新认证"), nil
			}
			return s.createAuthorizationFlow(ctx, in, client, effectiveScope, maxAge, StepNeedLogin, now)
		}
		if errors.Is(err, ErrEmailRequired) {
			if prompts["none"] {
				return redirectErrorStep(in.RedirectURI, in.State, "interaction_required", "需要完成邮箱验证"), nil
			}
			return s.createAuthorizationFlow(ctx, in, client, effectiveScope, maxAge, StepNeedEmail, now)
		}
		if errors.Is(err, ErrEmailNotAllowed) {
			return redirectErrorStep(in.RedirectURI, in.State, "access_denied", "邮箱域不满足目标站点准入策略"), nil
		}
		if errors.Is(err, ErrConsentChanged) {
			if prompts["none"] {
				return redirectErrorStep(in.RedirectURI, in.State, "consent_required", "需要用户授权同意"), nil
			}
			return s.createAuthorizationFlow(ctx, in, client, effectiveScope, maxAge, StepNeedConsent, now)
		}
		if errors.Is(err, ErrClientDisabled) {
			return localErrorStep("invalid_request", "客户端或回调已失效"), nil
		}
		if err != nil {
			return AuthorizationStep{}, err
		}
		return AuthorizationStep{
			Kind:             StepRedirectCode,
			RedirectURI:      in.RedirectURI,
			Code:             code,
			State:            in.State,
			BrowserExpiresAt: browserExp,
		}, nil
	}

	nextKind := StepNeedConsent
	if needLogin {
		nextKind = StepNeedLogin
	} else if needEmail {
		nextKind = StepNeedEmail
	}
	return s.createAuthorizationFlow(ctx, in, client, effectiveScope, maxAge, nextKind, now)
}

func (s *AuthorizationService) createAuthorizationFlow(ctx context.Context, in AuthorizationInput, client model.Client, scope string, maxAge *int64, nextKind AuthorizationStepKind, now int64) (AuthorizationStep, error) {
	if in.FlowCookieCount >= maxConcurrentFlowCookies {
		return redirectErrorStep(in.RedirectURI, in.State, "temporarily_unavailable", "当前浏览器并发授权流程过多"), nil
	}
	if in.RateLimitKey != "" {
		if err := s.rt.checkRateLimit(ctx, "authorize-flow", in.RateLimitKey, 60, 600); err != nil {
			var rlErr *RateLimitError
			if errors.As(err, &rlErr) {
				return redirectErrorStep(in.RedirectURI, in.State, "temporarily_unavailable", "当前网络发起授权流程过于频繁"), nil
			}
			return AuthorizationStep{}, err
		}
	}

	txToken, err := s.rt.randBase64URL(32)
	if err != nil {
		return AuthorizationStep{}, err
	}
	flowCookie, err := s.rt.randBase64URL(32)
	if err != nil {
		return AuthorizationStep{}, err
	}
	flowExp := now + model.FlowTTL

	var browserIDPtr *int64
	if nextKind != StepResume && in.BrowserCredential != "" {
		if b, bErr := s.rt.root.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential)); bErr == nil && b.ExpiresAt > now {
			bID := b.ID
			browserIDPtr = &bID
		}
	}

	if err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		return tx.InsertFlow(ctx, model.AuthorizationRequest{
			TxHash:        model.HashCredential(txToken),
			BrowserHash:   model.HashCredential(flowCookie),
			BrowserID:     browserIDPtr,
			ClientID:      client.ID,
			RedirectURI:   in.RedirectURI,
			Scope:         scope,
			State:         in.State,
			Nonce:         in.Nonce,
			CodeChallenge: in.CodeChallenge,
			NoticeVersion: client.NoticeVersion,
			PolicyVersion: s.rt.opts.PrivacyPolicyVersion,
			Prompt:        in.Prompt,
			MaxAge:        maxAge,
			ExpiresAt:     flowExp,
		})
	}); err != nil {
		return AuthorizationStep{}, err
	}

	return AuthorizationStep{
		Kind:          nextKind,
		Tx:            txToken,
		FlowCookie:    flowCookie,
		FlowExpiresAt: flowExp,
	}, nil
}

// AdvanceAuthorization 在表单 POST、登录或邮箱验证后续接流程，并重新检查授权条件。
func (s *AuthorizationService) AdvanceAuthorization(ctx context.Context, in FlowInput) (AuthorizationStep, error) {
	if !model.ValidateBase64URL32(in.Tx) || !model.ValidateBase64URL32(in.FlowCookie) {
		return AuthorizationStep{}, ErrFlowUnavailable
	}
	now := s.rt.nowUnix()
	flow, err := s.rt.root.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
	if errors.Is(err, store.ErrNotFound) || flow.FinishedAt != nil || flow.ExpiresAt <= now {
		return AuthorizationStep{}, ErrFlowUnavailable
	}
	if err != nil {
		return AuthorizationStep{}, err
	}
	client, err := s.rt.root.ClientByID(ctx, flow.ClientID)
	if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil ||
		!hasRedirectURI(client.RedirectURIs, flow.RedirectURI) || !s.isRedirectHostAllowed(flow.RedirectURI) ||
		client.NoticeVersion != flow.NoticeVersion || s.rt.opts.PrivacyPolicyVersion != flow.PolicyVersion {
		return AuthorizationStep{}, ErrFlowUnavailable
	}
	if err != nil {
		return AuthorizationStep{}, err
	}

	prompts, _ := parsePromptTokens(flow.Prompt)
	interaction := func(kind AuthorizationStepKind, code, description string) (AuthorizationStep, error) {
		if prompts["none"] {
			return s.finishFlowWithError(ctx, flow, code, description)
		}
		return AuthorizationStep{Kind: kind, Tx: in.Tx}, nil
	}
	sess, user, browser, sessErr := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, in.SessionCredential, in.BrowserCredential, now, true)
	if errors.Is(sessErr, ErrUnauthenticated) {
		return interaction(StepNeedLogin, "login_required", "需要用户重新认证")
	}
	if sessErr != nil {
		return AuthorizationStep{}, sessErr
	}
	if flow.BrowserID != nil && *flow.BrowserID != browser.ID {
		return AuthorizationStep{}, ErrFlowUnavailable
	}
	if flow.BrowserID == nil {
		if err := s.bindResumedFlow(ctx, in, flow.ID, browser.ID); err != nil {
			return AuthorizationStep{}, err
		}
	}
	if sess.SetupOnly && !prompts["none"] {
		return interaction(StepNeedEmail, "interaction_required", "需要完成邮箱验证")
	}

	if flowNeedsReauth(flow, sess, now) {
		return interaction(StepNeedLogin, "login_required", "需要用户重新认证")
	}
	if sess.SetupOnly {
		return interaction(StepNeedEmail, "interaction_required", "需要完成邮箱验证")
	}

	emailErr := s.rt.checkUserEmailForClient(ctx, s.rt.root, user.ID, client.AllowedEmailDomains)
	switch {
	case errors.Is(emailErr, ErrEmailRequired):
		return interaction(StepNeedEmail, "interaction_required", "需要完成邮箱验证")
	case errors.Is(emailErr, ErrEmailNotAllowed):
		return s.finishFlowWithError(ctx, flow, "access_denied", "邮箱域不满足目标站点准入策略")
	case emailErr != nil:
		return AuthorizationStep{}, emailErr
	}

	onlineScope := model.RemoveScope(flow.Scope, "offline_access")
	wantOffline := model.HasScope(flow.Scope, "offline_access") && s.rt.opts.EnableOfflineAccess
	needConsent := prompts["consent"] || wantOffline
	if !needConsent {
		needConsent, err = s.consentRequired(ctx, s.rt.root, user.ID, client, onlineScope)
		if err != nil {
			return AuthorizationStep{}, err
		}
	}
	if needConsent {
		return interaction(StepNeedConsent, "consent_required", "需要用户授权同意")
	}

	// 已满足认证、邮箱与在线同意，原子结束流程并签发授权码。
	rawCode, err := s.rt.randBase64URL(32)
	if err != nil {
		return AuthorizationStep{}, err
	}
	eventID, err := s.rt.randBytes16()
	if err != nil {
		return AuthorizationStep{}, err
	}
	var browserExp int64
	var emailDenied bool
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		txNow := s.rt.nowUnix()
		// 只读预检之后，应用可能暂停、会话可能退出、策略也可能改变。
		// 拿到写事务后按当前状态重查，将结束流程与写入授权码一起提交。
		freshFlow, err := tx.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return ErrFlowUnavailable
			}
			return err
		}
		if freshFlow.FinishedAt != nil || freshFlow.ExpiresAt <= txNow || freshFlow.BrowserID == nil || *freshFlow.BrowserID != browser.ID {
			return ErrFlowUnavailable
		}
		txClient, err := tx.ClientByID(ctx, client.ID)
		if errors.Is(err, store.ErrNotFound) || txClient.DisabledAt != nil ||
			!hasRedirectURI(txClient.RedirectURIs, flow.RedirectURI) || !s.isRedirectHostAllowed(flow.RedirectURI) || txClient.NoticeVersion != flow.NoticeVersion {
			return ErrFlowUnavailable
		}
		if err != nil {
			return err
		}
		current, txUser, txBrowser, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, txNow, false)
		if err != nil {
			return err
		}
		if txBrowser.ID != browser.ID {
			return ErrFlowUnavailable
		}
		if flowNeedsReauth(freshFlow, current, txNow) {
			return errAuthorizationReauthRequired
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, txUser.ID, txClient.AllowedEmailDomains); err != nil {
			if errors.Is(err, ErrEmailNotAllowed) {
				n, finishErr := tx.FinishFlow(ctx, flow.ID, txNow)
				if finishErr != nil {
					return finishErr
				}
				if n != 1 {
					return ErrFlowUnavailable
				}
				// 返回 nil 才能提交已结束的流程。事务成功后由外层把拒绝结果送回 RP。
				emailDenied = true
				return nil
			}
			return err
		}
		needsConsent, err := s.consentRequired(ctx, tx, txUser.ID, txClient, onlineScope)
		if err != nil {
			return err
		}
		if needsConsent {
			return ErrFlowUnavailable
		}
		n, err := tx.FinishFlow(ctx, flow.ID, txNow)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrFlowUnavailable
		}
		if err := tx.InsertCode(ctx, model.AuthorizationCode{
			CodeHash:      model.HashCredential(rawCode),
			ClientID:      client.ID,
			UserID:        txUser.ID,
			SessionID:     current.ID,
			RedirectURI:   flow.RedirectURI,
			Scope:         onlineScope,
			Nonce:         flow.Nonce,
			CodeChallenge: flow.CodeChallenge,
			AuthTime:      current.AuthTime,
			CreatedAt:     txNow,
			ExpiresAt:     txNow + model.AuthorizationCodeTTL,
		}); err != nil {
			return err
		}
		if txClient.SeparateHandler {
			if err := s.insertRPOnlineEvent(ctx, tx, eventID, txUser.PrivacySubject, txClient, onlineScope, txNow); err != nil {
				return err
			}
		}
		browserExp = txNow + model.BrowserCookieTTL
		_, err = tx.TouchBrowser(ctx, txBrowser.ID, browserExp)
		return err
	})
	if errors.Is(err, errAuthorizationReauthRequired) || errors.Is(err, ErrUnauthenticated) {
		return interaction(StepNeedLogin, "login_required", "需要用户重新认证")
	}
	if errors.Is(err, ErrEmailRequired) {
		return interaction(StepNeedEmail, "interaction_required", "需要完成邮箱验证")
	}
	if err != nil {
		return AuthorizationStep{}, err
	}
	if emailDenied {
		step := redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "邮箱域不满足目标站点准入策略")
		step.ClearFlowCookie = true
		return step, nil
	}
	return AuthorizationStep{
		Kind:             StepRedirectCode,
		RedirectURI:      flow.RedirectURI,
		Code:             rawCode,
		State:            flow.State,
		ClearFlowCookie:  true,
		BrowserExpiresAt: browserExp,
	}, nil
}

func (s *AuthorizationService) bindResumedFlow(ctx context.Context, in FlowInput, flowID, browserID int64) error {
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		n, err := tx.BindFlowBrowser(ctx, flowID, browserID, now)
		if err != nil || n == 1 {
			return err
		}
		flow, err := tx.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
		if errors.Is(err, store.ErrNotFound) || flow.FinishedAt != nil || flow.ExpiresAt <= now ||
			flow.BrowserID == nil || *flow.BrowserID != browserID {
			return ErrFlowUnavailable
		}
		return err
	})
}

func (s *AuthorizationService) finishFlowWithError(ctx context.Context, flow model.AuthorizationRequest, code, description string) (AuthorizationStep, error) {
	err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		n, err := tx.FinishFlow(ctx, flow.ID, s.rt.nowUnix())
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrFlowUnavailable
		}
		return nil
	})
	if err != nil {
		return AuthorizationStep{}, err
	}
	step := redirectErrorStep(flow.RedirectURI, flow.State, code, description)
	step.ClearFlowCookie = true
	return step, nil
}

// InspectAuthorization 读取已绑定浏览器的授权上下文及同意修订号，用于渲染登录、注册或同意页，见技术文档 §9.2。
func (s *AuthorizationService) InspectAuthorization(ctx context.Context, in FlowInput) (FlowView, error) {
	if !model.ValidateBase64URL32(in.Tx) || !model.ValidateBase64URL32(in.FlowCookie) {
		return FlowView{}, ErrFlowUnavailable
	}
	now := s.rt.nowUnix()
	flow, err := s.rt.root.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
	if errors.Is(err, store.ErrNotFound) || flow.FinishedAt != nil || flow.ExpiresAt <= now || flow.Prompt == "none" {
		return FlowView{}, ErrFlowUnavailable
	}
	if err != nil {
		return FlowView{}, err
	}
	client, err := s.rt.root.ClientByID(ctx, flow.ClientID)
	if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil ||
		client.NoticeVersion != flow.NoticeVersion || s.rt.opts.PrivacyPolicyVersion != flow.PolicyVersion {
		return FlowView{}, ErrFlowUnavailable
	}
	if err != nil {
		return FlowView{}, err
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
		if c, cErr := s.rt.root.ConsentByPair(ctx, user.ID, client.ID); cErr == nil {
			revision = c.Revision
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

// DecideConsent 复核会话、版本与修订号，按用户决定记录同意证据并签发授权码，或拒绝并关闭流程，见技术文档 §9.4。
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
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		flow, err := tx.FlowByHash(ctx, model.HashCredential(in.Tx), model.HashCredential(in.FlowCookie))
		if errors.Is(err, store.ErrNotFound) || flow.FinishedAt != nil || flow.ExpiresAt <= now || flow.Prompt == "none" {
			return ErrFlowUnavailable
		}
		if err != nil {
			return err
		}
		client, err := tx.ClientByID(ctx, flow.ClientID)
		if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil ||
			!hasRedirectURI(client.RedirectURIs, flow.RedirectURI) || !s.isRedirectHostAllowed(flow.RedirectURI) {
			return ErrFlowUnavailable
		}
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
		if err := s.rt.checkUserEmailForClient(ctx, tx, user.ID, client.AllowedEmailDomains); err != nil {
			if errors.Is(err, ErrEmailNotAllowed) {
				_, _ = tx.FinishFlow(ctx, flow.ID, now)
				step = redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "邮箱域不满足目标站点准入策略")
				step.ClearFlowCookie = true
				return nil
			}
			return err
		}

		// 复核告知版本、OP 规则版本与授权修订号，防旧表单重放，见技术文档 §9.4。
		var curRevision int64
		var existingConsent *model.Consent
		if c, cErr := tx.ConsentByPair(ctx, user.ID, client.ID); cErr == nil {
			curRevision = c.Revision
			existingConsent = &c
		} else if !errors.Is(cErr, store.ErrNotFound) {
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

		n, err := tx.FinishFlow(ctx, flow.ID, now)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrFlowUnavailable
		}

		if in.Decision == "deny" {
			step = redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "用户拒绝了授权请求")
			step.ClearFlowCookie = true
			return nil
		}

		onlineScope := model.RemoveScope(flow.Scope, "offline_access")
		mergedOnline := onlineScope
		if existingConsent != nil && existingConsent.Scope != "" &&
			existingConsent.NoticeVersion == client.NoticeVersion &&
			existingConsent.PolicyVersion == flow.PolicyVersion {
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

// ListActiveConsents 列出当前会话用户已授权且仍有效的 RP 摘要，用于账户页展示，见技术文档 §6.5。
func (s *AuthorizationService) ListActiveConsents(ctx context.Context, credential, browserCredential string) ([]UserConsentView, error) {
	now := s.rt.nowUnix()
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, credential, browserCredential, now, false)
	if err != nil {
		return nil, err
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

// RevokeClientConsent 按在线会话或 CLI 办理编号撤回用户对指定 RP 的在线与离线授权，支持人工办理编号幂等重试，见技术文档 §9.4。
func (s *AuthorizationService) RevokeClientConsent(ctx context.Context, in RevokeConsentInput) error {
	if in.ClientID == "" {
		return ErrInvalidInput
	}
	eventID, err := s.rt.randBytes16()
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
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
			if errors.Is(err, store.ErrNotFound) {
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
			user = u
		}

		client, err := tx.ClientByID(ctx, in.ClientID)
		if errors.Is(err, store.ErrNotFound) {
			return ErrClientNotFound
		}
		if err != nil {
			return err
		}

		var curRev int64
		if c, cErr := tx.ConsentByPair(ctx, user.ID, client.ID); cErr == nil {
			curRev = c.Revision
		} else if !errors.Is(cErr, store.ErrNotFound) {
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
		if _, err := tx.RevokeAccessTokens(ctx, sel, now); err != nil {
			return err
		}
		if _, err := tx.RevokeRefreshTokens(ctx, sel, now); err != nil {
			return err
		}

		keyVer, subMAC := s.rt.subjectMACActive(user.PrivacySubject)
		cid := client.ID
		nver := client.NoticeVersion
		var reqID *string
		if in.RequestID != "" {
			r := in.RequestID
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
	})
}

var errAuthorizationReauthRequired = errors.New("签发授权码前需要重新认证")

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
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		client, err := tx.ClientByID(ctx, clientID)
		if errors.Is(err, store.ErrNotFound) || client.DisabledAt != nil ||
			!hasRedirectURI(client.RedirectURIs, in.RedirectURI) {
			return ErrClientDisabled
		}
		if err != nil {
			return err
		}
		sess, user, browser, err := s.rt.verifyActiveSessionInTx(ctx, tx, in.SessionCredential, in.BrowserCredential, now, false)
		if err != nil {
			return err
		}
		if authAgeExceeded(maxAge, sess.AuthTime, now) {
			return errAuthorizationReauthRequired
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

func (s *AuthorizationService) consentRequired(ctx context.Context, st *store.Store, userID int64, client model.Client, onlineScope string) (bool, error) {
	c, err := st.ConsentByPair(ctx, userID, client.ID)
	if errors.Is(err, store.ErrNotFound) {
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

func (s *AuthorizationService) insertRPOnlineEvent(ctx context.Context, tx *store.Store, id [16]byte, subject string, client model.Client, scope string, now int64) error {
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

func (s *AuthorizationService) insertRPOfflineEvent(ctx context.Context, tx *store.Store, id [16]byte, subject string, client model.Client, scope string, now int64) error {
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

func (s *AuthorizationService) isRedirectHostAllowed(rawURI string) bool {
	if len(s.rt.opts.RPRedirectHosts) == 0 {
		return true
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return false
	}
	return slices.Contains(s.rt.opts.RPRedirectHosts, strings.ToLower(u.Hostname()))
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
