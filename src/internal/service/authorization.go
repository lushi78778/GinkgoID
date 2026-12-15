package service

// 决定一次 OIDC 授权接下来要登录、补邮箱、询问同意，还是返回授权结果。
// 先确认登记回调，再判断交互条件。跨请求的进度进入短期流程，最终签发前重新读取会话、策略和同意。

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
)

const maxConcurrentFlowCookies = 32

// AuthorizationService 实现 OIDC Authorization Code Flow 校验、交互流程编排、同意证据与授权撤回。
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
	if err != nil && !errors.Is(err, dao.ErrNotFound) {
		return AuthorizationStep{}, err
	}
	if err != nil || client.DisabledAt != nil {
		return localErrorStep("invalid_request", "客户端不存在或已停用"), nil
	}
	if !hasRedirectURI(client.RedirectURIs, in.RedirectURI) || !s.rt.isRedirectHostAllowed(in.RedirectURI) {
		return localErrorStep("invalid_request", "redirect_uri 未登记或不在允许主机清单内"), nil
	}
	// Core §3.1.2.6：不支持的 response_mode 禁止重定向回回调地址。
	if in.ResponseMode != "" && in.ResponseMode != "query" {
		return localErrorStep("invalid_request", "不支持的 response_mode"), nil
	}

	// 任何可回跳错误都可能携带 state，必须先检查长度，避免在其他参数出错时回显超限内容。
	if in.State == "" || len(in.State) > 512 {
		return redirectErrorStep(in.RedirectURI, "", "invalid_request", "state 缺失或过长"), nil
	}
	if in.ResponseType == "" {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "缺少 response_type 参数"), nil
	}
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
	if !allowsScope(client.AuthorizedScope, in.Scope) {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_scope", "请求超出应用获批的授权范围"), nil
	}
	if in.CodeChallengeMethod != "S256" || !oidc.ValidateCodeChallenge(in.CodeChallenge) {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "必须使用合法的 PKCE S256 code_challenge"), nil
	}
	if (s.rt.opts.RequireNonce && in.Nonce == "") || len(in.Nonce) > 512 {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "nonce 缺失或过长"), nil
	}
	prompts, err := parsePromptTokens(in.Prompt)
	if err != nil {
		return redirectErrorStep(in.RedirectURI, in.State, "invalid_request", "prompt 参数非法"), nil
	}
	maxAge, err := parseMaxAge(in.MaxAge)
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
		if err := checkAccountGrant(ctx, s.rt.root, user, client.ID, effectiveScope); err != nil {
			if errors.Is(err, ErrForbidden) {
				return redirectErrorStep(in.RedirectURI, in.State, "access_denied", "账号无权访问此应用"), nil
			}
			return AuthorizationStep{}, err
		}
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
		if errors.Is(err, ErrForbidden) {
			return redirectErrorStep(in.RedirectURI, in.State, "access_denied", "当前账号不允许访问该应用"), nil
		}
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

	if err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		// 与插入共用写事务，浏览器查询故障不能悄悄降级为无绑定流程。
		var browserIDPtr *int64
		if nextKind != StepResume && in.BrowserCredential != "" {
			b, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
			if err != nil && !errors.Is(err, dao.ErrNotFound) {
				return err
			}
			if err == nil && b.ExpiresAt > s.rt.nowUnix() {
				browserIDPtr = &b.ID
			}
		}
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
	now := s.rt.nowUnix()
	flow, err := pendingFlow(ctx, s.rt.root, in.Tx, in.FlowCookie, now)
	if err != nil {
		return AuthorizationStep{}, err
	}
	client, err := s.flowClient(ctx, s.rt.root, flow)
	if err != nil {
		return AuthorizationStep{}, err
	}
	if client.NoticeVersion != flow.NoticeVersion || s.rt.opts.PrivacyPolicyVersion != flow.PolicyVersion {
		return AuthorizationStep{}, ErrFlowUnavailable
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

	if err := checkAccountGrant(ctx, s.rt.root, user, client.ID, flow.Scope); err != nil {
		if errors.Is(err, ErrForbidden) {
			return s.finishFlowWithError(ctx, flow, "access_denied", "账号无权访问此应用")
		}
		return AuthorizationStep{}, err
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
	var policyDenied bool
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		txNow := s.rt.nowUnix()
		// 只读预检之后，应用可能暂停、会话可能退出、策略也可能改变。
		// 拿到写事务后按当前状态重查，将结束流程与写入授权码一起提交。
		freshFlow, err := pendingFlow(ctx, tx, in.Tx, in.FlowCookie, txNow)
		if err != nil {
			return err
		}
		if freshFlow.BrowserID == nil || *freshFlow.BrowserID != browser.ID {
			return ErrFlowUnavailable
		}
		txClient, err := s.flowClient(ctx, tx, freshFlow)
		if err != nil {
			return err
		}
		if txClient.NoticeVersion != freshFlow.NoticeVersion {
			return ErrFlowUnavailable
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
		if err := checkAccountGrant(ctx, tx, txUser, txClient.ID, flow.Scope); err != nil {
			if errors.Is(err, ErrForbidden) {
				policyDenied = true
				return finishPendingFlow(ctx, tx, flow.ID, txNow)
			}
			return err
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, txUser.ID, txClient.AllowedEmailDomains); err != nil {
			if errors.Is(err, ErrEmailNotAllowed) {
				if err := finishPendingFlow(ctx, tx, flow.ID, txNow); err != nil {
					return err
				}
				// 返回 nil 才能提交已结束的流程。事务成功后由外层把拒绝结果送回 RP。
				policyDenied = true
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
		if err := finishPendingFlow(ctx, tx, flow.ID, txNow); err != nil {
			return err
		}
		if err := tx.SaveAuthEvent(ctx, txUser.Subject, model.LoginEvent{Method: "authorize", Result: "ok", ClientID: txClient.ID}, txNow); err != nil {
			return err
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
	if policyDenied {
		step := redirectErrorStep(flow.RedirectURI, flow.State, "access_denied", "账号不满足目标站点准入策略")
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
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		n, err := tx.BindFlowBrowser(ctx, flowID, browserID, now)
		if err != nil || n == 1 {
			return err
		}
		flow, err := pendingFlow(ctx, tx, in.Tx, in.FlowCookie, now)
		if err != nil {
			return err
		}
		if flow.BrowserID == nil || *flow.BrowserID != browserID {
			return ErrFlowUnavailable
		}
		return nil
	})
}

func (s *AuthorizationService) finishFlowWithError(ctx context.Context, flow model.AuthorizationRequest, code, description string) (AuthorizationStep, error) {
	err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		// 等待写锁期间站点可能已停用或移除回调，错误回跳也必须复核。
		if _, err := s.flowClient(ctx, tx, flow); err != nil {
			return err
		}
		return finishPendingFlow(ctx, tx, flow.ID, s.rt.nowUnix())
	})
	if err != nil {
		return AuthorizationStep{}, err
	}
	step := redirectErrorStep(flow.RedirectURI, flow.State, code, description)
	step.ClearFlowCookie = true
	return step, nil
}

// parseMaxAge 解析可选非负十进制整数 max_age 参数，拒绝过大或格式错误。
func parseMaxAge(raw string) (*int64, error) {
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

// finishPendingFlow 要求本事务取得唯一的结束权。零行意味着流程已经结束或到期，不能继续签码或确认拒绝。
func finishPendingFlow(ctx context.Context, tx *dao.Store, id, now int64) error {
	n, err := tx.FinishFlow(ctx, id, now)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrFlowUnavailable
	}
	return nil
}

// pendingFlow 统一检查双凭据和存活期。调用者仍需按交互方式核实浏览器、会话和客户端权限。
func pendingFlow(ctx context.Context, st *dao.Store, handle, cookie string, now int64) (model.AuthorizationRequest, error) {
	if !model.ValidateBase64URL32(handle) || !model.ValidateBase64URL32(cookie) {
		return model.AuthorizationRequest{}, ErrFlowUnavailable
	}
	flow, err := st.FlowByHash(ctx, model.HashCredential(handle), model.HashCredential(cookie))
	if err != nil && !errors.Is(err, dao.ErrNotFound) {
		return model.AuthorizationRequest{}, err
	}
	if err != nil || !flow.PendingAt(now) {
		return model.AuthorizationRequest{}, ErrFlowUnavailable
	}
	return flow, nil
}

// 老版本和管理 API 创建的客户端可没有单独的范围上限。空值仍受协议范围及用户同意约束。
func allowsScope(limit, requested string) bool {
	return limit == "" || model.IsScopeSubset(requested, limit)
}

// flowClient 按当前登记资料校验已有流程。失效时留在 OP，不向旧地址回传授权结果。
func (s *AuthorizationService) flowClient(ctx context.Context, st *dao.Store, flow model.AuthorizationRequest) (model.Client, error) {
	client, err := st.ClientByID(ctx, flow.ClientID)
	if err != nil && !errors.Is(err, dao.ErrNotFound) {
		return model.Client{}, err
	}
	if err != nil || client.DisabledAt != nil || !hasRedirectURI(client.RedirectURIs, flow.RedirectURI) ||
		!s.rt.isRedirectHostAllowed(flow.RedirectURI) || !allowsScope(client.AuthorizedScope, flow.Scope) {
		return model.Client{}, ErrFlowUnavailable
	}
	return client, nil
}
