package handler

// 承接标准协议端点，将 HTTP 参数转成授权和令牌服务所需的输入。
// 入口区分浏览器跳转与 RP 后端调用。只有授权服务接受过的回调地址才能接收授权结果。

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// Discovery 返回 OIDC Discovery 元数据文档（忽略请求 Host，始终使用配置的 issuer），见 OIDC Discovery §3–§4。
func (h *Handler) Discovery(w http.ResponseWriter, _ *http.Request) {
	scopes := []string{"openid", "profile"}
	grants := []string{"authorization_code"}
	if h.cfg.EnableOfflineAccess {
		scopes = append(scopes, "offline_access")
		grants = append(grants, "refresh_token")
	}
	doc := map[string]any{
		"issuer":                                         h.cfg.Issuer,
		"authorization_endpoint":                         h.cfg.Issuer + "/authorize",
		"token_endpoint":                                 h.cfg.Issuer + "/token",
		"revocation_endpoint":                            h.cfg.Issuer + "/revoke",
		"userinfo_endpoint":                              h.cfg.Issuer + "/userinfo",
		"jwks_uri":                                       h.cfg.Issuer + "/jwks.json",
		"scopes_supported":                               scopes,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          grants,
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"RS256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":     []string{"client_secret_basic"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
		"claims_supported":                               []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username"},
		"claims_parameter_supported":                     false,
		"request_parameter_supported":                    false,
		"request_uri_parameter_supported":                false,
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, false, doc)
}

// JWKS 返回用于 ID Token 验签的公开 RSA JWK 集合，见 RFC 7517 §5。
func (h *Handler) JWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, false, h.cfg.JWKS)
}

// Authorize 接受查询参数或 POST 表单。POST 的会话检查推迟到 GET 续接。
func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	var q map[string]string
	var err error
	var sessCred, browserCred string
	fromPost := r.Method == http.MethodPost
	if fromPost {
		if r.URL.RawQuery != "" {
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "授权 POST 参数须放在表单中")
			return
		}
		q, err = parseURLEncodedForm(w, r)
	} else {
		q, err = parseSingleQuery(r)
		sessCred, _ = singleCookieValue(r, cookieSession)
		browserCred, _ = singleCookieValue(r, cookieBrowser)
	}
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "请求参数包含重复项或编码非法")
		return
	}

	rlKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	step, err := h.cfg.Services.Authorization.StartAuthorization(r.Context(), service.AuthorizationInput{
		ResponseType:        q["response_type"],
		ResponseMode:        q["response_mode"],
		ClientID:            q["client_id"],
		RedirectURI:         q["redirect_uri"],
		Scope:               q["scope"],
		CodeChallenge:       q["code_challenge"],
		CodeChallengeMethod: q["code_challenge_method"],
		State:               q["state"],
		Nonce:               q["nonce"],
		Prompt:              q["prompt"],
		MaxAge:              q["max_age"],
		Display:             q["display"],
		IDTokenHint:         q["id_token_hint"],
		RequestParam:        q["request"],
		RequestURIParam:     q["request_uri"],
		RegistrationParam:   q["registration"],
		SessionCredential:   sessCred,
		BrowserCredential:   browserCred,
		FlowCookieCount:     countFlowCookies(r),
		DeferSessionCheck:   fromPost,
		RateLimitKey:        rlKey,
	})
	if err != nil {
		h.logger.Error("处理 /authorize 失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		return
	}
	h.applyAuthorizationStep(w, r, step, "")
}

// AuthorizeResume 在登录或邮箱验证完成后经 GET /authorize/resume?tx=... 续接流程，见技术文档 §6.5。
func (h *Handler) AuthorizeResume(w http.ResponseWriter, r *http.Request) {
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx := q["tx"]
	if !model.ValidateBase64URL32(tx) {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程句柄无效")
		return
	}
	flowCookie, ok := singleCookieValue(r, cookieFlowPrefix+tx)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "缺少授权流程 Cookie")
		return
	}
	sessCred, _ := singleCookieValue(r, cookieSession)
	browserCred, _ := singleCookieValue(r, cookieBrowser)

	step, err := h.cfg.Services.Authorization.AdvanceAuthorization(r.Context(), service.FlowInput{
		Tx:                tx,
		FlowCookie:        flowCookie,
		SessionCredential: sessCred,
		BrowserCredential: browserCred,
	})
	if errors.Is(err, service.ErrFlowUnavailable) {
		clearHostCookie(w, cookieFlowPrefix+tx)
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程已失效或已结束")
		return
	}
	if err != nil {
		h.logger.Error("续接授权流程失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		return
	}
	h.applyAuthorizationStep(w, r, step, tx)
}

func (h *Handler) applyAuthorizationStep(w http.ResponseWriter, r *http.Request, step service.AuthorizationStep, existingTx string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if step.Tx != "" && step.FlowCookie != "" {
		h.setHostCookie(w, cookieFlowPrefix+step.Tx, step.FlowCookie, step.FlowExpiresAt)
	}
	if step.ClearFlowCookie && existingTx != "" {
		clearHostCookie(w, cookieFlowPrefix+existingTx)
	}
	if step.BrowserExpiresAt > 0 {
		if bCred, ok := singleCookieValue(r, cookieBrowser); ok {
			h.setHostCookie(w, cookieBrowser, bCred, step.BrowserExpiresAt)
		}
	}

	switch step.Kind {
	case service.StepLocalError:
		status := step.HTTPStatus
		if status == 0 {
			status = http.StatusBadRequest
		}
		h.renderLocalError(w, status, step.ErrorCode, step.ErrorDescription)
	case service.StepRedirectError:
		loc := buildCallbackLocation(step.RedirectURI, map[string]string{
			"error": step.ErrorCode,
			"state": step.State,
			"iss":   h.cfg.Issuer,
		})
		http.Redirect(w, r, loc, http.StatusSeeOther)
	case service.StepRedirectCode:
		loc := buildCallbackLocation(step.RedirectURI, map[string]string{
			"code":  step.Code,
			"state": step.State,
			"iss":   h.cfg.Issuer,
		})
		http.Redirect(w, r, loc, http.StatusSeeOther)
	case service.StepResume:
		http.Redirect(w, r, "/authorize/resume?tx="+url.QueryEscape(step.Tx), http.StatusSeeOther)
	case service.StepNeedLogin:
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(step.Tx), http.StatusSeeOther)
	case service.StepNeedEmail:
		http.Redirect(w, r, "/account/email?tx="+url.QueryEscape(step.Tx), http.StatusSeeOther)
	case service.StepNeedConsent:
		http.Redirect(w, r, "/consent?tx="+url.QueryEscape(step.Tx), http.StatusSeeOther)
	default:
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "未知的授权状态")
	}
}

func buildCallbackLocation(baseURI string, params map[string]string) string {
	u, err := url.Parse(baseURI)
	if err != nil {
		return baseURI
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Token 处理 POST /token 授权码兑换与刷新令牌轮换，见 RFC 6749 §2.3.1、§4.1.3、§5、§6 与技术文档 §6.3。
func (h *Handler) Token(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	// 拒绝表单携带 client_secret 混用认证方式。
	if _, hasSecret := form["client_secret"]; hasSecret {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}

	clientID, clientSecret, ok := parseBasicClientAuth(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="ginkgoid-token"`)
		writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "invalid_client"})
		return
	}
	if formCID, hasCID := form["client_id"]; hasCID && formCID != clientID {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}

	switch form["grant_type"] {
	case "authorization_code":
		res, err := h.cfg.Services.Token.ExchangeCode(r.Context(), service.CodeInput{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Code:         form["code"],
			RedirectURI:  form["redirect_uri"],
			CodeVerifier: form["code_verifier"],
		})
		h.writeTokenOutcome(w, res, err)
	case "refresh_token":
		scopeVal, hasScope := form["scope"]
		res, err := h.cfg.Services.Token.RotateRefreshToken(r.Context(), service.RefreshInput{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RefreshToken: form["refresh_token"],
			Scope:        scopeVal,
			HasScope:     hasScope,
		})
		h.writeTokenOutcome(w, res, err)
	default:
		if form["grant_type"] == "" {
			writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
			return
		}
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (h *Handler) writeTokenOutcome(w http.ResponseWriter, res service.TokenResult, err error) {
	if err == nil {
		writeJSON(w, http.StatusOK, true, res)
		return
	}
	switch {
	case errors.Is(err, service.ErrInvalidClient):
		w.Header().Set("WWW-Authenticate", `Basic realm="ginkgoid-token"`)
		writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "invalid_client"})
	case errors.Is(err, service.ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
	case errors.Is(err, service.ErrInvalidGrant), errors.Is(err, service.ErrTokenReused):
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_grant"})
	case errors.Is(err, service.ErrInvalidScope):
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_scope"})
	case errors.Is(err, service.ErrUnsupportedGrantType):
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "unsupported_grant_type"})
	default:
		h.logger.Error("处理 /token 内部错误", "err", err)
		writeJSON(w, http.StatusInternalServerError, true, map[string]string{"error": "server_error"})
	}
}

// parseBasicClientAuth 按 RFC 6749 §2.3.1 与附录 B 解析单值 Basic Authorization 头并分别做 form 解码。
func parseBasicClientAuth(r *http.Request) (string, string, bool) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return "", "", false
	}
	parts := strings.SplitN(headers[0], " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return "", "", false
	}
	rawID, rawSecret, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", false
	}
	id, err := url.QueryUnescape(rawID)
	if err != nil || id == "" {
		return "", "", false
	}
	secret, err := url.QueryUnescape(rawSecret)
	if err != nil || secret == "" {
		return "", "", false
	}
	return id, secret, true
}

// UserInfo 处理 GET/POST /userinfo，校验单值 Bearer Header 并拒绝查询串或非空 body 携带凭据，见 OIDC Core §5.3 与 RFC 6750。
func (h *Handler) UserInfo(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo", error="invalid_request"`)
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	if r.Method == http.MethodPost {
		var buf [1]byte
		n, err := r.Body.Read(buf[:])
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo", error="invalid_request"`)
			writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
			return
		}
	}

	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) == 0 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if len(authHeaders) > 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo", error="invalid_request"`)
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	parts := strings.SplitN(authHeaders[0], " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" || strings.ContainsAny(parts[1], " \t") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo", error="invalid_request"`)
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}

	res, err := h.cfg.Services.Token.UserInfo(r.Context(), parts[1])
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidAccessToken):
			w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo", error="invalid_token"`)
			writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "invalid_token"})
		case errors.Is(err, service.ErrInsufficientScope):
			w.Header().Set("WWW-Authenticate", `Bearer realm="ginkgoid-userinfo", error="insufficient_scope", scope="openid"`)
			writeJSON(w, http.StatusForbidden, true, map[string]string{"error": "insufficient_scope"})
		default:
			h.logger.Error("处理 /userinfo 内部错误", "err", err)
			writeJSON(w, http.StatusInternalServerError, true, map[string]string{"error": "server_error"})
		}
		return
	}
	writeJSON(w, http.StatusOK, true, res)
}

// Revoke 处理 RFC 7009 POST /revoke，经 client_secret_basic 认证后撤销归属该客户端的访问或刷新令牌。
func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	if _, hasSecret := form["client_secret"]; hasSecret {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	clientID, clientSecret, ok := parseBasicClientAuth(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="ginkgoid-token"`)
		writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "invalid_client"})
		return
	}
	if formCID, hasCID := form["client_id"]; hasCID && formCID != clientID {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	if err := h.cfg.Services.Token.RevokeToken(r.Context(), clientID, clientSecret, form["token"]); err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidClient):
			w.Header().Set("WWW-Authenticate", `Basic realm="ginkgoid-token"`)
			writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "invalid_client"})
		case errors.Is(err, service.ErrInvalidInput):
			writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		default:
			h.logger.Error("处理 /revoke 内部错误", "err", err)
			writeJSON(w, http.StatusInternalServerError, true, map[string]string{"error": "server_error"})
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
}
