package controller

// 承接首页、静态资源、浏览器初始化和登录请求。
// 页面需要知道用户从哪里来。授权流程携带 tx 和专用 Cookie，账户页面则使用浏览器与会话 Cookie。

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// 仅在普通入口检查已有会话，避免截断带 tx 的授权和强制重新认证流程。
func (h *Handler) redirectSignedIn(w http.ResponseWriter, r *http.Request) bool {
	session, ok := singleCookieValue(r, cookieSession)
	browser, hasBrowser := singleCookieValue(r, cookieBrowser)
	if !ok || !hasBrowser {
		return false
	}
	sess, err := h.cfg.Services.Session.ResolveSession(r.Context(), session, browser, false)
	if err != nil {
		return h.renderLookupFailure(w, err, service.ErrUnauthenticated, false)
	}
	dest := "/account"
	if sess.SetupOnly {
		dest = "/account/email"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
	return true
}

// Home 为访客渲染公开首页。
func (h *Handler) Home(w http.ResponseWriter, r *http.Request) {
	if h.redirectSignedIn(w, r) {
		return
	}
	h.renderPage(w, http.StatusOK, "home.html", cspSameOrigin, map[string]any{"Title": "首页", "DemoURL": h.cfg.DemoURL})
}

// Static 提供内嵌的同源样式和脚本。
func (h *Handler) Static(w http.ResponseWriter, r *http.Request) {
	asset, ok := h.assets[r.PathValue("asset")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", asset.contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(asset.body)
}

// BrowserInit 处理同源脚本发起的 POST /browser/init，建立或复用浏览器关联 Cookie。
func (h *Handler) BrowserInit(w http.ResponseWriter, r *http.Request) {
	// 初始化会发放 Cookie，只接受同源脚本发出的初始化请求。
	if !h.checkSameOrigin(r) || singleHeader(r, "X-Ginkgo-Browser-Init") != "1" {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !emptyBody(r) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	existing, _ := singleCookieValue(r, cookieBrowser)
	rlKey, err := h.extractRateLimitKey(r)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	res, err := h.cfg.Services.Session.EnsureBrowserWithRateLimit(r.Context(), existing, rlKey)
	if err != nil {
		if h.writeRateLimitOrBusy(w, err, true, "") {
			return
		}
		h.logger.Error("初始化浏览器关联失败", "err", err)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "temporarily_unavailable", http.StatusServiceUnavailable)
		return
	}
	if res.NewCredential != "" {
		h.setHostCookie(w, cookieBrowser, res.NewCredential, res.ExpiresAt)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// LoginGet 渲染登录页；缺少有效浏览器关联时下发初始化脚本，否则签发绑定浏览器与代数的登录 CSRF。
func (h *Handler) LoginGet(w http.ResponseWriter, r *http.Request) {
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx := q["tx"]
	if tx == "" && q["reauth"] != "1" && h.redirectSignedIn(w, r) {
		return
	}
	var formOrFlowKey string
	if tx != "" {
		if !model.ValidateBase64URL32(tx) {
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程句柄无效")
			return
		}
		fc, ok := singleCookieValue(r, cookieFlowPrefix+tx)
		if !ok {
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "缺少授权流程 Cookie")
			return
		}
		if _, err := h.cfg.Services.Authorization.InspectAuthorization(r.Context(), service.FlowInput{Tx: tx, FlowCookie: fc}); err != nil {
			if h.renderLookupFailure(w, err, service.ErrFlowUnavailable, false) {
				return
			}
			clearHostCookie(w, cookieFlowPrefix+tx)
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
			return
		}
		formOrFlowKey = fc
	}

	bCred, ok := singleCookieValue(r, cookieBrowser)
	if !ok {
		h.renderPage(w, http.StatusOK, "login.html", cspCrossRedirectInit, map[string]any{
			"Title":           "登录",
			"Tx":              tx,
			"NeedBrowserInit": true,
		})
		return
	}
	browser, err := h.cfg.Services.Session.ResolveBrowser(r.Context(), bCred)
	if err != nil {
		if h.renderLookupFailure(w, err, service.ErrUnauthenticated, false) {
			return
		}
		h.renderPage(w, http.StatusOK, "login.html", cspCrossRedirectInit, map[string]any{
			"Title":           "登录",
			"Tx":              tx,
			"NeedBrowserInit": true,
		})
		return
	}
	if formOrFlowKey == "" {
		formOrFlowKey = bCred
	}

	genStr := strconv.FormatInt(browser.Generation, 10)
	loginCSRF := computeCSRF(formOrFlowKey, loginCSRFParts(tx, bCred, genStr)...)
	logoutCSRF := computeCSRF(bCred, "POST", "/logout", genStr)
	h.renderPage(w, http.StatusOK, "login.html", cspCrossRedirectInit, map[string]any{
		"Title":           "登录",
		"Tx":              tx,
		"CSRF":            loginCSRF,
		"LogoutCSRF":      logoutCSRF,
		"BrowserReady":    true,
		"Recovered":       q["recovered"] == "1",
		"PasswordChanged": q["password_changed"] == "1",
	})
}

// LoginPost 处理 POST /login 凭据提交并设置会话 Cookie。
func (h *Handler) LoginPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
		return
	}
	bCred, ok := singleCookieValue(r, cookieBrowser)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "缺少浏览器关联 Cookie")
		return
	}
	browser, err := h.cfg.Services.Session.ResolveBrowser(r.Context(), bCred)
	if err != nil {
		if h.renderLookupFailure(w, err, service.ErrUnauthenticated, false) {
			return
		}
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "浏览器关联已过期")
		return
	}

	tx := form["tx"]
	var formOrFlowKey, flowCookie string
	if tx != "" {
		if !model.ValidateBase64URL32(tx) {
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程句柄无效")
			return
		}
		fc, ok := singleCookieValue(r, cookieFlowPrefix+tx)
		if !ok {
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "缺少授权流程 Cookie")
			return
		}
		flowCookie = fc
		formOrFlowKey = fc
	} else {
		formOrFlowKey = bCred
	}

	genStr := strconv.FormatInt(browser.Generation, 10)
	parts := loginCSRFParts(tx, bCred, genStr)
	if !verifyCSRF(form["csrf"], formOrFlowKey, parts...) {
		legacy, ok := singleCookieValue(r, cookieForm)
		if tx != "" || !ok || !verifyCSRF(form["csrf"], legacy, parts...) {
			h.renderFormExpired(w, browserFlowPage("/login", tx), "重新打开登录页")
			return
		}
	}
	if form["step"] == "external" {
		h.beginExternal(w, r, form["provider"], tx, false)
		return
	}
	if form["step"] == "identify" {
		username, err := model.NormalizeUsername(form["username"])
		if err != nil {
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "请输入有效的用户名")
			return
		}
		h.renderLoginMethods(w, http.StatusOK, tx, username, form["csrf"],
			computeCSRF(formOrFlowKey, append(parts, "identity", username)...), "")
		return
	}
	if (form["step"] != "" || form["method"] != "") && (form["step"] != "authenticate" ||
		!verifyCSRF(form["identity_proof"], formOrFlowKey, append(parts, "identity", form["username"])...)) {
		h.renderFormExpired(w, browserFlowPage("/login", tx), "重新打开登录页")
		return
	}
	clientIP, err := config.ExtractClientIP(r.RemoteAddr, r.Header.Values("X-Real-IP"), h.cfg.TrustedProxyCIDRs)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	curSess, _ := singleCookieValue(r, cookieSession)

	in := service.LoginInput{
		Device:            deviceClass(r.UserAgent()),
		Username:          form["username"],
		Password:          form["password"],
		Method:            form["method"],
		Code:              form["code"],
		Challenge:         form["challenge"],
		Response:          form["response"],
		BrowserCredential: bCred,
		ExpectedGen:       browser.Generation,
		CurrentSession:    curSess,
		Tx:                tx,
		FlowCookie:        flowCookie,
		RateLimitKey:      config.RateLimitKey(clientIP),
		ClientIP:          clientIP,
	}
	switch in.Method {
	case "passkey-begin":
		result, err := h.cfg.Services.Account.BeginPasskeyLogin(r.Context(), in)
		h.writePasskeyOptions(w, result, err)
		return
	case "recovery":
		err := h.cfg.Services.Account.RecoverPassword(r.Context(), in.Username, strings.TrimSpace(in.Code),
			form["new_password"], in.RateLimitKey)
		if err == nil {
			http.Redirect(w, r, "/login?recovered=1", http.StatusSeeOther)
			return
		}
		if h.writeRateLimitOrBusy(w, err, false, "/login") {
			return
		}
		if errors.Is(err, service.ErrInvalidCredentials) || errors.Is(err, service.ErrInvalidInput) ||
			errors.Is(err, service.ErrEmailRequired) || errors.Is(err, service.ErrEmailNotAllowed) {
			h.renderLoginMethods(w, http.StatusUnauthorized, tx, in.Username, form["csrf"], form["identity_proof"],
				"恢复码或新密码无效。请核对恢复码和密码要求。")
		} else {
			h.logger.Error("账号恢复失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法恢复账号")
		}
		return
	}

	res, err := h.cfg.Services.Account.Login(r.Context(), in)
	if err != nil {
		if h.writeRateLimitOrBusy(w, err, false, browserFlowPage("/login", tx)) {
			return
		}
		switch {
		case errors.Is(err, service.ErrInvalidCredentials):
			if form["step"] == "authenticate" {
				h.renderLoginMethods(w, http.StatusUnauthorized, tx, in.Username, form["csrf"], form["identity_proof"],
					"登录凭据无效，请重试或选择其他登录方式。")
			} else {
				h.renderLocalError(w, http.StatusUnauthorized, "invalid_credentials", "用户名或密码无效")
			}
		case errors.Is(err, service.ErrFlowUnavailable):
			if tx != "" {
				clearHostCookie(w, cookieFlowPrefix+tx)
			}
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
		case errors.Is(err, service.ErrConsentChanged):
			h.renderLocalError(w, http.StatusConflict, "consent_changed", "浏览器登录状态已变化，请重新打开登录页")
		default:
			h.logger.Error("登录内部错误", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		}
		return
	}

	h.finishLogin(w, r, res, bCred, tx)
}

func (h *Handler) finishLogin(w http.ResponseWriter, r *http.Request, res service.SessionResult, bCred, tx string) {
	if res.NewCredential != "" {
		h.setHostCookie(w, cookieSession, res.NewCredential, res.ExpiresAt)
	}
	if res.BrowserExpiresAt > 0 && !res.SetupOnly {
		h.setHostCookie(w, cookieBrowser, bCred, res.BrowserExpiresAt)
	}
	if res.Closing {
		http.Redirect(w, r, "/account/closure", http.StatusSeeOther)
		return
	}
	if res.SetupOnly {
		dest := "/account/email"
		if tx != "" {
			dest += "?tx=" + url.QueryEscape(tx)
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	if tx != "" {
		http.Redirect(w, r, "/authorize/resume?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// 登录页签发、提交验证和身份确认共用相同字段顺序，浏览器代次变更后旧表单失效。
func loginCSRFParts(tx, credential, generation string) []string {
	digest := model.HashCredential(credential)
	return []string{"POST", "/login", tx, string(digest[:]), generation}
}

// 仅保留粗略设备类别。客户端可以伪造这些信息，不能作为认证依据。
func deviceClass(ua string) string {
	os := "其他系统"
	for _, v := range [][2]string{{"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Windows", "Windows"}, {"Macintosh", "macOS"}, {"Linux", "Linux"}} {
		if strings.Contains(ua, v[0]) {
			os = v[1]
			break
		}
	}
	for _, v := range [][2]string{{"Edg/", "Edge"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}} {
		if strings.Contains(ua, v[0]) {
			return os + " / " + v[1]
		}
	}
	return os
}
