package handler

// 承接浏览器的初始化、登录、注册、同意和账户页面。
// 页面需要知道用户从哪里来。授权流程携带 tx 和专用 Cookie，账户页面则使用浏览器与会话 Cookie。

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// Home 渲染公开首页（含备案号与协议/隐私规则链接），无需登录或 Cookie，见技术文档 §6.5、§18.6。
func (h *Handler) Home(w http.ResponseWriter, _ *http.Request) {
	h.renderPage(w, http.StatusOK, "home.html", cspSameOrigin, map[string]any{"Title": "首页", "DemoURL": h.cfg.DemoURL})
}

// Static 提供内嵌的同源样式和脚本，见技术文档 §6.5。
func (h *Handler) Static(w http.ResponseWriter, r *http.Request) {
	asset := r.PathValue("asset")
	var contentType string
	switch asset {
	case "app.css":
		contentType = "text/css; charset=utf-8"
	case "browser-init.js", "ui.js", "passkeys.js":
		contentType = "application/javascript; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(h.cfg.WebFS, path.Join("static", asset))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// BrowserInit 处理同源脚本发起的 POST /browser/init，建立或复用浏览器关联 Cookie，见技术文档 §11.3。
func (h *Handler) BrowserInit(w http.ResponseWriter, r *http.Request) {
	// 初始化会发放 Cookie，只接受同源脚本发出的初始化请求。
	if !h.checkSameOrigin(r) || r.Header.Get("X-Ginkgo-Browser-Init") != "1" {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var buf [1]byte
	if n, err := r.Body.Read(buf[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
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

// LoginGet 渲染登录页；缺少有效浏览器关联时下发初始化脚本，否则签发绑定浏览器与代数的登录 CSRF，见技术文档 §6.5。
func (h *Handler) LoginGet(w http.ResponseWriter, r *http.Request) {
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx := q["tx"]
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
	bHash := model.HashCredential(bCred)
	loginCSRF := computeCSRF(formOrFlowKey, "POST", "/login", tx, string(bHash[:]), genStr)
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

// LoginPost 处理 POST /login 凭据提交并设置会话 Cookie，见技术文档 §6.5。
func (h *Handler) LoginPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "请求来源校验失败")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	bCred, ok := singleCookieValue(r, cookieBrowser)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "缺少浏览器关联 Cookie")
		return
	}
	browser, err := h.cfg.Services.Session.ResolveBrowser(r.Context(), bCred)
	if err != nil {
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
	bHash := model.HashCredential(bCred)
	parts := []string{"POST", "/login", tx, string(bHash[:]), genStr}
	if !verifyCSRF(form["csrf"], formOrFlowKey, parts...) {
		legacy, ok := singleCookieValue(r, cookieForm)
		if tx != "" || !ok || !verifyCSRF(form["csrf"], legacy, parts...) {
			h.renderFormExpired(w, browserFlowPage("/login", tx), "重新打开登录页")
			return
		}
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

	if res.NewCredential != "" {
		h.setHostCookie(w, cookieSession, res.NewCredential, res.ExpiresAt)
	}
	if res.BrowserExpiresAt > 0 && !res.SetupOnly {
		h.setHostCookie(w, cookieBrowser, bCred, res.BrowserExpiresAt)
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

// RegisterGet 渲染自助注册页（注册关闭时返回 403），见技术文档 §6.5 与 §18.4。
func (h *Handler) RegisterGet(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.AllowRegistration {
		h.renderLocalError(w, http.StatusForbidden, "registration_closed", "当前已关闭自助注册")
		return
	}
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx, formID, challenge := q["tx"], q["form"], q["ch"]
	key, ok := h.registrationKey(r, tx, formID)
	notice := ""
	if tx == "" && (!ok || (formID == "" && challenge == "")) {
		count := 0
		var existingForm string
		for _, c := range r.Cookies() {
			if id, ok := strings.CutPrefix(c.Name, cookieRegisterPrefix); ok {
				count++
				if existingForm == "" && model.ValidateBase64URL32(id) && model.ValidateBase64URL32(c.Value) {
					existingForm = id
				}
			}
		}
		if count >= 16 {
			var recoveryURL string
			if existingForm != "" {
				recoveryURL = registrationPage("", existingForm, "")
			}
			h.renderRateLimit(w, "registration_forms_full", "此浏览器的 16 份注册表单额度已用完。",
				"可使用已打开的表单。新开表单最多需要等 10 分钟。", model.EmailChallengeTTL,
				recoveryURL, "打开已有注册表单")
			return
		}
		if formID != "" || challenge != "" {
			notice = "原注册表单已过期，请重新获取验证码。"
		}
		formID, key, err = newRegistrationForm()
		if err != nil {
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "生成注册表单失败")
			return
		}
		h.setHostCookie(w, cookieRegisterPrefix+formID, key, h.clock().UTC().Unix()+model.EmailChallengeTTL)
		challenge = ""
	} else if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用，请从接入站点重新发起登录")
		return
	}
	if model.ValidateBase64URL32(challenge) {
		notice = "若该邮箱可用，验证码已发送，请在 10 分钟内完成填写。"
	} else {
		challenge = ""
	}
	h.renderPage(w, http.StatusOK, "register.html", cspSameOrigin, map[string]any{
		"Title": "注册", "Tx": tx, "FormID": formID, "EmailChallenge": challenge, "Notice": notice,
		"EmailCSRF": computeCSRF(key, registrationCSRFParts("/register/email", tx, formID, "")...),
		"CSRF":      computeCSRF(key, registrationCSRFParts("/register", tx, formID, challenge)...),
	})
}

func newRegistrationForm() (id, key string, err error) {
	id, err = randomFormKey()
	if err != nil {
		return "", "", err
	}
	key, err = randomFormKey()
	return id, key, err
}

func (h *Handler) registrationKey(r *http.Request, tx, formID string) (string, bool) {
	if formID == "" {
		if tx != "" {
			return h.resolveFlowCookie(r, tx)
		}
		return singleCookieValue(r, cookieForm)
	}
	if tx != "" || !model.ValidateBase64URL32(formID) {
		return "", false
	}
	return singleCookieValue(r, cookieRegisterPrefix+formID)
}

func registrationCSRFParts(path, tx, formID, challenge string) []string {
	parts := []string{"POST", path, tx}
	if formID != "" {
		parts = append(parts, formID, challenge)
	}
	return parts
}

func browserFlowPage(path, tx string) string {
	if model.ValidateBase64URL32(tx) {
		return path + "?tx=" + url.QueryEscape(tx)
	}
	return path
}

func registrationPage(tx, formID, challenge string) string {
	query := url.Values{}
	if model.ValidateBase64URL32(tx) {
		query.Set("tx", tx)
	}
	if model.ValidateBase64URL32(formID) {
		query.Set("form", formID)
	}
	if model.ValidateBase64URL32(challenge) {
		query.Set("ch", challenge)
	}
	if len(query) == 0 {
		return "/register"
	}
	return "/register?" + query.Encode()
}

// RegisterEmailPost 处理 POST /register/email 发送注册邮箱验证码并 PRG 303 回跳，见技术文档 §18.4。
func (h *Handler) RegisterEmailPost(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.AllowRegistration {
		h.renderLocalError(w, http.StatusForbidden, "registration_closed", "当前已关闭自助注册")
		return
	}
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	tx, formID := form["tx"], form["form_id"]
	key, ok := h.registrationKey(r, tx, formID)
	if !ok || !verifyCSRF(form["csrf"], key, registrationCSRFParts("/register/email", tx, formID, "")...) {
		h.renderFormExpired(w, browserFlowPage("/register", tx), "重新打开注册页")
		return
	}
	rlKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	res, err := h.cfg.Services.Email.SendRegistrationEmail(r.Context(), service.SendEmailInput{
		Email:         form["email"],
		Purpose:       model.EmailPurposeRegister,
		FlowOrFormKey: key,
		Tx:            tx,
		RateLimitKey:  rlKey,
	})
	if err != nil {
		if h.writeRateLimitOrBusy(w, err, false, registrationPage(tx, formID, "")) {
			return
		}
		switch {
		case errors.Is(err, service.ErrMailerUnavailable):
			h.renderLocalError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "邮件发送服务暂不可用")
		case errors.Is(err, service.ErrInvalidInput), errors.Is(err, service.ErrEmailNotAllowed), errors.Is(err, service.ErrFlowUnavailable):
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "邮箱地址或请求状态不合法")
		default:
			h.logger.Error("发送注册验证码失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		}
		return
	}
	if tx == "" {
		name := cookieForm
		if formID != "" {
			name = cookieRegisterPrefix + formID
		}
		h.setHostCookie(w, name, key, h.clock().UTC().Unix()+model.EmailChallengeTTL)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, registrationPage(tx, formID, res.Challenge), http.StatusSeeOther)
}

// RegisterPost 处理 POST /register 完成账户创建并 303 到登录页，见技术文档 §6.5 与 §18.4。
func (h *Handler) RegisterPost(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.AllowRegistration {
		h.renderLocalError(w, http.StatusForbidden, "registration_closed", "当前已关闭自助注册")
		return
	}
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	tx, formID := form["tx"], form["form_id"]
	key, ok := h.registrationKey(r, tx, formID)
	if !ok || !verifyCSRF(form["csrf"], key, registrationCSRFParts("/register", tx, formID, form["email_challenge"])...) {
		h.renderFormExpired(w, browserFlowPage("/register", tx), "重新打开注册页")
		return
	}
	rlKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	err = h.cfg.Services.Account.Register(r.Context(), service.RegisterInput{
		Username:       form["username"],
		Password:       form["password"],
		EmailChallenge: form["email_challenge"],
		EmailCode:      form["email_code"],
		AcceptTerms:    form["accept_terms"] == "on",
		AgeConfirm:     form["age_confirm"] == "on",
		FlowOrFormKey:  key,
		Tx:             tx,
		RateLimitKey:   rlKey,
	})
	if err != nil {
		if h.writeRateLimitOrBusy(w, err, false, registrationPage(tx, formID, form["email_challenge"])) {
			return
		}
		switch {
		case errors.Is(err, service.ErrUsernameUnavailable):
			h.renderLocalError(w, http.StatusConflict, "username_unavailable", "用户名不可用")
		case errors.Is(err, service.ErrInvalidInput), errors.Is(err, service.ErrEmailNotAllowed):
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "注册信息或邮箱验证码无效")
		default:
			h.logger.Error("自助注册失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		}
		return
	}
	if formID != "" {
		clearHostCookie(w, cookieRegisterPrefix+formID)
	}
	dest := "/login"
	if tx != "" {
		dest += "?tx=" + url.QueryEscape(tx)
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// ConsentGet 渲染同意页并签发绑定告知版本、规则版本、修订号和范围的表单 CSRF，见技术文档 §6.5 与 §12.2。
func (h *Handler) ConsentGet(w http.ResponseWriter, r *http.Request) {
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx := q["tx"]
	flowCookie, ok := h.resolveFlowCookie(r, tx)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
		return
	}
	sessCred, bCred, sess, ok := h.resolveFormalSessionOrRedirect(w, r, tx)
	if !ok {
		return
	}
	_ = sess
	view, err := h.cfg.Services.Authorization.InspectAuthorization(r.Context(), service.FlowInput{
		Tx: tx, FlowCookie: flowCookie, SessionCredential: sessCred, BrowserCredential: bCred,
	})
	if errors.Is(err, service.ErrUnauthenticated) {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		return
	}
	if errors.Is(err, service.ErrFlowUnavailable) {
		clearHostCookie(w, cookieFlowPrefix+tx)
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程已失效")
		return
	}
	if err != nil {
		h.logger.Error("读取同意上下文失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		return
	}
	csrf := computeCSRF(sessCred, "POST", "/consent", tx,
		strconv.FormatInt(view.NoticeVersion, 10), view.PolicyVersion,
		strconv.FormatInt(view.ConsentRevision, 10), view.RequestedScope)
	h.renderPage(w, http.StatusOK, "consent.html", cspCrossRedirect, map[string]any{
		"Title": "授权确认",
		"Flow":  view,
		"CSRF":  csrf,
	})
}

// ConsentPost 处理 POST /consent 提交用户同意或拒绝决定，见技术文档 §6.5 与 §9.4。
func (h *Handler) ConsentPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	tx := form["tx"]
	flowCookie, ok := h.resolveFlowCookie(r, tx)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		return
	}
	noticeVer, err1 := strconv.ParseInt(form["snapshot_notice_version"], 10, 64)
	rev, err2 := strconv.ParseInt(form["snapshot_revision"], 10, 64)
	if err1 != nil || err2 != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单快照参数非法")
		return
	}
	if !verifyCSRF(form["csrf"], sessCred, "POST", "/consent", tx,
		form["snapshot_notice_version"], form["snapshot_policy_version"],
		form["snapshot_revision"], form["snapshot_scope"]) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}

	step, err := h.cfg.Services.Authorization.DecideConsent(r.Context(), service.ConsentInput{
		Tx:                tx,
		FlowCookie:        flowCookie,
		SessionCredential: sessCred,
		BrowserCredential: bCred,
		Decision:          form["decision"],
		OfflineDecision:   form["offline_decision"],
		SnapshotNoticeVer: noticeVer,
		SnapshotPolicyVer: form["snapshot_policy_version"],
		SnapshotRevision:  rev,
		SnapshotScope:     form["snapshot_scope"],
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrUnauthenticated):
			http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		case errors.Is(err, service.ErrConsentChanged):
			clearHostCookie(w, cookieFlowPrefix+tx)
			h.renderLocalError(w, http.StatusConflict, "consent_changed", "告知或授权状态已变化，请从目标站点重新发起登录")
		case errors.Is(err, service.ErrFlowUnavailable):
			clearHostCookie(w, cookieFlowPrefix+tx)
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程已失效")
		case errors.Is(err, service.ErrInvalidInput):
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "提交参数无效")
		default:
			h.logger.Error("处理同意决定失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		}
		return
	}
	h.applyAuthorizationStep(w, r, step, tx)
}

// AccountGet 渲染当前登录账户页，触发普通账户条件滑动续期，见技术文档 §6.5 与 §11.1。
func (h *Handler) AccountGet(w http.ResponseWriter, r *http.Request) {
	sessCred, bCred, sess, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	createdAt, activity, err := h.cfg.Services.Account.AccountDetails(r.Context(), sessCred, bCred)
	if err != nil {
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "读取账户信息失败")
		return
	}
	emailView, err := h.cfg.Services.Email.CurrentUserEmail(r.Context(), sessCred, bCred)
	if err != nil {
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "读取邮箱状态失败")
		return
	}
	consents, err := h.cfg.Services.Authorization.ListActiveConsents(r.Context(), sessCred, bCred)
	if err != nil {
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "读取已授权站点失败")
		return
	}

	type consentRow struct {
		service.UserConsentView
		RevokeCSRF string
	}
	rows := make([]consentRow, 0, len(consents))
	for _, c := range consents {
		rows = append(rows, consentRow{
			UserConsentView: c,
			RevokeCSRF:      computeCSRF(sessCred, "POST", "/account/consents/revoke", c.ClientID),
		})
	}
	type accountTime struct {
		Text     string
		DateTime string
	}
	localTime := func(at int64) accountTime {
		if at == 0 {
			return accountTime{}
		}
		t := time.Unix(at, 0).In(time.FixedZone("UTC+8", 8*60*60))
		return accountTime{Text: t.Format("2006-01-02 15:04:05"), DateTime: t.Format(time.RFC3339)}
	}
	genStr := strconv.FormatInt(sess.BrowserGeneration, 10)
	h.renderPage(w, http.StatusOK, "account.html", cspSameOrigin, map[string]any{
		"Title":      "我的账户",
		"Username":   sess.Username,
		"Subject":    sess.Subject,
		"IsAdmin":    sess.IsAdmin,
		"Email":      emailView,
		"CreatedAt":  localTime(createdAt),
		"LatestAt":   localTime(activity.Latest.At),
		"LatestIP":   activity.Latest.IP,
		"PreviousAt": localTime(activity.Previous.At),
		"PreviousIP": activity.Previous.IP,
		"Consents":   rows,
		"LogoutCSRF": computeCSRF(bCred, "POST", "/logout", genStr),
	})
}

// AccountUsernamePost 处理 POST /account/username 修改用户名，见技术文档 §6.5 与 §8.1。
func (h *Handler) AccountUsernamePost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "请先登录")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	if !verifyCSRF(form["csrf"], sessCred, "POST", "/account/username", form["current_username"]) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}
	rlKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	err = h.cfg.Services.Account.ChangeUsername(r.Context(), service.ChangeUsernameInput{
		SessionCredential: sessCred,
		BrowserCredential: bCred,
		CurrentUsername:   form["current_username"],
		NewUsername:       form["username"],
		CurrentPassword:   form["current_password"],
		RateLimitKey:      rlKey,
	})
	if err != nil {
		if h.writeRateLimitOrBusy(w, err, false, "/account/username") {
			return
		}
		switch {
		case errors.Is(err, service.ErrUnauthenticated), errors.Is(err, service.ErrInvalidCredentials):
			h.renderLocalError(w, http.StatusUnauthorized, "invalid_credentials", "会话无效或当前密码错误")
		case errors.Is(err, service.ErrUsernameUnavailable):
			h.renderLocalError(w, http.StatusConflict, "username_unavailable", "用户名已被占用或不可用")
		case errors.Is(err, service.ErrConsentChanged):
			h.renderLocalError(w, http.StatusConflict, "consent_changed", "表单已过时，请刷新账户页重试")
		case errors.Is(err, service.ErrInvalidInput):
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "用户名格式不合法")
		default:
			h.logger.Error("修改用户名失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法修改用户名")
		}
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// AccountRevokeConsentPost 处理 POST /account/consents/{client_id}/revoke 撤回指定 RP 授权，见技术文档 §6.5。
func (h *Handler) AccountRevokeConsentPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "请先登录")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	clientID := r.PathValue("client_id")
	if !verifyCSRF(form["csrf"], sessCred, "POST", "/account/consents/revoke", clientID) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}
	err = h.cfg.Services.Authorization.RevokeClientConsent(r.Context(), service.RevokeConsentInput{
		SessionCredential: sessCred,
		BrowserCredential: bCred,
		ClientID:          clientID,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrUnauthenticated):
			h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "会话已失效")
		case errors.Is(err, service.ErrClientNotFound):
			h.renderLocalError(w, http.StatusNotFound, "client_not_found", "客户端不存在")
		default:
			h.logger.Error("撤回授权失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		}
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// AccountEmailGet 渲染首次邮箱绑定或换绑表单（支持正式会话与 setup_only 会话），见技术文档 §18.4。
func (h *Handler) AccountEmailGet(w http.ResponseWriter, r *http.Request) {
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	sess, err := h.cfg.Services.Session.ResolveSession(r.Context(), sessCred, bCred, true)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if sess.Renewed {
		h.setHostCookie(w, cookieSession, sessCred, sess.ExpiresAt)
	}
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx := q["tx"]
	key := sessCred
	if tx != "" {
		fc, ok := h.resolveFlowCookie(r, tx)
		if !ok {
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
			return
		}
		key = fc
	}
	emailView, err := h.cfg.Services.Email.CurrentUserEmail(r.Context(), sessCred, bCred)
	if err != nil {
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "读取邮箱状态失败")
		return
	}
	notice := ""
	if q["ch"] != "" {
		if !model.ValidateBase64URL32(q["ch"]) {
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "邮箱验证码挑战句柄无效")
			return
		}
		notice = "若该邮箱可用，验证码已发送，请在 10 分钟内完成确认。"
	}
	genStr := strconv.FormatInt(sess.BrowserGeneration, 10)
	h.renderPage(w, http.StatusOK, "account_email.html", cspSameOrigin, map[string]any{
		"Title":          "邮箱管理",
		"Email":          emailView,
		"Tx":             tx,
		"EmailChallenge": q["ch"],
		"Notice":         notice,
		"SendCSRF":       computeCSRF(key, "POST", "/account/email", "send", tx),
		"ConfirmCSRF":    computeCSRF(sessCred, "POST", "/account/email", "confirm", tx),
		"LogoutCSRF":     computeCSRF(bCred, "POST", "/logout", genStr),
	})
}

// AccountEmailPost 处理 POST /account/email 的发送验证码或确认绑定/换绑操作，见技术文档 §18.4。
func (h *Handler) AccountEmailPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "请先登录")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	tx := form["tx"]
	key := sessCred
	var legacyKey string
	if tx != "" {
		flow, ok := h.resolveFlowCookie(r, tx)
		if !ok {
			h.renderFormExpired(w, "/account/email", "重新打开邮箱管理")
			return
		}
		key = flow
	} else {
		legacyKey, _ = singleCookieValue(r, cookieForm)
	}

	switch form["action"] {
	case "send":
		parts := []string{"POST", "/account/email", "send", tx}
		if !verifyCSRF(form["csrf"], key, parts...) &&
			(legacyKey == "" || !verifyCSRF(form["csrf"], legacyKey, parts...)) {
			h.renderFormExpired(w, browserFlowPage("/account/email", tx), "重新打开邮箱管理")
			return
		}
		rlKey, err := h.extractRateLimitKey(r)
		if err != nil {
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
			return
		}
		res, err := h.cfg.Services.Email.SendBindEmail(r.Context(), service.SendEmailInput{
			Email:             form["email"],
			Purpose:           model.EmailPurposeBind,
			FlowOrFormKey:     key,
			Tx:                tx,
			SessionCredential: sessCred,
			BrowserCredential: bCred,
			CurrentPassword:   form["current_password"],
			RateLimitKey:      rlKey,
		})
		if err != nil {
			if h.writeRateLimitOrBusy(w, err, false, browserFlowPage("/account/email", tx)) {
				return
			}
			switch {
			case errors.Is(err, service.ErrUnauthenticated), errors.Is(err, service.ErrInvalidCredentials):
				h.renderLocalError(w, http.StatusUnauthorized, "invalid_credentials", "会话无效或当前密码错误")
			case errors.Is(err, service.ErrMailerUnavailable):
				h.renderLocalError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "邮件发送服务暂不可用")
			case errors.Is(err, service.ErrInvalidInput), errors.Is(err, service.ErrEmailNotAllowed), errors.Is(err, service.ErrFlowUnavailable):
				h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "邮箱地址或请求不合法")
			default:
				h.logger.Error("发送绑定邮箱验证码失败", "err", err)
				h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法发送邮箱验证码")
			}
			return
		}
		dest := "/account/email?ch=" + url.QueryEscape(res.Challenge)
		if tx != "" {
			dest += "&tx=" + url.QueryEscape(tx)
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, dest, http.StatusSeeOther)

	case "confirm":
		if !verifyCSRF(form["csrf"], sessCred, "POST", "/account/email", "confirm", tx) {
			h.renderFormExpired(w, browserFlowPage("/account/email", tx), "重新打开邮箱管理")
			return
		}
		isRebind, err := h.cfg.Services.Email.ConfirmBindEmail(r.Context(), service.ConfirmBindEmailInput{
			SessionCredential: sessCred,
			BrowserCredential: bCred,
			FlowOrFormKey:     key,
			LegacyFormKey:     legacyKey,
			Tx:                tx,
			Challenge:         form["email_challenge"],
			Code:              form["email_code"],
		})
		if err != nil {
			switch {
			case errors.Is(err, service.ErrUnauthenticated):
				h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "会话已失效")
			case errors.Is(err, service.ErrInvalidInput), errors.Is(err, service.ErrEmailNotAllowed), errors.Is(err, service.ErrFlowUnavailable):
				h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "邮箱验证码或挑战无效")
			default:
				h.logger.Error("确认绑定邮箱失败", "err", err)
				h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法确认邮箱绑定")
			}
			return
		}
		clearHostCookie(w, cookieSession)
		clearHostCookie(w, cookieForm)
		dest := "/login"
		if isRebind && tx != "" {
			clearHostCookie(w, cookieFlowPrefix+tx)
		} else if tx != "" {
			dest += "?tx=" + url.QueryEscape(tx)
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)

	default:
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "不支持的操作")
	}
}

// LogoutPost 处理 POST /logout 执行浏览器级全量登出并清除会话与交互 Cookie，见技术文档 §11.3。
func (h *Handler) LogoutPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	bCred, ok := singleCookieValue(r, cookieBrowser)
	if !ok {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "缺少浏览器关联 Cookie")
		return
	}
	browser, err := h.cfg.Services.Session.ResolveBrowser(r.Context(), bCred)
	if err != nil {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "浏览器关联无效")
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	genStr := strconv.FormatInt(browser.Generation, 10)
	if !verifyCSRF(form["csrf"], bCred, "POST", "/logout", genStr) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}

	flowPairs := extractFlowPairs(r)
	if err := h.cfg.Services.Session.Logout(r.Context(), service.LogoutInput{
		BrowserCredential: bCred,
		ExpectedGen:       browser.Generation,
		UnboundFlows:      flowPairs,
	}); err != nil {
		if errors.Is(err, service.ErrConsentChanged) {
			h.renderLocalError(w, http.StatusConflict, "consent_changed", "登出表单已过时，请刷新后重试")
			return
		}
		h.logger.Error("执行登出失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		return
	}

	clearHostCookie(w, cookieSession)
	clearHostCookie(w, cookieForm)
	for _, fp := range flowPairs {
		clearHostCookie(w, cookieFlowPrefix+fp.Tx)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *Handler) resolveFlowCookie(r *http.Request, tx string) (string, bool) {
	if !model.ValidateBase64URL32(tx) {
		return "", false
	}
	return singleCookieValue(r, cookieFlowPrefix+tx)
}

func (h *Handler) resolveFormalSessionOrRedirect(w http.ResponseWriter, r *http.Request, tx string) (string, string, service.SessionResult, bool) {
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		dest := "/login"
		if tx != "" {
			dest += "?tx=" + url.QueryEscape(tx)
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return "", "", service.SessionResult{}, false
	}
	sess, err := h.cfg.Services.Session.ResolveSession(r.Context(), sessCred, bCred, true)
	if err != nil {
		dest := "/login"
		if tx != "" {
			dest += "?tx=" + url.QueryEscape(tx)
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return "", "", service.SessionResult{}, false
	}
	if sess.SetupOnly {
		dest := "/account/email"
		if tx != "" {
			dest += "?tx=" + url.QueryEscape(tx)
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return "", "", service.SessionResult{}, false
	}
	if sess.Renewed {
		h.setHostCookie(w, cookieSession, sessCred, sess.ExpiresAt)
	}
	return sessCred, bCred, sess, true
}
