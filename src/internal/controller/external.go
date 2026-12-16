package controller

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

func (h *Handler) externalInput(r *http.Request, tx string) (service.LoginInput, error) {
	var in service.LoginInput
	ip, err := config.ExtractClientIP(r.RemoteAddr, r.Header.Values("X-Real-IP"), h.cfg.TrustedProxyCIDRs)
	if err != nil {
		return in, err
	}
	in.ClientIP = ip
	in.RateLimitKey = config.RateLimitKey(ip)
	in.Device = deviceClass(r.UserAgent())
	in.BrowserCredential, _ = singleCookieValue(r, cookieBrowser)
	in.CurrentSession, _ = singleCookieValue(r, cookieSession)
	b, err := h.cfg.Services.Session.ResolveBrowser(r.Context(), in.BrowserCredential)
	if err != nil {
		return in, err
	}
	in.ExpectedGen = b.Generation
	if tx != "" {
		if !model.ValidateBase64URL32(tx) {
			return in, service.ErrFlowUnavailable
		}
		in.Tx = tx
		in.FlowCookie, _ = singleCookieValue(r, cookieFlowPrefix+tx)
		if in.FlowCookie == "" {
			return in, service.ErrFlowUnavailable
		}
	}
	return in, nil
}

func (h *Handler) externalError(w http.ResponseWriter, err error) {
	if h.writeRateLimitOrBusy(w, err, false, "/login") {
		return
	}
	message := "办理未完成，请重新发起第三方授权并核对账号、邮箱和验证码。"
	switch {
	case errors.Is(err, service.ErrInvalidCredentials):
		message = "身份验证未通过或挑战已失效，请重新发起授权。管理员也可使用本地密码登录后检查登录方式。"
	case errors.Is(err, service.ErrExternalConflict):
		message = "邮箱或第三方身份已有关联，请先登录原账号，再到我的账户确认绑定。"
	case errors.Is(err, service.ErrRegistrationClosed):
		message = "当前未开放新账号注册。已有账号可登录后绑定。"
	case errors.Is(err, service.ErrForbidden):
		message = "当前账号不能进行此操作，请检查账号状态及本地密码设置。"
	case errors.Is(err, service.ErrMailerUnavailable):
		message = "邮件服务暂不可用，请稍后重试。"
	case errors.Is(err, service.ErrEmailNotAllowed):
		message = "该邮箱域名未开放，请使用允许的邮箱。"
	}
	h.renderPage(w, 400, "error.html", cspSameOrigin, map[string]any{
		"Title": "第三方授权未完成", "ErrorCode": "external_failed", "ErrorMessage": message,
		"RecoveryURL": "/login", "RecoveryLabel": "重新发起登录", "ExternalRetry": true,
	})
}

func (h *Handler) beginExternal(w http.ResponseWriter, r *http.Request, p, tx string, bind bool) {
	in, err := h.externalInput(r, tx)
	if err != nil {
		h.externalError(w, err)
		return
	}
	target, err := h.cfg.Services.Account.BeginExternal(r.Context(), in, p, bind)
	if err != nil {
		h.externalError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, target, 303)
}

func (h *Handler) showExternal(w http.ResponseWriter, in service.LoginInput, step service.ExternalStep) {
	// 登录确认可经 /authorize/resume 返回已登记的 RP，绑定只需回到本站。
	policy := cspSameOriginScript
	if step.Tx != "" && !step.Binding {
		policy = cspCrossRedirectInit
	}
	h.renderPage(w, 200, "external.html", policy, map[string]any{"PasskeyScript": step.SecondFactor, "Title": "确认第三方账号", "Step": step, "CSRF": computeCSRF(in.BrowserCredential, "POST", "/auth/confirm", step.Handle)})
}

// ExternalCallback 固定平台路径，拒绝参数重复或授权取消。
func (h *Handler) ExternalCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	q, queryErr := parseSingleQuery(r)
	in, err := h.externalInput(r, "")
	if err != nil || r.Method != "GET" || queryErr != nil || q["state"] == "" {
		h.externalError(w, service.ErrFlowUnavailable)
		return
	}
	// 取消授权也消费本次 state，禁止旧回调随后继续。
	if q["error"] != "" {
		q["code"] = ""
	}
	step, err := h.cfg.Services.Account.ReceiveExternal(r.Context(), in, r.PathValue("provider"), q["state"], q["code"])
	if err != nil {
		h.externalError(w, err)
		return
	}
	if step.Known && !step.SecondFactor {
		in, err = h.externalInput(r, step.Tx)
		if err != nil {
			h.externalError(w, err)
			return
		}
		h.completeExternal(w, r, in, service.ExternalConfirmation{Provider: step.Provider, Handle: step.Handle})
		return
	}
	h.showExternal(w, in, step)
}

// ExternalPost 注册、补验邮箱和已有账号绑定均使用一次性确认。
func (h *Handler) ExternalPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	form, ok := h.browserForm(w, r)
	if !ok {
		return
	}
	in, err := h.externalInput(r, form["tx"])
	if err != nil || !verifyCSRF(form["csrf"], in.BrowserCredential, "POST", "/auth/confirm", form["handle"]) {
		h.externalError(w, service.ErrInvalidInput)
		return
	}
	if form["method"] == "passkey-begin" {
		options, err := h.cfg.Services.Account.BeginExternalPasskey(r.Context(), in, form["provider"], form["handle"])
		h.writePasskeyOptions(w, options, err)
		return
	}
	if form["action"] == "send" {
		step, err := h.cfg.Services.Account.SendExternalEmail(r.Context(), in, form["provider"], form["handle"], form["email"])
		if err != nil {
			h.externalError(w, err)
			return
		}
		h.showExternal(w, in, step)
		return
	}
	h.completeExternal(w, r, in, service.ExternalConfirmation{Provider: form["provider"], Handle: form["handle"], Method: form["method"], Response: form["response"], Password: form["password"], Code: form["code"], Challenge: form["challenge"], Terms: form["terms"] == "on", Age: form["age"] == "on"})
}

func (h *Handler) completeExternal(w http.ResponseWriter, r *http.Request, in service.LoginInput, q service.ExternalConfirmation) {
	res, err := h.cfg.Services.Account.FinishExternal(r.Context(), in, q)
	if err != nil {
		h.externalError(w, err)
		return
	}
	if res.SessionID == 0 {
		http.Redirect(w, r, "/account#external", 303)
		return
	}
	h.finishLogin(w, r, res, in.BrowserCredential, in.Tx)
}

// ExternalManage 已登录用户主动绑定、解绑或首次设置密码。
func (h *Handler) ExternalManage(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	in, err := h.externalInput(r, "")
	if err != nil || in.CurrentSession == "" {
		h.externalError(w, service.ErrForbidden)
		return
	}
	form, ok := h.applicationForm(w, r, in.CurrentSession, "/account/external")
	if !ok {
		return
	}
	a := h.cfg.Services.Account
	switch form["action"] {
	case "bind":
		h.beginExternal(w, r, form["provider"], "", true)
		return
	case "unbind":
		id, _ := strconv.ParseInt(form["id"], 10, 64)
		err = a.UnbindExternal(r.Context(), in, form["provider"], id, form["password"])
	case "send":
		var handle string
		handle, err = a.SendFirstPassword(r.Context(), in)
		if err == nil {
			h.renderPage(w, 200, "external.html", cspSameOrigin, map[string]any{"Title": "设置本地密码", "First": handle, "CSRF": form["csrf"]})
			return
		}
	case "set":
		err = a.SetFirstPassword(r.Context(), in, form["handle"], form["code"], form["password"])
	default:
		err = service.ErrInvalidInput
	}
	if err != nil {
		h.externalError(w, err)
		return
	}
	clearSessionCookies(w)
	http.Redirect(w, r, "/login", 303)
}
