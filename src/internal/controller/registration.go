package controller

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// RegisterGet 渲染自助注册页（注册关闭时返回 403）。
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
		notice = "若邮箱可用且未触发限流，请查看收件箱。请在首次发码后 10 分钟内完成填写。"
	} else {
		challenge = ""
	}
	h.renderPage(w, http.StatusOK, "register.html", cspSameOrigin, map[string]any{
		"ResendWait": h.emailWait(q["sent"]), "Title": "注册", "Tx": tx, "FormID": formID, "EmailChallenge": challenge, "Notice": notice,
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
		return "", false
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

// RegisterEmailPost 处理 POST /register/email 发送注册邮箱验证码并 PRG 303 回跳。
func (h *Handler) RegisterEmailPost(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.AllowRegistration {
		h.renderLocalError(w, http.StatusForbidden, "registration_closed", "当前已关闭自助注册")
		return
	}
	if !h.requireFormOrigin(w, r) {
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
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
	if handle := form["resend"]; handle != "" {
		h.resendEmail(w, r, service.SendEmailInput{Purpose: model.EmailPurposeRegister, FlowOrFormKey: key, Tx: tx, RateLimitKey: rlKey}, handle, registrationPage(tx, formID, handle))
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
		h.setHostCookie(w, cookieRegisterPrefix+formID, key, h.clock().UTC().Unix()+model.EmailChallengeTTL)
	}
	w.Header().Set("Cache-Control", "no-store")
	h.emailSent(w, r, registrationPage(tx, formID, res.Challenge))
}

// RegisterPost 处理 POST /register 完成账户创建并 303 到登录页。
func (h *Handler) RegisterPost(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.AllowRegistration {
		h.renderLocalError(w, http.StatusForbidden, "registration_closed", "当前已关闭自助注册")
		return
	}
	if !h.requireFormOrigin(w, r) {
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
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
		case errors.Is(err, service.ErrInvalidInput), errors.Is(err, service.ErrEmailNotAllowed), errors.Is(err, service.ErrFlowUnavailable):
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

// sent 只用于刷新后还原倒计时，服务端独立按数据库的发送时间限流。
func (h *Handler) emailWait(sent string) int64 {
	when, err := strconv.ParseInt(sent, 10, 64)
	if err != nil {
		return 0
	}
	return min(120, max(0, when+120-h.clock().Unix()))
}

func (h *Handler) emailSent(w http.ResponseWriter, r *http.Request, dest string) {
	http.Redirect(w, r, dest+"&sent="+strconv.FormatInt(h.clock().Unix(), 10), http.StatusSeeOther)
}

func (h *Handler) resendEmail(w http.ResponseWriter, r *http.Request, in service.SendEmailInput, handle, dest string) {
	if !model.ValidateBase64URL32(handle) {
		h.renderLocalError(w, 400, "invalid_request", "验证码请求无效")
		return
	}
	err := h.cfg.Services.Email.ResendEmail(r.Context(), in, handle)
	// 已占用邮箱使用占位句柄，对外不区分邮箱是否存在或已注册。
	if err != nil && !errors.Is(err, service.ErrInvalidInput) && !errors.Is(err, service.ErrRateLimited) {
		h.renderPage(w, 409, "error.html", cspSameOrigin, map[string]any{"Title": "重发失败", "ErrorMessage": "重发未完成。仍有效的原验证码可继续使用。", "RecoveryURL": dest, "RecoveryLabel": "返回验证页"})
		return
	}
	h.emailSent(w, r, dest)
}
