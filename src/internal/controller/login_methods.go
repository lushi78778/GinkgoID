package controller

// 处理账户页上的动态验证码、通行密钥和恢复码管理请求。
// 普通动作提交表单并返回页面。WebAuthn 也提交表单，但以 JSON 接收挑战及处理结果。

import (
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/service"

	qrcode "github.com/skip2/go-qrcode"
)

const loginMethodsPath = "/account/login-methods"

func (h *Handler) renderLoginMethods(w http.ResponseWriter, status int, tx, username, csrf, proof, message string) {
	h.renderPage(w, status, "login.html", cspCrossRedirectInit, map[string]any{
		"Title": "选择登录方式", "Tx": tx, "Username": username, "CSRF": csrf,
		"IdentityProof": proof, "Error": message, "PasskeyScript": true,
	})
}

func (h *Handler) writePasskeyOptions(w http.ResponseWriter, result service.LoginMethodResult, err error) {
	if err == nil {
		writeJSON(w, http.StatusOK, true, result)
		return
	}
	if h.writeRateLimitOrBusy(w, err, true, "") {
		return
	}
	if service.RejectedLoginMethod(err) {
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"message": "无法使用通行密钥，请核对当前登录状态后重试。"})
		return
	}
	h.logger.Error("处理通行密钥失败", "err", err)
	writeJSON(w, http.StatusInternalServerError, true, map[string]string{"message": "通行密钥服务暂不可用。"})
}

// LoginMethodsGet 展示正式会话所属账号已配置的登录方式。
func (h *Handler) LoginMethodsGet(w http.ResponseWriter, r *http.Request) {
	session, browser, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if ok && (user.Closing || !user.Policy.CanEditIdentity()) {
		h.protectedAccountError(w)
		return
	}
	if ok {
		h.renderAccountLoginMethods(w, r, http.StatusOK, session, browser, service.LoginMethodResult{}, "")
	}
}

// LoginMethodsPost 保护登录方式管理表单并提交业务操作。通行密钥的开始与完成步骤返回 JSON。
func (h *Handler) LoginMethodsPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	session, browser, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if ok && (user.Closing || !user.Policy.CanEditIdentity()) {
		h.protectedAccountError(w)
		return
	}
	if !ok {
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
		return
	}
	if !verifyCSRF(form["csrf"], session, "POST", loginMethodsPath) {
		h.renderFormExpired(w, loginMethodsPath, "重新打开登录方式")
		return
	}
	rateKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	result, err := h.cfg.Services.Account.ChangeLoginMethod(r.Context(), service.LoginMethodInput{
		Session: session, Browser: browser, Password: form["current_password"], RateKey: rateKey,
		Action: form["action"], Challenge: form["challenge"], Response: form["response"],
		Code: form["code"], KeyID: form["key_id"],
	})
	switch form["action"] {
	case "passkey-register-begin", "passkey-register-finish":
		h.writePasskeyOptions(w, result, err)
		return
	}
	if errors.Is(err, service.ErrInvalidTOTPCode) {
		h.renderAccountLoginMethods(w, r, http.StatusBadRequest, session, browser, result,
			"验证码不匹配。请核对验证器中的账号和时间，再输入最新的验证码。")
		return
	}
	if errors.Is(err, service.ErrForbidden) {
		h.renderAccountLoginMethods(w, r, http.StatusForbidden, session, browser, service.LoginMethodResult{},
			"当前账号状态或登录方式不允许此操作。")
		return
	}
	if err != nil {
		if h.writeRateLimitOrBusy(w, err, false, loginMethodsPath) {
			return
		}
		if service.RejectedLoginMethod(err) {
			h.renderAccountLoginMethods(w, r, http.StatusBadRequest, session, browser, service.LoginMethodResult{},
				"无法更改登录方式。请核对当前密码、验证码和账户状态后重试。")
			return
		}
		h.logger.Error("更改登录方式失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法更改登录方式")
		return
	}
	if result.SignedOut {
		clearSessionCookies(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if result.TOTPSecret != "" || len(result.RecoveryCodes) != 0 {
		h.renderAccountLoginMethods(w, r, http.StatusOK, session, browser, result, "")
		return
	}
	http.Redirect(w, r, loginMethodsPath, http.StatusSeeOther)
}

func (h *Handler) renderAccountLoginMethods(w http.ResponseWriter, r *http.Request, status int, session, browser string,
	result service.LoginMethodResult, message string) {
	settings, err := h.cfg.Services.Account.LoginMethods(r.Context(), session, browser)
	if err != nil {
		if errors.Is(err, service.ErrUnauthenticated) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h.logger.Error("读取登录方式失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法读取登录方式")
		return
	}
	type passkeyRow struct {
		ID, Name string
		Frozen   bool
	}
	var keys []passkeyRow
	for _, key := range settings.Passkeys {
		keys = append(keys, passkeyRow{ID: key.ID, Frozen: key.Frozen, Name: time.Unix(key.CreatedAt, 0).
			In(time.FixedZone("UTC+8", 8*60*60)).Format("2006-01-02 15:04:05")})
	}
	var qrImage template.URL
	csp := cspSameOriginScript
	if result.TOTPSecret != "" {
		params := url.Values{
			"secret": {result.TOTPSecret}, "issuer": {"GinkgoID"}, "algorithm": {"SHA1"},
			"digits": {"6"}, "period": {"30"},
		}
		uri := url.URL{Scheme: "otpauth", Host: "totp", Path: "/GinkgoID:" + result.TOTPAccount, RawQuery: params.Encode()}
		if png, err := qrcode.Encode(uri.String(), qrcode.Medium, 192); err == nil {
			// 二维码在本地生成并内嵌，密钥不会出现在外部图片请求中。
			qrImage = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
			csp = strings.Replace(csp, "img-src 'self'", "img-src data: 'self'", 1)
		}
	}
	h.renderPage(w, status, "account_login_methods.html", csp, map[string]any{
		"Title": "登录方式", "CSRF": computeCSRF(session, "POST", loginMethodsPath),
		"SecondFactorOnly": settings.SecondFactorOnly, "CanAddPasskey": settings.CanAddPasskey,
		"TOTP": settings.TOTP, "Passkeys": keys, "RecoveryCount": settings.RecoveryCount,
		"PasskeyScript": true, "TOTPSecret": result.TOTPSecret, "Challenge": result.Challenge,
		"RecoveryCodes": result.RecoveryCodes, "Error": message, "TOTPQR": qrImage,
	})
}
