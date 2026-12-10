package handler

import (
	"errors"
	"net/http"

	"github.com/lushi78778/GinkgoID/src/internal/service"
)

const accountPasswordPath = "/account/password"

func (h *Handler) AccountUsernameGet(w http.ResponseWriter, r *http.Request) {
	session, _, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	if h.rejectDemoSettings(w, user.IsDemo) {
		return
	}
	h.renderPage(w, http.StatusOK, "account_username.html", cspSameOrigin, map[string]any{
		"Title": "修改用户名", "Username": user.Username,
		"CSRF": computeCSRF(session, "POST", "/account/username", user.Username),
	})
}

func (h *Handler) AccountPasswordGet(w http.ResponseWriter, r *http.Request) {
	session, _, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if ok && !h.rejectDemoSettings(w, user.IsDemo) {
		h.renderPasswordForm(w, http.StatusOK, session, user.Username, "")
	}
}

func (h *Handler) AccountPasswordPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "请求来源校验失败")
		return
	}
	session, browser, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	if h.rejectDemoSettings(w, user.IsDemo) {
		return
	}

	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	if !verifyCSRF(form["csrf"], session, "POST", accountPasswordPath) {
		h.renderFormExpired(w, accountPasswordPath, "重新打开修改密码页")
		return
	}
	if form["new_password"] != form["confirm_password"] {
		h.renderPasswordForm(w, http.StatusBadRequest, session, user.Username, "两次输入的新密码不一致。")
		return
	}
	rateKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	err = h.cfg.Services.Account.ChangePassword(r.Context(), service.ChangePasswordInput{
		Session: session, Browser: browser, Current: form["current_password"], New: form["new_password"], RateKey: rateKey,
	})
	switch {
	case err == nil:
		clearHostCookie(w, cookieSession)
		http.Redirect(w, r, "/login?password_changed=1", http.StatusSeeOther)
	case h.writeRateLimitOrBusy(w, err, false, accountPasswordPath):
	case errors.Is(err, service.ErrDemoCredentialsLocked):
		h.rejectDemoSettings(w, true)
	case errors.Is(err, service.ErrUnauthenticated):
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case errors.Is(err, service.ErrInvalidCredentials):
		h.renderPasswordForm(w, http.StatusUnauthorized, session, user.Username, "当前密码错误。")
	case errors.Is(err, service.ErrInvalidInput):
		h.renderPasswordForm(w, http.StatusBadRequest, session, user.Username, "新密码须与当前密码不同，至少 12 个字符且最多 72 字节。")
	default:
		h.logger.Error("修改密码失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法修改密码")
	}
}

func (h *Handler) renderPasswordForm(w http.ResponseWriter, status int, session, username, message string) {
	h.renderPage(w, status, "account_password.html", cspSameOrigin, map[string]any{
		"Title": "修改密码", "Username": username, "Error": message,
		"CSRF": computeCSRF(session, "POST", accountPasswordPath),
	})
}

func (h *Handler) rejectDemoSettings(w http.ResponseWriter, isDemo bool) bool {
	if !isDemo {
		return false
	}
	h.renderLocalError(w, http.StatusForbidden, "demo_credentials_locked", service.ErrDemoCredentialsLocked.Error())
	return true
}
