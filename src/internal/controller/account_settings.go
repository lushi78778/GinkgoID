package controller

// 处理用户名和密码设置页面。GET 准备表单，POST 交给账号服务执行修改。
// Cookie 和表单保护在 HTTP 层处理。密码是否正确、凭据如何撤销由 Service 统一决定。

import (
	"errors"
	"net/http"

	"github.com/lushi78778/GinkgoID/src/internal/service"
)

const accountPasswordPath = "/account/password"

// AccountUsernameGet 为有效正式会话展示改名表单，并把当前用户名纳入表单令牌。
func (h *Handler) AccountUsernameGet(w http.ResponseWriter, r *http.Request) {
	session, _, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if ok && (user.Closing || !user.Policy.CanEditIdentity()) {
		h.protectedAccountError(w)
		return
	}
	if !ok {
		return
	}
	h.renderPage(w, http.StatusOK, "account_username.html", cspSameOrigin, map[string]any{
		"Title": "修改用户名", "Username": user.Username,
		"CSRF": computeCSRF(session, "POST", "/account/username", user.Username),
	})
}

// AccountPasswordGet 验证正式会话后渲染改密表单。
func (h *Handler) AccountPasswordGet(w http.ResponseWriter, r *http.Request) {
	session, _, user, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if ok && (user.Closing || !user.Policy.CanEditIdentity()) {
		h.protectedAccountError(w)
		return
	}
	if ok {
		h.renderPasswordForm(w, http.StatusOK, session, user.Username, "")
	}
}

// AccountPasswordPost 校验改密表单并调用账号服务。改密成功后清除会话 Cookie，引导用户重新登录。
func (h *Handler) AccountPasswordPost(w http.ResponseWriter, r *http.Request) {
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
		clearSessionCookies(w)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/login?password_changed=1", http.StatusSeeOther)
	case h.writeRateLimitOrBusy(w, err, false, accountPasswordPath):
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
