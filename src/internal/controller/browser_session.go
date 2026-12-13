package controller

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// LogoutPost 处理 POST /logout 执行浏览器级全量登出并清除会话与交互 Cookie。
func (h *Handler) LogoutPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	bCred, ok := singleCookieValue(r, cookieBrowser)
	if !ok {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "缺少浏览器关联 Cookie")
		return
	}
	browser, err := h.cfg.Services.Session.ResolveBrowser(r.Context(), bCred)
	if err != nil {
		if h.renderLookupFailure(w, err, service.ErrUnauthenticated, false) {
			return
		}
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "浏览器关联无效")
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
		return
	}
	genStr := strconv.FormatInt(browser.Generation, 10)
	if !verifyCSRF(form["csrf"], bCred, "POST", "/logout", genStr) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}

	flowPairs, flowNames := extractFlowPairs(r)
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

	clearSessionCookies(w)
	for _, name := range flowNames {
		clearHostCookie(w, name)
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
		if h.renderLookupFailure(w, err, service.ErrUnauthenticated, false) {
			return "", "", service.SessionResult{}, false
		}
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

// renderLookupFailure 仅让预期的失效结果进入登录跳转或清理 Cookie 分支。
// 读取故障保留浏览器现有状态，响应中不暴露存储错误。
func (h *Handler) renderLookupFailure(w http.ResponseWriter, err, expected error, jsonMode bool) bool {
	if err == nil || errors.Is(err, expected) {
		return false
	}
	h.logger.Error("读取认证状态失败", "err", err)
	if jsonMode {
		writeJSON(w, http.StatusInternalServerError, true, map[string]string{"error": "server_error"})
	} else {
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
	}
	return true
}
