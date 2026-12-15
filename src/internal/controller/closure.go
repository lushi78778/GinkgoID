package controller

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/service"
)

const closureCookie = "__Host-ginkgo_closure"
const closurePath = "/account/closure"

// AccountClosure 以会话和数据库状态确定操作方向，不接受客户端提交的账号或截止时间。
func (h *Handler) AccountClosure(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !h.requireFormOrigin(w, r) {
		return
	}
	session, ok := singleCookieValue(r, cookieSession)
	browser, hasBrowser := singleCookieValue(r, cookieBrowser)
	if !ok || !hasBrowser {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a := h.cfg.Services.Account
	due, gen, err := a.ClosureState(r.Context(), session, browser)
	switch {
	case errors.Is(err, service.ErrUnauthenticated), errors.Is(err, service.ErrEmailRequired):
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	case errors.Is(err, service.ErrApplicationState):
		h.renderLocalError(w, 409, "conflict", "请先处理未完成的开发者认证、接入申请和名下应用，必要时联系管理员。")
		return
	case errors.Is(err, service.ErrForbidden):
		h.renderLocalError(w, 403, "forbidden", "管理员、演示账号和受保护账号无法自主注销。")
		return
	case err != nil:
		h.renderLocalError(w, 500, "server_error", "暂时无法查看注销状态")
		return
	}
	action := "request"
	deadline := ""
	if due != 0 {
		action = "cancel"
		deadline = time.Unix(due, 0).In(time.FixedZone("UTC+8", 28800)).Format("2006-01-02 15:04:05")
	}
	message := ""
	proof, _ := singleCookieValue(r, closureCookie)
	wait := int64(0)
	if proof != "" {
		wait, err = a.ClosureVerification(r.Context(), session, browser, proof)
		if err != nil {
			proof = ""
			clearHostCookie(w, closureCookie)
			message = "身份确认已失效，请重新验证。"
		}
	}
	if r.Method == http.MethodPost {
		form, ok := h.applicationForm(w, r, session, closurePath, action)
		if !ok {
			return
		}
		rateKey, err := h.extractRateLimitKey(r)
		if err != nil {
			h.renderLocalError(w, 400, "invalid_request", "无法识别来源地址")
			return
		}
		switch form["action"] {
		case "verify", "send":
			if form["action"] == "verify" {
				var expiry int64
				proof, expiry, err = a.VerifyClosureIdentity(r.Context(), session, browser, form["password"], rateKey)
				if err != nil {
					if h.writeRateLimitOrBusy(w, err, false, closurePath) {
						return
					}
					message = "身份验证失败，请核对当前密码。"
					break
				}
				h.setHostCookie(w, closureCookie, proof, expiry)
			}
			if proof == "" {
				message = "请先验证身份。"
				break
			}
			err = a.SendClosureCode(r.Context(), session, browser, proof, rateKey)
			if err == nil {
				// 跳转后刷新页面不重复提交密码或发送邮件。
				http.Redirect(w, r, closurePath, http.StatusSeeOther)
				return
			}
			var limited *service.RateLimitError
			switch {
			case errors.As(err, &limited):
				wait = max(wait, limited.RetryAfterSeconds)
				w.Header().Set("Retry-After", strconv.FormatInt(wait, 10))
				message = "暂时无法重发，请稍后再试。已有的有效验证码仍可使用。"
			case errors.Is(err, service.ErrInvalidCredentials):
				proof = ""
				clearHostCookie(w, closureCookie)
				message = "身份确认已过期，请重新验证。"
			default:
				message = "邮件发送未完成，请稍后重试。已有的有效验证码仍可使用。"
			}
		case action:
			if proof == "" {
				message = "请先重新验证身份。"
				break
			}
			if form["ack"] != "yes" {
				message = "请先确认已了解操作后果。"
				break
			}
			err = a.ChangeClosure(r.Context(), session, browser, proof, form["code"], due != 0, rateKey)
			if err == nil {
				clearHostCookie(w, closureCookie)
				clearHostCookie(w, cookieSession)
				h.renderPage(w, 200, "closure.html", cspSameOrigin, map[string]any{"Title": "注销办理结果", "Done": true, "Cancelled": due != 0})
				return
			}
			if h.writeRateLimitOrBusy(w, err, false, closurePath) {
				return
			}
			if errors.Is(err, service.ErrInvalidCredentials) || errors.Is(err, service.ErrInvalidInput) {
				message = "验证失败，请核对最新的邮箱验证码。"
			} else {
				h.renderLocalError(w, 409, "closure_failed", "办理未完成，请重新登录核对状态或联系管理员。")
				return
			}
		default:
			h.renderLocalError(w, 400, "invalid_request", "操作无效，请刷新页面")
			return
		}
	}
	h.renderPage(w, 200, "closure.html", cspSameOrigin, map[string]any{
		"Verifying": proof != "", "ResendWait": wait, "Title": "注销账号", "Deadline": deadline, "Action": action, "Message": message,
		"ClosureCSRF": computeCSRF(session, "POST", closurePath, action),
		"ExportCSRF":  computeCSRF(session, "POST", "/account/export"),
		"LogoutCSRF":  computeCSRF(browser, "POST", "/logout", strconv.FormatInt(gen, 10)),
	})
}
