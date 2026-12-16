package controller

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// AccountGet 渲染当前登录账户页，触发普通账户条件滑动续期。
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
	type loginRow struct {
		Time, Method, Result, Source, ClientID, Device string
		Attempts                                       int64
	}
	var events []loginRow
	var next string
	if sess.Policy.Personal() {
		q, err := parseSingleQuery(r)
		if err != nil {
			h.renderLocalError(w, 400, "invalid_request", "查询参数无效")
			return
		}
		before, _ := strconv.ParseInt(q["before"], 10, 64)
		id, _ := strconv.ParseInt(q["event"], 10, 64)
		history, err := h.cfg.Services.Account.LoginHistory(r.Context(), sessCred, bCred, before, id)
		if err != nil {
			h.renderLocalError(w, 500, "server_error", "读取登录记录失败")
			return
		}
		if len(history) > 20 {
			history = history[:20]
			last := history[19]
			next = "/account?before=" + strconv.FormatInt(last.LastAt, 10) + "&event=" + strconv.FormatInt(last.ID, 10) + "#account-activity"
		}
		for _, e := range history {
			events = append(events, loginRow{localTime(e.LastAt).Text, authMethods[e.Method], authResults[e.Result], e.Source, e.ClientID, e.Device, e.Attempts})
		}
	}
	links, first, err := h.cfg.Services.Account.ExternalLinks(r.Context(), sessCred, bCred)
	if err != nil {
		h.renderLocalError(w, 500, "server_error", "读取绑定关系失败")
		return
	}
	bound := map[string]bool{}
	var externalRows []map[string]any
	for _, x := range links {
		bound[x.Provider] = true
		externalRows = append(externalRows, map[string]any{"Identity": x, "Bound": localTime(x.BoundAt).Text, "Used": localTime(x.LastUsed).Text})
	}
	genStr := strconv.FormatInt(sess.BrowserGeneration, 10)
	h.renderPage(w, http.StatusOK, "account.html", cspSameOrigin+" https://github.com https://gitee.com", map[string]any{
		"Links": externalRows, "FirstPassword": first, "BoundProviders": bound, "ExternalCSRF": computeCSRF(sessCred, "POST", "/account/external"),
		"Events": events, "NextHistory": next,
		"ExportCSRF": computeCSRF(sessCred, "POST", "/account/export"),
		"Title":      "我的账户",
		"Username":   sess.Username,
		"Subject":    sess.Subject,
		"IsAdmin":    sess.IsAdmin, "Policy": sess.Policy,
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

// AccountUsernamePost 处理 POST /account/username 修改用户名。
func (h *Handler) AccountUsernamePost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "请先登录")
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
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
		case errors.Is(err, service.ErrForbidden):
			h.protectedAccountError(w)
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

// AccountRevokeConsentPost 处理 POST /account/consents/{client_id}/revoke 撤回指定 RP 授权。
func (h *Handler) AccountRevokeConsentPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "请先登录")
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
		return
	}
	clientID := r.PathValue("client_id")
	if !verifyCSRF(form["csrf"], sessCred, "POST", "/account/consents/revoke", clientID) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}
	err := h.cfg.Services.Authorization.RevokeClientConsent(r.Context(), service.RevokeConsentInput{
		SessionCredential: sessCred,
		BrowserCredential: bCred,
		ClientID:          clientID,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrForbidden):
			h.protectedAccountError(w)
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

// AccountEmailGet 渲染首次邮箱绑定或换绑表单（支持正式会话与 setup_only 会话）。
func (h *Handler) AccountEmailGet(w http.ResponseWriter, r *http.Request) {
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	sess, err := h.cfg.Services.Session.ResolveSession(r.Context(), sessCred, bCred, true)
	if err != nil {
		if h.renderLookupFailure(w, err, service.ErrUnauthenticated, false) {
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if sess.Closing || !sess.Policy.CanEditIdentity() {
		h.protectedAccountError(w)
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
		notice = "若邮箱可用且未触发限流，请查看收件箱。请在首次发码后 10 分钟内完成确认。"
	}
	genStr := strconv.FormatInt(sess.BrowserGeneration, 10)
	h.renderPage(w, http.StatusOK, "account_email.html", cspSameOrigin, map[string]any{
		"Title":          "邮箱管理",
		"Email":          emailView,
		"Tx":             tx,
		"EmailChallenge": q["ch"], "ResendWait": h.emailWait(q["sent"]),
		"Notice":      notice,
		"SendCSRF":    computeCSRF(key, "POST", "/account/email", "send", tx),
		"ConfirmCSRF": computeCSRF(sessCred, "POST", "/account/email", "confirm", tx),
		"LogoutCSRF":  computeCSRF(bCred, "POST", "/logout", genStr),
	})
}

// AccountEmailPost 处理 POST /account/email 的发送验证码或确认绑定/换绑操作。
func (h *Handler) AccountEmailPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "请先登录")
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
		return
	}
	tx := form["tx"]
	key := sessCred
	if tx != "" {
		flow, ok := h.resolveFlowCookie(r, tx)
		if !ok {
			h.renderFormExpired(w, "/account/email", "重新打开邮箱管理")
			return
		}
		key = flow
	}

	switch form["action"] {
	case "send":
		parts := []string{"POST", "/account/email", "send", tx}
		if !verifyCSRF(form["csrf"], key, parts...) {
			h.renderFormExpired(w, browserFlowPage("/account/email", tx), "重新打开邮箱管理")
			return
		}
		rlKey, err := h.extractRateLimitKey(r)
		if err != nil {
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
			return
		}
		if handle := form["resend"]; handle != "" {
			dest := "/account/email?ch=" + url.QueryEscape(handle)
			if tx != "" {
				dest += "&tx=" + url.QueryEscape(tx)
			}
			h.resendEmail(w, r, service.SendEmailInput{Purpose: model.EmailPurposeBind, FlowOrFormKey: key, Tx: tx, SessionCredential: sessCred, BrowserCredential: bCred, RateLimitKey: rlKey}, handle, dest)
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
			case errors.Is(err, service.ErrForbidden):
				h.protectedAccountError(w)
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
		h.emailSent(w, r, dest)

	case "confirm":
		if !verifyCSRF(form["csrf"], sessCred, "POST", "/account/email", "confirm", tx) {
			h.renderFormExpired(w, browserFlowPage("/account/email", tx), "重新打开邮箱管理")
			return
		}
		rlKey, err := h.extractRateLimitKey(r)
		if err != nil {
			h.renderLocalError(w, 400, "invalid_request", "无法识别请求来源")
			return
		}
		isRebind, err := h.cfg.Services.Email.ConfirmBindEmail(r.Context(), service.ConfirmBindEmailInput{RateLimitKey: rlKey,
			SessionCredential: sessCred,
			BrowserCredential: bCred,
			FlowOrFormKey:     key,
			Tx:                tx,
			Challenge:         form["email_challenge"],
			Code:              form["email_code"],
		})
		if err != nil {
			switch {
			case errors.Is(err, service.ErrForbidden):
				h.protectedAccountError(w)
			case errors.Is(err, service.ErrUnauthenticated):
				h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "会话已失效")
			case errors.Is(err, service.ErrInvalidInput), errors.Is(err, service.ErrEmailNotAllowed), errors.Is(err, service.ErrFlowUnavailable):
				h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "邮箱验证码或挑战无效")
			default:
				if h.writeRateLimitOrBusy(w, err, false, "/account/email") {
					return
				}
				h.logger.Error("确认绑定邮箱失败", "err", err)
				h.renderLocalError(w, http.StatusInternalServerError, "server_error", "暂时无法确认邮箱绑定")
			}
			return
		}
		clearSessionCookies(w)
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

func (h *Handler) protectedAccountError(w http.ResponseWriter) {
	h.renderLocalError(w, http.StatusForbidden, "forbidden", "当前账号受保护，无法进行此操作。")
}

var authMethods = map[string]string{"github": "GitHub 登录", "gitee": "Gitee 登录", "bind-github": "绑定 GitHub", "bind-gitee": "绑定 Gitee", "unbind-github": "解绑 GitHub", "unbind-gitee": "解绑 Gitee", "password": "密码", "totp": "动态验证码", "passkey": "通行密钥", "unknown": "未知方式", "recovery": "恢复码重置密码", "email": "邮箱核验", "registration": "注册核验", "change-username": "修改用户名", "change-password": "修改密码", "closure": "注销操作核验", "closure-request": "申请注销", "closure-cancel": "撤销注销", "silent": "复用会话授权", "authorize": "继续授权", "consent": "授权决定"}
var authResults = map[string]string{"new": "登录成功", "reuse": "登录成功（沿用会话）", "setup": "仅补全邮箱", "invalid": "验证失败", "limited": "请求过多", "expired": "请求无效或已过期", "denied": "策略拒绝", "system": "服务异常", "frozen": "通行密钥已冻结", "restricted": "进入注销冷静期页面", "ok": "完成"}
