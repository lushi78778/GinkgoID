package handler

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/lushi78778/GinkgoID/internal/model"
	"github.com/lushi78778/GinkgoID/internal/service"
)

// ApplicationsGet 渲染当前账号的接入申请与申请表。
func (h *Handler) ApplicationsGet(w http.ResponseWriter, r *http.Request) {
	session, browser, _, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	apps, err := h.cfg.Services.Application.ListMine(r.Context(), session, browser)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	h.renderPage(w, http.StatusOK, "applications.html", cspSameOrigin, map[string]any{
		"Title": "我的接入申请",
		"CSRF":  computeCSRF(session, "POST", "/account/apps"),
		"Apps":  applicationRows(apps, session, "/account/apps"),
	})
}

// ApplicationsPost 保存一份由当前已验证账号所有的申请草稿。
func (h *Handler) ApplicationsPost(w http.ResponseWriter, r *http.Request) {
	session, browser, _, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	form, ok := h.applicationForm(w, r, session, "/account/apps")
	if !ok {
		return
	}
	err := h.cfg.Services.Application.SaveDraft(r.Context(), session, browser, model.ClientApplication{
		Domain: form["domain"], Name: form["name"], ResponsibleName: form["responsible_name"],
		ICPRecordNumber: form["icp_record_number"], PSBRecordNumber: form["psb_record_number"],
		ProcessingAddress: form["processing_address"], Purpose: form["purpose"], Contact: form["contact"],
		RedirectURIs: splitLines(form["redirect_uris"]), PrivacyPolicyURL: form["privacy_policy_url"],
		Scope: form["scope"], SeparateHandler: form["separate_handler"] == "on",
	})
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	http.Redirect(w, r, "/account/apps", http.StatusSeeOther)
}

// ApplicationCredentialsPost 允许申请人领取、轮换或停用获批应用的凭据。
func (h *Handler) ApplicationCredentialsPost(w http.ResponseWriter, r *http.Request) {
	session, browser, sess, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	id := r.PathValue("application_id")
	form, ok := h.applicationForm(w, r, session, "/account/apps", id)
	if !ok {
		return
	}
	switch form["action"] {
	case "verify_dns", "submit_for_review":
		var appErr error
		if form["action"] == "verify_dns" {
			appErr = h.cfg.Services.Application.VerifyDomain(r.Context(), session, browser, id)
		} else {
			appErr = h.cfg.Services.Application.SubmitForReview(r.Context(), session, browser, id)
		}
		if appErr != nil {
			h.writeApplicationError(w, appErr)
			return
		}
		http.Redirect(w, r, "/account/apps", http.StatusSeeOther)
		return
	}
	rateKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.writeApplicationError(w, service.ErrInvalidInput)
		return
	}
	created, err := h.cfg.Services.Application.ManageCredentials(r.Context(), service.ApplicationAction{
		SessionCredential: session, BrowserCredential: browser, ApplicationID: id,
		Action: form["action"], CurrentPassword: form["current_password"], RateLimitKey: rateKey,
	})
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	if form["action"] == "disable" {
		http.Redirect(w, r, "/account/apps", http.StatusSeeOther)
		return
	}
	clientID := created.Client.ClientID
	once, err := h.storeOnceSecret(sess.SessionID, clientID, created.ClientSecret)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	http.Redirect(w, r, "/account/apps/credentials/"+url.PathEscape(clientID)+"?once="+url.QueryEscape(once), http.StatusSeeOther)
}

// ApplicationCredentialsGet 消费绑定当前会话的一次性凭据。
func (h *Handler) ApplicationCredentialsGet(w http.ResponseWriter, r *http.Request) {
	_, _, sess, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	q, err := parseSingleQuery(r)
	if err != nil || q["once"] == "" {
		h.renderLocalError(w, http.StatusGone, "invalid_request", "一次性凭据页已过期或已展示")
		return
	}
	id := r.PathValue("client_id")
	secret, ok := h.consumeOnceSecret(q["once"], sess.SessionID, id)
	if !ok {
		h.renderLocalError(w, http.StatusGone, "invalid_request", "一次性凭据页已过期或已展示")
		return
	}
	h.renderPage(w, http.StatusOK, "admin_client_secret.html", cspSameOrigin, map[string]any{
		"Title": "一次性凭据", "Issuer": h.cfg.Issuer, "ClientID": id,
		"ClientSecret": secret, "ApplicationOwner": true,
	})
}

// AdminApplicationsGet 渲染管理员审核队列。
func (h *Handler) AdminApplicationsGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	apps, err := h.cfg.Services.Application.ListForReview(r.Context(), actor)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	h.renderPage(w, http.StatusOK, "admin_applications.html", cspSameOrigin, map[string]any{
		"Title": "应用接入审核",
		"Apps":  applicationRows(apps, actor.SessionCredential, "/admin/applications"),
	})
}

// AdminApplicationReviewPost 记录管理员对一项待审核申请的决定。
func (h *Handler) AdminApplicationReviewPost(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("application_id")
	form, ok := h.applicationForm(w, r, actor.SessionCredential, "/admin/applications", id)
	if !ok {
		return
	}
	err := h.cfg.Services.Application.Review(r.Context(), actor, id, form["decision"], form["note"], form["information_checked"] == "on")
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/applications", http.StatusSeeOther)
}

type applicationRow struct {
	model.ClientApplication
	CSRF string
}

func applicationRows(apps []model.ClientApplication, session, path string) []applicationRow {
	rows := make([]applicationRow, 0, len(apps))
	for _, app := range apps {
		rows = append(rows, applicationRow{ClientApplication: app, CSRF: computeCSRF(session, "POST", path, app.ID)})
	}
	return rows
}

func (h *Handler) applicationForm(w http.ResponseWriter, r *http.Request, session string, parts ...string) (map[string]string, bool) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "请求来源校验失败")
		return nil, false
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.writeApplicationError(w, service.ErrInvalidInput)
		return nil, false
	}
	if !verifyCSRF(form["csrf"], session, append([]string{"POST"}, parts...)...) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return nil, false
	}
	return form, true
}

func (h *Handler) writeApplicationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrApplicationNotFound):
		h.renderLocalError(w, http.StatusNotFound, "not_found", "应用申请不存在")
	case errors.Is(err, service.ErrApplicationState), errors.Is(err, service.ErrClientDisabled):
		h.renderLocalError(w, http.StatusConflict, "conflict", "应用状态已变更，请返回列表刷新")
	case errors.Is(err, service.ErrDomainUnverified):
		h.renderLocalError(w, http.StatusConflict, "domain_unverified", "未查到匹配的 DNS TXT 记录。请检查记录名和值，等待 DNS 生效后重试")
	case errors.Is(err, service.ErrDomainLookup):
		h.renderLocalError(w, http.StatusBadGateway, "dns_unavailable", "暂时无法查询域名记录，请稍后重试")
	case errors.Is(err, service.ErrInvalidInput):
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "请检查表单字段和审核要求")
	case errors.Is(err, service.ErrInvalidCredentials):
		h.renderLocalError(w, http.StatusForbidden, "access_denied", "当前密码不正确")
	case errors.Is(err, service.ErrReauthRequired):
		h.renderLocalError(w, http.StatusForbidden, "reauth_required", "请先重新确认管理员密码")
	case errors.Is(err, service.ErrForbidden), errors.Is(err, service.ErrEmailRequired), errors.Is(err, service.ErrEmailNotAllowed):
		h.renderLocalError(w, http.StatusForbidden, "access_denied", "当前账户无权进行此操作")
	case errors.Is(err, service.ErrUnauthenticated):
		h.renderLocalError(w, http.StatusUnauthorized, "login_required", "请重新登录")
	default:
		if !writeRateLimitOrBusy(w, err, false) {
			h.logger.Error("应用接入操作失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "应用接入操作失败")
		}
	}
}
