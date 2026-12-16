package controller

// 将开发者的申请表单和凭据管理动作转换成 Service 入参。
// 列表渲染、表单分派和一次性凭据展示分别走自己的入口。提交动作仍须由服务复核申请归属。

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// ApplicationsGet 渲染当前账号的接入申请与申请表。
func (h *Handler) ApplicationsGet(w http.ResponseWriter, r *http.Request) {
	session, browser, _, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	q, err := parseSingleQuery(r)
	if err != nil {
		h.writeApplicationError(w, service.ErrInvalidInput)
		return
	}
	h.renderApplications(w, r, session, browser, http.StatusOK, q["edit"], nil, "")
}

func (h *Handler) renderApplications(w http.ResponseWriter, r *http.Request, session, browser string, status int, edit string, form map[string]string, message string) {
	_, canManage, err := h.cfg.Services.Application.DeveloperAccess(r.Context(), session, browser)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	apps, err := h.cfg.Services.Application.ListMine(r.Context(), session, browser)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	if edit != "" {
		found := false
		for _, a := range apps {
			if a.ID != edit {
				continue
			}
			if !canManage || a.Status != "pending" || a.ClientID != "" {
				h.writeApplicationError(w, service.ErrApplicationState)
				return
			}
			found = true
			if form == nil {
				form = map[string]string{
					"name": a.Name, "domain": a.Domain, "responsible_name": a.ResponsibleName,
					"contact": a.Contact, "icp_record_number": a.ICPRecordNumber,
					"psb_record_number": a.PSBRecordNumber, "processing_address": a.ProcessingAddress,
					"privacy_policy_url": a.PrivacyPolicyURL, "redirect_uris": strings.Join(a.RedirectURIs, "\n"),
					"purpose": a.Purpose, "scope": a.Scope,
				}
				if a.SeparateHandler {
					form["separate_handler"] = "on"
				}
			}
			break
		}
		if !found {
			h.writeApplicationError(w, service.ErrApplicationNotFound)
			return
		}
	}
	h.renderPage(w, status, "applications.html", cspSameOrigin, map[string]any{
		"Draft": form, "Edit": edit, "FormError": message,
		"Title": "我的接入申请",
		"CSRF":  computeCSRF(session, draftCSRFParts(edit)...),
		"Apps":  applicationRows(apps, session, "/account/apps"), "CanManage": canManage,
	})
}

// 修改时绑定原草稿 ID，避免从新建表单提交替换操作。
func draftCSRFParts(edit string) []string {
	parts := []string{"POST", "/account/apps"}
	if edit != "" {
		parts = append(parts, "edit", edit)
	}
	return parts
}

// ApplicationsPost 保存一份由当前已验证账号所有的申请草稿。
func (h *Handler) ApplicationsPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	session, browser, _, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	form, ok := h.browserForm(w, r)
	if !ok {
		return
	}
	if !verifyCSRF(form["csrf"], session, draftCSRFParts(form["edit"])...) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}
	err := h.cfg.Services.Application.SaveDraft(r.Context(), session, browser, model.ClientApplication{
		ID: form["edit"], Domain: form["domain"], Name: form["name"], ResponsibleName: form["responsible_name"],
		ICPRecordNumber: form["icp_record_number"], PSBRecordNumber: form["psb_record_number"],
		ProcessingAddress: form["processing_address"], Purpose: form["purpose"], Contact: form["contact"],
		RedirectURIs: splitLines(form["redirect_uris"]), PrivacyPolicyURL: form["privacy_policy_url"],
		Scope: form["scope"], SeparateHandler: form["separate_handler"] == "on",
	})
	if errors.Is(err, service.ErrInvalidInput) || errors.Is(err, service.ErrApplicationState) {
		status, message := http.StatusBadRequest, "未保存。请检查必填项、长度、HTTPS 链接及回调域名是否允许接入。"
		if errors.Is(err, service.ErrApplicationState) {
			status, message = http.StatusConflict, "未保存。请检查域名是否已启用或待核验草稿是否已达上限。"
		}
		h.renderApplications(w, r, session, browser, status, form["edit"], form, message)
		return
	}
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	http.Redirect(w, r, "/account/apps", http.StatusSeeOther)
}

// ApplicationCredentialsPost 允许申请人核验域名、提交审核及管理自己的 RP。
func (h *Handler) ApplicationCredentialsPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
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
		appErr := h.cfg.Services.Application.VerifyDomain(r.Context(), session, browser, id)
		if appErr != nil {
			h.writeApplicationError(w, appErr)
			return
		}
		http.Redirect(w, r, "/account/apps", http.StatusSeeOther)
		return
	}
	var once string
	if form["action"] == "claim" || form["action"] == "rotate" {
		handle, reserveErr := h.reserveSecret(sess.SessionID, sess.UserID)
		if reserveErr != nil {
			h.renderLocalError(w, 503, "temporarily_unavailable", "请先领取已生成的凭据或稍后重试")
			return
		}
		once = handle
		defer h.releaseReservation(once)
	}
	created, err := h.cfg.Services.Application.ManageCredentials(r.Context(), service.ApplicationAction{
		SessionCredential: session, BrowserCredential: browser, ApplicationID: id,
		Password: form["password"], Action: form["action"], RedirectPaths: splitLines(form["redirect_paths"]),
	})
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	if created.ClientSecret == "" {
		http.Redirect(w, r, "/account/apps", http.StatusSeeOther)
		return
	}
	clientID := created.Client.ClientID
	h.publishSecret(once, clientID, created.ClientSecret)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/account/apps/credentials/"+url.PathEscape(clientID), http.StatusSeeOther)
}

// ApplicationCredentials 确认并领取当前会话的凭据。
func (h *Handler) ApplicationCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" && !h.requireFormOrigin(w, r) {
		return
	}
	session, _, sess, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	h.renderOnceSecret(w, r, session, sess.SessionID, true)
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
		"Title": "站点核验记录",
		"Apps":  applicationRows(apps, actor.SessionCredential, "/admin/applications"),
	})
}

type applicationRow struct {
	model.ClientApplication
	CSRF              string
	RedirectPathsText string
}

func applicationRows(apps []model.ClientApplication, session, path string) []applicationRow {
	rows := make([]applicationRow, 0, len(apps))
	for _, app := range apps {
		paths := make([]string, 0, len(app.RedirectURIs))
		for _, raw := range app.RedirectURIs {
			u, err := url.Parse(raw)
			if err == nil {
				uriPath := u.EscapedPath()
				if uriPath == "" {
					uriPath = "/"
				}
				paths = append(paths, uriPath)
			}
		}
		rows = append(rows, applicationRow{
			ClientApplication: app, CSRF: computeCSRF(session, "POST", path, app.ID),
			RedirectPathsText: strings.Join(paths, "\n"),
		})
	}
	return rows
}

func (h *Handler) applicationForm(w http.ResponseWriter, r *http.Request, session string, parts ...string) (map[string]string, bool) {
	form, ok := h.browserForm(w, r)
	if !ok {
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
	case errors.Is(err, service.ErrInvalidCredentials):
		h.renderLocalError(w, 403, "verification_required", "请确认当前密码，或使用通行密钥重新登录后再操作")
	case errors.Is(err, service.ErrApplicationNotFound):
		h.renderLocalError(w, http.StatusNotFound, "not_found", "应用申请不存在")
	case errors.Is(err, service.ErrApplicationState), errors.Is(err, service.ErrClientDisabled):
		h.renderLocalError(w, http.StatusConflict, "conflict", "应用状态已变更，请返回列表刷新")
	case errors.Is(err, service.ErrDeveloperApprovalRequired):
		h.renderLocalError(w, http.StatusForbidden, "developer_approval_required", "请在「我的接入申请」完成开发者认证")
	case errors.Is(err, service.ErrDomainUnverified):
		h.renderLocalError(w, http.StatusConflict, "domain_unverified", "未查到匹配的 DNS TXT 记录。请检查记录名和值，等待 DNS 生效后重试")
	case errors.Is(err, service.ErrDomainLookup):
		h.renderLocalError(w, http.StatusBadGateway, "dns_unavailable", "暂时无法查询域名记录，请稍后重试")
	case errors.Is(err, service.ErrInvalidInput):
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "请检查表单字段和审核要求")
	case errors.Is(err, service.ErrForbidden), errors.Is(err, service.ErrEmailRequired), errors.Is(err, service.ErrEmailNotAllowed):
		h.renderLocalError(w, http.StatusForbidden, "access_denied", "当前账户无权进行此操作")
	case errors.Is(err, service.ErrUnauthenticated):
		h.renderLocalError(w, http.StatusUnauthorized, "login_required", "请重新登录")
	default:
		if !h.writeRateLimitOrBusy(w, err, false, "/account/apps") {
			h.logger.Error("应用接入操作失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "应用接入操作失败")
		}
	}
}
