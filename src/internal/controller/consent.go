package controller

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// ConsentGet 渲染同意页并签发绑定告知版本、规则版本、修订号和范围的表单 CSRF。
func (h *Handler) ConsentGet(w http.ResponseWriter, r *http.Request) {
	q, err := parseSingleQuery(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "查询参数非法")
		return
	}
	tx := q["tx"]
	flowCookie, ok := h.resolveFlowCookie(r, tx)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
		return
	}
	sessCred, bCred, _, ok := h.resolveFormalSessionOrRedirect(w, r, tx)
	if !ok {
		return
	}
	view, err := h.cfg.Services.Authorization.InspectAuthorization(r.Context(), service.FlowInput{
		Tx: tx, FlowCookie: flowCookie, SessionCredential: sessCred, BrowserCredential: bCred,
	})
	if errors.Is(err, service.ErrUnauthenticated) {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		return
	}
	if errors.Is(err, service.ErrFlowUnavailable) {
		clearHostCookie(w, cookieFlowPrefix+tx)
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程已失效")
		return
	}
	if err != nil {
		h.logger.Error("读取同意上下文失败", "err", err)
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		return
	}
	if view.Denial != nil {
		h.applyAuthorizationStep(w, r, *view.Denial, tx)
		return
	}
	csrf := computeCSRF(sessCred, "POST", "/consent", tx,
		strconv.FormatInt(view.NoticeVersion, 10), view.PolicyVersion,
		strconv.FormatInt(view.ConsentRevision, 10), view.RequestedScope)
	h.renderPage(w, http.StatusOK, "consent.html", cspCrossRedirect, map[string]any{
		"Title": "授权确认",
		"Flow":  view,
		"CSRF":  csrf,
	})
}

// ConsentPost 处理 POST /consent 提交用户同意或拒绝决定。
func (h *Handler) ConsentPost(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	form, validForm := h.browserForm(w, r)
	if !validForm {
		return
	}
	tx := form["tx"]
	flowCookie, ok := h.resolveFlowCookie(r, tx)
	if !ok {
		h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程不可用")
		return
	}
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		return
	}
	noticeVer, err1 := strconv.ParseInt(form["snapshot_notice_version"], 10, 64)
	rev, err2 := strconv.ParseInt(form["snapshot_revision"], 10, 64)
	if err1 != nil || err2 != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单快照参数非法")
		return
	}
	if !verifyCSRF(form["csrf"], sessCred, "POST", "/consent", tx,
		form["snapshot_notice_version"], form["snapshot_policy_version"],
		form["snapshot_revision"], form["snapshot_scope"]) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}

	step, err := h.cfg.Services.Authorization.DecideConsent(r.Context(), service.ConsentInput{
		Tx:                tx,
		FlowCookie:        flowCookie,
		SessionCredential: sessCred,
		BrowserCredential: bCred,
		Decision:          form["decision"],
		OfflineDecision:   form["offline_decision"],
		SnapshotNoticeVer: noticeVer,
		SnapshotPolicyVer: form["snapshot_policy_version"],
		SnapshotRevision:  rev,
		SnapshotScope:     form["snapshot_scope"],
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrUnauthenticated):
			http.Redirect(w, r, "/login?tx="+url.QueryEscape(tx), http.StatusSeeOther)
		case errors.Is(err, service.ErrConsentChanged):
			clearHostCookie(w, cookieFlowPrefix+tx)
			h.renderLocalError(w, http.StatusConflict, "consent_changed", "告知或授权状态已变化，请从目标站点重新发起登录")
		case errors.Is(err, service.ErrFlowUnavailable):
			clearHostCookie(w, cookieFlowPrefix+tx)
			h.renderLocalError(w, http.StatusBadRequest, "flow_unavailable", "授权流程已失效")
		case errors.Is(err, service.ErrInvalidInput):
			h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "提交参数无效")
		default:
			h.logger.Error("处理同意决定失败", "err", err)
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "服务器内部错误")
		}
		return
	}
	h.applyAuthorizationStep(w, r, step, tx)
}
