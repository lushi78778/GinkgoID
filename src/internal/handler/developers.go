package handler

// 展现接入指南并组织开发者认证和管理员审核的页面交互。
// 提交认证表单与审核通过是两个角色的操作，具体状态转换由 ApplicationService 管理。

import (
	"net/http"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// DeveloperGuide 展示公开接入步骤和当前实例的发现地址。
func (h *Handler) DeveloperGuide(w http.ResponseWriter, _ *http.Request) {
	h.renderPage(w, http.StatusOK, "developer_guide.html", cspSameOrigin, map[string]any{
		"Title":         "开发者接入指南",
		"Page":          "developer_guide",
		"Issuer":        h.cfg.Issuer,
		"DiscoveryURL":  h.cfg.Issuer + "/.well-known/openid-configuration",
		"Guide":         h.developerGuideHTML,
		"GuideSections": h.developerGuideSections,
	})
}

// DeveloperGet 展示本人认证状态及申请表。
func (h *Handler) DeveloperGet(w http.ResponseWriter, r *http.Request) {
	session, browser, _, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	profile, canManage, err := h.cfg.Services.Application.DeveloperAccess(r.Context(), session, browser)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	h.renderPage(w, http.StatusOK, "developer.html", cspSameOrigin, map[string]any{
		"Title": "开发者认证", "Profile": profile, "CanManage": canManage,
		"CSRF": computeCSRF(session, "POST", "/account/developer"),
	})
}

// DeveloperPost 提交开发者资料。
func (h *Handler) DeveloperPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "请求来源校验失败")
		return
	}
	session, browser, _, ok := h.resolveFormalSessionOrRedirect(w, r, "")
	if !ok {
		return
	}
	form, ok := h.applicationForm(w, r, session, "/account/developer")
	if !ok {
		return
	}
	err := h.cfg.Services.Application.SubmitDeveloper(r.Context(), session, browser, model.DeveloperProfile{
		Kind: form["kind"], Name: form["name"], ContactName: form["contact_name"],
		Homepage: form["homepage"], Purpose: form["purpose"],
	})
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	http.Redirect(w, r, "/account/developer", http.StatusSeeOther)
}

// AdminDevelopersGet 展示开发者认证队列。
func (h *Handler) AdminDevelopersGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	profiles, err := h.cfg.Services.Application.ListDevelopers(r.Context(), actor)
	if err != nil {
		h.writeApplicationError(w, err)
		return
	}
	type developerRow struct {
		model.DeveloperProfile
		CSRF string
	}
	rows := make([]developerRow, 0, len(profiles))
	for _, profile := range profiles {
		rows = append(rows, developerRow{
			DeveloperProfile: profile,
			CSRF:             computeCSRF(actor.SessionCredential, "POST", "/admin/developers", strconv.FormatInt(profile.UserID, 10)),
		})
	}
	h.renderPage(w, http.StatusOK, "admin_developers.html", cspSameOrigin, map[string]any{
		"Title": "开发者审核", "Profiles": rows,
	})
}

// AdminDeveloperReviewPost 记录管理员对待审核或已通过开发者的决定。
func (h *Handler) AdminDeveloperReviewPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "请求来源校验失败")
		return
	}
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("user_id")
	form, ok := h.applicationForm(w, r, actor.SessionCredential, "/admin/developers", id)
	if !ok {
		return
	}
	userID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		h.writeApplicationError(w, service.ErrInvalidInput)
		return
	}
	if err := h.cfg.Services.Application.ReviewDeveloper(r.Context(), actor, userID, form["decision"], form["note"]); err != nil {
		h.writeApplicationError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/developers", http.StatusSeeOther)
}
