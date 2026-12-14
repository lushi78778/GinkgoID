package controller

import (
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/service"
	"net/http"
	"strconv"
)

// AdminUsers 处理列表、正文检索、详情与审计页面，查询邮箱不进入 URL。
func (h *Handler) AdminUsers(w http.ResponseWriter, r *http.Request) {
	a, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	data := map[string]any{"Title": "用户管理", "Search": computeCSRF(a.SessionCredential, "POST", "/admin/users/search")}
	if r.URL.Path == "/admin/audit" {
		events, err := h.cfg.Services.Account.AuditLog(r.Context(), a)
		if err != nil {
			h.writeAdminError(w, err, false)
			return
		}
		data["Audit"] = true
		data["Events"] = events
	} else {
		sub := r.PathValue("sub")
		q, state, page := "", "", 1
		if r.Method == http.MethodPost {
			if !h.requireFormOrigin(w, r) {
				return
			}
			form, ok := h.applicationForm(w, r, a.SessionCredential, "/admin/users/search")
			if !ok {
				return
			}
			q, state = form["q"], form["state"]
			if form["page"] != "" {
				page, _ = strconv.Atoi(form["page"])
			}
		}
		rows, err := h.cfg.Services.Account.ManagedAccounts(r.Context(), a, q, state, sub, page)
		if err != nil {
			h.writeAdminError(w, err, false)
			return
		}
		if sub != "" {
			if len(rows) != 1 {
				h.renderLocalError(w, 404, "not_found", "账号不存在")
				return
			}
			data["Detail"] = rows[0]
			path := "/admin/users/" + sub + "/manage"
			data["CSRF"] = computeCSRF(a.SessionCredential, "POST", path, strconv.FormatInt(rows[0].Revision, 10))
		} else {
			if len(rows) > 20 {
				data["Next"] = page + 1
				rows = rows[:20]
			}
			data["Prev"] = page - 1
			data["Rows"] = rows
			data["Query"] = q
			data["State"] = state
		}
	}
	h.renderPage(w, 200, "admin_users.html", cspSameOrigin, data)
}

// AdminManageAccount 校验目标和修订号绑定后提交管理操作。
func (h *Handler) AdminManageAccount(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	a, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	f, ok := h.browserForm(w, r)
	if !ok {
		return
	}
	sub := r.PathValue("sub")
	rev, err := strconv.ParseInt(f["revision"], 10, 64)
	if err != nil || !verifyCSRF(f["csrf"], a.SessionCredential, "POST", "/admin/users/"+sub+"/manage", f["revision"]) {
		h.renderLocalError(w, 403, "csrf_failed", "请刷新详情后重试")
		return
	}
	err = h.cfg.Services.Account.ManageAccount(r.Context(), a, sub, f["action"], f["reason"], f["password"], rev)
	switch {
	case err == nil:
		http.Redirect(w, r, "/admin/users/"+sub, http.StatusSeeOther)
	case errors.Is(err, service.ErrAccountChanged):
		h.renderLocalError(w, 409, "conflict", "账号状态已变化，请刷新详情")
	case errors.Is(err, service.ErrInvalidCredentials):
		h.renderLocalError(w, 403, "forbidden", "管理员身份验证失败")
	case h.writeRateLimitOrBusy(w, err, false, "/admin/users"):
	default:
		h.writeAdminError(w, err, false)
	}
}
