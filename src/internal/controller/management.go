package controller

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// AdminUsers 处理列表、正文检索、详情与审计页面，查询邮箱不进入 URL。
func (h *Handler) AdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !h.requireFormOrigin(w, r) {
		return
	}
	a, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	data := map[string]any{"Title": "用户管理", "Search": computeCSRF(a.SessionCredential, "POST", "/admin/users/search")}
	if r.URL.Path == "/admin/audit" {
		filters, err := parseSingleQuery(r)
		if err != nil {
			h.writeAdminError(w, service.ErrInvalidInput, false)
			return
		}
		data["Filter"] = filters
		events, err := h.cfg.Services.Account.AuditLog(r.Context(), a, filters["actor"], filters["target"], filters["action"], filters["start"], filters["end"])
		if err != nil {
			h.writeAdminError(w, err, false)
			return
		}
		data["Audit"] = true
		type auditRow struct{ Actor, Target, Action, Reason, Time string }
		var rows []auditRow
		for _, event := range events {
			label := map[string]string{"promote": "提升为管理员", "delete": "永久删除账号", "close": "发起注销", "cancel-closure": "撤销注销", "review-auth": "查阅认证事件", "disable": "禁用账号", "enable": "解禁账号", "protect": "开启保护", "unprotect": "解除保护", "revoke-sessions": "强制退出", "legacy-protection": "历史保护记录", "import-protection": "保护原因导入（原时间未知）", "set-shared": "配置共享身份", "set-demo": "配置演示身份", "personal-archive": "生成个人数据包", "account-csv": "生成用户清单"}[event.Action]
			if label == "" {
				label = event.Action
			}
			if status := map[string]string{"denied": "验证失败", "generated": "已生成", "sent": "服务端已写出", "interrupted": "传输中断"}[event.Result]; status != "" {
				label += " · " + status
			}
			rows = append(rows, auditRow{event.Actor, event.Target, label, event.Reason, time.Unix(event.At, 0).In(time.FixedZone("UTC+8", 28800)).Format("2006-01-02 15:04:05")})
		}
		data["Events"] = rows
	} else {
		sub := r.PathValue("sub")
		q, state, page := "", "", 1
		if r.Method == http.MethodPost {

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
			if rows[0].Closing {
				data["Deadline"] = time.Unix(rows[0].ClosureDue, 0).In(time.FixedZone("UTC+8", 28800)).Format("2006-01-02 15:04:05")
				data["CanCancel"] = rows[0].ClosureDue > h.clock().Unix()
			}
			data["Reveal"] = computeCSRF(a.SessionCredential, "POST", "/admin/users/"+sub+"/email")
			path := "/admin/users/" + sub + "/manage"
			data["CSRF"] = computeCSRF(a.SessionCredential, "POST", path, strconv.FormatInt(rows[0].Revision, 10), rows[0].ClientRevision)
		} else {
			if len(rows) > 20 {
				data["Next"] = page + 1
				rows = rows[:20]
			}
			overview, e := h.cfg.Services.Account.Overview(r.Context(), a)
			if e != nil {
				h.writeAdminError(w, e, false)
				return
			}
			data["Overview"] = overview
			data["Matches"] = 0
			if len(rows) > 0 {
				data["Matches"] = rows[0].Matches
			}
			data["ExportCSRF"] = computeCSRF(a.SessionCredential, "POST", "/admin/users/export")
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
	if err != nil || !verifyCSRF(f["csrf"], a.SessionCredential, "POST", "/admin/users/"+sub+"/manage", f["revision"], f["clients"]) {
		h.renderLocalError(w, 403, "csrf_failed", "请刷新详情后重试")
		return
	}
	deleting := f["action"] == "delete"
	if (deleting || f["action"] == "promote") && strings.TrimSpace(f["confirm"]) != sub {
		h.renderLocalError(w, 400, "invalid_request", "请完整输入目标账号编号后再确认")
		return
	}
	if deleting || f["action"] == "disable-with-apps" {
		f["action"] += "/" + f["clients"]
	} else if strings.HasPrefix(f["action"], "disable-with-apps/") || strings.HasPrefix(f["action"], "delete/") {
		h.writeAdminError(w, service.ErrInvalidInput, false)
		return
	}
	err = h.cfg.Services.Account.ManageAccount(r.Context(), a, sub, f["action"], f["reason"], f["password"], rev)
	switch {
	case err == nil && deleting:
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
	case errors.Is(err, service.ErrApplicationState):
		h.renderLocalError(w, 409, "conflict", "请先处理待审申请和名下应用，再发起注销")
	case errors.Is(err, service.ErrInvalidInput) && f["action"] == "promote":
		h.renderLocalError(w, 400, "invalid_request", "请先确认已有本地密码、已验证邮箱并解绑第三方登录")
	case err == nil:
		http.Redirect(w, r, "/admin/users/"+url.PathEscape(sub), http.StatusSeeOther)
	case errors.Is(err, service.ErrAccountChanged):
		h.renderLocalError(w, 409, "conflict", "账号状态已变化，请刷新详情")
	case errors.Is(err, service.ErrInvalidCredentials):
		h.renderLocalError(w, 403, "forbidden", "管理员身份验证失败")
	case h.writeRateLimitOrBusy(w, err, false, "/admin/users"):
	default:
		h.writeAdminError(w, err, false)
	}
}

// ExportData 将下载类型绑定到路由和会话，忽略任何外部传入的账号编号。
func (h *Handler) ExportData(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	session, ok := singleCookieValue(r, cookieSession)
	browser, hasBrowser := singleCookieValue(r, cookieBrowser)
	if !ok || !hasBrowser {
		h.renderLocalError(w, 401, "unauthenticated", "请重新登录")
		return
	}
	path := r.URL.Path
	admin := path == "/admin/users/export"
	recovery := "/account"
	if admin {
		if _, _, authorized := h.requireAdmin(w, r, false); !authorized {
			return
		}
		recovery = "/admin/users"
	}
	form, ok := h.applicationForm(w, r, session, path)
	if !ok {
		return
	}
	data, err := h.cfg.Services.Account.ExportRange(r.Context(), session, browser, form["password"], admin, form["q"], form["state"], form["from"], form["to"])
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidCredentials), errors.Is(err, service.ErrForbidden):
			h.renderLocalError(w, 403, "forbidden", "身份验证失败或当前账号无权导出")
		case errors.Is(err, service.ErrInvalidInput):
			h.renderLocalError(w, 400, "invalid_request", "请检查查询条件，起止日期须同时填写且顺序正确")
		case errors.Is(err, service.ErrSummaryLimit):
			h.renderLocalError(w, 400, "invalid_request", err.Error())
		case errors.Is(err, service.ErrExportLimit) && !admin:
			h.renderLocalError(w, 400, "invalid_request", "登录明细超过 5000 条，请缩小日期范围分段下载，单日仍超限请联系管理员")
		case errors.Is(err, service.ErrExportLimit):
			h.renderLocalError(w, 400, "invalid_request", err.Error()+"，请缩小查询范围")
		case h.writeRateLimitOrBusy(w, err, false, recovery):
		default:
			h.writeAdminError(w, err, false)
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="GinkgoID-account.zip"`)
	if admin {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="GinkgoID-users.csv"`)
	}
	n, err := w.Write(data.Data)
	complete := err == nil && n == len(data.Data)
	if e := h.cfg.Services.Account.FinishExport(r.Context(), data, complete); e != nil {
		h.logger.Error("记录下载结果失败", "err", e)
	}
	if !complete {
		h.logger.Warn("数据下载中断", "admin", admin)
	}
}

// RevealAccountEmail 只在本次 POST 响应中展示邮箱，禁止写入 URL 或缓存。
func (h *Handler) RevealAccountEmail(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	a, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	sub := r.PathValue("sub")
	form, ok := h.applicationForm(w, r, a.SessionCredential, "/admin/users/"+sub+"/email")
	if !ok {
		return
	}
	email, err := h.cfg.Services.Account.RevealEmail(r.Context(), a, sub, form["reason"], form["password"])
	if err != nil {
		if errors.Is(err, service.ErrInvalidCredentials) {
			err = service.ErrForbidden
		}
		if !h.writeRateLimitOrBusy(w, err, false, "/admin/users") {
			h.writeAdminError(w, err, false)
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(email))
}

// AdminAuthEvents 仅通过带 CSRF 的表单查询，筛选条件和确认密码不进入 URL。
func (h *Handler) AdminAuthEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !h.requireFormOrigin(w, r) {
		return
	}
	a, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	const path = "/admin/auth-events"
	data := map[string]any{"Filter": model.AuthFilter{}, "Title": "登录与安全活动", "CSRF": computeCSRF(a.SessionCredential, "POST", path), "Dropped": service.DroppedLoginEvents(), "Methods": authMethods, "Results": authResults}
	if r.Method == http.MethodPost {

		form, ok := h.applicationForm(w, r, a.SessionCredential, path)
		if !ok {
			return
		}
		filter := model.AuthFilter{Subject: form["subject"], Day: form["day"], ClientID: form["client"], Method: form["method"], Result: form["result"]}
		rows, err := h.cfg.Services.Account.ReviewAuthEvents(r.Context(), a, form["password"], filter)
		if err != nil {
			if h.writeRateLimitOrBusy(w, err, false, path) {
				return
			}
			if errors.Is(err, service.ErrInvalidCredentials) {
				err = service.ErrForbidden
			}
			h.writeAdminError(w, err, false)
			return
		}
		type row struct {
			model.AuthReview
			Time string
		}
		var view []row
		for _, e := range rows {
			view = append(view, row{e, time.Unix(e.LastAt, 0).In(time.FixedZone("UTC+8", 28800)).Format("2006-01-02 15:04:05")})
		}
		data["Queried"] = true
		data["Rows"] = view
		data["Filter"] = filter
	}
	h.renderPage(w, 200, "admin_auth.html", cspSameOrigin, data)
}
