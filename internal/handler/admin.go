package handler

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/lushi78778/GinkgoID/internal/service"
)

func (h *Handler) requireAdmin(w http.ResponseWriter, r *http.Request, jsonMode bool) (service.AdminActor, service.SessionResult, bool) {
	sessCred, ok1 := singleCookieValue(r, cookieSession)
	bCred, ok2 := singleCookieValue(r, cookieBrowser)
	if !ok1 || !ok2 {
		if !jsonMode && r.Method == http.MethodGet {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else if jsonMode {
			writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "unauthenticated"})
		} else {
			h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "需要管理员登录")
		}
		return service.AdminActor{}, service.SessionResult{}, false
	}
	sess, err := h.cfg.Services.Session.ResolveSession(r.Context(), sessCred, bCred, false)
	if err != nil {
		if !jsonMode && r.Method == http.MethodGet {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else if jsonMode {
			writeJSON(w, http.StatusUnauthorized, true, map[string]string{"error": "unauthenticated"})
		} else {
			h.renderLocalError(w, http.StatusUnauthorized, "unauthenticated", "会话已失效")
		}
		return service.AdminActor{}, service.SessionResult{}, false
	}
	if sess.SetupOnly {
		if !jsonMode && r.Method == http.MethodGet {
			http.Redirect(w, r, "/account/email", http.StatusSeeOther)
		} else if jsonMode {
			writeJSON(w, http.StatusForbidden, true, map[string]string{"error": "forbidden"})
		} else {
			h.renderLocalError(w, http.StatusForbidden, "forbidden", "请先验证邮箱并重新登录")
		}
		return service.AdminActor{}, service.SessionResult{}, false
	}
	if !sess.IsAdmin {
		if jsonMode {
			writeJSON(w, http.StatusForbidden, true, map[string]string{"error": "forbidden"})
		} else {
			h.renderLocalError(w, http.StatusForbidden, "forbidden", "当前账户无管理员权限")
		}
		return service.AdminActor{}, service.SessionResult{}, false
	}
	return service.AdminActor{SessionCredential: sessCred, BrowserCredential: bCred}, sess, true
}

// AdminReauthGet 渲染管理员密码确认页，见技术文档 §6.6。
func (h *Handler) AdminReauthGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	h.renderPage(w, http.StatusOK, "admin_reauth.html", cspSameOrigin, map[string]any{
		"Title": "管理员密码确认",
		"CSRF":  computeCSRF(actor.SessionCredential, "POST", "/admin/reauth"),
	})
}

// AdminReauthPost 处理管理员密码确认，轮换会话 Cookie 并 303 到 RP 列表，见技术文档 §12。
func (h *Handler) AdminReauthPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	if !verifyCSRF(form["csrf"], actor.SessionCredential, "POST", "/admin/reauth") {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}
	rlKey, err := h.extractRateLimitKey(r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "无法识别来源地址")
		return
	}
	res, err := h.cfg.Services.Account.ReauthenticateAdmin(r.Context(), service.AdminReauthInput{
		SessionCredential: actor.SessionCredential,
		BrowserCredential: actor.BrowserCredential,
		CurrentPassword:   form["current_password"],
		RateLimitKey:      rlKey,
	})
	if err != nil {
		if writeRateLimitOrBusy(w, err, false) {
			return
		}
		h.renderLocalError(w, http.StatusUnauthorized, "invalid_credentials", "管理员密码错误")
		return
	}
	h.setHostCookie(w, cookieSession, res.NewCredential, res.ExpiresAt)
	http.Redirect(w, r, "/admin/clients", http.StatusSeeOther)
}

// AdminClientsGet 渲染 RP 列表与新增表单页，同时输出同源管理 API 的 CSRF 令牌，见技术文档 §6.6。
func (h *Handler) AdminClientsGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	clients, err := h.cfg.Services.Client.ListClients(r.Context(), actor)
	if err != nil {
		h.writeAdminError(w, err, false)
		return
	}
	h.renderPage(w, http.StatusOK, "admin_clients.html", cspSameOrigin, map[string]any{
		"Title":      "RP 管理",
		"Clients":    clients,
		"CreateCSRF": computeCSRF(actor.SessionCredential, "POST", "/admin/clients"),
		"APICSRF":    computeCSRF(actor.SessionCredential, "ADMIN_API"),
	})
}

// AdminClientsPost 处理后台表单新增 RP，成功后 PRG 303 到一次性凭据页，见技术文档 §6.6、§12.1。
func (h *Handler) AdminClientsPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	actor, sess, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	if !verifyCSRF(form["csrf"], actor.SessionCredential, "POST", "/admin/clients") {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}
	created, err := h.cfg.Services.Client.CreateClient(r.Context(), actor, service.ClientInput{
		Name:                form["name"],
		RedirectURIs:        splitLines(form["redirect_uris"]),
		Purpose:             form["purpose"],
		Contact:             form["contact"],
		PrivacyPolicyURL:    form["privacy_policy_url"],
		SeparateHandler:     form["separate_handler"] == "on",
		AllowedEmailDomains: splitCSV(form["allowed_email_domains"]),
	})
	if err != nil {
		h.writeAdminError(w, err, false)
		return
	}
	once, err := h.storeOnceSecret(sess.SessionID, created.Client.ClientID, created.ClientSecret)
	if err != nil {
		h.renderLocalError(w, http.StatusInternalServerError, "server_error", "缓存一次性凭据失败")
		return
	}
	http.Redirect(w, r, "/admin/clients/"+url.PathEscape(created.Client.ClientID)+"/secret?once="+url.QueryEscape(once), http.StatusSeeOther)
}

// AdminClientDetailGet 渲染单个 RP 详情与编辑表单页。
func (h *Handler) AdminClientDetailGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("client_id")
	c, err := h.cfg.Services.Client.GetClient(r.Context(), actor, id)
	if err != nil {
		h.writeAdminError(w, err, false)
		return
	}
	h.renderPage(w, http.StatusOK, "admin_client_detail.html", cspSameOrigin, map[string]any{
		"Title":              "RP 详情",
		"Client":             c,
		"RedirectURIsText":   strings.Join(c.RedirectURIs, "\n"),
		"AllowedDomainsText": strings.Join(c.AllowedEmailDomains, ","),
		"CSRF":               computeCSRF(actor.SessionCredential, "POST", "/admin/clients", id),
	})
}

// AdminClientSecretGet 读取并消费一次性客户端 secret 展示页（刷新即失效），见技术文档 §12.1。
func (h *Handler) AdminClientSecretGet(w http.ResponseWriter, r *http.Request) {
	_, sess, ok := h.requireAdmin(w, r, false)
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
		"Title":        "一次性凭据",
		"Issuer":       h.cfg.Issuer,
		"ClientID":     id,
		"ClientSecret": secret,
	})
}

// AdminClientDetailPost 处理 RP 编辑、轮换 secret 与停用表单。
func (h *Handler) AdminClientDetailPost(w http.ResponseWriter, r *http.Request) {
	if !h.checkSameOrigin(r) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "来源校验失败")
		return
	}
	actor, sess, ok := h.requireAdmin(w, r, false)
	if !ok {
		return
	}
	form, err := parseURLEncodedForm(w, r)
	if err != nil {
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "表单格式非法")
		return
	}
	id := r.PathValue("client_id")
	if !verifyCSRF(form["csrf"], actor.SessionCredential, "POST", "/admin/clients", id) {
		h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "CSRF 校验失败")
		return
	}

	switch form["action"] {
	case "update":
		name := form["name"]
		uris := splitLines(form["redirect_uris"])
		purpose := form["purpose"]
		contact := form["contact"]
		privURL := form["privacy_policy_url"]
		sep := form["separate_handler"] == "on"
		domains := splitCSV(form["allowed_email_domains"])
		if _, err := h.cfg.Services.Client.UpdateClient(r.Context(), actor, id, service.ClientPatch{
			Name:                &name,
			RedirectURIs:        &uris,
			Purpose:             &purpose,
			Contact:             &contact,
			PrivacyPolicyURL:    &privURL,
			SeparateHandler:     &sep,
			RefreshNotice:       form["refresh_notice"] == "on",
			AllowedEmailDomains: &domains,
		}); err != nil {
			h.writeAdminError(w, err, false)
			return
		}
		http.Redirect(w, r, "/admin/clients/"+url.PathEscape(id), http.StatusSeeOther)

	case "rotate_secret":
		created, err := h.cfg.Services.Client.RotateClientSecret(r.Context(), actor, id)
		if err != nil {
			h.writeAdminError(w, err, false)
			return
		}
		once, err := h.storeOnceSecret(sess.SessionID, created.Client.ClientID, created.ClientSecret)
		if err != nil {
			h.renderLocalError(w, http.StatusInternalServerError, "server_error", "缓存一次性凭据失败")
			return
		}
		http.Redirect(w, r, "/admin/clients/"+url.PathEscape(id)+"/secret?once="+url.QueryEscape(once), http.StatusSeeOther)

	case "disable":
		if _, err := h.cfg.Services.Client.DisableClient(r.Context(), actor, id); err != nil {
			h.writeAdminError(w, err, false)
			return
		}
		http.Redirect(w, r, "/admin/clients/"+url.PathEscape(id), http.StatusSeeOther)

	default:
		h.renderLocalError(w, http.StatusBadRequest, "invalid_request", "不支持的操作")
	}
}

// AdminAPIClientsGet 返回全部 RP 的 JSON 列表，见技术文档 §6.6。
func (h *Handler) AdminAPIClientsGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, true)
	if !ok {
		return
	}
	clients, err := h.cfg.Services.Client.ListClients(r.Context(), actor)
	if err != nil {
		h.writeAdminError(w, err, true)
		return
	}
	if clients == nil {
		clients = []service.ClientView{}
	}
	writeJSON(w, http.StatusOK, true, map[string]any{"clients": clients})
}

// AdminAPIClientsPost 通过同源 JSON API 创建 RP 并返回 201 及一次性 client_secret，见技术文档 §6.6。
func (h *Handler) AdminAPIClientsPost(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireAdminAPIWrite(w, r)
	if !ok {
		return
	}
	var body struct {
		Name                string   `json:"name"`
		RedirectURIs        []string `json:"redirect_uris"`
		Purpose             string   `json:"purpose"`
		Contact             string   `json:"contact"`
		PrivacyPolicyURL    string   `json:"privacy_policy_url"`
		SeparateHandler     bool     `json:"separate_handler"`
		AllowedEmailDomains []string `json:"allowed_email_domains"`
	}
	if err := decodeStrictJSONObject(w, r, &body); err != nil {
		if errors.Is(err, errUnsupportedMediaType) {
			writeJSON(w, http.StatusUnsupportedMediaType, true, map[string]string{"error": "invalid_request"})
			return
		}
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	created, err := h.cfg.Services.Client.CreateClient(r.Context(), actor, service.ClientInput{
		Name:                body.Name,
		RedirectURIs:        body.RedirectURIs,
		Purpose:             body.Purpose,
		Contact:             body.Contact,
		PrivacyPolicyURL:    body.PrivacyPolicyURL,
		SeparateHandler:     body.SeparateHandler,
		AllowedEmailDomains: body.AllowedEmailDomains,
	})
	if err != nil {
		h.writeAdminError(w, err, true)
		return
	}
	w.Header().Set("Location", "/admin/api/clients/"+url.PathEscape(created.Client.ClientID))
	writeJSON(w, http.StatusCreated, true, map[string]any{
		"client_id":             created.Client.ClientID,
		"client_secret":         created.ClientSecret,
		"name":                  created.Client.Name,
		"redirect_uris":         created.Client.RedirectURIs,
		"purpose":               created.Client.Purpose,
		"contact":               created.Client.Contact,
		"privacy_policy_url":    created.Client.PrivacyPolicyURL,
		"separate_handler":      created.Client.SeparateHandler,
		"notice_version":        created.Client.NoticeVersion,
		"allowed_email_domains": created.Client.AllowedEmailDomains,
		"created_at":            created.Client.CreatedAt,
		"updated_at":            created.Client.UpdatedAt,
		"disabled_at":           created.Client.DisabledAt,
	})
}

// AdminAPIClientGet 返回单个 RP 的 JSON 详情。
func (h *Handler) AdminAPIClientGet(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := h.requireAdmin(w, r, true)
	if !ok {
		return
	}
	c, err := h.cfg.Services.Client.GetClient(r.Context(), actor, r.PathValue("client_id"))
	if err != nil {
		h.writeAdminError(w, err, true)
		return
	}
	writeJSON(w, http.StatusOK, true, c)
}

// AdminAPIClientPatch 通过严格 JSON 对象局部更新或停用指定 RP，见技术文档 §6.6 与 §12.1。
func (h *Handler) AdminAPIClientPatch(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireAdminAPIWrite(w, r)
	if !ok {
		return
	}
	var body struct {
		Name                *string   `json:"name"`
		RedirectURIs        *[]string `json:"redirect_uris"`
		Purpose             *string   `json:"purpose"`
		Contact             *string   `json:"contact"`
		PrivacyPolicyURL    *string   `json:"privacy_policy_url"`
		SeparateHandler     *bool     `json:"separate_handler"`
		RefreshNotice       bool      `json:"refresh_notice"`
		AllowedEmailDomains *[]string `json:"allowed_email_domains"`
		Disabled            *bool     `json:"disabled"`
	}
	if err := decodeStrictJSONObject(w, r, &body); err != nil {
		if errors.Is(err, errUnsupportedMediaType) {
			writeJSON(w, http.StatusUnsupportedMediaType, true, map[string]string{"error": "invalid_request"})
			return
		}
		writeJSON(w, http.StatusBadRequest, true, map[string]string{"error": "invalid_request"})
		return
	}
	updated, err := h.cfg.Services.Client.UpdateClient(r.Context(), actor, r.PathValue("client_id"), service.ClientPatch{
		Name:                body.Name,
		RedirectURIs:        body.RedirectURIs,
		Purpose:             body.Purpose,
		Contact:             body.Contact,
		PrivacyPolicyURL:    body.PrivacyPolicyURL,
		SeparateHandler:     body.SeparateHandler,
		RefreshNotice:       body.RefreshNotice,
		AllowedEmailDomains: body.AllowedEmailDomains,
		Disabled:            body.Disabled,
	})
	if err != nil {
		h.writeAdminError(w, err, true)
		return
	}
	writeJSON(w, http.StatusOK, true, updated)
}

// AdminAPIClientRotatePost 通过 JSON API 轮换指定 RP 的 secret。
func (h *Handler) AdminAPIClientRotatePost(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.requireAdminAPIWrite(w, r)
	if !ok {
		return
	}
	created, err := h.cfg.Services.Client.RotateClientSecret(r.Context(), actor, r.PathValue("client_id"))
	if err != nil {
		h.writeAdminError(w, err, true)
		return
	}
	writeJSON(w, http.StatusOK, true, map[string]string{
		"client_id":     created.Client.ClientID,
		"client_secret": created.ClientSecret,
	})
}

func (h *Handler) requireAdminAPIWrite(w http.ResponseWriter, r *http.Request) (service.AdminActor, bool) {
	if !h.checkSameOrigin(r) {
		writeJSON(w, http.StatusForbidden, true, map[string]string{"error": "csrf_failed"})
		return service.AdminActor{}, false
	}
	actor, _, ok := h.requireAdmin(w, r, true)
	if !ok {
		return service.AdminActor{}, false
	}
	if !verifyCSRF(r.Header.Get("X-CSRF-Token"), actor.SessionCredential, "ADMIN_API") {
		writeJSON(w, http.StatusForbidden, true, map[string]string{"error": "csrf_failed"})
		return service.AdminActor{}, false
	}
	return actor, true
}

func (h *Handler) writeAdminError(w http.ResponseWriter, err error, jsonMode bool) {
	var status int
	var code, msg string
	switch {
	case errors.Is(err, service.ErrUnauthenticated):
		status, code, msg = http.StatusUnauthorized, "unauthenticated", "会话已失效"
	case errors.Is(err, service.ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "权限不足"
	case errors.Is(err, service.ErrReauthRequired):
		status, code, msg = http.StatusForbidden, "reauth_required", "敏感操作需要重新确认管理员密码，请前往 /admin/reauth"
	case errors.Is(err, service.ErrClientNotFound):
		status, code, msg = http.StatusNotFound, "client_not_found", "客户端不存在"
	case errors.Is(err, service.ErrClientDisabled):
		status, code, msg = http.StatusConflict, "client_disabled", "客户端已停用"
	case errors.Is(err, service.ErrInvalidInput):
		status, code, msg = http.StatusBadRequest, "invalid_request", "请求参数不合法"
	default:
		h.logger.Error("管理端操作内部错误", "err", err)
		status, code, msg = http.StatusInternalServerError, "server_error", "服务器内部错误"
	}
	if jsonMode {
		writeJSON(w, status, true, map[string]string{"error": code})
	} else {
		h.renderLocalError(w, status, code, msg)
	}
}

func splitLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
