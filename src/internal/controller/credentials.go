package controller

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
)

// 先占位再变更密钥。未完成的占位由调用方释放，不驱逐其他用户的待读凭据。
func (h *Handler) reserveSecret(sessionID, userID int64) (string, error) {
	var b [24]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	handle := base64.RawURLEncoding.EncodeToString(b[:])
	now := h.clock().UTC()

	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	for k, v := range h.onceSecrets {
		if !v.expiresAt.IsZero() && !now.Before(v.expiresAt) {
			delete(h.onceSecrets, k)
		}
	}
	var sessions, users int
	for _, v := range h.onceSecrets {
		if v.sessionID == sessionID {
			sessions++
		}
		if v.userID == userID {
			users++
		}
	}
	if sessions >= 2 || users >= 4 || len(h.onceSecrets) >= maxOnceEntries {
		return "", errSecretCapacity
	}
	h.onceSecrets[handle] = onceSecretEntry{sessionID: sessionID, userID: userID}
	return handle, nil
}

var errSecretCapacity = errors.New("一次性凭据待领取数量已达上限")

func (h *Handler) releaseReservation(handle string) {
	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	if e, ok := h.onceSecrets[handle]; ok && e.expiresAt.IsZero() {
		delete(h.onceSecrets, handle)
	}
}

func (h *Handler) publishSecret(handle, clientID, secret string) {
	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	e := h.onceSecrets[handle]
	for k, old := range h.onceSecrets {
		if old.clientID == clientID && old.userID == e.userID && k != handle {
			delete(h.onceSecrets, k)
		}
	}
	e.clientID = clientID
	e.clientSecret = secret
	e.expiresAt = h.clock().UTC().Add(onceSecretTTL)
	h.onceSecrets[handle] = e
}

func (h *Handler) consumeOnceSecret(handle string, sessionID int64, clientID string) (string, bool) {
	now := h.clock().UTC()
	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	entry, ok := h.onceSecrets[handle]
	if !ok || entry.expiresAt.IsZero() {
		return "", false
	}
	if !now.Before(entry.expiresAt) {
		delete(h.onceSecrets, handle)
		return "", false
	}
	if entry.sessionID != sessionID || entry.clientID != clientID {
		return "", false
	}
	delete(h.onceSecrets, handle)
	return entry.clientSecret, true
}

// GET 仅定位当前会话的待领取项，预取不会消费。表单绑定句柄，防止旧页面误领新密钥。
func (h *Handler) renderOnceSecret(w http.ResponseWriter, r *http.Request, key string, sessionID int64, owner bool) {
	id, path := r.PathValue("client_id"), r.URL.Path
	var secret string
	var ok bool
	if r.URL.RawQuery != "" {
		h.renderLocalError(w, 400, "invalid_request", "不接受查询参数")
		return
	}
	if r.Method == "POST" {
		form, valid := h.browserForm(w, r)
		if !valid {
			return
		}
		if !verifyCSRF(form["csrf"], key, "POST", path, form["once"]) {
			h.renderLocalError(w, 403, "csrf_failed", "CSRF 校验失败")
			return
		}
		secret, ok = h.consumeOnceSecret(form["once"], sessionID, id)
	} else {
		var handle string
		now := h.clock()
		h.onceMu.Lock()
		for k, v := range h.onceSecrets {
			if v.sessionID == sessionID && v.clientID == id && now.Before(v.expiresAt) {
				handle = k
				break
			}
		}
		h.onceMu.Unlock()
		if handle != "" {
			h.renderPage(w, 200, "admin_client_secret.html", cspSameOrigin, map[string]any{"Title": "确认领取凭据", "ClientID": id, "Once": handle, "Path": path, "CSRF": computeCSRF(key, "POST", path, handle)})
			return
		}
	}
	if !ok {
		h.renderLocalError(w, http.StatusGone, "invalid_request", "一次性凭据页已过期或已展示")
		return
	}
	h.renderPage(w, http.StatusOK, "admin_client_secret.html", cspSameOrigin, map[string]any{
		"Title": "一次性凭据", "Issuer": h.cfg.Issuer, "ClientID": id,
		"ClientSecret": secret, "ApplicationOwner": owner,
	})
}
