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

// renderOnceSecret 在管理员或申请人入口完成鉴权后，按会话和客户端消费一次性句柄。
func (h *Handler) renderOnceSecret(w http.ResponseWriter, r *http.Request, sessionID int64, owner bool) {
	q, err := parseSingleQuery(r)
	if err != nil || q["once"] == "" {
		h.renderLocalError(w, http.StatusGone, "invalid_request", "一次性凭据页已过期或已展示")
		return
	}
	id := r.PathValue("client_id")
	secret, ok := h.consumeOnceSecret(q["once"], sessionID, id)
	if !ok {
		h.renderLocalError(w, http.StatusGone, "invalid_request", "一次性凭据页已过期或已展示")
		return
	}
	h.renderPage(w, http.StatusOK, "admin_client_secret.html", cspSameOrigin, map[string]any{
		"Title": "一次性凭据", "Issuer": h.cfg.Issuer, "ClientID": id,
		"ClientSecret": secret, "ApplicationOwner": owner,
	})
}
