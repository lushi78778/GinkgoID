package controller

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"time"
)

func (h *Handler) storeOnceSecret(sessionID int64, clientID, secret string) (string, error) {
	var b [24]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	handle := base64.RawURLEncoding.EncodeToString(b[:])
	now := h.clock().UTC()

	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	for k, v := range h.onceSecrets {
		if !now.Before(v.expiresAt) {
			delete(h.onceSecrets, k)
		}
	}
	// 超过 64 条上限时淘汰最早过期的条目，保证有界内存。
	for len(h.onceSecrets) >= maxOnceEntries {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range h.onceSecrets {
			if oldestKey == "" || v.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.expiresAt
			}
		}
		delete(h.onceSecrets, oldestKey)
	}
	h.onceSecrets[handle] = onceSecretEntry{
		sessionID:    sessionID,
		clientID:     clientID,
		clientSecret: secret,
		expiresAt:    now.Add(onceSecretTTL),
	}
	return handle, nil
}

func (h *Handler) consumeOnceSecret(handle string, sessionID int64, clientID string) (string, bool) {
	now := h.clock().UTC()
	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	entry, ok := h.onceSecrets[handle]
	if !ok {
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
