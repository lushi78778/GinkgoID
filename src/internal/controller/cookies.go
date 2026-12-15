package controller

import (
	"net/http"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

func (h *Handler) setHostCookie(w http.ResponseWriter, name, value string, expiresUnix int64) {
	now := h.clock().UTC().Unix()
	// MaxAge 为零表示不发送该属性。到期时明确删除，避免保留旧凭据。
	if expiresUnix <= now || value == "" {
		clearHostCookie(w, name)
		return
	}
	maxAge := int(expiresUnix - now)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  time.Unix(expiresUnix, 0).UTC(),
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearHostCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// singleCookieValue 返回同名 Cookie 的唯一值；若请求携带多个同名 Cookie 则拒绝以防 Cookie 注入。
func singleCookieValue(r *http.Request, name string) (string, bool) {
	var found string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			found = c.Value
			count++
		}
	}
	if count != 1 || found == "" {
		return "", false
	}
	return found, true
}

func countFlowCookies(r *http.Request) int {
	seen := make(map[string]struct{})
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, cookieFlowPrefix) {
			seen[c.Name] = struct{}{}
		}
	}
	return len(seen)
}

// 退出时同样要求句柄唯一。重复名称不能任选一个值来结束未绑定流程。
func extractFlowPairs(r *http.Request) (pairs []service.FlowPair, names []string) {
	values := map[string]string{}
	for _, c := range r.Cookies() {
		tx, ok := strings.CutPrefix(c.Name, cookieFlowPrefix)
		if !ok || !model.ValidateBase64URL32(tx) {
			continue
		}
		if _, seen := values[tx]; seen {
			values[tx] = ""
		} else {
			values[tx] = c.Value
		}
	}
	for tx, cookie := range values {
		// 即使无法用于服务端撤销，也要删除浏览器中该名称的流程 Cookie。
		names = append(names, cookieFlowPrefix+tx)
		if model.ValidateBase64URL32(cookie) {
			pairs = append(pairs, service.FlowPair{Tx: tx, FlowCookie: cookie})
		}
	}
	return pairs, names
}

// 会话结束时同步删除注销身份确认 Cookie，保留浏览器标识和其他标签页的独立注册流程。
func clearSessionCookies(w http.ResponseWriter) {
	clearHostCookie(w, cookieSession)
	clearHostCookie(w, closureCookie)
}
