package controller

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/url"
)

// checkSameOrigin 精确核验同源 Origin 或后备 Referer，并结合 Sec-Fetch-Site 纵深防护。
func (h *Handler) checkSameOrigin(r *http.Request) bool {
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 0 && (len(sites) != 1 || (sites[0] != "same-origin" && sites[0] != "none")) {
		return false
	}
	if origins := r.Header.Values("Origin"); len(origins) != 0 {
		return len(origins) == 1 && origins[0] == h.origin
	}
	refs := r.Header.Values("Referer")
	if len(refs) != 1 {
		return false
	}
	u, err := url.Parse(refs[0])
	return err == nil && u.User == nil && u.Scheme+"://"+u.Host == h.origin
}

// computeCSRF 使用指定密钥与长度编码的上下文绑定计算 HMAC-SHA256 CSRF 值。
func computeCSRF(key string, parts ...string) string {
	mac := hmac.New(sha256.New, []byte(key))
	// 先写每段长度再写内容，确保不同字段边界生成不同的 HMAC 输入。
	for _, p := range parts {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(len(p)))
		_, _ = mac.Write(buf[:])
		_, _ = mac.Write([]byte(p))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyCSRF 按当前操作的上下文重算表单令牌，并用恒定时间比较。
func verifyCSRF(provided, key string, parts ...string) bool {
	if provided == "" || key == "" {
		return false
	}
	expected := computeCSRF(key, parts...)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// requireFormOrigin 在浏览器表单涉及会话读取和续期之前校验来源。OIDC 协议端点使用各自的请求契约。
func (h *Handler) requireFormOrigin(w http.ResponseWriter, r *http.Request) bool {
	if h.checkSameOrigin(r) {
		return true
	}
	h.renderLocalError(w, http.StatusForbidden, "csrf_failed", "请求来源校验失败")
	return false
}

// BrowserWrite 在路由分发前校验浏览器写操作来源。具体操作的 CSRF 和业务权限仍由处理器复核。
func (h *Handler) BrowserWrite(next http.HandlerFunc, api bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.checkSameOrigin(r) {
			if api {
				writeJSON(w, 403, true, map[string]string{"error": "csrf_failed"})
			} else {
				h.renderLocalError(w, 403, "csrf_failed", "请求来源校验失败")
			}
			return
		}
		next(w, r)
	}
}
