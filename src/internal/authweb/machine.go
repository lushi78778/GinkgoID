package authweb

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
)

// IsMetadataPath 只包含公开发现文档和验签公钥。仅这两个协议端点可在不查库时响应。
func IsMetadataPath(path string) bool {
	return path == "/jwks.json" || path == "/.well-known/openid-configuration"
}

// IsMachinePath 供 HTTP 分派、入口限流和 429 响应共用。实际开放仍要求启用 OIDC。
// 路径必须完整匹配，授权和退出确认始终遵守浏览器请求规则。
func IsMachinePath(path string) bool {
	switch path {
	case "/token", "/userinfo", "/introspect", "/revoke":
		return true
	}
	return IsMetadataPath(path)
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func protocolError(w http.ResponseWriter, status int, code string) {
	respond(w, status, map[string]string{"error": code})
}

func invalidClient(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="oidc"`)
	protocolError(w, http.StatusUnauthorized, "invalid_client")
}

func fields(v url.Values, allowed ...string) bool {
	for k, items := range v {
		if len(items) != 1 || len(items[0]) > 8192 {
			return false
		}
		ok := false
		for _, a := range allowed {
			if a == k {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (a *handler) machine(w http.ResponseWriter, r *http.Request) {
	path, ctx := r.URL.Path, r.Context()
	w.Header().Set("Pragma", "no-cache")
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		protocolError(w, 400, "invalid_request")
		return
	}
	if IsMetadataPath(path) {
		if r.Method != "GET" {
			protocolError(w, 405, "invalid_request")
			return
		}
		w.Header().Del("Pragma")
		w.Header().Set("Cache-Control", "public, max-age=300")
		if path == "/jwks.json" {
			respond(w, 200, a.signing.Public)
			return
		}
		o := a.origin
		respond(w, 200, map[string]any{
			"issuer": o, "jwks_uri": o + "/jwks.json", "authorization_endpoint": o + "/authorize", "token_endpoint": o + "/token", "userinfo_endpoint": o + "/userinfo", "revocation_endpoint": o + "/revoke", "introspection_endpoint": o + "/introspect", "end_session_endpoint": o + "/end-session",
			"authorization_response_iss_parameter_supported": true,
			"response_types_supported":                       []string{"code"}, "response_modes_supported": []string{"query"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{"openid", "profile", "offline_access"}, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"}, "revocation_endpoint_auth_methods_supported": []string{"client_secret_basic"}, "introspection_endpoint_auth_methods_supported": []string{"client_secret_basic"}, "request_uri_parameter_supported": false,
		})
		return
	}
	if !a.admit(w, r, "") {
		return
	}
	if path == "/userinfo" {
		if r.Method != "GET" && r.Method != "POST" {
			protocolError(w, 405, "invalid_request")
			return
		}
		scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || len(r.Header.Values("Authorization")) != 1 || r.ContentLength != 0 {
			raw = ""
		}
		i, err := provider.Inspect(ctx, a.st, raw, nil)
		if errors.Is(err, provider.ErrGrant) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			protocolError(w, 401, "invalid_token")
			return
		}
		if err != nil {
			protocolError(w, 503, "temporarily_unavailable")
			return
		}
		if !a.admit(w, r, i.Client) {
			return
		}
		data := map[string]string{"sub": i.Subject}
		if i.Username != "" {
			data["preferred_username"] = i.Username
		}
		respond(w, 200, data)
		return
	}
	if r.Method != "POST" {
		protocolError(w, 405, "invalid_request")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/x-www-form-urlencoded" {
		protocolError(w, 415, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if err = r.ParseForm(); err != nil {
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			protocolError(w, 413, "invalid_request")
		} else {
			protocolError(w, 400, "invalid_request")
		}
		return
	}
	id, secret, ok := r.BasicAuth()
	id, e1 := url.QueryUnescape(id)
	secret, e2 := url.QueryUnescape(secret)
	if !ok || len(r.Header.Values("Authorization")) != 1 || e1 != nil || e2 != nil {
		id = ""
	}
	c, err := provider.Authenticate(ctx, a.st, id, secret)
	if errors.Is(err, provider.ErrClient) {
		invalidClient(w)
		return
	}
	if err != nil {
		protocolError(w, 503, "temporarily_unavailable")
		return
	}
	if !a.admit(w, r, c.ID) {
		return
	}
	f := r.PostForm
	if path != "/token" {
		if !fields(f, "token", "token_type_hint") || f.Get("token") == "" {
			protocolError(w, 400, "invalid_request")
			return
		}
		if path == "/revoke" {
			if err := provider.Revoke(ctx, a.st, c, f.Get("token")); err != nil {
				protocolError(w, 503, "temporarily_unavailable")
				return
			}
			w.WriteHeader(200)
			return
		}
		if !c.Introspect {
			protocolError(w, 403, "unauthorized_client")
			return
		}
		i, err := provider.Inspect(ctx, a.st, f.Get("token"), &c)
		if errors.Is(err, provider.ErrGrant) {
			respond(w, 200, map[string]bool{"active": false})
			return
		}
		if err != nil {
			protocolError(w, 503, "temporarily_unavailable")
			return
		}
		respond(w, 200, map[string]any{"active": true, "sub": i.Subject, "scope": i.Scope, "exp": i.Expires, "client_id": c.ID})
		return
	}
	if len(f["grant_type"]) != 1 || f.Get("grant_type") == "" {
		protocolError(w, 400, "invalid_request")
		return
	}
	var t provider.Tokens
	switch f.Get("grant_type") {
	case "authorization_code":
		if !fields(f, "grant_type", "code", "redirect_uri", "code_verifier") || f.Get("code") == "" {
			protocolError(w, 400, "invalid_request")
			return
		}
		// 已消费码即使缺少回调或 verifier 也要先检查重放，不能提前跳过整族撤销。
		uri, verifier := f.Get("redirect_uri"), f.Get("code_verifier")
		t, err = provider.Exchange(ctx, a.st, c, f.Get("code"), uri, verifier)
		if errors.Is(err, provider.ErrGrant) && (uri == "" || verifier == "") {
			protocolError(w, 400, "invalid_request")
			return
		}
		if err == nil {
			now := time.Now().Unix()
			t.ID, err = a.signing.Sign(oidc.IDClaims{Issuer: a.origin, Subject: t.Subject, Audience: []string{c.ID}, Issued: now, AuthTime: t.AuthTime, Expires: now + 300, Nonce: t.Nonce, SID: t.SID})
		}
	case "refresh_token":
		if !fields(f, "grant_type", "refresh_token") || f.Get("refresh_token") == "" {
			protocolError(w, 400, "invalid_request")
			return
		}
		t, err = provider.Refresh(ctx, a.st, c, f.Get("refresh_token"))
	default:
		protocolError(w, 400, "unsupported_grant_type")
		return
	}
	if errors.Is(err, provider.ErrClient) {
		// 入口认证至持锁复核之间可能发生客户端换密。
		invalidClient(w)
		return
	}
	if errors.Is(err, provider.ErrGrant) {
		protocolError(w, 400, "invalid_grant")
		return
	}
	if err != nil {
		protocolError(w, 503, "temporarily_unavailable")
		return
	}
	respond(w, 200, t)
}
