package authweb

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
)

const flowOP = "__Host-gid2-consent"
const resumeOP = "__Host-gid2-resume"

type pendingOP struct {
	Request  provider.Request
	Until    int64
	Previous string
}

func opCallbackURI(uri, state string) *url.URL {
	u, _ := url.Parse(uri)
	if state != "" {
		q := u.Query()
		q.Set("state", state)
		u.RawQuery = q.Encode()
	}
	return u
}

// 授权成功和失败都返回 Discovery 的 issuer。退出回调沿用独立协议。
func (a *handler) authorizationResponse(w http.ResponseWriter, r *http.Request, uri, state, key, value string) {
	u := opCallbackURI(uri, state)
	q := u.Query()
	q.Set(key, value)
	q.Set("iss", a.origin)
	u.RawQuery = q.Encode()
	redirect(w, r, u.String())
}

// 未登录时仅保留已校验的授权参数，签名绑定当前浏览器。重认证必须签发不同凭据。
func (a *handler) authorize(w http.ResponseWriter, r *http.Request, b provider.Session) error {
	if err := a.admitPage(r); err != nil {
		return err
	}
	now := time.Now().Unix()
	var request provider.Request
	if r.URL.Path == "/resume" {
		cookies := r.CookiesNamed(resumeOP)
		put(w, resumeOP, "", -1)
		if len(cookies) != 1 {
			return identity.ErrInvalidInput
		}
		raw, tag, _ := strings.Cut(cookies[0].Value, ".")
		data, err := base64.RawURLEncoding.DecodeString(raw)
		var pending pendingOP
		if err != nil || !hmac.Equal([]byte(tag), []byte(a.resumeTag(b.Browser, raw))) || json.Unmarshal(data, &pending) != nil || pending.Until <= now || pending.Previous == a.resumeTag(b.Browser, b.Token) {
			return identity.ErrInvalidInput
		}
		request = pending.Request
	} else {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(r.URL.RawQuery) > 4096 || !fields(q, "response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "prompt", "max_age") {
			return identity.ErrInvalidInput
		}
		c, err := provider.Lookup(r.Context(), a.st, q.Get("client_id"))
		if err != nil || q.Get("redirect_uri") != c.Redirect {
			return identity.ErrInvalidInput
		}
		state := q.Get("state")
		if len(state) > 512 || !safeOP(state) {
			return identity.ErrInvalidInput
		}
		reject := func(reason string) error {
			a.authorizationResponse(w, r, c.Redirect, state, "error", reason)
			return nil
		}
		if q.Get("response_type") != "code" {
			return reject("unsupported_response_type")
		}
		if q.Get("code_challenge_method") != "S256" || !oidc.ValidateCodeChallenge(q.Get("code_challenge")) || len(q.Get("nonce")) > 256 || !safeOP(q.Get("nonce")) {
			return reject("invalid_request")
		}
		scopes, err := model.ParseScopeList(q.Get("scope"))
		if err != nil || !model.HasScope(q.Get("scope"), "openid") {
			return reject("invalid_scope")
		}
		for _, scope := range scopes {
			if scope != "openid" && scope != "profile" && !(scope == "offline_access" && c.Offline) {
				return reject("invalid_scope")
			}
		}
		request = provider.Request{Client: c.ID, Redirect: c.Redirect, Scope: strings.Join(scopes, " "), State: state, Nonce: q.Get("nonce"), Challenge: q.Get("code_challenge")}
		prompt := q.Get("prompt")
		if prompt != "" && prompt != "consent" && prompt != "none" && prompt != "login" && prompt != "login consent" {
			return reject("invalid_request")
		}
		if q.Has("max_age") {
			n, e := strconv.ParseUint(q.Get("max_age"), 10, 32)
			if e != nil {
				return reject("invalid_request")
			}
			maxAge := int64(n)
			request.MaxAge = &maxAge
		}
		issued, err := provider.AuthTime(r.Context(), a.st, b, now)
		if err != nil && !errors.Is(err, provider.ErrLogin) {
			return err
		}
		need := err != nil || request.RequiresReauth(issued, now) || strings.Contains(prompt, "login")
		request.ForceConsent = strings.Contains(prompt, "consent")
		request.Silent = prompt == "none"
		if request.Silent && need {
			return reject("login_required")
		}
		if !request.Silent {
			put(w, resumeOP, "", -1)
			put(w, flowOP, "", -1)
		}
		if need {
			request.MinAuthTime = now
			data, _ := json.Marshal(pendingOP{request, now + 600, a.resumeTag(b.Browser, b.Token)})
			raw := base64.RawURLEncoding.EncodeToString(data)
			if len(raw) > 3600 {
				return reject("invalid_request")
			}
			put(w, resumeOP, raw+"."+a.resumeTag(b.Browser, raw), 600)
			// 授权 GET 不撤销原登录。强制重新认证使用独立入口，恢复时拒绝原凭据。
			redirect(w, r, "/reauth")
			return nil
		}
	}
	result, err := provider.Start(r.Context(), a.st, request, b)
	var denied string
	switch {
	case errors.Is(err, provider.ErrLogin):
		denied = "login_required"
	case errors.Is(err, provider.ErrConsentRequired):
		denied = "consent_required"
	case errors.Is(err, provider.ErrAccessDenied):
		denied = "access_denied"
	case err != nil:
		return err
	}
	if denied != "" {
		// 恢复授权及并发状态变化时，回跳前核对客户端仍启用且回调地址未改变。
		c, err := provider.Lookup(r.Context(), a.st, request.Client)
		if err != nil {
			return err
		}
		if c.Redirect != request.Redirect {
			return provider.ErrGrant
		}
		a.authorizationResponse(w, r, c.Redirect, request.State, "error", denied)
		return nil
	}
	if result.Code != "" {
		a.authorizationResponse(w, r, request.Redirect, request.State, "code", result.Code)
		return nil
	}
	put(w, flowOP, result.Handle, 600)
	redirect(w, r, "/consent")
	return nil
}

func safeOP(v string) bool { return utf8.ValidString(v) && !strings.ContainsAny(v, "\r\n\x00") }
func (a *handler) resumeTag(browser, raw string) string {
	return base64.RawURLEncoding.EncodeToString(a.mac("op-resume", browser, raw))
}

func (a *handler) consent(w http.ResponseWriter, r *http.Request, p *page, b provider.Session) error {
	decision := ""
	if r.Method == "POST" {
		decision = r.PostForm.Get("decision")
		if decision != "allow" && decision != "deny" {
			return identity.ErrInvalidInput
		}
	}
	result, err := provider.Decide(r.Context(), a.st, b, read(r, flowOP), decision, a.cfg.PrivacyPolicyVersion)
	if err != nil {
		put(w, flowOP, "", -1)
		return err
	}
	if !result.Denied && decision == "" {
		allowCallback(w, result.Redirect)
		p.Profile = model.HasScope(result.Scope, "profile")
		p.Offline = model.HasScope(result.Scope, "offline_access")
		p.Screen, p.Provider, p.Scope = "consent", result.Title, result.Scope
		p.ApplicationPrivacy, p.ReturnURI = result.Privacy, result.Redirect
		return nil
	}
	put(w, flowOP, "", -1)
	if result.Denied {
		a.authorizationResponse(w, r, result.Redirect, result.State, "error", "access_denied")
	} else {
		a.authorizationResponse(w, r, result.Redirect, result.State, "code", result.Code)
	}
	return nil
}

// 退出确认提交时重新校验签名、会话归属和独立白名单，拒绝跨浏览器复用。
func (a *handler) endSession(w http.ResponseWriter, r *http.Request, p *page, b provider.Session) error {
	if err := a.admitPage(r); err != nil {
		return err
	}
	q := r.PostForm
	if r.Method == "GET" {
		var err error
		q, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil || !fields(q, "id_token_hint", "post_logout_redirect_uri", "state", "client_id") {
			return identity.ErrInvalidInput
		}
	} else if q.Get("confirm") != "yes" || !fields(q, "csrf", "confirm", "id_token_hint", "post_logout_redirect_uri", "state", "client_id") {
		return identity.ErrInvalidInput
	}
	hint, uri, state := q.Get("id_token_hint"), q.Get("post_logout_redirect_uri"), q.Get("state")
	claims, err := a.signing.VerifyHint(hint, a.origin, time.Now().Unix())
	if err != nil || len(state) > 512 || !safeOP(state) {
		return identity.ErrInvalidInput
	}
	c, err := provider.Lookup(r.Context(), a.st, claims.Audience[0])
	if err != nil || uri != "" && uri != c.Logout || q.Has("client_id") && q.Get("client_id") != c.ID {
		return identity.ErrInvalidInput
	}
	if err := provider.CheckHint(r.Context(), a.st, b, claims); err != nil {
		return err
	}
	if r.Method == "GET" {
		allowCallback(w, uri)
		p.Screen, p.Provider, p.Hint, p.ReturnURI, p.State = "end", c.ID, hint, uri, state
		return nil
	}
	if err := a.logout(w, r, b.Browser); err != nil {
		return err
	}
	if uri == "" {
		redirect(w, r, "/login")
	} else {
		redirect(w, r, opCallbackURI(uri, state).String())
	}
	return nil
}

func (a *handler) logout(w http.ResponseWriter, r *http.Request, browser string) error {
	if err := identity.LogoutBrowser(r.Context(), a.st, browser); err != nil {
		return err
	}
	for _, name := range []string{browserCookie, sessionCookie, signupCookie, resetCookie, setupCookie, emailCookie, stateCookie, flowCookie, flowOP, resumeOP} {
		put(w, name, "", -1)
	}
	return nil
}

// 浏览器可能对表单提交后的 303 继续执行 form-action。只加入已登记的 HTTPS 源。
func allowCallback(w http.ResponseWriter, uri string) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(u.Host, ";, '") {
		return
	}
	origin := "https://" + u.Host
	h := w.Header()
	csp := h.Get("Content-Security-Policy")
	if strings.Contains(csp, origin) {
		return
	}
	h.Set("Content-Security-Policy", strings.Replace(csp, "form-action 'self'", "form-action 'self' "+origin, 1))
}
