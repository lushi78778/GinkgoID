package authweb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

const (
	browserCookie = "__Host-gid2-browser"
	sessionCookie = "__Host-gid2-session"
	signupCookie  = "__Host-gid2-signup"
	resetCookie   = "__Host-gid2-reset"
)

func put(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}

func read(r *http.Request, name string) string {
	cs := r.CookiesNamed(name)
	if len(cs) != 1 || len(cs[0].Value) != 43 {
		return ""
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(cs[0].Value)
	if err != nil || len(b) != 32 {
		return ""
	}
	return cs[0].Value
}

func (a *handler) mac(parts ...string) []byte {
	b, _ := json.Marshal(parts)
	m := hmac.New(sha256.New, a.key)
	m.Write(b)
	return m.Sum(nil)
}

func redirect(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// CSRF 绑定当前浏览器、会话、目标路径和协议版本。闭包必须读取正在渲染的页面，
// 这样身份识别和换绑发信后，新表单才能使用刚确定的用户名或挑战句柄。
func (a *handler) browserPage(r *http.Request, actor identity.Operator) *page {
	p := page{CanChangeEmail: a.send != nil, emailHandle: read(r, emailCookie), Providers: make(map[string]bool), Submit: "/register", Resend: "/register", Registration: a.cfg.AllowRegistration}
	for name := range a.providers {
		p.Providers[name] = false
	}
	p.CSRF = func(route string) string {
		if strings.HasPrefix(route, "/auth/") && (strings.HasSuffix(route, "/confirm") || strings.HasSuffix(route, "/send")) {
			route += ":" + read(r, flowCookie)
		}
		if route == "/consent" {
			route += ":" + read(r, flowOP)
		}
		if route == "/account/email" {
			route += ":" + p.emailHandle
		}
		if route == "/login" {
			route += ":" + p.Name
		}
		parts := []string{"form", actor.Browser, actor.Token, route, a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion}
		// 同一浏览器可能同时打开多个 RP 退出页。确认只对这一页展示的参数有效。
		if route == "/end-session" {
			parts = append(parts, p.Hint, p.ReturnURI, p.State)
		}
		return base64.RawURLEncoding.EncodeToString(a.mac(parts...))
	}

	return &p
}

// 所有浏览器 POST 先过同一组校验，再按具体业务处理。机器端点使用独立的协议校验。
func (a *handler) acceptForm(w http.ResponseWriter, r *http.Request, p *page, browser string) bool {
	path := r.URL.Path
	if browser == "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != a.origin {
		http.Error(w, "请求来源无效", 403)
		return false
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" {
		http.Error(w, "需要表单请求", 415)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 96<<10)
	if err := r.ParseForm(); err != nil {
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			http.Error(w, "表单过大", 413)
		} else {
			http.Error(w, "表单无效", 400)
		}
		return false
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			http.Error(w, "重复字段", 400)
			return false
		}
	}
	if path == "/login" {
		p.Name = r.PostForm.Get("username")
	}
	if path == "/end-session" {
		p.Hint, p.ReturnURI, p.State = r.PostForm.Get("id_token_hint"), r.PostForm.Get("post_logout_redirect_uri"), r.PostForm.Get("state")
	}
	if !hmac.Equal([]byte(p.CSRF(path)), []byte(r.PostForm.Get("csrf"))) {
		http.Error(w, "页面已过期，请重新打开", 403)
		return false
	}

	return true
}
