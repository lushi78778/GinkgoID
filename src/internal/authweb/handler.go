// Package authweb 提供 2.0 隔离试用入口，不接入旧版会话和业务库。
package authweb

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/docs"
	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/version"
	"github.com/lushi78778/GinkgoID/src/internal/view"
	"github.com/lushi78778/GinkgoID/src/web"
)

const (
	browserCookie = "__Host-gid2-browser"
	sessionCookie = "__Host-gid2-session"
	signupCookie  = "__Host-gid2-signup"
	resetCookie   = "__Host-gid2-reset"
)

type handler struct {
	limits       *protocolLimits
	lookupTXT    identity.TXTLookup
	signing      *oidc.KeySet
	providers    map[string]upstreamProvider
	st           *storage.Store
	cfg          config.Config
	origin, host string
	key          []byte
	h            *identity.Hasher
	m            *identity.MFA
	keys         *identity.Passkeys
	send         identity.SendMail
	tmpl         *template.Template
}

type page struct {
	ReleaseVersion    string
	DemoURL           string
	GuideSections     []docs.GuideSection
	OIDCEnabled       bool
	Restart           string
	Receipt, Deadline string
	ICPRecordNumber   string
	PSBRecordNumber   string
	PSBRecordURL      string
	ExportAllowed     bool
	managementPage
	Profile, Offline                      bool
	Scope, Hint, ReturnURI, State         string
	Applications                          []string
	CanManageAuthorizations               bool
	MaskedEmail, CreatedAt, CreatedISO    string
	CanChangeEmail                        bool
	emailHandle                           string
	Passkeys                              []identity.PasskeySummary
	Providers                             map[string]bool
	Provider, Mode, Submit, Resend        string
	Admin, CanRecover                     bool
	CanEnroll, HasTOTP                    bool
	Screen, Name, Message, Email, Subject string
	Enroll                                identity.Enrollment
	EnrollQR                              template.URL
	Registration                          bool
	Article                               template.HTML
	Version, DocumentTitle                string
	ApplicationPrivacy                    string
	PrivacyDocument                       bool
	Issuer, LegalEffectiveDate            string
	PrivacyController, PrivacyContact     string
	PrivacyStorage, PrivacyMail           string
	PrivacyDistribution                   string
	CSRF                                  func(string) string
}

// New 只从已校验的实例读取来源。站点密钥须跨重启保留，不能与邮件验证码密钥共用。
func New(ctx context.Context, st *storage.Store, cfg config.Config, mfaKey, emailKey []byte, send identity.SendMail) (http.Handler, error) {
	if len(emailKey) < 32 || hmac.Equal(mfaKey, emailKey) || cfg.AllowRegistration && send == nil {
		return nil, errors.New("请配置独立密钥和注册邮件通道")
	}
	a := &handler{limits: new(protocolLimits), lookupTXT: net.DefaultResolver.LookupTXT, st: st, cfg: cfg, key: append([]byte(nil), emailKey...), send: send}
	if err := st.QueryRow(ctx, "SELECT issuer FROM instance_meta WHERE id=1").Scan(&a.origin); err != nil {
		return nil, err
	}
	if err := config.ValidateIssuer(a.origin); err != nil {
		return nil, err
	}
	u, _ := url.Parse(a.origin)
	a.host = u.Host
	var err error
	if len(cfg.SigningKeyPEM) > 0 {
		a.signing, err = oidc.NewKeySet(cfg.SigningKeyPEM, cfg.JWKSExtraPEMs)
		if err != nil {
			return nil, err
		}
	}
	if a.m, err = identity.NewMFA(mfaKey); err != nil {
		return nil, err
	}
	if a.keys, err = identity.NewPasskeys(ctx, st); err != nil {
		return nil, err
	}
	if a.h, err = identity.NewHasher(identity.DefaultPasswordParams, 2, nil); err != nil {
		return nil, err
	}
	if err = a.initProviders(ctx); err != nil {
		return nil, err
	}
	if a.tmpl, err = template.New("core.html").Funcs(template.FuncMap{"stageName": stageName, "actionName": actionName, "localTime": localTime}).ParseFS(web.FS, "templates/core.html", "templates/core_account.html", "templates/core_management.html", "templates/core_public.html"); err != nil {
		return nil, err
	}
	if a.signing != nil {
		if err := provider.AdvanceAuthorizationRevision(ctx, st, cfg.OIDCAuthRevision); err != nil {
			return nil, err
		}
	}
	return a, nil
}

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

func (a *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-store")
	// 表单 POST 需要保留同源 Origin，跨站导航不发送引用地址。
	hdr.Set("Referrer-Policy", "same-origin")
	hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
	callback := r.Method == "GET" && (r.URL.Path == "/auth/github/callback" || r.URL.Path == "/auth/gitee/callback")
	opQuery := false
	if a.signing != nil && r.Host == a.host && r.URL.RawPath == "" {
		switch r.URL.Path {
		case "/token", "/userinfo", "/introspect", "/revoke", "/jwks.json", "/.well-known/openid-configuration":
			a.machine(w, r)
			return
		case "/authorize", "/end-session":
			opQuery = r.Method == "GET"
		}
	}
	if opQuery {
		hdr.Set("Referrer-Policy", "strict-origin")
	}
	if callback {
		hdr.Set("Referrer-Policy", "no-referrer")
	}
	if r.Host != a.host || (!callback && !opQuery && r.URL.RawQuery != "") || r.URL.RawPath != "" {
		http.Error(w, "请求地址无效", 400)
		return
	}
	path := r.URL.Path
	if r.Method == "GET" && (path == "/static/core.css" || path == "/static/core.js" || path == "/static/app.css" || path == "/static/logo.png" || path == "/static/passkeys.js" || path == "/static/core_portal.js" || path == "/static/core_portal.css") {
		http.ServeFileFS(w, r, web.FS, path[1:])
		return
	}
	browser, token := read(r, browserCookie), read(r, sessionCookie)
	if r.Method == "GET" && browser == "" {
		browser = identity.NewBrowserToken()
		put(w, browserCookie, browser, 90*86400)
	}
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
		return base64.RawURLEncoding.EncodeToString(a.mac("form", browser, token, route, a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion))
	}
	if r.Method == "POST" {
		if browser == "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != a.origin {
			http.Error(w, "请求来源无效", 403)
			return
		}
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/x-www-form-urlencoded" {
			http.Error(w, "需要表单请求", 415)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 96<<10)
		if err := r.ParseForm(); err != nil {
			var size *http.MaxBytesError
			if errors.As(err, &size) {
				http.Error(w, "表单过大", 413)
			} else {
				http.Error(w, "表单无效", 400)
			}
			return
		}
		for _, v := range r.PostForm {
			if len(v) != 1 {
				http.Error(w, "重复字段", 400)
				return
			}
		}
		if path == "/login" {
			p.Name = r.PostForm.Get("username")
		}
		if !hmac.Equal([]byte(p.CSRF(path)), []byte(r.PostForm.Get("csrf"))) {
			http.Error(w, "页面已过期，请重新打开", 403)
			return
		}
	} else if r.Method != "GET" {
		http.Error(w, "不支持此方法", 405)
		return
	}
	err := a.dispatch(w, r, &p, browser, token)
	if r.Method == "POST" {
		switch path {
		case "/register/send", "/register":
			p.Restart = "/register"
		case "/forgot/send", "/forgot":
			p.Restart = "/forgot"
		case "/identify":
			p.Restart = "/login"
		case "/setup/send":
			p.Restart = "/setup"
		case "/developer", "/admin/apps", "/admin/users", "/closure":
			p.Restart = path
		}
	}
	if err != nil {
		status := 400
		var budget *identity.BudgetExceededError
		var field identity.FieldError
		switch {
		case errors.As(err, &field):
			p.Message = field.Error()
		case errors.Is(err, identity.ErrInvalidState), errors.Is(err, identity.ErrLastAdmin):
			p.Message = "状态已变化或当前条件不允许该操作，请刷新后核对。"
		case errors.Is(err, identity.ErrForbidden) && p.Path != "":
			status = 403
			p.Message = "权限不足或强认证已过期，请在五分钟内完成操作。"
		case errors.As(err, &budget):
			status = 429
			hdr.Set("Retry-After", strconv.FormatInt(budget.RetryAfter, 10))
			p.Message = "操作过于频繁，请稍后重试。"
		case errors.Is(err, identity.ErrUsernameTaken):
			p.Message = "用户名已被使用，请换一个。"
		case errors.Is(err, provider.ErrClient), errors.Is(err, provider.ErrGrant), errors.Is(err, provider.ErrLogin):
			p.Message = "授权已过期或无效，请从应用重新发起。"
		case errors.Is(err, identity.ErrInvalidInput):
			p.Message = "请检查用户名、密码和必填项。"
		case errors.Is(err, identity.ErrInvalidCode):
			p.Message = "验证码无效或已过期。"
		case errors.Is(err, identity.ErrExternalUnbound):
			p.Message = "该第三方账号尚未关联本站账号，请先使用此平台注册，或登录已有账号后再绑定。"
		case errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrInvalidToken), errors.Is(err, identity.ErrInvalidCredentials), errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrEmailTaken):
			p.Message = "验证未通过，请检查输入或重新登录。"
		default:
			status = 503
			p.Message = "服务暂时不可用，请稍后重试。"
		}
		if r.Header.Get("Accept") == "application/json" {
			hdr.Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": p.Message})
			return
		}
		if p.Screen == "" {
			p.Screen = "login"
		}
		a.render(w, p, status)
		return
	}
	if p.Screen != "" {
		a.render(w, p, 200)
	}
}

func (a *handler) render(w http.ResponseWriter, p page, status int) {
	p.ReleaseVersion = version.Release
	p.ICPRecordNumber = a.cfg.ICPRecordNumber
	p.PSBRecordNumber = a.cfg.PSBRecordNumber
	p.PSBRecordURL = model.PoliceFilingURL(p.PSBRecordNumber)
	p.EnrollQR = view.TOTPQRCode(p.Enroll.Account, p.Enroll.Secret)
	var b bytes.Buffer
	if err := a.tmpl.Execute(&b, p); err != nil {
		http.Error(w, "页面暂不可用", 500)
		return
	}
	if p.EnrollQR != "" {
		// 仅在已授权的登记响应上允许内嵌图片，保留页面原有 CSP。
		csp := w.Header().Get("Content-Security-Policy")
		w.Header().Set("Content-Security-Policy", csp+"; img-src 'self' data:")
	}
	if len(a.providers) > 0 && (p.Screen == "login" || p.Screen == "register" || p.Screen == "account") {
		// 发起第三方 OAuth 授权的表单会 303 重定向至上游源；Chromium/WebKit 依据发起页的 form-action 校验重定向链。
		for _, v := range a.providers {
			allowCallback(w, v.client.AuthorizeOrigin())
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

func (a *handler) dispatch(w http.ResponseWriter, r *http.Request, p *page, browser, token string) error {
	ctx, now := r.Context(), time.Now().Unix()
	path := r.URL.Path
	switch path {
	case "/account/privacy", "/account/close", "/account/download", "/admin/download", "/closure", "/closure/cancel":
		return a.privacy(w, r, p, identity.Operator{Token: token, Browser: browser})
	case "/reauth":
		if r.Method != "GET" {
			return identity.ErrInvalidInput
		}
		if len(r.CookiesNamed(resumeOP)) != 1 {
			id, err := identity.SessionUser(ctx, a.st, token, browser, now)
			if err != nil || id == 0 {
				return identity.ErrInvalidInput
			}
		}
		p.Screen = "login"
		return nil
	case "/developer", "/admin/apps", "/admin/users", "/admin/audit":
		return a.management(w, r, p, identity.Operator{Token: token, Browser: browser})
	}
	if a.signing != nil {
		b := provider.Session{Token: token, Browser: browser}
		switch path {
		case "/authorize", "/resume":
			if r.Method != "GET" {
				return identity.ErrInvalidInput
			}
			return a.authorize(w, r, b)
		case "/consent":
			return a.consent(w, r, p, b)
		case "/end-session":
			return a.endSession(w, r, p, b)
		case "/account/withdraw":
			if r.Method != "POST" || r.PostForm.Get("confirm") != "on" {
				return identity.ErrInvalidInput
			}
			if err := provider.Withdraw(ctx, a.st, b, r.PostForm.Get("client_id")); err != nil {
				return err
			}
			redirect(w, r, "/account")
			return nil
		}
	}
	if strings.HasPrefix(path, "/auth/") {
		return a.external(w, r, p, browser, token)
	}
	if r.Method == "GET" {
		switch path {
		// 旧界面的书签进入 2.0 的等价页面。只处理 GET，写入仍受原 2.0 路由校验。
		case "/account/login-methods":
			redirect(w, r, "/account#account-security")
		case "/account/password":
			redirect(w, r, "/account#account-password")
		case "/account/email":
			if a.send == nil {
				redirect(w, r, "/account#account-info")
			} else {
				redirect(w, r, "/account#account-email")
			}
		case "/account/closure":
			redirect(w, r, "/account/privacy")
		case "/account/developer", "/account/apps":
			redirect(w, r, "/developer")
		case "/admin/applications":
			redirect(w, r, "/admin/apps#application-review")
		case "/admin/clients":
			redirect(w, r, "/admin/apps#client-management")
		case "/developers":
			body, sections, err := docs.RenderDeveloperGuideWithTOC(a.host)
			if err != nil {
				return err
			}
			p.Screen, p.Article, p.GuideSections = "guide", body, sections
			p.Issuer, p.OIDCEnabled = a.origin, a.signing != nil
			p.Portal = a.cfg.PortalEnabled
		case "/", "/login", "/account", "/register":
			id, err := identity.SessionUser(ctx, a.st, token, browser, now)
			if err != nil && !errors.Is(err, identity.ErrInvalidCredentials) {
				return err
			}
			if id != 0 {
				if path != "/account" {
					redirect(w, r, "/account")
					return nil
				}
				u, err := identity.UserByID(ctx, a.st, id)
				if err != nil {
					return err
				}
				policy, err := identity.PolicyOf(ctx, a.st, id)
				if err != nil {
					return err
				}
				p.Portal = a.cfg.PortalEnabled
				if a.signing != nil && policy.CanWithdrawClientConsent() {
					p.CanManageAuthorizations = true
					p.Applications, err = provider.Applications(ctx, a.st, id)
					if err != nil {
						return err
					}
				}
				if !policy.CanEditIdentity {
					p.Restricted = true
					p.Screen, p.Name = "account", u.Username
					return nil
				}
				var created int64
				p.MaskedEmail, created, err = identity.AccountDetails(ctx, a.st, id)
				if err != nil {
					return err
				}
				if created > 0 {
					p.CreatedAt = localTime(created)
					p.CreatedISO = time.Unix(created, 0).UTC().Format(time.RFC3339)
				}
				_, p.CanEnroll, err = identity.EnrollmentState(ctx, a.st, token, browser, now)
				if err != nil {
					return err
				}
				p.HasTOTP, err = identity.HasActiveTOTP(ctx, a.st, id)
				if err != nil {
					return err
				}
				p.Passkeys, err = a.keys.Summaries(ctx, id)
				if err != nil {
					return err
				}
				for name := range p.Providers {
					linked, err := a.providers[name].client.Linked(ctx, id)
					if err != nil {
						return err
					}
					p.Providers[name] = linked
				}
				admin, err := identity.IsUsableAdmin(ctx, a.st, id)
				if err != nil {
					return err
				}
				p.Admin = admin
				p.Screen, p.Name, p.Subject = "account", u.Username, u.Subject
			} else if path == "/" {
				p.Screen, p.DemoURL = "home", a.cfg.DemoURL
			} else if path == "/register" && p.Registration {
				p.Screen = "register"
			} else if path == "/login" {
				p.Screen = "login"
			} else {
				redirect(w, r, "/login")
			}
		case "/forgot":
			if a.send == nil {
				http.NotFound(w, r)
				return nil
			}
			p.Screen = "forgot"
		case "/setup":
			return a.setup(w, r, p, browser, "")
		case "/recover":
			return a.recoverAccount(w, r, p, browser, token)
		case "/verify":
			first, setup, err := identity.EnrollmentState(ctx, a.st, token, browser, now)
			if errors.Is(err, identity.ErrInvalidCredentials) {
				redirect(w, r, "/login")
				return nil
			}
			if err != nil {
				return err
			}
			if !first {
				redirect(w, r, "/account")
				return nil
			}
			return a.verificationPage(ctx, p, token, browser, setup, now)
		case "/passkey/register":
			redirect(w, r, "/login")
		case "/terms", "/privacy":
			name := "GinkgoID-账号服务协议.md"
			p.Version = a.cfg.TermsVersion
			p.DocumentTitle = "GinkgoID 账号服务协议"
			if path == "/privacy" {
				name = "GinkgoID-个人信息处理规则.md"
				p.Version = a.cfg.PrivacyPolicyVersion
				p.PrivacyDocument = true
				p.DocumentTitle = "GinkgoID 个人信息处理规则"
			}
			// 站点地址以数据库登记的 issuer 为准，联系信息仅采用运维明确配置的公开值。
			p.Issuer, p.LegalEffectiveDate = a.origin, a.cfg.LegalEffectiveDate
			if p.LegalEffectiveDate == "" {
				// 默认沿用各文档的修订日期，显式部署值可覆盖。
				p.LegalEffectiveDate = p.Version
			}
			p.PrivacyController, p.PrivacyContact = a.cfg.PrivacyController, a.cfg.PrivacyContactEmail
			p.PrivacyStorage, p.PrivacyMail = a.cfg.PrivacyStorage, a.cfg.PrivacyMailDelivery
			p.PrivacyDistribution = a.cfg.PrivacyDistribution
			body, err := docs.RenderArticle(name)
			if err != nil {
				return err
			}
			p.Screen, p.Article = "article", body
		default:
			http.NotFound(w, r)
		}
		return nil
	}
	f := r.PostForm.Get
	source, err := config.ExtractRateLimitKey(r.RemoteAddr, r.Header.Values("X-Real-IP"), a.cfg.TrustedProxyCIDRs)
	if err != nil {
		return identity.ErrInvalidInput
	}
	var result identity.LoginResult
	switch path {
	case "/setup", "/setup/send":
		return a.setup(w, r, p, browser, source)
	case "/recover":
		return a.recoverAccount(w, r, p, browser, token)
	case "/identify":
		name, _, err := identity.NormalizeLoginIdentifier(f("username"))
		if err != nil {
			return identity.ErrInvalidInput
		}
		p.Screen, p.Name = "password", name
		return nil
	case "/login":
		p.Name = f("username")
		result, err = identity.LoginPassword(ctx, a.st, a.h, p.Name, f("password"), source, browser, now)
		if err != nil {
			p.Screen = "password"
			return err
		}
	case "/verify":
		result, err = a.m.VerifyTOTP(ctx, a.st, token, browser, f("code"), now)
		if err != nil {
			var budget *identity.BudgetExceededError
			if errors.Is(err, identity.ErrInvalidCode) || errors.As(err, &budget) {
				if pageErr := a.verificationPage(ctx, p, token, browser, false, now); pageErr != nil {
					return pageErr
				}
			} else {
				p.Screen = "verify"
			}
			return err
		}
	case "/enroll":
		p.Enroll, err = a.m.BeginEnrollment(ctx, a.st, token, browser, now)
		if err != nil {
			return err
		}
		p.Screen = "enroll"
		return nil
	case "/activate":
		result, err = a.m.ActivateAndRenew(ctx, a.st, token, browser, f("packet"), f("code"), f("saved"), now)
		if err != nil {
			p.Screen = "retry"
			return err
		}
		if result.Token != "" {
			put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
			redirect(w, r, "/account")
			return nil
		}
		put(w, sessionCookie, "", -1)
		redirect(w, r, "/login")
		return nil
	case "/account/email/send", "/account/email":
		return a.changeEmail(w, r, p, browser, token, source)
	case "/account/password", "/account/passkey/remove", "/account/totp/remove":
		switch path {
		case "/account/password":
			if f("next") != f("repeat") {
				p.Screen = "security-error"
				return identity.ErrInvalidInput
			}
			result, err = identity.ChangeSessionPasswordAndRenew(ctx, a.st, a.h, token, browser, f("current"), f("next"))
		case "/account/passkey/remove":
			if f("confirm") != "on" {
				return identity.ErrInvalidInput
			}
			result, err = a.keys.RemoveByReferenceAndRenew(ctx, token, browser, f("reference"), now)
		case "/account/totp/remove":
			if f("confirm") != "on" {
				p.Screen = "security-error"
				return identity.ErrInvalidInput
			}
			result, err = identity.DisableTOTPAndRenew(ctx, a.st, a.h, token, browser, f("password"), now)
		}
		if err != nil {
			p.Screen = "security-error"
			return err
		}
		put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
		redirect(w, r, "/account")
		return nil
	case "/logout":
		if err := a.logout(w, r, browser); err != nil {
			return err
		}
		redirect(w, r, "/login")
		return nil
	case "/passkey/login", "/passkey/register":
		register := path == "/passkey/register"
		if f("method") == "passkey-begin" && !register || f("action") == "passkey-register-begin" && register {
			var options any
			var challenge []byte
			if register {
				o, startErr := a.keys.BeginRegistration(ctx, token, browser, now)
				if startErr != nil {
					return startErr
				}
				options = o
				challenge = o.Response.Challenge
			} else {
				o, startErr := a.keys.BeginLogin(ctx, browser, source, now)
				if startErr != nil {
					return startErr
				}
				options = o
				challenge = o.Response.Challenge
			}
			w.Header().Set("Content-Type", "application/json")
			return json.NewEncoder(w).Encode(map[string]any{"options": options, "challenge": base64.RawURLEncoding.EncodeToString(challenge)})
		}
		if register {
			if err := a.keys.FinishRegistration(ctx, token, browser, []byte(f("response")), now); err != nil {
				return err
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))
			return nil
		}
		result, err = a.keys.FinishLogin(ctx, browser, []byte(f("response")), now)
		if err != nil {
			return err
		}
	case "/forgot", "/forgot/send":
		if a.send == nil {
			http.NotFound(w, r)
			return nil
		}
		p.Screen = "forgot"
		p.Email = strings.TrimSpace(f("email"))
		key := a.mac("password-reset", browser)
		if path == "/forgot/send" {
			addr, _, err := model.NormalizeEmail(p.Email)
			if err != nil {
				return identity.ErrInvalidInput
			}
			req, err := identity.RequestPasswordReset(ctx, a.st, key, identity.DefaultBudgetLimits(), addr, source, now)
			if err != nil {
				return err
			}
			body := "GinkgoID 密码重置验证码为 " + req.Code + "，有效期 10 分钟。如非本人操作请忽略。"
			if req.Placeholder {
				body = "该邮箱未关联可自助重置密码的账号。如非本人操作请忽略。"
			}
			if err := a.send(ctx, mailer.Message{To: addr, Subject: "GinkgoID 密码重置验证", Body: body}); err != nil {
				return err
			}
			put(w, resetCookie, req.Challenge, 600)
			p.Screen = "forgot-confirm"
			return nil
		}
		p.Screen = "forgot-confirm"
		if f("password") != f("repeat") {
			return identity.ErrInvalidInput
		}
		if err := identity.ConfirmPasswordReset(ctx, a.st, a.h, key, read(r, resetCookie), p.Email, f("code"), f("password"), now); err != nil {
			return err
		}
		p.Screen = ""
		put(w, resetCookie, "", -1)
		redirect(w, r, "/login")
		return nil
	case "/register", "/register/send":
		if !p.Registration {
			http.NotFound(w, r)
			return nil
		}
		p.Screen = "register"
		p.Email = strings.TrimSpace(f("email"))
		key := a.mac("signup", browser, a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion)
		if path == "/register/send" {
			addr, _, err := model.NormalizeEmail(p.Email)
			if err != nil {
				return identity.ErrInvalidInput
			}
			req, err := identity.RequestRegistrationEmail(ctx, a.st, nil, key, identity.DefaultBudgetLimits(), addr, source, now)
			if err != nil {
				return err
			}
			body := "GinkgoID 注册验证码为 " + req.Code + "，有效期 10 分钟。请勿转发。"
			if req.Placeholder {
				body = "该邮箱已关联现有账号，不能重复注册。"
			}
			if err := a.send(ctx, mailer.Message{To: addr, Subject: "GinkgoID 注册验证", Body: body}); err != nil {
				return err
			}
			put(w, signupCookie, req.Challenge, 600)
			p.Screen = "confirm"
			return nil
		}
		p.Screen = "confirm"
		_, err := identity.ConfirmWebRegistration(ctx, a.st, a.h, key, read(r, signupCookie), a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion, identity.SignupInput{Email: p.Email, Username: f("username"), Password: f("password"), Code: f("code"), AcceptedTerms: f("terms") == "on", AcceptedPrivacy: f("privacy") == "on"})
		if err != nil {
			return err
		}
		p.Screen = ""
		put(w, signupCookie, "", -1)
		redirect(w, r, "/login")
		return nil
	default:
		http.NotFound(w, r)
		return nil
	}
	finishLogin(w, r, result, now)
	return nil
}
func finishLogin(w http.ResponseWriter, r *http.Request, result identity.LoginResult, now int64) {
	put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
	if result.FirstOnly {
		redirect(w, r, "/verify")
	} else if len(r.CookiesNamed(resumeOP)) == 1 {
		redirect(w, r, "/resume")
	} else {
		redirect(w, r, "/account")
	}
}

// 错误码不消费首验。重绘时重新检查恢复资格，避免用户输错动态码后丢失恢复入口。
func (a *handler) verificationPage(ctx context.Context, p *page, token, browser string, setup bool, now int64) error {
	if !setup {
		_, err := identity.RecoveryRole(ctx, a.st, token, browser, now)
		if err != nil && !errors.Is(err, identity.ErrForbidden) {
			return err
		}
		p.CanRecover = err == nil
	}
	p.CanEnroll = setup
	p.Screen = "verify"
	return nil
}
