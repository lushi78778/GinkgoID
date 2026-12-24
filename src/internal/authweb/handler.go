// Package authweb 提供 GinkgoID 的浏览器页面、账号操作和 OIDC HTTP 入口。
package authweb

import (
	"context"
	"crypto/hmac"
	"errors"
	"html/template"
	"net"
	"net/http"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/web"
)

const browserLifetime = 90 * 86400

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

// Application 对装配层仅公开 HTTP 入口和无敏感信息的调度统计。
type Application interface {
	http.Handler
	PasswordStats() identity.HashStats
}

func (a *handler) PasswordStats() identity.HashStats { return a.h.Stats() }

// New 只从已校验的实例读取来源。站点密钥须跨重启保留，不能与邮件验证码密钥共用。
func New(ctx context.Context, st *storage.Store, cfg config.Config, mfaKey, emailKey []byte, send identity.SendMail) (Application, error) {
	if len(emailKey) < 32 || hmac.Equal(mfaKey, emailKey) || cfg.AllowRegistration && send == nil {
		return nil, errors.New("请配置独立密钥和注册邮件通道")
	}
	a := &handler{limits: new(protocolLimits), lookupTXT: net.DefaultResolver.LookupTXT, st: st, cfg: cfg, key: append([]byte(nil), emailKey...), send: send}
	site, err := identity.LoadSite(ctx, st)
	if err != nil {
		return nil, err
	}
	a.origin, a.host = site.Origin(), site.Host()
	if len(cfg.SigningKeyPEM) > 0 {
		a.signing, err = oidc.NewKeySet(cfg.SigningKeyPEM, cfg.JWKSExtraPEMs)
		if err != nil {
			return nil, err
		}
	}
	if a.m, err = identity.NewMFA(mfaKey); err != nil {
		return nil, err
	}
	if a.keys, err = site.NewPasskeys(); err != nil {
		return nil, err
	}
	if a.h, err = identity.NewHasher(identity.DefaultPasswordParams, 2, nil); err != nil {
		return nil, err
	}
	if err = a.initProviders(site); err != nil {
		return nil, err
	}
	if a.tmpl, err = template.New("core.html").Funcs(template.FuncMap{"stageName": stageName, "actionName": actionName, "localTime": localTime, "externalName": externalName}).ParseFS(web.FS, "templates/core*.html"); err != nil {
		return nil, err
	}
	if a.signing != nil {
		if err := provider.AdvanceAuthorizationRevision(ctx, st, cfg.OIDCAuthRevision); err != nil {
			return nil, err
		}
	}
	return a, nil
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
	path := r.URL.Path
	callback := r.Method == http.MethodGet && (path == "/auth/github/callback" || path == "/auth/gitee/callback" || path == "/auth/huawei/callback")
	if callback {
		hdr.Set("Referrer-Policy", "no-referrer")
	}
	if r.Host != a.host || r.URL.RawPath != "" {
		http.Error(w, "请求地址无效", http.StatusBadRequest)
		return
	}
	// 机器端点自行校验参数并返回协议错误，不能创建浏览器 Cookie 或要求表单 CSRF。
	if a.signing != nil && IsMachinePath(path) {
		a.machine(w, r)
		return
	}
	opQuery := a.signing != nil && r.Method == http.MethodGet && (path == "/authorize" || path == "/end-session")
	if opQuery {
		hdr.Set("Referrer-Policy", "strict-origin")
	}
	if !callback && !opQuery && r.URL.RawQuery != "" {
		http.Error(w, "请求地址无效", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodGet && staticAsset(path) {
		http.ServeFileFS(w, r, web.FS, path[1:])
		return
	}
	actor := identity.Operator{Browser: read(r, browserCookie), Token: read(r, sessionCookie)}
	if r.Method == http.MethodGet && actor.Browser == "" {
		actor.Browser = identity.NewBrowserToken()
		put(w, browserCookie, actor.Browser, browserLifetime)
	}

	p := a.browserPage(r, actor)
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !a.acceptForm(w, r, p, actor.Browser) {
			return
		}
	default:
		http.Error(w, "不支持此方法", http.StatusMethodNotAllowed)
		return
	}
	err := a.dispatch(w, r, p, actor)
	a.respondPage(w, r, p, err)
}

func staticAsset(path string) bool {
	switch path {
	case "/static/core.css", "/static/core.js", "/static/app.css", "/static/logo.png", "/static/passkeys.js", "/static/core_portal.js", "/static/core_portal.css":
		return true
	}
	return false
}

func currentUnix() int64 { return time.Now().Unix() }
