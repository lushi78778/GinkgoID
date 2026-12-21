package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/authweb"
	"github.com/lushi78778/GinkgoID/src/internal/config"
)

func validateReviewConfig(lookup func(string) (string, bool), jobs coreJobs) error {
	web, _ := lookup("GINKGOID_CORE_WEB")
	if web != "true" || jobs.send == nil {
		return errors.New("恢复复核需要开启账号 Web 和邮件验证")
	}
	cfg, err := config.CoreBrowserConfig(lookup)
	if err != nil {
		return err
	}
	oidc, _ := lookup("GINKGOID_CORE_OIDC")
	if cfg.AllowRegistration || cfg.PortalEnabled || len(cfg.External) != 0 || oidc != "" && oidc != "false" {
		return errors.New("恢复复核须关闭公开注册、开发者门户、OIDC 和第三方登录")
	}
	return nil
}

// reviewHandler 只开放管理员创建和强认证所需的页面与静态资源。
// 复核进程绑定回环地址。外层隔离 HTTPS 代理仍须保留原 issuer 的 Host。
func reviewHandler(app http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/setup", "/setup/send", "/enroll", "/activate", "/login", "/identify", "/verify", "/account", "/logout",
			"/static/core.css", "/static/core.js", "/static/app.css", "/static/logo.png", "/static/passkeys.js", "/terms", "/privacy":
			app.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// coreHandler 默认仅装配探针。账号 Web 要求 HTTPS 反代，原始 Host 必须与 issuer 一致。
func coreHandler(ctx context.Context, rt *coreRuntime, jobs coreJobs, lookup func(string) (string, bool)) (http.Handler, error) {
	probes := coreProbe(rt)
	mode, _ := lookup("GINKGOID_CORE_WEB")
	switch mode {
	case "", "false":
		return probes, nil
	case "true":
	default:
		return nil, errors.New("GINKGOID_CORE_WEB 只接受 true 或 false")
	}
	if !jobs.enabled {
		return nil, errors.New("Web 需要开启 cleanup 或 cleanup-mail")
	}
	cfg, err := config.CoreBrowserConfig(lookup)
	if err != nil {
		return nil, err
	}
	decode := func(name string) []byte {
		raw, _ := lookup(name)
		key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(raw))
		if err != nil {
			return nil
		}
		return key
	}
	mode, _ = lookup("GINKGOID_CORE_OIDC")
	switch mode {
	case "true":
		cfg.SigningKeyPEM = decode("GINKGOID_SIGNING_KEY_B64")
		if len(cfg.SigningKeyPEM) == 0 {
			return nil, errors.New("启用 OIDC 需要独立 RSA 签名密钥")
		}
		if raw, _ := lookup("GINKGOID_JWKS_EXTRA_PEMS_B64"); raw != "" {
			for _, item := range strings.Split(raw, ",") {
				pub, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(item))
				if err != nil {
					return nil, errors.New("附加验签公钥编码错误")
				}
				cfg.JWKSExtraPEMs = append(cfg.JWKSExtraPEMs, pub)
			}
		}
	case "", "false":
	default:
		return nil, errors.New("GINKGOID_CORE_OIDC 只接受 true 或 false")
	}
	app, err := authweb.New(ctx, rt.Store, cfg, decode("GINKGOID_MFA_KEY_B64"), decode("GINKGOID_EMAIL_HMAC_KEY_B64"), jobs.send)
	if err != nil {
		return nil, err
	}
	rt.passwordStats = app.PasswordStats
	rateLimitEnabled, err := loadIngressRateLimitEnabled(lookup)
	if err != nil {
		return nil, err
	}
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/static/") && !authweb.IsMetadataPath(r.URL.Path) {
			checkCtx, cancel := context.WithTimeout(r.Context(), time.Second)
			err := rt.lock.CheckFresh(checkCtx, 500*time.Millisecond)
			cancel()
			if err != nil {
				if authweb.IsMachinePath(r.URL.Path) {
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Retry-After", "1")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
				} else {
					http.Error(w, "服务不可用", 503)
				}
				return
			}
		}
		app.ServeHTTP(w, r)
	})
	var business http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt.stats.serve(w, r, guarded)
	})
	if rateLimitEnabled {
		business = (&ingressLimiter{}).wrap(rt, cfg, business)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/livez" || r.URL.Path == "/readyz" {
			probes.ServeHTTP(w, r)
			return
		}
		business.ServeHTTP(w, r)
	}), nil
}
