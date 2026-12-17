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

// coreHandler 保留默认探针模式。试用入口要求 HTTPS 反代，原始 Host 必须与 issuer 一致。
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
		return nil, errors.New("2.0 Web 需要开启 cleanup 或 cleanup-mail")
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
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/static/") && r.URL.Path != "/jwks.json" && r.URL.Path != "/.well-known/openid-configuration" {
			checkCtx, cancel := context.WithTimeout(r.Context(), time.Second)
			err := rt.lock.CheckFresh(checkCtx, 500*time.Millisecond)
			cancel()
			if err != nil {
				http.Error(w, "服务不可用", 503)
				return
			}
		}
		app.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/livez" || r.URL.Path == "/readyz" {
			probes.ServeHTTP(w, r)
			return
		}
		rt.stats.serve(w, r, guarded)
	}), nil
}
