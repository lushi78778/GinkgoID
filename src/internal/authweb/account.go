package authweb

import (
	"errors"
	"net/http"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
)

// 账号页只格式化已获准展示的字段，未配置的第三方平台不显示。
func (a *handler) accountPage(w http.ResponseWriter, r *http.Request, p *page, o identity.Operator, now int64) error {
	applications := provider.Applications
	if a.signing == nil {
		applications = nil
	}
	v, err := o.Account(r.Context(), a.st, now, applications)
	if errors.Is(err, identity.ErrInvalidCredentials) {
		redirect(w, r, "/login")
		return nil
	}
	if err != nil {
		return err
	}
	p.Screen, p.Name, p.Subject = "account", v.Name, v.Subject
	p.Portal, p.Restricted, p.Admin = a.cfg.PortalEnabled, v.Restricted, v.Admin
	p.Applications, p.CanManageAuthorizations = v.Applications, v.CanManageAuthorizations
	p.CanEnroll, p.HasTOTP, p.Passkeys = v.CanEnroll, v.HasTOTP, v.Passkeys
	p.MaskedEmail = v.MaskedEmail
	if v.CreatedAt > 0 {
		p.CreatedAt = localTime(v.CreatedAt)
		p.CreatedISO = time.Unix(v.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	for name := range p.Providers {
		p.Providers[name] = v.Linked[name]
	}
	return nil
}

func (a *handler) changeCredential(w http.ResponseWriter, r *http.Request, p *page, actor identity.Operator, now int64) error {
	ctx, path, f := r.Context(), r.URL.Path, r.PostForm.Get
	var result identity.LoginResult
	var err error
	switch path {
	case "/account/password":
		if f("next") != f("repeat") {
			p.Screen = "security-error"
			return identity.ErrInvalidInput
		}
		result, err = identity.ChangeSessionPasswordAndRenew(ctx, a.st, a.h, actor.Token, actor.Browser, f("current"), f("next"), currentUnix)
	case "/account/passkey/remove":
		if f("confirm") != "on" {
			return identity.ErrInvalidInput
		}
		result, err = a.keys.RemoveByReferenceAndRenew(ctx, actor.Token, actor.Browser, f("reference"), currentUnix)
	case "/account/totp/remove":
		if f("confirm") != "on" {
			p.Screen = "security-error"
			return identity.ErrInvalidInput
		}
		result, err = identity.DisableTOTPAndRenew(ctx, a.st, a.h, actor.Token, actor.Browser, f("password"), currentUnix)
	default:
		return identity.ErrInvalidInput
	}
	if err != nil {
		p.Screen = "security-error"
		return err
	}

	renewAccount(w, r, result, now)
	return nil
}

// 凭据变更只续签当前浏览器并返回账号页，不消费登录流程的 OIDC 续接意图。
func renewAccount(w http.ResponseWriter, r *http.Request, result identity.LoginResult, now int64) {
	put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
	redirect(w, r, "/account")
}
