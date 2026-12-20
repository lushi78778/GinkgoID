package authweb

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
)

// dispatch 仅接收校验过地址与请求方法的浏览器请求。权限以领域服务内的会话和策略为准。
func (a *handler) dispatch(w http.ResponseWriter, r *http.Request, p *page, actor identity.Operator) error {
	ctx, now := r.Context(), time.Now().Unix()
	path := r.URL.Path
	switch path {
	case "/account/privacy", "/account/close", "/account/download", "/admin/download", "/closure", "/closure/cancel":
		return a.privacy(w, r, p, actor)
	case "/reauth":
		if r.Method != http.MethodGet {
			return identity.ErrInvalidInput
		}
		if len(r.CookiesNamed(resumeOP)) != 1 {
			id, err := identity.SessionUser(ctx, a.st, actor.Token, actor.Browser, now)
			if err != nil || id == 0 {
				return identity.ErrInvalidInput
			}
		}
		p.Screen = "login"
		return nil
	case "/developer", "/admin/apps", "/admin/users", "/admin/audit":
		return a.management(w, r, p, actor)
	}
	if a.signing != nil {
		b := provider.Session{Token: actor.Token, Browser: actor.Browser}
		switch path {
		case "/authorize", "/resume":
			if r.Method != http.MethodGet {
				return identity.ErrInvalidInput
			}
			return a.authorize(w, r, b)
		case "/consent":
			return a.consent(w, r, p, b)
		case "/end-session":
			return a.endSession(w, r, p, b)
		case "/account/withdraw":
			if r.Method != http.MethodPost || r.PostForm.Get("confirm") != "on" {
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
		return a.external(w, r, p, actor)
	}

	if r.Method == http.MethodGet {
		return a.getPage(w, r, p, actor, now)
	}
	source, err := a.source(r)
	if err != nil {
		return err
	}
	switch path {
	case "/setup", "/setup/send":
		return a.setup(w, r, p, actor.Browser, source)
	case "/recover":
		return a.recoverAccount(w, r, p, actor)
	case "/identify", "/login", "/verify", "/enroll", "/activate":
		return a.loginForm(w, r, p, actor, source, now)
	case "/account/email/send", "/account/email":
		return a.changeEmail(w, r, p, actor, source)
	case "/account/password", "/account/passkey/remove", "/account/totp/remove":
		return a.changeCredential(w, r, p, actor, now)
	case "/logout":
		if err := a.logout(w, r, actor.Browser); err != nil {
			return err
		}
		redirect(w, r, "/login")
		return nil
	case "/passkey/login", "/passkey/register":
		return a.passkey(w, r, actor, source, now)
	case "/forgot", "/forgot/send":
		return a.forgot(w, r, p, actor.Browser, source, now)
	case "/register", "/register/send":
		return a.register(w, r, p, actor.Browser, source, now)
	default:
		http.NotFound(w, r)
		return nil
	}
}

func (a *handler) getPage(w http.ResponseWriter, r *http.Request, p *page, actor identity.Operator, now int64) error {
	ctx, path := r.Context(), r.URL.Path
	switch path {
	case "/developers", "/terms", "/privacy":
		return a.documentPage(p, path)
	case "/account":
		return a.accountPage(w, r, p, actor, now)
	case "/", "/login", "/register":
		id, err := identity.SessionUser(ctx, a.st, actor.Token, actor.Browser, now)
		if err != nil && !errors.Is(err, identity.ErrInvalidCredentials) {
			return err
		}
		if id != 0 {
			redirect(w, r, "/account")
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
		return a.setup(w, r, p, actor.Browser, "")
	case "/recover":
		return a.recoverAccount(w, r, p, actor)
	case "/verify":
		first, setup, err := identity.EnrollmentState(ctx, a.st, actor.Token, actor.Browser, now)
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
		return a.verificationPage(ctx, p, actor, setup, now)
	case "/passkey/register":
		redirect(w, r, "/login")
	default:
		http.NotFound(w, r)
	}
	return nil
}
