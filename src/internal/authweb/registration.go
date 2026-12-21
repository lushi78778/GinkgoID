package authweb

import (
	"net/http"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

// 本地和上游注册只从已经校验过的表单取值，协议版本始终由服务端指定。
func signupInput(r *http.Request, email string) identity.SignupInput {
	f := r.PostForm.Get
	return identity.SignupInput{
		Email: email, Username: f("username"), Password: f("password"), Code: f("code"),
		AcceptedTerms: f("terms") == "on", AcceptedPrivacy: f("privacy") == "on",
	}
}

func (a *handler) register(w http.ResponseWriter, r *http.Request, p *page, browser, source string, now int64) error {
	ctx, path, f := r.Context(), r.URL.Path, r.PostForm.Get
	if !p.Registration {
		http.NotFound(w, r)
		return nil
	}
	p.Screen = "register"
	p.Email = strings.TrimSpace(f("email"))
	key := a.mac("signup", browser, a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion)
	if path == "/register/send" {
		handle, err := a.send.Registration(ctx, a.st, key, p.Email, source, now)
		if err != nil {
			return err
		}
		put(w, signupCookie, handle, int(identity.EmailChallengeTTL))
		p.Screen = "confirm"
		return nil
	}
	p.Screen = "confirm"
	_, err := identity.ConfirmWebRegistration(ctx, a.st, a.h, key, read(r, signupCookie), a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion, signupInput(r, p.Email), currentUnix)
	if err != nil {
		return err
	}
	p.Screen = ""
	put(w, signupCookie, "", -1)
	redirect(w, r, "/login")
	return nil
}

func (a *handler) forgot(w http.ResponseWriter, r *http.Request, p *page, browser, source string, now int64) error {
	ctx, path, f := r.Context(), r.URL.Path, r.PostForm.Get
	if a.send == nil {
		http.NotFound(w, r)
		return nil
	}
	p.Screen = "forgot"
	p.Email = strings.TrimSpace(f("email"))
	key := a.mac("password-reset", browser, a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion)
	if path == "/forgot/send" {
		handle, err := a.send.PasswordReset(ctx, a.st, key, p.Email, source, now)
		if err != nil {
			return err
		}
		put(w, resetCookie, handle, int(identity.EmailChallengeTTL))
		p.Screen = "forgot-confirm"
		return nil
	}
	p.Screen = "forgot-confirm"
	if f("password") != f("repeat") {
		return identity.ErrInvalidInput
	}
	if err := identity.ConfirmPasswordReset(ctx, a.st, a.h, key, read(r, resetCookie), p.Email, f("code"), f("password"), identity.ResetAgreement{Terms: a.cfg.TermsVersion, Privacy: a.cfg.PrivacyPolicyVersion, AcceptedTerms: f("terms") == "on", AcceptedPrivacy: f("privacy") == "on"}, currentUnix); err != nil {
		return err
	}
	p.Screen = ""
	put(w, resetCookie, "", -1)
	redirect(w, r, "/login")
	return nil
}
