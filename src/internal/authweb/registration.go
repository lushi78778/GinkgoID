package authweb

import (
	"net/http"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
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
		return a.deliverChallenge(w, r, p, mailer.Message{To: addr, Subject: "GinkgoID 注册验证", Body: body}, signupCookie, req.Challenge, "confirm")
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
		return a.deliverChallenge(w, r, p, mailer.Message{To: addr, Subject: "GinkgoID 密码重置验证", Body: body}, resetCookie, req.Challenge, "forgot-confirm")
	}
	p.Screen = "forgot-confirm"
	if f("password") != f("repeat") {
		return identity.ErrInvalidInput
	}
	if err := identity.ConfirmPasswordReset(ctx, a.st, a.h, key, read(r, resetCookie), p.Email, f("code"), f("password"), currentUnix); err != nil {
		return err
	}
	p.Screen = ""
	put(w, resetCookie, "", -1)
	redirect(w, r, "/login")
	return nil
}

// 注册和找回密码共用发送顺序，邮件投递失败时不可覆盖浏览器仍持有的挑战。
func (a *handler) deliverChallenge(w http.ResponseWriter, r *http.Request, p *page, msg mailer.Message, cookie, challenge, screen string) error {
	if err := a.send(r.Context(), msg); err != nil {
		return err
	}
	put(w, cookie, challenge, int(identity.EmailChallengeTTL))
	p.Screen = screen
	return nil
}
