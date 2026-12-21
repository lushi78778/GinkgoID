package authweb

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

func (a *handler) loginForm(w http.ResponseWriter, r *http.Request, p *page, actor identity.Operator, source string, now int64) error {
	ctx, f := r.Context(), r.PostForm.Get
	var result identity.LoginResult
	var err error
	switch r.URL.Path {
	case "/identify":
		name, _, err := identity.NormalizeLoginIdentifier(f("username"))
		if err != nil {
			return identity.ErrInvalidInput
		}
		p.Screen, p.Name = "password", name
		return nil
	case "/login":
		result, err = identity.LoginPassword(ctx, a.st, a.h, p.Name, f("password"), source, actor.Browser, now)
		if err != nil {
			p.Screen = "password"
			return err
		}
	case "/verify":
		result, err = a.m.VerifyTOTP(ctx, a.st, actor.Token, actor.Browser, f("code"), currentUnix)
		if err != nil {
			var budget *identity.BudgetExceededError
			if errors.Is(err, identity.ErrInvalidCode) || errors.As(err, &budget) {
				if pageErr := a.verificationPage(ctx, p, actor, false, now); pageErr != nil {
					return pageErr
				}
			} else {
				p.Screen = "verify"
			}
			return err
		}
	case "/enroll":
		p.Enroll, err = a.m.BeginEnrollment(ctx, a.st, actor.Token, actor.Browser, now)
		if err != nil {
			return err
		}
		p.Screen = "enroll"
		return nil
	case "/activate":
		result, err = a.m.ActivateAndRenew(ctx, a.st, actor.Token, actor.Browser, f("packet"), f("code"), f("saved"), currentUnix)
		if err != nil {
			p.Screen = "retry"
			return err
		}
		if result.Token != "" {
			renewAccount(w, r, result, now)
			return nil
		}
		put(w, sessionCookie, "", -1)
		redirect(w, r, "/login")
		return nil
	default:
		return identity.ErrInvalidInput
	}
	finishLogin(w, r, result, now)
	return nil
}

func (a *handler) passkey(w http.ResponseWriter, r *http.Request, actor identity.Operator, source string, now int64) error {
	ctx, path, f := r.Context(), r.URL.Path, r.PostForm.Get
	register := path == "/passkey/register"
	if f("method") == "passkey-begin" && !register || f("action") == "passkey-register-begin" && register {
		var options any
		var challenge []byte
		if register {
			o, startErr := a.keys.BeginRegistration(ctx, actor.Token, actor.Browser, now)
			if startErr != nil {
				return startErr
			}
			options = o
			challenge = o.Response.Challenge
		} else {
			o, startErr := a.keys.BeginLogin(ctx, actor.Browser, source, now)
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
		if err := a.keys.FinishRegistration(ctx, actor.Token, actor.Browser, []byte(f("response")), currentUnix); err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
		return nil
	}
	result, err := a.keys.FinishLogin(ctx, actor.Browser, []byte(f("response")), now)
	if err != nil {
		return err
	}
	finishLogin(w, r, result, now)
	return nil
}

func finishLogin(w http.ResponseWriter, r *http.Request, result identity.LoginResult, now int64) {
	putLoginCookies(w, r, result, now)
	if result.FirstOnly {
		redirect(w, r, "/verify")
	} else if len(r.CookiesNamed(resumeOP)) == 1 {
		// 先结束表单导航。复用同意时 /resume 会直接跨源回跳，不能继承登录页的 form-action 限制。
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/resume"><title>继续授权 · GinkgoID</title><main><a href="/resume">继续授权</a></main></html>`))
	} else {
		redirect(w, r, "/account")
	}
}

// 错误码不消费首验。重绘时重新检查恢复资格，避免用户输错动态码后丢失恢复入口。
func (a *handler) verificationPage(ctx context.Context, p *page, actor identity.Operator, setup bool, now int64) error {
	if !setup {
		_, err := identity.RecoveryRole(ctx, a.st, actor.Token, actor.Browser, now)
		if err != nil && !errors.Is(err, identity.ErrForbidden) {
			return err
		}
		p.CanRecover = err == nil
	}
	p.CanEnroll = setup
	p.Screen = "verify"
	return nil
}

// 续签原标识以保留当前浏览器的退出范围，避免标识早于新会话到期。
func putLoginCookies(w http.ResponseWriter, r *http.Request, result identity.LoginResult, now int64) {
	if !result.FirstOnly {
		if id := read(r, browserCookie); id != "" {
			put(w, browserCookie, id, browserLifetime)
		}
	}
	put(w, sessionCookie, result.Token, int(result.ExpiresAt-now))
}
