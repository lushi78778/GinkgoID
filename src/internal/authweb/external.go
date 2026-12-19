package authweb

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

const (
	stateCookie = "__Host-gid2-state"
	flowCookie  = "__Host-gid2-flow"
)

type upstreamProvider struct {
	client *identity.External
	signup *identity.ExternalSignup
}

func (a *handler) initProviders(ctx context.Context) error {
	a.providers = make(map[string]upstreamProvider)
	for name, c := range a.cfg.External {
		client, err := identity.NewExternal(ctx, a.st, a.h, name, c.ID, c.Secret)
		if err != nil {
			return err
		}
		v := upstreamProvider{client: client}
		if a.cfg.AllowRegistration {
			v.signup, err = identity.NewExternalSignup(client, a.cfg.TermsVersion, a.cfg.PrivacyPolicyVersion, a.key, a.send)
			if err != nil {
				return err
			}
		}
		a.providers[name] = v
	}
	return nil
}

// 同一浏览器只保留最近一次发起的意图。回调参数不能选择绑定目标或改变操作类型。
func (a *handler) intent(browser, token, name, mode, state string) string {
	return base64.RawURLEncoding.EncodeToString(a.mac("external", browser, token, name, mode, state))
}

func (a *handler) callback(w http.ResponseWriter, r *http.Request, v upstreamProvider, name, browser, token string) error {
	if len(r.URL.RawQuery) > 8192 {
		return identity.ErrInvalidInput
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["state"]) != 1 || len(q["code"]) != 1 {
		return identity.ErrInvalidInput
	}
	switch len(q) {
	case 2:
	case 3:
		expected := v.client.ExpectedIssuer()
		if expected == "" || len(q["iss"]) != 1 || q.Get("iss") != expected {
			return identity.ErrInvalidInput
		}
	default:
		return identity.ErrInvalidInput
	}
	state, code := q.Get("state"), q.Get("code")
	for _, mode := range []string{"login", "bind", "signup"} {
		if !hmac.Equal([]byte(read(r, stateCookie)), []byte(a.intent(browser, token, name, mode, state))) {
			continue
		}
		var handle string
		if mode == "signup" {
			if v.signup == nil {
				return identity.ErrForbidden
			}
			handle, err = v.signup.Callback(r.Context(), browser, state, code)
		} else {
			in := identity.ExternalContext{Browser: browser}
			if mode == "bind" {
				if token == "" {
					return identity.ErrForbidden
				}
				in.BindingSession = token
			}
			handle, err = v.client.Callback(r.Context(), in, state, code)
		}
		if err != nil {
			clearExternal(w)
			return err
		}
		if mode == "login" {
			result, err := v.client.Confirm(r.Context(), identity.ExternalContext{Browser: browser}, handle, "")
			clearExternal(w)
			if err != nil {
				return err
			}
			finishLogin(w, r, result, time.Now().Unix())
			return nil
		}
		put(w, stateCookie, a.intent(browser, token, name, mode, "confirm:"+handle), 600)
		put(w, flowCookie, handle, 600)
		redirect(w, r, "/auth/"+name+"/"+mode+"/confirm")
		return nil
	}
	return identity.ErrInvalidCredentials
}

func (a *handler) external(w http.ResponseWriter, r *http.Request, p *page, browser, token string) error {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/auth/"), "/")
	name := parts[0]
	v, ok := a.providers[name]
	if !ok {
		http.NotFound(w, r)
		return nil
	}
	if len(parts) == 2 && parts[1] == "callback" && r.Method == "GET" {
		return a.callback(w, r, v, name, browser, token)
	}
	if len(parts) != 3 {
		http.NotFound(w, r)
		return nil
	}
	mode, op := parts[1], parts[2]
	in := identity.ExternalContext{Browser: browser}
	switch mode {
	case "bind", "unbind":
		if token == "" {
			return identity.ErrForbidden
		}
		in.BindingSession = token
	case "signup":
		if v.signup == nil {
			return identity.ErrForbidden
		}
	case "login":
	default:
		return identity.ErrInvalidInput
	}
	ctx := r.Context()
	p.Provider, p.Mode = name, mode
	p.Submit = "/auth/" + name + "/" + mode + "/confirm"
	p.Resend = p.Submit
	handle := read(r, flowCookie)
	if handle != "" && !hmac.Equal([]byte(read(r, stateCookie)), []byte(a.intent(browser, token, name, mode, "confirm:"+handle))) {
		handle = ""
	}
	if r.Method == "GET" {
		if op != "confirm" || mode == "unbind" || mode == "login" || handle == "" {
			return identity.ErrInvalidCredentials
		}
		p.Screen = "external"
		return nil
	}
	source, err := config.ExtractRateLimitKey(r.RemoteAddr, r.Header.Values("X-Real-IP"), a.cfg.TrustedProxyCIDRs)
	if err != nil {
		return identity.ErrInvalidInput
	}
	f := r.PostForm.Get
	if mode == "unbind" {
		if op != "remove" || f("confirm") != "on" {
			return identity.ErrInvalidInput
		}
		result, err := v.client.UnbindAndRenew(ctx, in)
		if err != nil {
			return err
		}
		clearExternal(w)
		put(w, sessionCookie, result.Token, int(result.ExpiresAt-time.Now().Unix()))
		redirect(w, r, "/account")
		return nil
	}
	if op == "start" {
		var next string
		if mode == "signup" {
			next, err = v.signup.Begin(ctx, browser, source)
		} else {
			next, err = v.client.Begin(ctx, in, source)
		}
		if err != nil {
			return err
		}
		u, err := url.Parse(next)
		if err != nil {
			return err
		}
		put(w, stateCookie, a.intent(browser, token, name, mode, u.Query().Get("state")), 600)
		put(w, flowCookie, "", -1)
		allowCallback(w, next)
		redirect(w, r, next)
		return nil
	}
	if handle == "" {
		return identity.ErrInvalidCredentials
	}
	p.Screen = "external"
	if mode == "signup" {
		p.Email = strings.TrimSpace(f("email"))
		switch op {
		case "send":
			if err = v.signup.SendCode(ctx, browser, handle, p.Email, source); err != nil {
				return err
			}
			p.Screen = "confirm"
			return nil
		case "confirm":
			_, err = v.signup.Confirm(ctx, browser, handle, identity.SignupInput{Email: p.Email, Username: f("username"), Password: f("password"), Code: f("code"), AcceptedTerms: f("terms") == "on", AcceptedPrivacy: f("privacy") == "on"})
			if err != nil {
				p.Screen = "confirm"
				return err
			}
		default:
			return identity.ErrInvalidInput
		}
	} else {
		if mode != "bind" || op != "confirm" {
			return identity.ErrInvalidInput
		}
		if _, err := v.client.Confirm(ctx, in, handle, f("password")); err != nil {
			return err
		}
		clearExternal(w)
		p.Screen = ""
		redirect(w, r, "/account")
		return nil
	}
	clearExternal(w)
	p.Screen = ""
	redirect(w, r, "/login")
	return nil
}

func clearExternal(w http.ResponseWriter) { put(w, stateCookie, "", -1); put(w, flowCookie, "", -1) }
