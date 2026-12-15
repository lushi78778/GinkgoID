package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

type oauthEndpoints struct{ authorize, token, user, scope string }

var upstreams = map[string]oauthEndpoints{
	"github": {"https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", "https://api.github.com/user", "read:user user:email"},
	"gitee":  {"https://gitee.com/oauth/authorize", "https://gitee.com/oauth/token", "https://gitee.com/api/v5/user", "user_info"},
}

// ExternalProviders 仅公开已配置的平台名。
func (s *AccountService) ExternalProviders() []string {
	var out []string
	if s == nil || s.rt == nil {
		return nil
	}
	for _, p := range []string{"github", "gitee"} {
		if s.rt.opts.External[p].ID != "" {
			out = append(out, p)
		}
	}
	return out
}

type externalFlow struct {
	Provider, Tx, Verifier, Email string
	Binding, Known, Admin         bool
	Identity                      model.ExternalIdentity
	Owner                         string
}

func (s *AccountService) callback(p string) string {
	return s.rt.opts.Issuer + "/auth/" + p + "/callback"
}

// 绑定发起端的会话、浏览器、代次和平台，回调参数不决定操作方向。
func (s *AccountService) externalScope(in LoginInput, p string) [32]byte {
	data, _ := json.Marshal([]any{p, in.BrowserCredential, in.ExpectedGen, in.CurrentSession, s.rt.opts.External[p].ID, s.rt.opts.TermsVersion, s.rt.opts.PrivacyPolicyVersion})
	return sha256.Sum256(data)
}

// BeginExternal 签发短期一次性 state，客户端仅能选择固定上游。
func (s *AccountService) BeginExternal(ctx context.Context, in LoginInput, p string, bind bool) (string, error) {
	rt := s.rt
	ep, ok := upstreams[p]
	c := rt.opts.External[p]
	if !ok || c.ID == "" || in.BrowserCredential == "" {
		return "", ErrForbidden
	}
	if err := rt.checkRateLimit(ctx, "external-start", in.RateLimitKey, rt.opts.LoginLimit, rt.opts.LoginWindowSec); err != nil {
		return "", err
	}
	var uid *int64
	if bind {
		_, u, _, err := rt.verifyEditableSession(ctx, rt.root, in.CurrentSession, in.BrowserCredential, rt.nowUnix(), false)
		if err != nil || in.Tx != "" {
			return "", ErrForbidden
		}
		uid = &u.ID
	}
	f := externalFlow{Provider: p, Tx: in.Tx, Binding: bind}
	q := url.Values{"client_id": {c.ID}, "redirect_uri": {s.callback(p)}, "scope": {ep.scope}, "response_type": {"code"}}
	if p == "github" {
		v, err := rt.randBase64URL(32)
		if err != nil {
			return "", err
		}
		f.Verifier = v
		digest := sha256.Sum256([]byte(v))
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest[:]))
		q.Set("code_challenge_method", "S256")
	}
	state, err := rt.randBase64URL(32)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	slot, scope := s.externalKeys(in, p, state)
	err = rt.root.StartExternal(ctx, slot, scope, payload, rt.nowUnix()+loginMethodTTL, uid)
	if err != nil {
		return "", err
	}
	q.Set("state", state)
	return ep.authorize + "?" + q.Encode(), nil
}

// 访问令牌仅在本次请求中使用；不跟随跳转，不把上游正文和凭据写入错误。
func (s *AccountService) exchange(ctx context.Context, f externalFlow, code string) (model.ExternalIdentity, string, error) {
	var x model.ExternalIdentity
	ep := upstreams[f.Provider]
	c := s.rt.opts.External[f.Provider]
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	client := http.Client{Transport: s.rt.opts.ExternalTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(endpoint string, form url.Values, bearer string, dst any) error {
		method := "GET"
		var body io.Reader
		if form != nil {
			method = "POST"
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
		if err != nil {
			return ErrFlowUnavailable
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "GinkgoID")
		resp, err := client.Do(req)
		if err != nil {
			return ErrFlowUnavailable
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return ErrFlowUnavailable
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 262145))
		if err != nil || len(data) > 262144 || json.Unmarshal(data, dst) != nil {
			return ErrFlowUnavailable
		}
		return nil
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {c.ID}, "client_secret": {c.Secret}, "redirect_uri": {s.callback(f.Provider)}, "code": {code}}
	if f.Verifier != "" {
		form.Set("code_verifier", f.Verifier)
	}
	var token struct {
		Access string `json:"access_token"`
	}
	if call(ep.token, form, "", &token) != nil || token.Access == "" {
		return x, "", ErrFlowUnavailable
	}
	var profile struct {
		ID    int64
		Login string
	}
	if call(ep.user, nil, token.Access, &profile) != nil || profile.ID <= 0 || profile.Login == "" || len(profile.Login) > 128 {
		return x, "", ErrFlowUnavailable
	}
	x = model.ExternalIdentity{Provider: f.Provider, ID: profile.ID, Login: profile.Login}
	if f.Binding || f.Provider != "github" || !s.rt.opts.AllowRegistration {
		return x, "", nil
	}
	if _, err := s.rt.root.ExternalOwner(ctx, x.Provider, x.ID); !errors.Is(err, dao.ErrNotFound) {
		return x, "", err
	}
	var emails []struct {
		Primary, Verified bool
		Email             string
	}
	if call("https://api.github.com/user/emails", nil, token.Access, &emails) == nil {
		for _, e := range emails {
			addr, domain, err := model.NormalizeEmail(e.Email)
			if e.Primary && e.Verified && err == nil && s.rt.isDomainAllowedGlobal(domain) && domain != "noreply.github.com" && !strings.HasSuffix(domain, ".noreply.github.com") {
				return x, addr, nil
			}
		}
	}
	return x, "", nil
}
