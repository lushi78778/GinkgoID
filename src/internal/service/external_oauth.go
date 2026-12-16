package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/upstream"
)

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
	endpoint, scopeName, ok := upstream.Authorization(p, true)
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
	q := url.Values{"client_id": {c.ID}, "redirect_uri": {s.callback(p)}, "scope": {scopeName}, "response_type": {"code"}}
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
	return endpoint + "?" + q.Encode(), nil
}

// 访问令牌仅在本次请求中使用；不跟随跳转，不把上游正文和凭据写入错误。
func (s *AccountService) exchange(ctx context.Context, f externalFlow, code string) (model.ExternalIdentity, string, error) {
	c := s.rt.opts.External[f.Provider]
	var lookup func(model.ExternalIdentity) (bool, error)
	if !f.Binding && s.rt.opts.AllowRegistration {
		lookup = func(x model.ExternalIdentity) (bool, error) {
			_, err := s.rt.root.ExternalOwner(ctx, x.Provider, x.ID)
			if errors.Is(err, dao.ErrNotFound) {
				return true, nil
			}
			return false, err
		}
	}
	x, emails, err := upstream.Exchange(ctx, s.rt.opts.ExternalTransport, f.Provider, c.ID, c.Secret, s.callback(f.Provider), code, f.Verifier, lookup)
	if errors.Is(err, upstream.ErrUnavailable) {
		return x, "", ErrFlowUnavailable
	}
	if err != nil {
		return x, "", err
	}
	for _, email := range emails {
		addr, domain, err := model.NormalizeEmail(email)
		if err == nil && s.rt.isDomainAllowedGlobal(domain) && domain != "noreply.github.com" && !strings.HasSuffix(domain, ".noreply.github.com") {
			return x, addr, nil
		}
	}
	return x, "", nil
}
