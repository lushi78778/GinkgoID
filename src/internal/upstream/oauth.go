// Package upstream 封装固定 OAuth 端点。网络层不依赖账号库，不向业务层返回上游令牌。
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

type oauthEndpoints struct{ authorize, token, user, scope, issuer string }

var upstreams = map[string]oauthEndpoints{
	"github": {"https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", "https://api.github.com/user", "read:user user:email", "https://github.com/login/oauth"},
	"gitee":  {"https://gitee.com/oauth/authorize", "https://gitee.com/oauth/token", "https://gitee.com/api/v5/user", "user_info", ""},
}

// Issuer 返回平台回调中可选的 RFC 9207 iss 预期值；空字符串表示该平台不声明 iss。
func Issuer(provider string) string {
	return upstreams[provider].issuer
}

var ErrUnavailable = errors.New("上游身份服务不可用")

// Authorization 返回固定的授权端点及最小权限范围。旧版可额外申请 GitHub 邮箱。
func Authorization(provider string, email bool) (string, string, bool) {
	ep, ok := upstreams[provider]
	if provider == "github" && !email {
		return ep.authorize, "read:user", true
	}
	return ep.authorize, ep.scope, ok
}

// Exchange 只接受已配置平台，禁止重定向、限制响应大小，错误不携带请求参数及原始正文。
// lookup 仅供旧版注册流程决定是否请求邮箱。
func Exchange(ctx context.Context, transport http.RoundTripper, provider, id, secret, callback, code, verifier string, lookup func(model.ExternalIdentity) (bool, error)) (model.ExternalIdentity, []string, error) {
	var x model.ExternalIdentity
	ep, ok := upstreams[provider]
	if !ok || id == "" || secret == "" || code == "" {
		return x, nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(endpoint string, form url.Values, bearer string, dst any) error {
		method := "GET"
		var body io.Reader
		if form != nil {
			method = "POST"
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
		if err != nil {
			return ErrUnavailable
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
			return ErrUnavailable
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return ErrUnavailable
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 262145))
		if err != nil || len(data) > 262144 || json.Unmarshal(data, dst) != nil {
			return ErrUnavailable
		}
		return nil
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "client_secret": {secret}, "redirect_uri": {callback}, "code": {code}}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	var token struct {
		Access string `json:"access_token"`
	}
	if call(ep.token, form, "", &token) != nil || token.Access == "" {
		return x, nil, ErrUnavailable
	}
	var profile struct {
		ID    int64
		Login string
	}
	if call(ep.user, nil, token.Access, &profile) != nil || profile.ID <= 0 || profile.Login == "" || len(profile.Login) > 128 {
		return x, nil, ErrUnavailable
	}
	x = model.ExternalIdentity{Provider: provider, ID: profile.ID, Login: profile.Login}

	if lookup == nil || provider != "github" {
		return x, nil, nil
	}
	needed, err := lookup(x)
	if err != nil || !needed {
		return x, nil, err
	}
	var emails []struct {
		Primary, Verified bool
		Email             string
	}
	var addresses []string
	if call("https://api.github.com/user/emails", nil, token.Access, &emails) == nil {
		for _, e := range emails {
			if e.Primary && e.Verified {
				addresses = append(addresses, e.Email)
			}
		}
	}
	return x, addresses, nil
}
