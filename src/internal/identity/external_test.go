package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

type providerTransport func(*http.Request) (*http.Response, error)

func (f providerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// 模拟上游网络边界；本地密码、动态码、数据库与凭据核销均走正式路径。
func TestExternalIdentity(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		for _, name := range []string{"github", "gitee"} {
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
				u := registerUser(t, st, h, "visitor", "visitor@example.org", "source", now)
				e, err := testSite(t, st).NewExternal(h, name, "client", "secret")
				if err != nil {
					t.Fatal(err)
				}
				e.now = func() int64 { return now }
				var exchanges atomic.Int32
				var challenge string
				e.transport = providerTransport(func(r *http.Request) (*http.Response, error) {
					body := `{"id":42,"login":"someone"}`
					if r.Method == "POST" {
						exchanges.Add(1)
						if r.URL.Host != name+".com" || r.PostFormValue("code") != "code" || r.PostFormValue("redirect_uri") != e.callback || r.PostFormValue("client_secret") != "secret" {
							t.Fatal("换码参数错误")
						}
						v := r.PostFormValue("code_verifier")
						hash := digestKey(v)
						if name == "github" && base64.RawURLEncoding.EncodeToString(hash[:]) != challenge || name == "gitee" && v != "" {
							t.Fatal("PKCE 不匹配")
						}
						body = `{"access_token":"test-token"}`
					} else if r.Header.Get("Authorization") != "Bearer test-token" || r.URL.Path != "/user" && r.URL.Path != "/api/v5/user" {
						t.Fatal("资料请求不符")
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
				})
				browser := NewBrowserToken()
				login := ExternalContext{Browser: browser}
				password := func() LoginResult {
					t.Helper()
					r, err := LoginPassword(ctx, st, h, "visitor", "user-password-123", "source", browser, now)
					if err != nil {
						t.Fatal(err)
					}
					return r
				}
				first := password()
				bind := ExternalContext{Browser: browser, BindingSession: first.Token}
				if _, err := e.Begin(ctx, bind, "src"); err != nil {
					t.Fatal("本地密码验证后的正式会话应允许发起绑定", err)
				}
				m, err := NewMFA(testCodeKey())
				if err != nil {
					t.Fatal(err)
				}
				enrollment, err := m.BeginEnrollment(ctx, st, first.Token, browser, now)
				if err != nil {
					t.Fatal(err)
				}
				key, err := factorEncoding.DecodeString(enrollment.Secret)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := m.ActivateAndRenew(ctx, st, first.Token, browser, enrollment.Packet, model.TOTPCode(key, now/30), enrollment.Codes[0], atUnix(now)); err != nil {
					t.Fatal(err)
				}
				verify := func(r LoginResult) string {
					t.Helper()
					now += 30
					verified, err := m.VerifyTOTP(ctx, st, r.Token, browser, model.TOTPCode(key, now/30), atUnix(now))
					if err != nil {
						t.Fatal(err)
					}
					return verified.Token
				}
				bind.BindingSession = verify(password())
				begin := func(in ExternalContext) string {
					t.Helper()
					raw, err := e.Begin(ctx, in, "src")
					if err != nil {
						t.Fatal(err)
					}
					endpoint, err := url.Parse(raw)
					if err != nil {
						t.Fatal(err)
					}
					q := endpoint.Query()
					challenge = q.Get("code_challenge")
					if endpoint.Host != name+".com" || q.Get("state") == "" || strings.Contains(q.Get("scope"), "email") || (name == "github") != (q.Get("code_challenge_method") == "S256") {
						t.Fatal("授权请求不符")
					}
					return q.Get("state")
				}
				callback := func(in ExternalContext, state string) string {
					t.Helper()
					n := exchanges.Load()
					if _, err := e.Callback(ctx, ExternalContext{Browser: NewBrowserToken()}, state, "code"); !errors.Is(err, ErrInvalidCredentials) {
						t.Fatal(err)
					}
					handle, err := e.Callback(ctx, in, state, "code")
					if err != nil {
						t.Fatal(err)
					}
					if _, err := e.Callback(ctx, in, state, "code"); !errors.Is(err, ErrInvalidCredentials) || exchanges.Load() != n+1 {
						t.Fatal("重复换码", err)
					}
					return handle
				}
				state := begin(bind)
				if _, err := e.Callback(ctx, login, state, "code"); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal(err)
				}
				handle := callback(bind, state)
				if _, err := e.Confirm(ctx, bind, handle, "incorrect"); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal(err)
				}
				if _, err := e.Confirm(ctx, bind, handle, "user-password-123"); err != nil {
					t.Fatal(err)
				}
				if id, err := SessionUser(ctx, st, bind.BindingSession, browser, now); id != u.ID || err != nil {
					t.Fatalf("绑定第三方后应保持当前会话有效: id=%d err=%v", id, err)
				}
				handle = callback(login, begin(login))
				type result struct {
					r   LoginResult
					err error
				}
				done := make(chan result, 2)
				for range 2 {
					go func() { r, err := e.Confirm(ctx, login, handle, ""); done <- result{r, err} }()
				}
				a, b := <-done, <-done
				if a.err != nil {
					a, b = b, a
				}
				if a.err != nil || !a.r.FirstOnly || !errors.Is(b.err, ErrInvalidCredentials) {
					t.Fatalf("并发确认 %v / %v", a.err, b.err)
				}
				if _, err := m.Recover(ctx, st, a.r.Token, browser, enrollment.Codes[2], atUnix(now)); !errors.Is(err, ErrForbidden) {
					t.Fatal(err)
				}
				bind.BindingSession = verify(a.r)
				if id, err := SessionUser(ctx, st, bind.BindingSession, browser, now); id != u.ID || err != nil {
					t.Fatal(err)
				}
				pending := callback(login, begin(login))
				renewed, err := e.UnbindAndRenew(ctx, bind)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := SessionUser(ctx, st, bind.BindingSession, browser, now); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal("解绑未撤销旧会话", err)
				}
				if id, err := SessionUser(ctx, st, renewed.Token, browser, now); id != u.ID || err != nil {
					t.Fatalf("解绑第三方后应保持当前会话有效: id=%d err=%v", id, err)
				}
				checkUnlinkNotice(t, st, now, name)
				if _, err := e.Confirm(ctx, login, pending, ""); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal(err)
				}
				if _, err := e.Callback(ctx, login, begin(login), "code"); !errors.Is(err, ErrExternalUnbound) {
					t.Fatal("未绑定身份不能登录", err)
				}
				state = begin(login)
				if err := LogoutBrowser(ctx, st, browser); err != nil {
					t.Fatal(err)
				}
				if _, err := e.Callback(ctx, login, state, "code"); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal(err)
				}
				state = begin(login)
				now += 600
				if _, err := e.Callback(ctx, login, state, "code"); !errors.Is(err, ErrInvalidCredentials) {
					t.Fatal(err)
				}
			})
		}
	})
}
