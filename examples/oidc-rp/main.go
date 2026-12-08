package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	demoHost   = "rp.localhost"
	flowCookie = "__Host-ginkgoid-demo"
	flowTTL    = 5 * time.Minute
)

type loginFlow struct {
	state     string
	nonce     string
	verifier  string
	expiresAt time.Time
}

type demo struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	oauth    oauth2.Config
	mu       sync.Mutex
	flows    map[string]loginFlow
}

type profile struct {
	Username string
	Subject  string
	Issuer   string
	AuthTime string
}

func main() {
	issuer := flag.String("issuer", "", "GinkgoID 的 HTTPS issuer")
	clientID := flag.String("client-id", "", "GinkgoID 生成的 Client ID")
	secretFile := flag.String("client-secret-file", "secrets/client-secret", "Client Secret 文件路径")
	certFile := flag.String("cert", "secrets/rp.localhost.pem", "本机 HTTPS 证书路径")
	keyFile := flag.String("key", "secrets/rp.localhost-key.pem", "本机 HTTPS 私钥路径")
	port := flag.Int("port", 8443, "本机 HTTPS 端口")
	flag.Parse()

	issuerURL, err := url.Parse(*issuer)
	if err != nil || issuerURL.Scheme != "https" || issuerURL.Hostname() == "" ||
		issuerURL.User != nil || issuerURL.Path != "" || strings.ContainsAny(*issuer, "?#") {
		log.Fatal("请用 -issuer 指定无路径和尾斜杠的 HTTPS 地址")
	}
	if *clientID == "" || *port < 1 || *port > 65535 {
		log.Fatal("请指定 -client-id 和有效的 -port")
	}
	secret, err := os.ReadFile(*secretFile)
	if err != nil {
		log.Fatalf("读取 Client Secret 文件失败：%v", err)
	}
	clientSecret := strings.TrimRight(string(secret), "\r\n")
	if clientSecret == "" {
		log.Fatal("Client Secret 文件为空")
	}

	host := fmt.Sprintf("%s:%d", demoHost, *port)
	baseURL := "https://" + host
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	app, err := discover(context.Background(), client, *issuer, *clientID, clientSecret, baseURL+"/callback")
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", *port),
		Handler:           app.routes(host),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      20 * time.Second,
	}
	log.Printf("打开 %s，登记的回调地址为 %s/callback", baseURL, baseURL)
	log.Fatal(server.ListenAndServeTLS(*certFile, *keyFile))
}

func discover(ctx context.Context, client *http.Client, issuer, clientID, clientSecret, redirectURI string) (*demo, error) {
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, fmt.Errorf("读取 OIDC Discovery 失败：%w", err)
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		UserInfo string `json:"userinfo_endpoint"`
		JWKS     string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("读取 OIDC 端点失败：%w", err)
	}
	// GinkgoID 在 issuer 的 HTTPS 源内提供所有 OIDC 端点。
	for _, address := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.UserInfo, metadata.JWKS} {
		endpointURL, err := url.Parse(address)
		if err != nil || endpointURL.User != nil || endpointURL.Path == "" ||
			endpointURL.Scheme+"://"+endpointURL.Host != issuer {
			return nil, errors.New("Discovery 中的 OIDC 端点必须与 issuer 同源")
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return &demo{
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{
			ClientID:             clientID,
			SupportedSigningAlgs: []string{oidc.RS256},
		}),
		client: client,
		oauth: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURI,
			Endpoint:     endpoint,
			Scopes:       []string{oidc.ScopeOpenID, oidc.ScopeProfile},
		},
		flows: make(map[string]loginFlow),
	}, nil
}

func (d *demo) routes(host string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		renderPage(w, nil)
	})
	mux.HandleFunc("GET /login", d.login)
	mux.HandleFunc("GET /callback", d.callback)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if r.Host != host {
			http.Error(w, "请使用本机 Demo 的 HTTPS 地址", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (d *demo) login(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	key := rand.Text()
	flow := loginFlow{
		state:     rand.Text(),
		nonce:     rand.Text(),
		verifier:  oauth2.GenerateVerifier(),
		expiresAt: now.Add(flowTTL),
	}
	d.mu.Lock()
	for id, pending := range d.flows {
		if !now.Before(pending.expiresAt) {
			delete(d.flows, id)
		}
	}
	if old, err := r.Cookie(flowCookie); err == nil {
		delete(d.flows, old.Value)
	}
	if len(d.flows) >= 64 {
		d.mu.Unlock()
		http.Error(w, "待完成的登录太多，请稍后重试", http.StatusTooManyRequests)
		return
	}
	d.flows[key] = flow
	d.mu.Unlock()

	setFlowCookie(w, key, int(flowTTL.Seconds()))
	location := d.oauth.AuthCodeURL(flow.state, oidc.Nonce(flow.nonce), oauth2.S256ChallengeOption(flow.verifier))
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func setFlowCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: flowCookie, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (d *demo) callback(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	cookie, cookieErr := r.Cookie(flowCookie)
	if err != nil || cookieErr != nil || len(query["state"]) != 1 {
		http.Error(w, "登录回调无效，请从 Demo 首页重新登录", http.StatusBadRequest)
		return
	}

	d.mu.Lock()
	flow, found := d.flows[cookie.Value]
	valid := found && time.Now().Before(flow.expiresAt) && query.Get("state") == flow.state
	if valid {
		delete(d.flows, cookie.Value)
	}
	d.mu.Unlock()
	if !valid {
		http.Error(w, "登录已过期或回调不匹配，请从 Demo 首页重新登录", http.StatusBadRequest)
		return
	}
	setFlowCookie(w, "", -1)
	if query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" {
		http.Error(w, "登录或授权未完成，请从 Demo 首页重试", http.StatusBadRequest)
		return
	}

	ctx := oidc.ClientContext(r.Context(), d.client)
	result, err := d.userProfile(ctx, query.Get("code"), flow)
	if err != nil {
		log.Print(err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	renderPage(w, result)
}

func (d *demo) userProfile(ctx context.Context, code string, flow loginFlow) (*profile, error) {
	token, err := d.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.verifier))
	if err != nil {
		return nil, errors.New("授权码交换失败，请检查客户端凭据和回调地址")
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	identity, err := d.verifier.Verify(ctx, rawIDToken)
	if err != nil || identity.Subject == "" || identity.Nonce != flow.nonce {
		return nil, errors.New("ID Token 验证失败")
	}
	if identity.AccessTokenHash != "" && identity.VerifyAccessToken(token.AccessToken) != nil {
		return nil, errors.New("Access Token 与 ID Token 不匹配")
	}
	info, err := d.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil || info.Subject != identity.Subject {
		return nil, errors.New("UserInfo 读取失败或账号标识不匹配")
	}
	var claims struct {
		Username string `json:"preferred_username"`
	}
	var identityClaims struct {
		AuthTime int64 `json:"auth_time"`
	}
	if info.Claims(&claims) != nil || identity.Claims(&identityClaims) != nil {
		return nil, errors.New("读取用户信息失败")
	}
	result := &profile{Username: claims.Username, Subject: identity.Subject, Issuer: identity.Issuer}
	if identityClaims.AuthTime > 0 {
		result.AuthTime = time.Unix(identityClaims.AuthTime, 0).Local().Format(time.RFC3339)
	}
	return result, nil
}

var page = template.Must(template.New("demo").Parse(`<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>GinkgoID 登录验收</title></head>
<body><main>
<h1>GinkgoID 登录验收</h1>
{{if .}}
<h2>已登录</h2>
<dl>
{{if .Username}}<dt>用户名</dt><dd>{{.Username}}</dd>{{end}}
<dt>账号标识（sub）</dt><dd><code>{{.Subject}}</code></dd>
<dt>身份服务（iss）</dt><dd><code>{{.Issuer}}</code></dd>
{{if .AuthTime}}<dt>认证时间</dt><dd>{{.AuthTime}}</dd>{{end}}
</dl>
<a href="/">返回 Demo 首页</a>
{{else}}
<a href="/login">通过 GinkgoID 登录</a>
{{end}}
</main></body></html>`))

func renderPage(w http.ResponseWriter, info *profile) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, info); err != nil {
		log.Print("渲染 Demo 页面失败")
	}
}
