package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/lushi78778/GinkgoID/src/web"
	"golang.org/x/oauth2"
)

const (
	demoHost      = "rp.localhost"
	flowCookie    = "__Host-ginkgoid-demo"
	sessionCookie = "__Host-ginkgoid-demo-session"
	flowTTL       = 5 * time.Minute
	sessionTTL    = 8 * time.Hour
)

type loginFlow struct {
	state          string
	nonce          string
	verifier       string
	expiresAt      time.Time
	renewalSession []byte
}

type demo struct {
	provider    *oidc.Provider
	verifier    *oidc.IDTokenVerifier
	client      *http.Client
	oauth       oauth2.Config
	db          *sql.DB
	issuer      string
	origin      string
	userInfoURL string
	tokenCipher cipher.AEAD
	termsInfo   demoTermsInfo
}

type profile struct {
	Username        string
	Subject         string
	Issuer          string
	AuthTime        string
	AuthTimeRFC3339 string
	authTime        int64
}

type authenticatedUser struct {
	profile
	token *oauth2.Token
}

func main() {
	issuer := flag.String("issuer", "", "GinkgoID 的 HTTPS issuer")
	clientID := flag.String("client-id", "", "GinkgoID 生成的 Client ID")
	secretFile := flag.String("client-secret-file", "secrets/client-secret", "Client Secret 文件路径")
	certFile := flag.String("cert", "secrets/rp.localhost.pem", "本机 HTTPS 证书路径")
	keyFile := flag.String("key", "secrets/rp.localhost-key.pem", "本机 HTTPS 私钥路径")
	port := flag.Int("port", 8443, "本机 HTTPS 端口")
	publicURL := flag.String("public-url", "", "反向代理的公网 HTTPS 地址")
	listen := flag.String("listen", "", "反向代理后的 HTTP 监听地址")
	dbPath := flag.String("db", "data/demo.db", "SQLite 数据库文件")
	flag.Parse()

	if _, err := httpsOrigin(*issuer); err != nil {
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
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	if (*listen == "") != (*publicURL == "") {
		log.Fatal("-listen 和 -public-url 须一起设置")
	}
	if *publicURL != "" {
		u, err := httpsOrigin(*publicURL)
		if err != nil {
			log.Fatal("-public-url 必须是无路径和尾斜杠的 HTTPS 地址")
		}
		host, baseURL, addr = u.Host, *publicURL, *listen
	}
	ctx := context.Background()
	db, err := openDatabase(ctx, *dbPath)
	if err != nil {
		log.Fatalf("打开 Demo 数据库失败：%v", err)
	}
	defer db.Close()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	app, err := discover(ctx, client, db, *issuer, *clientID, clientSecret, baseURL+"/callback")
	if err != nil {
		log.Fatal(err)
	}
	app.termsInfo = demoTermsInfo{
		Operator:     strings.TrimSpace(os.Getenv("OIDC_DEMO_OPERATOR")),
		Contact:      strings.TrimSpace(os.Getenv("OIDC_DEMO_CONTACT_EMAIL")),
		Version:      strings.TrimSpace(os.Getenv("OIDC_DEMO_TERMS_VERSION")),
		Distribution: strings.TrimSpace(os.Getenv("OIDC_DEMO_PRIVACY_DISTRIBUTION")),
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           app.routes(host),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("打开 %s，登记的回调地址为 %s/callback", baseURL, baseURL)
	if *listen == "" {
		log.Fatal(server.ListenAndServeTLS(*certFile, *keyFile))
	}
	log.Fatal(server.ListenAndServe())
}

func httpsOrigin(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || strings.ContainsAny(address, "?#") {
		return nil, errors.New("无效的 HTTPS 源")
	}
	return u, nil
}

func discover(ctx context.Context, client *http.Client, db *sql.DB, issuer, clientID, clientSecret, redirectURI string) (*demo, error) {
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
	key := sha256.Sum256([]byte("GinkgoID Demo UserInfo\x00" + clientSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	tokenCipher, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	callbackURL, err := url.Parse(redirectURI)
	if err != nil {
		return nil, err
	}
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
		db: db, issuer: issuer, origin: callbackURL.Scheme + "://" + callbackURL.Host,
		userInfoURL: metadata.UserInfo, tokenCipher: tokenCipher,
	}, nil
}

func (d *demo) routes(host string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", d.home)
	mux.HandleFunc("GET /terms", d.terms)
	mux.HandleFunc("GET /static/app.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, web.FS, "static/app.css")
	})
	mux.HandleFunc("GET /static/session.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, pageFS, "static/session.js")
	})
	mux.HandleFunc("GET /login", d.login)
	mux.HandleFunc("GET /callback", d.callback)
	mux.HandleFunc("GET /session", d.sessionStatus)
	mux.HandleFunc("POST /logout", d.logout)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "strict-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		if r.Host != host {
			http.Error(w, "请使用已登记的 Demo HTTPS 地址", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (d *demo) home(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		var message string
		if r.URL.Query().Get("authorization_ended") == "1" {
			message = "授权已失效。请通过 GinkgoID 重新登录并确认授权。"
		}
		d.render(w, http.StatusOK, nil, message)
		return
	}
	user, err := d.checkSession(r.Context(), cookie.Value, time.Now())
	if errors.Is(err, errDemoNeedsRenewal) {
		d.startFlow(w, r, cookieDigest(cookie.Value))
		return
	}
	if errors.Is(err, errDemoSessionInvalid) {
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			d.databaseError(w, err)
			return
		}
		d.render(w, http.StatusOK, nil, "授权已失效。请通过 GinkgoID 重新登录并确认授权。")
		return
	}
	if err != nil {
		d.render(w, http.StatusServiceUnavailable, nil, "暂时无法核验登录状态，请刷新重试。")
		return
	}
	d.render(w, http.StatusOK, &user.profile, "")
}

func (d *demo) login(w http.ResponseWriter, r *http.Request) {
	d.startFlow(w, r, nil)
}

func (d *demo) startFlow(w http.ResponseWriter, r *http.Request, renewalSession []byte) {
	now := time.Now()
	key := rand.Text()
	flow := loginFlow{
		state:          rand.Text(),
		nonce:          rand.Text(),
		verifier:       oauth2.GenerateVerifier(),
		expiresAt:      now.Add(flowTTL),
		renewalSession: renewalSession,
	}
	var oldKey string
	if old, err := r.Cookie(flowCookie); err == nil {
		oldKey = old.Value
	}
	var flowLimit *flowLimitError
	if err := d.saveFlow(r.Context(), key, oldKey, flow, now); errors.As(err, &flowLimit) {
		w.Header().Set("Retry-After", strconv.FormatInt(flowLimit.retryAfterSeconds, 10))
		d.render(w, http.StatusTooManyRequests, nil,
			fmt.Sprintf("%s。请在 %d 秒后重试。", flowLimit.Error(), flowLimit.retryAfterSeconds))
		return
	} else if err != nil {
		d.databaseError(w, err)
		return
	}
	setDemoCookie(w, flowCookie, key, int(flowTTL.Seconds()))
	options := []oauth2.AuthCodeOption{oidc.Nonce(flow.nonce), oauth2.S256ChallengeOption(flow.verifier)}
	if len(renewalSession) > 0 {
		options = append(options, oauth2.SetAuthURLParam("prompt", "none"))
	}
	location := d.oauth.AuthCodeURL(flow.state, options...)
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func setDemoCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (d *demo) callback(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	cookie, cookieErr := r.Cookie(flowCookie)
	if err != nil || cookieErr != nil || len(query["state"]) != 1 {
		d.render(w, http.StatusBadRequest, nil, "登录回调无效，请重新登录。")
		return
	}

	flow, err := d.consumeFlow(r.Context(), cookie.Value, query.Get("state"), time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		d.render(w, http.StatusBadRequest, nil, "登录已过期或回调不匹配，请重新登录。")
		return
	}
	if err != nil {
		d.databaseError(w, err)
		return
	}
	setDemoCookie(w, flowCookie, "", -1)
	var oldKey string
	if c, err := r.Cookie(sessionCookie); err == nil {
		oldKey = c.Value
	}
	renewing := len(flow.renewalSession) != 0
	if renewing && !bytes.Equal(flow.renewalSession, cookieDigest(oldKey)) {
		d.render(w, http.StatusBadRequest, nil, "续接会话已变更，请返回首页。")
		return
	}
	if query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" {
		if renewing {
			d.endRenewal(w, r, oldKey)
			return
		}
		d.render(w, http.StatusBadRequest, nil, "登录或授权未完成，请重新登录。")
		return
	}

	ctx := oidc.ClientContext(r.Context(), d.client)
	result, err := d.userProfile(ctx, query.Get("code"), flow)
	if err != nil {
		log.Print(err)
		d.render(w, http.StatusBadGateway, nil, err.Error())
		return
	}
	if renewing {
		if err := d.renewSession(r.Context(), oldKey, *result, time.Now()); errors.Is(err, errDemoSessionInvalid) {
			d.endRenewal(w, r, oldKey)
			return
		} else if err != nil {
			d.databaseError(w, err)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	key := rand.Text()
	if err := d.saveSession(r.Context(), key, oldKey, *result, time.Now().Add(sessionTTL)); err != nil {
		d.databaseError(w, err)
		return
	}
	setDemoCookie(w, sessionCookie, key, int(sessionTTL.Seconds()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *demo) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != d.origin {
		d.render(w, http.StatusForbidden, nil, "请从 Demo 页面退出。")
		return
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			d.databaseError(w, err)
			return
		}
	} else {
		setDemoCookie(w, sessionCookie, "", -1)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *demo) userProfile(ctx context.Context, code string, flow loginFlow) (*authenticatedUser, error) {
	token, err := d.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.verifier))
	if err != nil || token == nil || !token.Valid() || token.Expiry.IsZero() {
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
	return &authenticatedUser{
		profile: profile{Username: claims.Username, Subject: identity.Subject, Issuer: identity.Issuer, authTime: identityClaims.AuthTime},
		token:   token,
	}, nil
}

//go:embed templates/*.html static/session.js
var pageFS embed.FS

var page = template.Must(template.ParseFS(pageFS, "templates/index.html"))

func (d *demo) render(w http.ResponseWriter, status int, user *profile, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	data := struct {
		Profile *profile
		Issuer  string
		Message string
	}{user, d.issuer, message}
	if err := page.Execute(w, data); err != nil {
		log.Print("渲染 Demo 页面失败")
	}
}

func (d *demo) databaseError(w http.ResponseWriter, err error) {
	log.Printf("Demo 数据库操作失败：%v", err)
	d.render(w, http.StatusInternalServerError, nil, "暂时无法读取资料，请稍后重试。")
}
