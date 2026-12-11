package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	provider       *oidc.Provider
	verifier       *oidc.IDTokenVerifier
	client         *http.Client
	oauth          oauth2.Config
	db             *sql.DB
	issuer         string
	origin         string
	userInfoURL    string
	tokenCipher    cipher.AEAD
	termsInfo      demoTermsInfo
	publicAccount  demoPublicAccount
	verifyCacheTTL time.Duration
	verifyMu       sync.Mutex
	verifyCache    map[string]cachedVerification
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
	cfg, err := loadDemoConfig(flag.CommandLine, os.Args[1:], os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := httpsOrigin(cfg.Issuer); err != nil {
		log.Fatal("请设置 OIDC_DEMO_ISSUER 为无路径和尾斜杠的 HTTPS 地址")
	}
	if cfg.ClientID == "" {
		log.Fatal("请设置 OIDC_DEMO_CLIENT_ID")
	}
	secret, err := os.ReadFile(cfg.SecretFile)
	if err != nil {
		log.Fatalf("读取 Client Secret 文件失败：%v", err)
	}
	clientSecret := strings.TrimRight(string(secret), "\r\n")
	if clientSecret == "" {
		log.Fatal("Client Secret 文件为空")
	}

	host := fmt.Sprintf("%s:%d", demoHost, cfg.Port)
	baseURL := "https://" + host
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	if (cfg.Listen == "") != (cfg.PublicURL == "") {
		log.Fatal("OIDC_DEMO_LISTEN_ADDR 和 OIDC_DEMO_PUBLIC_URL 须一起设置")
	}
	if cfg.PublicURL != "" {
		u, err := httpsOrigin(cfg.PublicURL)
		if err != nil {
			log.Fatal("OIDC_DEMO_PUBLIC_URL 必须是无路径和尾斜杠的 HTTPS 地址")
		}
		host, baseURL, addr = u.Host, cfg.PublicURL, cfg.Listen
	}
	ctx := context.Background()
	db, err := openDatabase(ctx, cfg.DBPath)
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
	app, err := discover(ctx, client, db, cfg.Issuer, cfg.ClientID, clientSecret, baseURL+"/callback")
	if err != nil {
		log.Fatal(err)
	}
	app.termsInfo = cfg.Terms
	app.publicAccount = cfg.PublicAccount
	app.verifyCacheTTL = 15 * time.Second
	server := &http.Server{
		Addr:              addr,
		Handler:           app.routes(host),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		log.Printf("打开 %s，登记的回调地址为 %s/callback", baseURL, baseURL)
		var serveErr error
		if cfg.Listen == "" {
			serveErr = server.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
		} else {
			serveErr = server.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()
	select {
	case err := <-errCh:
		if err != nil {
			log.Printf("Demo 服务异常退出：%v", err)
			_ = db.Close()
			os.Exit(1)
		}
	case <-sigCtx.Done():
		log.Print("收到退出信号，开始优雅停机")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutCtx); err != nil {
			log.Printf("Demo 优雅停机失败：%v", err)
		}
	}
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
	mux.HandleFunc("POST /login", d.login)
	mux.HandleFunc("GET /callback", d.callback)
	mux.HandleFunc("GET /session", d.sessionStatus)
	mux.HandleFunc("POST /logout", d.logout)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		formAction := "'self'"
		if r.URL.Path == "/" && d.issuer != "" {
			// 浏览器也可能对表单 POST 后的 303 跳转应用 form-action。
			formAction += " " + d.issuer
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action "+formAction)
		if r.Host != host {
			http.Error(w, "请使用已登记的 Demo HTTPS 地址", http.StatusBadRequest)
			return
		}
		// 显式拦截 HEAD，避免首页的续期逻辑处理探测请求。
		if r.Method == http.MethodHead {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
		d.render(w, http.StatusOK, nil, message, "")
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
		d.render(w, http.StatusOK, nil, "授权已失效。请通过 GinkgoID 重新登录并确认授权。", "")
		return
	}
	if err != nil {
		d.render(w, http.StatusServiceUnavailable, nil, "暂时无法核验登录状态，请刷新重试。", "")
		return
	}
	d.render(w, http.StatusOK, &user.profile, "", demoLogoutCSRF(cookie.Value))
}

func (d *demo) login(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != d.origin {
		d.render(w, http.StatusForbidden, nil, "请从 Demo 首页发起登录。", "")
		return
	}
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
			fmt.Sprintf("%s。请在 %d 秒后重试。", flowLimit.Error(), flowLimit.retryAfterSeconds), "")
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
	if err != nil || cookieErr != nil || len(query["state"]) != 1 || len(query["iss"]) != 1 || query.Get("iss") != d.issuer {
		d.render(w, http.StatusBadRequest, nil, "登录回调无效，请重新登录。", "")
		return
	}

	flow, err := d.consumeFlow(r.Context(), cookie.Value, query.Get("state"), time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		d.render(w, http.StatusBadRequest, nil, "登录已过期或回调不匹配，请重新登录。", "")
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
		d.render(w, http.StatusBadRequest, nil, "续接会话已变更，请返回首页。", "")
		return
	}
	if query.Has("error") || len(query["code"]) != 1 || query.Get("code") == "" {
		if renewing {
			d.endRenewal(w, r, oldKey)
			return
		}
		d.render(w, http.StatusBadRequest, nil, "登录或授权未完成，请重新登录。", "")
		return
	}

	ctx := oidc.ClientContext(r.Context(), d.client)
	result, err := d.userProfile(ctx, query.Get("code"), flow)
	if err != nil {
		log.Print(err)
		d.render(w, http.StatusBadGateway, nil, "登录校验失败，请重新发起登录。", "")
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
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != d.origin {
		d.render(w, http.StatusForbidden, nil, "请从 Demo 页面退出。", "")
		return
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil {
			d.render(w, http.StatusBadRequest, nil, "表单格式无效。", "")
			return
		}
		if !verifyDemoLogoutCSRF(cookie.Value, r.PostFormValue("csrf")) {
			d.render(w, http.StatusForbidden, nil, "请刷新 Demo 页面后退出。", "")
			return
		}
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			d.databaseError(w, err)
			return
		}
	} else {
		setDemoCookie(w, sessionCookie, "", -1)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func demoLogoutCSRF(sessionValue string) string {
	mac := hmac.New(sha256.New, []byte(sessionValue))
	_, _ = mac.Write([]byte("POST:/logout"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyDemoLogoutCSRF(sessionValue, provided string) bool {
	expected := demoLogoutCSRF(sessionValue)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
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
	now := time.Now()
	if identity.IssuedAt.IsZero() || identity.IssuedAt.After(now.Add(2*time.Minute)) || identity.IssuedAt.Before(now.Add(-time.Hour)) {
		return nil, errors.New("ID Token 签发时间无效")
	}
	if identity.AccessTokenHash != "" && identity.VerifyAccessToken(token.AccessToken) != nil {
		return nil, errors.New("Access Token 与 ID Token 不匹配")
	}
	info, err := d.fetchUserInfo(ctx, token.AccessToken)
	if err != nil || info.Subject != identity.Subject {
		return nil, errors.New("UserInfo 读取失败或账号标识不匹配")
	}
	var identityClaims struct {
		AuthTime int64 `json:"auth_time"`
	}
	if identity.Claims(&identityClaims) != nil {
		return nil, errors.New("读取用户信息失败")
	}
	return &authenticatedUser{
		profile: profile{Username: info.Username, Subject: identity.Subject, Issuer: identity.Issuer, authTime: identityClaims.AuthTime},
		token:   token,
	}, nil
}

//go:embed templates/*.html static/session.js
var pageFS embed.FS

var page = template.Must(template.ParseFS(pageFS, "templates/index.html"))

func (d *demo) render(w http.ResponseWriter, status int, user *profile, message, logoutCSRF string) {
	var buf bytes.Buffer
	data := struct {
		Profile       *profile
		Issuer        string
		Message       string
		PublicAccount demoPublicAccount
		LogoutCSRF    string
	}{user, d.issuer, message, d.publicAccount, logoutCSRF}
	if err := page.Execute(&buf, data); err != nil {
		log.Print("渲染 Demo 页面失败")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (d *demo) databaseError(w http.ResponseWriter, err error) {
	log.Printf("Demo 数据库操作失败：%v", err)
	d.render(w, http.StatusInternalServerError, nil, "暂时无法读取资料，请稍后重试。", "")
}
