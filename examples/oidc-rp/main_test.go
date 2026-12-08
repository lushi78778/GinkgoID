package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func TestDemoLogin(t *testing.T) {
	const (
		clientID     = "demo-client"
		clientSecret = "demo-client-secret"
		host         = "rp.localhost:8443"
		redirectURI  = "https://" + host + "/callback"
		subject      = "demo-user-id"
		accessToken  = "demo-access-token"
	)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signingKey := jose.JSONWebKey{Key: key, KeyID: "test-key", Algorithm: string(jose.RS256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signingKey}, nil)
	if err != nil {
		t.Fatal(err)
	}

	type exchange struct{ challenge, idToken string }
	var pending atomic.Pointer[exchange]
	var userInfoSubject atomic.Value
	userInfoSubject.Store(subject)
	op := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "userinfo_endpoint": issuer + "/userinfo",
				"jwks_uri": issuer + "/jwks.json", "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks.json":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{signingKey.Public()}})
		case "/token":
			client, secret, ok := r.BasicAuth()
			request := pending.Load()
			if r.Method != http.MethodPost || !ok || client != clientID || secret != clientSecret ||
				request == nil || r.FormValue("code") != "demo-code" ||
				r.FormValue("redirect_uri") != redirectURI ||
				oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != request.challenge {
				http.Error(w, "invalid exchange", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{
				"token_type": "Bearer", "access_token": accessToken, "id_token": request.idToken,
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer "+accessToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"sub": userInfoSubject.Load(), "preferred_username": "<Demo>",
				"email": "test@example.org",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer op.Close()

	app, err := discover(context.Background(), op.Client(), op.URL, clientID, clientSecret, redirectURI)
	if err != nil {
		t.Fatal(err)
	}
	router := app.routes(host)
	for _, tt := range []struct {
		name, tokenNonce, userInfoSub string
		status                        int
	}{
		{name: "verified user", userInfoSub: subject, status: http.StatusOK},
		{name: "wrong nonce", tokenNonce: "wrong-nonce", userInfoSub: subject, status: http.StatusBadGateway},
		{name: "wrong UserInfo subject", userInfoSub: "other-user", status: http.StatusBadGateway},
	} {
		t.Run(tt.name, func(t *testing.T) {
			userInfoSubject.Store(tt.userInfoSub)
			login := httptest.NewRecorder()
			router.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "https://"+host+"/login", nil))
			if login.Code != http.StatusSeeOther {
				t.Fatalf("login status = %d", login.Code)
			}
			location, err := login.Result().Location()
			if err != nil {
				t.Fatal(err)
			}
			query := location.Query()
			if query.Get("code_challenge_method") != "S256" || query.Get("scope") != "openid profile" ||
				query.Get("redirect_uri") != redirectURI || query.Get("nonce") == "" || query.Get("state") == "" {
				t.Fatal("invalid authorize parameters")
			}
			nonce := query.Get("nonce")
			if tt.tokenNonce != "" {
				nonce = tt.tokenNonce
			}
			idToken, err := jwt.Signed(signer).Claims(map[string]any{
				"iss": op.URL, "sub": subject, "aud": clientID, "nonce": nonce,
				"exp": time.Now().Add(time.Minute).Unix(), "auth_time": time.Now().Unix(),
			}).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			pending.Store(&exchange{challenge: query.Get("code_challenge"), idToken: idToken})
			cookies := login.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatal("invalid flow cookie")
			}

			callback := func(state string) *httptest.ResponseRecorder {
				response := httptest.NewRecorder()
				request := httptest.NewRequest(http.MethodGet, redirectURI+"?code=demo-code&state="+url.QueryEscape(state), nil)
				request.AddCookie(cookies[0])
				router.ServeHTTP(response, request)
				return response
			}
			if response := callback("wrong-state"); response.Code != http.StatusBadRequest {
				t.Fatalf("invalid state status = %d", response.Code)
			}
			response := callback(query.Get("state"))
			if response.Code != tt.status {
				t.Fatalf("callback status = %d, want %d", response.Code, tt.status)
			}
			body := response.Body.String()
			if tt.status == http.StatusOK && (!strings.Contains(body, "&lt;Demo&gt;") ||
				!strings.Contains(body, subject) || !strings.Contains(body, op.URL)) {
				t.Fatal("verified user info missing")
			}
			for _, secret := range []string{clientSecret, idToken, accessToken, "test@example.org"} {
				if strings.Contains(body, secret) {
					t.Fatal("private value present in response")
				}
			}
			if response := callback(query.Get("state")); response.Code != http.StatusBadRequest {
				t.Fatalf("replayed callback status = %d", response.Code)
			}
		})
	}
}
