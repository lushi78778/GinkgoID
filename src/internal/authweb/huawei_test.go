package authweb

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

type huaweiTransport struct {
	key              *rsa.PrivateKey
	callback         string
	mu               sync.Mutex
	nonce, challenge string
}

func newHuaweiTransport(t *testing.T) *huaweiTransport {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &huaweiTransport{key: key, callback: "https://id.example.org/auth/huawei/callback"}
}

func (h *huaweiTransport) start(q url.Values) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nonce, h.challenge = q.Get("nonce"), q.Get("code_challenge")
}

func (h *huaweiTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "oauth-login.cloud.huawei.com" {
		return nil, fmt.Errorf("unexpected Huawei upstream")
	}
	var document any
	switch r.URL.Path {
	case "/oauth2/v3/token":
		h.mu.Lock()
		nonce, challenge := h.nonce, h.challenge
		h.mu.Unlock()
		verifier := r.PostFormValue("code_verifier")
		digest := sha256.Sum256([]byte(verifier))
		if r.Method != http.MethodPost || r.PostFormValue("grant_type") != "authorization_code" ||
			r.PostFormValue("redirect_uri") != h.callback ||
			r.PostFormValue("code") != "mock" || r.PostFormValue("client_id") != "demo" ||
			r.PostFormValue("client_secret") != "demo-secret" ||
			challenge != base64.RawURLEncoding.EncodeToString(digest[:]) {
			return nil, fmt.Errorf("unexpected Huawei token request")
		}
		now := time.Now().Unix()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": "https://accounts.huawei.com", "sub": "MDEFakeHuaweiUnionIDaB12",
			"aud": "demo", "iat": now, "exp": now + 60, "nonce": nonce,
		})
		token.Header["kid"] = "test-key"
		raw, err := token.SignedString(h.key)
		if err != nil {
			return nil, err
		}
		document = map[string]string{"access_token": "test-only", "id_token": raw}
	case "/oauth2/v3/certs":
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			return nil, fmt.Errorf("unexpected Huawei key request")
		}
		key := h.key.PublicKey
		encode := base64.RawURLEncoding.EncodeToString
		document = map[string][]map[string]string{"keys": {{
			"kid": "test-key", "kty": "RSA", "use": "sig",
			"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes()),
		}}}
	default:
		return nil, fmt.Errorf("unexpected Huawei endpoint")
	}
	body, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header)}, nil
}

// 使用真实浏览器执行跨站回跳，华为授权页和换码端点均由测试隔离。
func TestChromiumHuawei(t *testing.T) {
	if os.Getenv("GINKGOID_TEST_BROWSER") != "1" {
		t.Skip("需本地 Playwright 和 Chromium")
	}
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		srv := httptest.NewUnstartedServer(nil)
		defer srv.Close()
		origin := "https://localhost:" + strings.Split(srv.Listener.Addr().String(), ":")[1]
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		cmd := chromiumCommand(ctx, "huawei.cjs", origin)
		pipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pipe.Close()

		cfg, err := config.CoreBrowserConfig(func(name string) (string, bool) {
			settings := map[string]string{
				"GINKGOID_HUAWEI_CLIENT_ID": "demo", "GINKGOID_HUAWEI_CLIENT_SECRET": "demo-secret",
				"GINKGOID_ALLOW_REGISTRATION": "true",
			}
			value, ok := settings[name]
			return value, ok
		})
		if err != nil {
			t.Fatal(err)
		}
		codePattern := regexp.MustCompile("[0-9]{8}")
		app := configuredApp(t, d, origin, cfg, func(_ context.Context, msg mailer.Message) error {
			_, err := fmt.Fprintln(pipe, codePattern.FindString(msg.Body))
			return err
		})

		mock := newHuaweiTransport(t)
		mock.callback = origin + "/auth/huawei/callback"
		original := http.DefaultTransport
		http.DefaultTransport = mock
		defer func() { http.DefaultTransport = original }()
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			app.ServeHTTP(w, r)
			if strings.HasPrefix(w.Header().Get("Location"), "https://oauth-login.cloud.huawei.com/oauth2/v3/authorize?") {
				u, err := url.Parse(w.Header().Get("Location"))
				if err == nil {
					mock.start(u.Query())
				}
			}
		})
		srv.StartTLS()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Chromium 华为登录验收失败 %v\n%s", err, output)
		} else {
			t.Log(string(output))
		}
	})
}
