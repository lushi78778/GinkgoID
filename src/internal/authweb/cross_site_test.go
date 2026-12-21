package authweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// TestCrossSite 使用不同站点的两个 HTTPS 回环监听器。只有合成客户端获取测试秘密。
func TestCrossSite(t *testing.T) {
	runTestCrossSiteViewport(t, "390")
}
func TestCrossSiteDesktop(t *testing.T) {
	runTestCrossSiteViewport(t, "1280")
}
func runTestCrossSiteViewport(t *testing.T, width string) {
	t.Setenv("GINKGOID_VIEWPORT", width)
	if os.Getenv("GINKGOID_TEST_BROWSER") != "1" {
		t.Skip("需要 Chromium 和 playwright-core")
	}
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		op := httptest.NewUnstartedServer(nil)
		defer op.Close()
		origin := "https://localhost:" + strings.Split(op.Listener.Addr().String(), ":")[1]
		rp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.Cookies()) != 0 {
				http.Error(w, "cookie", 400)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<main>RP</main>")
		}))
		defer rp.Close()
		a := testApp(t, d, origin, func(context.Context, mailer.Message) error { return nil }).(*handler)
		token, browser, secret := identity.NewBrowserToken(), identity.NewBrowserToken(), identity.NewBrowserToken()
		storagetest.Synthetic(t, a.st, token, browser, secret)
		if _, err := a.st.Exec(ctx, "UPDATE op_clients SET redirect_uri=?,logout_uri=? WHERE client_id='alpha'", rp.URL+"/cb", rp.URL+"/logout"); err != nil {
			t.Fatal(err)
		}
		second, other := identity.NewBrowserToken(), identity.NewBrowserToken()
		th, bh := sha256.Sum256([]byte(second)), sha256.Sum256([]byte(other))
		if _, err := a.st.Exec(ctx, "INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) SELECT ?,?,user_id,security_version,purpose,issued_at,expires_at FROM login_credentials WHERE user_id=1", th[:], bh[:]); err != nil {
			t.Fatal(err)
		}
		protected, protectedBrowser := identity.NewBrowserToken(), identity.NewBrowserToken()
		protectedTokenHash, protectedBrowserHash := sha256.Sum256([]byte(protected)), sha256.Sum256([]byte(protectedBrowser))
		for _, seed := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO users(id,subject,username,username_key,created_at) VALUES(2,?,'protected','protected',?)", []any{[]byte("fedcba9876543210"), time.Now().Unix()}},
			{"INSERT INTO account_policies(user_id,can_edit_identity,updated_at) VALUES(2,0,?)", []any{time.Now().Unix()}},
			{"INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) SELECT ?,?,2,security_version,purpose,issued_at,expires_at FROM login_credentials WHERE token_hash=?", []any{protectedTokenHash[:], protectedBrowserHash[:], th[:]}},
		} {
			if _, err := a.st.Exec(ctx, seed.sql, seed.args...); err != nil {
				t.Fatal(err)
			}
		}
		priv, pub := testPair(t)
		next, nextPub := testPair(t)
		var err error
		a.signing, err = oidc.NewKeySet(priv, [][]byte{nextPub})
		if err != nil {
			t.Fatal(err)
		}
		// 预发布后模拟重启切换签名者。两个不可变实例共享同一测试库，旧公钥继续验签。
		rotated := *a
		rotated.signing, err = oidc.NewKeySet(next, [][]byte{pub})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := a.h.HashContext(ctx, "sample-pass-229")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.st.Exec(ctx, "INSERT INTO user_passwords(user_id,encoded_hash,changed_at) VALUES(1,?,?)", encoded, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err = a.st.Exec(ctx, "INSERT INTO user_emails VALUES(1,?,'sample@example.org','sample@example.org',?)", []byte("1234567890abcdef"), time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		var switched atomic.Bool
		op.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 仅在测试实例中驱动修订切换，浏览器仍通过公开 OIDC 端点观察结果。
			if r.Method == http.MethodPost && r.URL.Path == "/test/advance-authorization-revision" {
				if err := provider.AdvanceAuthorizationRevision(r.Context(), a.st, 2); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if switched.Load() {
				rotated.ServeHTTP(w, r)
				return
			}
			a.ServeHTTP(w, r)
			if r.URL.Path == "/token" {
				switched.Store(true)
			}
		})
		op.StartTLS()
		input, _ := json.Marshal([]string{origin, rp.URL, token, browser, secret + "alpha", second, other, protected, protectedBrowser})
		cmd := chromiumCommand(ctx, "cross_site.cjs")
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("跨站验收失败 %v %s", err, out)
		}
		t.Log(string(out))
	})
}

// TestSigningRetirement 用固定时钟演练退役边界，不缩短运行时的签名或缓存期限。
func TestSigningRetirement(t *testing.T) {
	old, oldPub := testPair(t)
	next, nextPub := testPair(t)
	ring := func(key []byte, extras ...[]byte) *oidc.KeySet {
		t.Helper()
		k, err := oidc.NewKeySet(key, extras)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	const issuer = "https://op.example.org"
	const start = 1800000000
	sign := func(k *oidc.KeySet, now int64) string {
		t.Helper()
		raw, err := k.Sign(oidc.IDClaims{Issuer: issuer, Audience: []string{"alpha"}, Subject: "sample", SID: "test-session", AuthTime: now, Issued: now, Expires: now + 300})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	prepared := ring(old, nextPub)
	overlap := ring(next, oldPub)
	retired := ring(next)
	last := sign(prepared, start+299)
	fresh := sign(overlap, start+580)
	if _, err := overlap.VerifyHint(last, issuer, start+598); err != nil {
		t.Fatal(err)
	}
	if _, err := overlap.VerifyHint(last, issuer, start+599); err == nil {
		t.Fatal("接受已过期旧签名")
	}
	if _, err := retired.VerifyHint(last, issuer, start+598); err == nil {
		t.Fatal("提前退役未暴露验签中断")
	}
	if _, err := retired.VerifyHint(fresh, issuer, start+660); err != nil {
		t.Fatal(err)
	}
	if len(retired.Public.Keys) != 1 || len(overlap.Public.Keys) != 2 {
		t.Fatal("退役后的公钥集合错误")
	}
}

func TestCallbackPreservesQuery(t *testing.T) {
	const uri = "https://rp.example/cb?z=1&a=a%20b&a=x"
	if got := opCallbackURI(uri, "state", map[string][]string{"code": {"ok"}}); got != uri+"&code=ok&state=state" {
		t.Fatal(got)
	}
}
