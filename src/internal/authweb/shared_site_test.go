package authweb

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// TestSharedSiteBrowser 在隔离环境登记两个启用客户端，真实登录无个人邮箱的共享账号。
func TestSharedSiteBrowser(t *testing.T) {
	if os.Getenv("GINKGOID_TEST_BROWSER") != "1" {
		t.Skip("需本地 Playwright 和 Chromium")
	}
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		op := httptest.NewUnstartedServer(nil)
		defer op.Close()
		origin := "https://localhost:" + strings.Split(op.Listener.Addr().String(), ":")[1]
		a := testApp(t, d, origin, func(context.Context, mailer.Message) error { return nil }).(*handler)
		secret := identity.NewBrowserToken()
		storagetest.Synthetic(t, a.st, identity.NewBrowserToken(), identity.NewBrowserToken(), secret)
		rp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<main>RP</main>")
		}))
		defer rp.Close()
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := a.st.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec("UPDATE op_clients SET redirect_uri=?,logout_uri=? WHERE client_id='alpha'", rp.URL+"/alpha", rp.URL+"/logout")
		exec("UPDATE op_clients SET redirect_uri=?,logout_uri=? WHERE client_id='beta'", rp.URL+"/beta", rp.URL+"/logout")
		exec("UPDATE account_policies SET can_edit_identity=0,can_bind_external=0,can_close_account=0,can_export_data=0,client_mode='allowlist' WHERE user_id=1")
		exec("INSERT INTO account_allowed_clients(user_id,client_id,created_at) VALUES(1,'alpha',?)", time.Now().Unix())
		password := "test-public-demo-123"
		hash, err := a.h.HashContext(ctx, password)
		if err != nil {
			t.Fatal(err)
		}
		exec("INSERT INTO user_passwords(user_id,encoded_hash,changed_at) VALUES(1,?,?)", hash, time.Now().Unix())
		key, _ := testPair(t)
		a.signing, err = oidc.NewKeySet(key, nil)
		if err != nil {
			t.Fatal(err)
		}
		op.Config.Handler = a
		op.StartTLS()
		input, _ := json.Marshal([]string{origin, rp.URL, secret + "alpha", password})
		cmd := chromiumCommand(ctx, "shared_site.cjs")
		cmd.Stdin = bytes.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("共享账号浏览器验收失败: %v %s", err, out)
		} else {
			t.Log(string(out))
		}
	})
}
