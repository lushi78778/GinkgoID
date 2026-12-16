package storagetest

import (
	"crypto/sha256"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"testing"
	"time"
)

// Synthetic 在独立测试库登记两个机密客户端和一个已登录账号，不提供生产登记入口。
func Synthetic(t *testing.T, s *storage.Store, token, browser, secret string) {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Exec(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	digest := func(v string) []byte { d := sha256.Sum256([]byte(v)); return d[:] }
	now := time.Now().Unix()
	exec("INSERT INTO users(id,subject,username,username_key,created_at) VALUES(1,?,'sample','sample',?)", []byte("0123456789abcdef"), now)
	exec("INSERT INTO account_policies(user_id,updated_at) VALUES(1,?)", now)
	exec("INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) VALUES(?,?,1,0,'session',?,?)", digest(token), digest(browser), now-10, now+3600)
	for _, id := range []string{"alpha", "beta"} {
		exec("INSERT INTO clients(client_id,secret_digest,created_at) VALUES(?,?,?)", id, digest(secret+id), now)
		exec("INSERT INTO op_clients(client_id,redirect_uri,logout_uri,introspection,offline) VALUES(?,?,?,1,1)", id, "https://"+id+".example.org/cb", "https://"+id+".example.org/logout")
	}
}
