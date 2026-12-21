package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// 从实际授权入口签发，只有时间推进和绕过门户直接改库的异常状态才人工构造。
func TestTokenFamilyBoundaries(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, s := t.Context(), storagetest.Open(t, d)
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		rand := identity.NewBrowserToken
		b := identity.Operator{Token: rand(), Browser: rand()}
		secret, verifier := rand(), rand()
		storagetest.Synthetic(t, s, b.Token, b.Browser, secret)
		c, err := Authenticate(ctx, s, "alpha", secret+"alpha")
		if err != nil {
			t.Fatal(err)
		}
		// 模拟 HTTP 入口验证后客户端已不存在。锁未命中也应返回领域错误。
		missing := Request{Client: "gone", Redirect: "https://gone.example.org/cb", Scope: "openid", Challenge: oidc.ComputeS256Challenge(verifier)}
		if _, err := Start(ctx, s, missing, b); !errors.Is(err, ErrClient) {
			t.Errorf("获取客户端锁时记录已被清理，应返回 ErrClient，实际为 %v", err)
		}
		code := func(scope string) string {
			t.Helper()
			req := Request{Client: c.ID, Redirect: c.Redirect, Scope: scope, Challenge: oidc.ComputeS256Challenge(verifier)}
			h, err := startInteractive(ctx, s, req, b)
			if err != nil {
				t.Fatal(err)
			}
			r, err := Decide(ctx, s, b, h, "allow", "policy")
			if err != nil || r.Code == "" {
				t.Fatal("授权失败", err)
			}
			return r.Code
		}
		issue := func(scope string) Tokens {
			t.Helper()
			tokens, err := Exchange(ctx, s, c, code(scope), c.Redirect, verifier)
			if err != nil {
				t.Fatal(err)
			}
			return tokens
		}
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := s.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		check := func(raw string, valid bool) {
			t.Helper()
			for _, caller := range []*Client{nil, &c} {
				_, err := Inspect(ctx, s, raw, caller)
				if valid && err != nil || !valid && !errors.Is(err, ErrGrant) {
					t.Errorf("UserInfo 与内省预期有效=%t，实际错误 %v", valid, err)
				}
			}
		}
		const offline = "openid offline_access"
		if d == storage.DriverMySQL {
			// 持有另一族的真实签发锁时，同一用户同一客户端仍能完成换码与刷新。
			first, second := code(offline), code(offline)
			var family []byte
			if err := s.QueryRow(ctx, "SELECT grant_hash FROM op_grants WHERE code_hash=?", hash(first)).Scan(&family); err != nil {
				t.Fatal(err)
			}
			limited, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			err := s.WithTx(limited, func(tx *storage.Store) error {
				if err := tx.LockIssuance(limited, 1, c.ID, family); err != nil {
					return err
				}
				// 另一个事务必须无法取得三行的排他锁，避免漏锁却通过并行测试。
				for _, probe := range []struct {
					sql string
					key any
				}{
					{"SELECT 1 FROM users WHERE id=? FOR UPDATE NOWAIT", 1},
					{"SELECT 1 FROM clients WHERE client_id=? FOR UPDATE NOWAIT", c.ID},
					{"SELECT 1 FROM op_grants WHERE grant_hash=? FOR UPDATE NOWAIT", family},
				} {
					err := s.WithTx(limited, func(other *storage.Store) error {
						var n int
						return other.QueryRow(limited, probe.sql, probe.key).Scan(&n)
					})
					var conflict *mysql.MySQLError
					if !errors.As(err, &conflict) || conflict.Number != 3572 {
						t.Errorf("签发期间应阻止排他修改 %s: %v", probe.sql, err)
					}
				}
				pair, err := Exchange(limited, s, c, second, c.Redirect, verifier)
				if err != nil {
					return err
				}
				_, err = Refresh(limited, s, c, pair.Refresh)
				return err
			})
			if err != nil {
				t.Fatal("不同授权族不应互相阻塞", err)
			}
		}
		kept := issue(offline)
		// 账号中心收到大小写不同的编号时，不能误撤另一个精确登记的客户端。
		if err := Withdraw(ctx, s, b, strings.ToUpper(c.ID)); err != nil {
			t.Fatal(err)
		}
		check(kept.Access, true)
		kept = issue(offline)
		pending := code("openid")
		exec("UPDATE op_clients SET redirect_uri=? WHERE client_id=?", strings.TrimSuffix(c.Redirect, "cb")+"CB", c.ID)
		check(kept.Access, false)
		if _, err := Exchange(ctx, s, c, pending, c.Redirect, verifier); !errors.Is(err, ErrGrant) {
			t.Error("回调已改变，旧码仍可换取令牌", err)
		}
		if _, err := Refresh(ctx, s, c, kept.Refresh); !errors.Is(err, ErrGrant) {
			t.Error("回调已改变，旧授权仍可刷新", err)
		}
		exec("UPDATE op_clients SET redirect_uri=? WHERE client_id=?", c.Redirect, c.ID)
		// 让族期限早于单枚令牌期限，检查响应和持久化的两个后继都不突破族上限。
		short := issue(offline)
		until := time.Now().Unix() + 120
		exec("UPDATE op_grants SET expires_at=? WHERE grant_hash=(SELECT grant_hash FROM op_tokens WHERE token_hash=?)", until, hash(short.Access))
		last, err := Refresh(ctx, s, c, short.Refresh)
		if err != nil || last.Expires > 120 || last.Expires <= 0 {
			t.Fatal("刷新未裁剪有效期", err)
		}
		var count int
		if err := s.QueryRow(ctx, "SELECT COUNT(*) FROM op_tokens WHERE token_hash IN (?,?) AND expires_at=?", hash(last.Access), hash(last.Refresh), until).Scan(&count); err != nil || count != 2 {
			t.Fatal("两个后继都应止于授权族到期时间", err)
		}
		// 两种提交顺序都允许。撤销完成时，同一族的访问和刷新凭据必须全部失效。
		for _, byRefresh := range []bool{false, true} {
			pair := issue(offline)
			target := pair.Access
			if byRefresh {
				target = pair.Refresh
			}
			raceCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			start := make(chan struct{})
			revoked := make(chan error, 1)
			go func() { <-start; revoked <- Revoke(raceCtx, s, c, target) }()
			close(start)
			child, refreshErr := Refresh(raceCtx, s, c, pair.Refresh)
			revokeErr := <-revoked
			cancel()
			if revokeErr != nil || refreshErr != nil && !errors.Is(refreshErr, ErrGrant) {
				t.Fatal("并发撤销与刷新", revokeErr, refreshErr)
			}
			check(pair.Access, false)
			if refreshErr == nil {
				check(child.Access, false)
				if _, err := Refresh(ctx, s, c, child.Refresh); !errors.Is(err, ErrGrant) {
					t.Fatal("并发产生的后继仍能刷新", err)
				}
			}
			if err := Revoke(ctx, s, c, target); err != nil {
				t.Fatal("重复撤销应幂等", err)
			}
			check(last.Access, true)
		}
		online, background := issue("openid"), issue(offline)
		expired := issue(offline)
		hint := expired.claims
		hint.Expires = time.Now().Unix() + 300
		if err := EndSession(ctx, s, b, hint, c.Logout, false); err != nil {
			t.Fatal(err)
		}
		exec("UPDATE op_grants SET expires_at=? WHERE grant_hash=(SELECT grant_hash FROM op_tokens WHERE token_hash=?)", time.Now().Unix(), hash(expired.Access))
		if err := EndSession(ctx, s, b, hint, c.Logout, false); !errors.Is(err, ErrGrant) {
			t.Error("到期授权仍接受退出提示", err)
		}
		if err := EndSession(ctx, s, b, hint, c.Logout, true); !errors.Is(err, ErrGrant) {
			t.Fatal("过期退出提示不得清除当前会话", err)
		}
		check(online.Access, true)
		check(expired.Access, false)
		if _, err := Refresh(ctx, s, c, expired.Refresh); !errors.Is(err, ErrGrant) {
			t.Error("授权族到期后仍可刷新", err)
		}
		// 模拟不合法的历史范围，SQL 通配符或大小写折叠均不能赋予离线权限。
		broken := issue(offline)
		exec("UPDATE op_grants SET scope='openid offlineXaccess' WHERE grant_hash=(SELECT grant_hash FROM op_tokens WHERE token_hash=?)", hash(broken.Access))
		exec("UPDATE login_credentials SET expires_at=? WHERE token_hash=?", time.Now().Unix(), hash(b.Token))
		check(online.Access, false)
		check(broken.Access, false)
		check(background.Access, true)
		next, err := Refresh(ctx, s, c, background.Refresh)
		if err != nil || next.Refresh == "" {
			t.Fatal("自然过期后离线授权应可刷新", err)
		}
		if err := identity.LogoutBrowser(ctx, s, b.Browser); err != nil {
			t.Fatal(err)
		}
		check(background.Access, false)
		check(next.Access, false)
		if _, err := Refresh(ctx, s, c, next.Refresh); !errors.Is(err, ErrGrant) {
			t.Error("主动退出后仍可刷新", err)
		}
	})
}
