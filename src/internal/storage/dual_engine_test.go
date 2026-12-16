package storage

// 双库纵向原型：用“同一个邮箱只能注册一次”和“同一授权码只能核销一次”验证两种真实引擎的
// 事务、唯一冲突、条件更新与并发语义。这是 2.0 方案 13.1 要求最先验证的技术假设。

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

var errEmailTaken = errors.New("邮箱已被占用")

// registerEmail 在单事务内创建用户与已验证邮箱。唯一冲突映射为 errEmailTaken。
func registerEmail(ctx context.Context, st *Store, username, email string) error {
	name, err := model.NormalizeUsername(username)
	if err != nil {
		return err
	}
	addr, _, err := model.NormalizeEmail(email)
	if err != nil {
		return err
	}
	addressKey := strings.ToLower(addr)
	subject := make([]byte, 16)
	binding := make([]byte, 16)
	if _, err := rand.Read(subject); err != nil {
		return err
	}
	if _, err := rand.Read(binding); err != nil {
		return err
	}
	now := fixedNow().Unix()
	err = st.WithTx(ctx, func(tx *Store) error {
		res, err := tx.exec.ExecContext(ctx,
			`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, ?)`,
			subject, name, name, now)
		if err != nil {
			return err
		}
		userID, err := res.LastInsertId()
		if err != nil {
			return err
		}
		_, err = tx.exec.ExecContext(ctx,
			`INSERT INTO user_emails(user_id, binding_id, address, address_key, verified_at) VALUES(?, ?, ?, ?, ?)`,
			userID, binding, addr, addressKey, now)
		return err
	})
	if errors.Is(err, ErrConflict) {
		return errEmailTaken
	}
	return err
}

// consumeCode 以条件更新核销授权码，返回是否由本次调用成功核销。
func consumeCode(ctx context.Context, st *Store, digest [32]byte, now int64) (bool, error) {
	var consumed bool
	err := st.WithTx(ctx, func(tx *Store) error {
		res, err := tx.exec.ExecContext(ctx,
			`UPDATE authorization_codes SET used_at = ? WHERE digest = ? AND used_at IS NULL AND invalidated_at IS NULL AND expires_at > ?`,
			now, digest[:], now)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		consumed = n == 1
		return nil
	})
	return consumed, err
}

func seedAuthorizationCode(t *testing.T, st *Store, clientID string, digest [32]byte, createdAt, expiresAt int64) {
	t.Helper()
	ctx := context.Background()
	now := fixedNow().Unix()
	owner := "owner-" + clientID
	subject := sha256.Sum256([]byte("subject-" + owner))
	err := st.WithTx(ctx, func(tx *Store) error {
		if _, err := tx.exec.ExecContext(ctx,
			`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, ?)`,
			subject[:16], owner, owner, now); err != nil {
			return err
		}
		if _, err := tx.exec.ExecContext(ctx,
			`INSERT INTO clients(client_id, secret_digest, created_at) VALUES(?, ?, ?)`,
			clientID, make([]byte, 32), now); err != nil {
			return err
		}
		var userID int64
		if err := tx.read().QueryRowContext(ctx, `SELECT id FROM users WHERE username_key = ?`, owner).Scan(&userID); err != nil {
			return err
		}
		_, err := tx.exec.ExecContext(ctx,
			`INSERT INTO authorization_codes(digest, client_id, user_id, redirect_uri, scope, pkce_challenge, created_at, expires_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			digest[:], clientID, userID, "https://rp.example.org/callback", "openid profile", strings.Repeat("A", 43), createdAt, expiresAt)
		return err
	})
	if err != nil {
		t.Fatalf("准备授权码失败: %v", err)
	}
}

func TestDualEngine_EmailRegistersOnce(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}

		if err := registerEmail(ctx, st, "alice", "Alice@Example.ORG"); err != nil {
			t.Fatalf("首次注册失败: %v", err)
		}
		// 大小写不同的同一地址在规范化后必须命中唯一键。
		if err := registerEmail(ctx, st, "alice2", "alice@example.org"); !errors.Is(err, errEmailTaken) {
			t.Fatalf("重复邮箱应返回 errEmailTaken，实际 %v", err)
		}

		// 并发注册同一邮箱：只允许一个成功。
		const workers = 8
		var success atomic.Int64
		var wg sync.WaitGroup
		errs := make([]error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				name := "user" + string(rune('a'+idx))
				err := registerEmail(ctx, st, name, "shared@example.org")
				if err == nil {
					success.Add(1)
				}
				errs[idx] = err
			}(i)
		}
		wg.Wait()
		if success.Load() != 1 {
			t.Fatalf("并发注册同一邮箱应恰好成功一次，实际 %d，错误: %v", success.Load(), errs)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, errEmailTaken) {
				t.Fatalf("并发失败方应得到邮箱占用错误，实际 %v", err)
			}
		}
		var users, emails int
		if err := st.read().QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if err := st.read().QueryRowContext(ctx, `SELECT COUNT(*) FROM user_emails`).Scan(&emails); err != nil {
			t.Fatal(err)
		}
		if users != 2 || emails != 2 {
			t.Fatalf("最终应只有两个账号与两个邮箱绑定: users=%d emails=%d", users, emails)
		}
	})
}

func TestDualEngine_AuthorizationCodeConsumesOnce(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		now := fixedNow().Unix()
		digest := sha256.Sum256([]byte("authorization-code-1"))
		seedAuthorizationCode(t, st, "client-1", digest, now, now+60)

		// 并发核销：条件更新只允许一个请求命中。
		const workers = 8
		var consumed atomic.Int64
		var wg sync.WaitGroup
		errs := make([]error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ok, err := consumeCode(ctx, st, digest, now)
				if err != nil {
					errs[idx] = err
					return
				}
				if ok {
					consumed.Add(1)
				}
			}(i)
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("并发核销出现非预期错误: %v", err)
			}
		}
		if consumed.Load() != 1 {
			t.Fatalf("同一授权码应恰好核销一次，实际 %d", consumed.Load())
		}
		var usedAt *int64
		if err := st.read().QueryRowContext(ctx, `SELECT used_at FROM authorization_codes WHERE digest = ?`, digest[:]).Scan(&usedAt); err != nil {
			t.Fatal(err)
		}
		if usedAt == nil || *usedAt != now {
			t.Fatalf("used_at 应记录核销时间: %v", usedAt)
		}

		// 已过期的码不可核销；被撤销的码不可核销。
		expiredDigest := sha256.Sum256([]byte("authorization-code-expired"))
		seedAuthorizationCode(t, st, "client-2", expiredDigest, now-120, now-1)
		if ok, err := consumeCode(ctx, st, expiredDigest, now); err != nil || ok {
			t.Fatalf("过期授权码不应核销成功: ok=%v err=%v", ok, err)
		}
		if err := st.WithTx(ctx, func(tx *Store) error {
			_, err := tx.exec.ExecContext(ctx, `UPDATE authorization_codes SET invalidated_at = ? WHERE digest = ?`, now, expiredDigest[:])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if ok, err := consumeCode(ctx, st, expiredDigest, now); err != nil || ok {
			t.Fatalf("已撤销授权码不应核销成功: ok=%v err=%v", ok, err)
		}
	})
}
