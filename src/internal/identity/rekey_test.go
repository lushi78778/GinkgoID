package identity

import (
	"bytes"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
	"testing"
	"time"
)

func TestRecoveryAndRekey(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		src, dst := newTestStore(t, d), newTestStore(t, d)
		token, browser := NewBrowserToken(), NewBrowserToken()
		storagetest.Synthetic(t, src, token, browser, NewBrowserToken())
		old, next, archive := bytes.Repeat([]byte{1}, 32), testCodeKey(), bytes.Repeat([]byte{3}, 32)
		m, _ := NewMFA(old)
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := src.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec("INSERT INTO user_roles VALUES(1,'admin',1,NULL)")
		exec("INSERT INTO user_passwords VALUES(1,'historical',1)")
		for i := int64(1); i <= 65; i++ {
			if i > 1 {
				exec("INSERT INTO users(id,subject,username,username_key,created_at) VALUES(?,?,?,?,1)", i, []byte(NewBrowserToken()[:16]), "test", NewBrowserToken())
			}
			sealed := m.box.Seal(nil, nil, bytes.Repeat([]byte{7}, 20), factorProof{id: i}.secretAAD())
			exec("INSERT INTO login_totp(user_id,sealed_secret,last_step,failures,retry_at) VALUES(?,?,1,0,0)", i, sealed)
		}
		data, err := storage.Backup(ctx, src, archive, KeyReference(old))
		if err != nil {
			t.Fatal(err)
		}
		// 这些后续变化不会出现在快照里。还原不得把旧管理员、旧密码或已删除主体恢复为可登录状态。
		exec("DELETE FROM user_roles")
		exec("INSERT INTO user_roles VALUES(2,'admin',2,NULL)")
		exec("UPDATE user_passwords SET encoded_hash='changed' WHERE user_id=1")
		exec("UPDATE users SET status='deleted' WHERE id=3")
		r, err := RotateFactors(ctx, src, old, next, true, 1)
		if err != nil || r.Old != 1 || r.New != 64 {
			t.Fatal(r, err)
		}
		if CheckOfflineState(ctx, src, old, "") == nil {
			t.Fatal("混合期允许启动")
		}
		if _, err := RotateFactors(ctx, src, old, archive, true, 0); err == nil {
			t.Fatal("错误目标密钥续跑")
		}
		r, err = RotateFactors(ctx, src, old, next, true, 0)
		if err != nil || r.Old != 0 || r.New != 65 {
			t.Fatal(r, err)
		}
		if CheckOfflineState(ctx, src, old, "") == nil || CheckOfflineState(ctx, src, next, "") != nil {
			t.Fatal("旧配置仍可启动")
		}
		r, err = RotateFactors(ctx, src, old, next, false, 0)
		if err != nil || r.Old != 0 || r.New != 65 {
			t.Fatal(r, err)
		}
		if _, err = storage.OpenSnapshot(data, next); err == nil {
			t.Fatal("错误备份密钥")
		}
		bad := bytes.Clone(data)
		bad[len(bad)-1] ^= 1
		if _, err = storage.OpenSnapshot(bad, archive); err == nil {
			t.Fatal("篡改未识别")
		}
		snap, plan, err := storage.RecoveryPlan(ctx, dst, data, archive)
		if err != nil || snap.KeyRef != KeyReference(old) || len(snap.Tables["login_totp"]) != 65 {
			t.Fatal(err)
		}
		if _, ok := snap.Tables["login_credentials"]; ok {
			t.Fatal("备份包含会话表")
		}
		if err = storage.ApplyRecovery(ctx, dst, data, archive, "wrong"); err == nil {
			t.Fatal("错误计划")
		}
		for range 2 {
			if err = storage.ApplyRecovery(ctx, dst, data, archive, plan); err != nil {
				t.Fatal(err)
			}
		}
		if CheckOfflineState(ctx, dst, next, "") == nil || CheckOfflineState(ctx, dst, next, plan) != nil {
			t.Fatal("隔离失效")
		}
		if _, err := SessionUser(ctx, dst, token, browser, time.Now().Unix()); err == nil {
			t.Fatal("旧会话复活")
		}
		for _, table := range []string{"login_credentials", "login_totp", "user_passwords", "user_roles", "op_tokens", "privacy_outbox"} {
			var n int
			if err := dst.QueryRow(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil || n != 0 {
				t.Fatal(table, n, err)
			}
		}
		if err := dst.WithTx(ctx, func(tx *storage.Store) error { return setStatus(ctx, tx, 1, StatusDisabled, StatusActive) }); err != ErrForbidden {
			t.Fatal("历史主体可直接启用", err)
		}
		if VerifyFactorKey(ctx, src, old) == nil || VerifyFactorKey(ctx, src, next) != nil {
			t.Fatal("未识别退役密钥")
		}
		var n int
		if err := dst.QueryRow(ctx, "SELECT COUNT(*) FROM users WHERE status='disabled'").Scan(&n); err != nil || n != 65 {
			t.Fatal(n, err)
		}
		// 先创建恢复后的新管理员。只有验过强认证且重新备份成功后才允许公开启动。
		now := time.Now().Unix()
		h := testHasher(t)
		admin, _ := bootstrapPasswordAdmin(t, dst, h, "newowner", "newowner@example.org", now-60)
		enrolled := enrollTestFactor(t, dst, h, admin.Username, "admin-password-123", now-60)
		b := NewBrowserToken()
		first, err := LoginPassword(ctx, dst, h, admin.Username, "admin-password-123", "src", b, now)
		if err != nil {
			t.Fatal(err)
		}
		targetMFA, _ := NewMFA(next)
		if _, err := targetMFA.VerifyTOTP(ctx, dst, first.Token, b, enrollmentCode(t, enrolled, now), atUnix(now)); err != nil {
			t.Fatal(err)
		}
		failure := errors.New("磁盘中断")
		if err := ConfirmRecovery(ctx, dst, next, plan, func() error { return failure }); !errors.Is(err, failure) || CheckOfflineState(ctx, dst, next, "") == nil {
			t.Fatal(err)
		}
		// 模拟慢盘写完备份时，验证窗口恰好结束。恢复库必须保持隔离，保留核对入口。
		if err := ConfirmRecovery(ctx, dst, next, plan, func() error {
			_, err := dst.Exec(ctx, "UPDATE login_credentials SET issued_at=? WHERE user_id=? AND purpose='session'", now-300, admin.ID)
			return err
		}); err == nil || CheckOfflineState(ctx, dst, next, "") == nil {
			t.Fatal("过期的隔离验证仍然放行", err)
		}
		if _, err := dst.Exec(ctx, "UPDATE login_credentials SET issued_at=? WHERE user_id=? AND purpose='session'", now, admin.ID); err != nil {
			t.Fatal(err)
		}
		if err := ConfirmRecovery(ctx, dst, next, plan, func() error { _, err := storage.Backup(ctx, dst, archive, KeyReference(next)); return err }); err != nil {
			t.Fatal(err)
		}
		if err := CheckOfflineState(ctx, dst, next, ""); err != nil {
			t.Fatal(err)
		}
		if err := dst.QueryRow(ctx, "SELECT COUNT(*) FROM login_credentials").Scan(&n); err != nil || n != 0 {
			t.Fatal(n, err)
		}

	})
}
