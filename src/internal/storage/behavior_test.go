package storage

// 双库行为契约测试（DB05）：大小写与二进制唯一键、Unicode 文本、边界时间与更新行数语义。
// 同样输入在 SQLite 与 MySQL 8.4 上必须产生同样的业务结果；引擎间的已知差异显式固化，避免业务依赖。

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestDualEngine_BinaryKeysAndUnicode(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		insert := func(subject byte, username, key string) error {
			return st.WithTx(ctx, func(tx *Store) error {
				_, err := tx.Exec(ctx,
					`INSERT INTO users(subject, username, username_key, created_at) VALUES(?, ?, ?, 1)`,
					bytes.Repeat([]byte{subject}, 16), username, key)
				return err
			})
		}
		// username_key 按字节精确比较：大小写不同的键是两个不同值，应用层负责规范化后再写入。
		if err := insert(1, "alice", "alice"); err != nil {
			t.Fatalf("写入小写键失败: %v", err)
		}
		if err := insert(2, "ALICE", "ALICE"); err != nil {
			t.Fatalf("大小写不同的二进制键应可共存: %v", err)
		}
		if err := insert(3, "alice2", "alice"); !errors.Is(err, ErrConflict) {
			t.Fatalf("重复的二进制键应冲突，实际 %v", err)
		}

		// 人类可读文本支持完整 Unicode（含 4 字节字符），MySQL 需为 utf8mb4。
		display := "用户😀测试"
		if err := insert(4, display, "unicode-key"); err != nil {
			t.Fatalf("写入 Unicode 文本失败: %v", err)
		}
		var got string
		if err := st.QueryRow(ctx, `SELECT username FROM users WHERE username_key = ?`, "unicode-key").Scan(&got); err != nil || got != display {
			t.Fatalf("Unicode 文本往返不一致: got=%q err=%v", got, err)
		}
	})
}

func TestDualEngine_TimeBoundaries(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		if _, err := st.Exec(ctx, `INSERT INTO users(subject, username, username_key, created_at) VALUES(?, 'owner', 'owner', 1)`, bytes.Repeat([]byte{9}, 16)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, `INSERT INTO clients(client_id, secret_digest, created_at) VALUES('c1', ?, 1)`, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		insertCode := func(digest byte, createdAt, expiresAt int64) error {
			return st.WithTx(ctx, func(tx *Store) error {
				_, err := tx.Exec(ctx, `INSERT INTO authorization_codes(digest, client_id, user_id, redirect_uri, scope, pkce_challenge, created_at, expires_at)
					VALUES(?, 'c1', 1, 'https://rp.example.org/cb', 'openid', ?, ?, ?)`,
					bytes.Repeat([]byte{digest}, 32), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", createdAt, expiresAt)
				return err
			})
		}
		// 边界：到期时间必须严格晚于创建时间，等于时两种引擎都拒绝。
		if err := insertCode(1, 1000, 1000); !errors.Is(err, ErrConstraint) {
			t.Fatalf("expires_at 等于 created_at 应触发约束，实际 %v", err)
		}
		// 超出 32 位范围的 Unix 秒（2100-01-01）必须完整往返。
		const year2100 = int64(4102444800)
		if err := insertCode(2, 1000, year2100); err != nil {
			t.Fatalf("写入大时间戳失败: %v", err)
		}
		var expires int64
		if err := st.QueryRow(ctx, `SELECT expires_at FROM authorization_codes WHERE digest = ?`, bytes.Repeat([]byte{2}, 32)).Scan(&expires); err != nil || expires != year2100 {
			t.Fatalf("大时间戳往返不一致: got=%d err=%v", expires, err)
		}
	})
}

// TestDualEngine_UpdateRowsContract 固化两个引擎对“更新为相同值”的行数差异。
// SQLite 返回匹配行数，MySQL 默认返回实际变更行数（ClientFoundRows=false）。因此业务更新必须实际改变值
// （推进版本号或写入时间），不能依赖相同值更新返回 1。
func TestDualEngine_UpdateRowsContract(t *testing.T) {
	eachDriver(t, func(t *testing.T, driver Driver) {
		ctx := context.Background()
		st := openTestStore(t, driver)
		if err := Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}
		if _, err := st.Exec(ctx, `INSERT INTO clients(client_id, secret_digest, status, created_at) VALUES('c1', ?, 'active', 100)`, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		rowsAffected := func(query string, args ...any) int64 {
			t.Helper()
			var n int64
			if err := st.WithTx(ctx, func(tx *Store) error {
				res, err := tx.Exec(ctx, query, args...)
				if err != nil {
					return err
				}
				n, err = res.RowsAffected()
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return n
		}
		same := rowsAffected(`UPDATE clients SET status = 'active' WHERE client_id = 'c1'`)
		wantSame := int64(1)
		if driver == DriverMySQL {
			wantSame = 0
		}
		if same != wantSame {
			t.Fatalf("%s 相同值更新行数契约不符: got=%d want=%d", driver, same, wantSame)
		}
		if n := rowsAffected(`UPDATE clients SET status = 'paused' WHERE client_id = 'c1'`); n != 1 {
			t.Fatalf("%s 实际变更应返回 1 行，实际 %d", driver, n)
		}
		// 递增写法在两库都返回 1，业务更新优先采用这种必变写法。
		if n := rowsAffected(`UPDATE clients SET created_at = created_at + 1 WHERE client_id = 'c1'`); n != 1 {
			t.Fatalf("%s 递增更新应返回 1 行，实际 %d", driver, n)
		}
	})
}
