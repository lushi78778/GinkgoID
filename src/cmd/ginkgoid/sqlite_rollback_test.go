package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

func TestSQLiteMigrationRollbackExercise(t *testing.T) {
	for _, c := range []struct {
		version string
		key     string
		schema  int
	}{{"v2.0.3", "GINKGOID_TEST_SQLITE_203", 13}, {"v2.0.4", "GINKGOID_TEST_SQLITE_204", 15}, {"v2.2.10", "GINKGOID_TEST_SQLITE_2210", 16}} {
		t.Run(c.version, func(t *testing.T) {
			old := os.Getenv(c.key)
			if old == "" {
				t.Skip("使用 test/ops/sqlite-rollback.sh 构建旧版并运行演练")
			}
			exerciseSQLiteMigrationRollback(t, old, c.schema)
		})
	}
}

func exerciseSQLiteMigrationRollback(t *testing.T, old string, schema int) {
	ctx, root := t.Context(), t.TempDir()
	current, backup, restored := filepath.Join(root, "current"), filepath.Join(root, "backup"), filepath.Join(root, "restore")
	if err := os.Mkdir(current, 0700); err != nil {
		t.Fatal(err)
	}
	const file = "core.db"
	oldCmd := func(dir string, args ...string) (string, error) {
		t.Helper()
		var data strings.Builder
		for key, value := range storageEnv(dir, file) {
			fmt.Fprintf(&data, "%s=%s\n", key, value)
		}
		cfg := filepath.Join(root, "old.conf")
		if err := os.WriteFile(cfg, []byte(data.String()), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, old, args...)
		cmd.Env = append(os.Environ(), "GINKGOID_CONFIG_FILE="+cfg)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	checkOld := func(dir, expected string, shouldStart bool, args ...string) {
		t.Helper()
		out, err := oldCmd(dir, args...)
		if (err == nil) != shouldStart || !strings.Contains(out, expected) {
			t.Fatalf("结构 %d 的旧版 %v: %v\n%s", schema, args, err, out)
		}
	}
	checkOld(current, fmt.Sprintf("结构版本: %d", schema), true, "init")
	token, browser, now := identity.NewBrowserToken(), identity.NewBrowserToken(), time.Now().Unix()
	withStore := func(dir string, fn func(*storage.Store)) {
		t.Helper()
		s, err := storage.Open(ctx, storage.Options{Driver: storage.DriverSQLite, SQLitePath: filepath.Join(dir, file)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := s.Close(ctx); err != nil {
				t.Error(err)
			}
		}()
		fn(s)
	}
	execSQL := func(s *storage.Store, q string, args ...any) {
		t.Helper()
		if _, err := s.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	withStore(current, func(s *storage.Store) {
		execSQL(s, "INSERT INTO users(id,subject,username,username_key,created_at) VALUES(1,?,'fixture','fixture',?)", make([]byte, 16), now)
		execSQL(s, "INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) VALUES(?,?,1,0,'session',?,?)",
			sqliteFixtureDigest(token), sqliteFixtureDigest(browser), now, now+3600)
		if schema == 15 {
			digest := sqliteFixtureDigest("fixture-client")
			execSQL(s, "INSERT INTO clients(client_id,secret_digest,created_at) VALUES('fixture',?,?)", digest, now)
			execSQL(s, "INSERT INTO op_clients(client_id,redirect_uri,logout_uri,introspection,offline) VALUES('fixture','https://rp.example.org/cb','https://rp.example.org/',0,0)")
			execSQL(s, `INSERT INTO op_grants(grant_hash,client_id,user_id,security_version,browser_hash,session_hash,redirect_uri,scope,nonce,rp_state,challenge,auth_time,phase,expires_at)
 VALUES(?,'fixture',1,0,?,?,'https://rp.example.org/cb','openid','','','',?,'issued',?)`,
				digest, sqliteFixtureDigest(browser), sqliteFixtureDigest(token), now, now+3600)
			execSQL(s, `INSERT INTO op_consents(consent_key,user_id,client_id,session_key,scope,policy_version,notice_digest,security_version,accepted_at,expires_at)
 VALUES(?,1,'fixture',?,'openid','privacy-1',?,0,?,?)`, digest, make([]byte, 32), digest, now, now+3600)
		}
	})
	// 所有连接均已关闭。备份与恢复各使用独立数据目录，保留两个时间点供比较。
	if err := os.CopyFS(backup, os.DirFS(current)); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	lookup := envLookup(storageEnv(current, file))
	for _, args := range [][]string{{"migrate", "apply"}, {"doctor"}} {
		if err := run(ctx, args, lookup, strings.NewReader(""), &out); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out.String())
		}
	}
	checkOld(current, "数据库版本高于当前程序", false, "doctor")
	withStore(current, func(s *storage.Store) {
		if schema == 15 {
			for _, table := range []string{"op_grants", "op_consents"} {
				var rev, expires int64
				err := s.QueryRow(ctx, "SELECT authorization_revision,expires_at FROM "+table+" WHERE client_id='fixture'").Scan(&rev, &expires)
				if err != nil || rev != 0 || expires != 0 {
					t.Fatalf("升级前的 %s 应到期且不能纳入新修订: %d %d %v", table, rev, expires, err)
				}
			}
		}
		execSQL(s, "UPDATE users SET security_version=security_version+1 WHERE id=1")
		if _, err := identity.SessionUser(ctx, s, token, browser, now); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("新版库的旧会话应已失效: %v", err)
		}
	})
	if err := os.CopyFS(restored, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	checkOld(restored, "结构校验: 通过", true, "doctor")
	withStore(restored, func(s *storage.Store) {
		var check string
		if err := s.QueryRow(ctx, "PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
			t.Fatalf("备份完整性检查: %q, %v", check, err)
		}
		rows, err := s.Query(ctx, "PRAGMA foreign_key_check")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		if rows.Next() || rows.Err() != nil {
			t.Fatal("备份包含外键错误", rows.Err())
		}
		if id, err := identity.SessionUser(ctx, s, token, browser, now); err != nil || id != 1 {
			t.Fatalf("历史副本应展示旧会话恢复的风险: %d, %v", id, err)
		}
	})
}

func sqliteFixtureDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}
