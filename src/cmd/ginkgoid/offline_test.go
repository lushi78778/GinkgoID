package main

import (
	"bytes"
	"encoding/base64"
	"github.com/lushi78778/GinkgoID/src/internal/storage/mysqltest"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineCommands(t *testing.T) {
	for _, driver := range []string{"sqlite", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			mk := func() map[string]string {
				dir := t.TempDir()
				env := storageEnv(dir, "db.sqlite")
				if driver == "mysql" {
					dsn, ca := mysqltest.Database(t)
					delete(env, "GINKGOID_SQLITE_PATH")
					env["GINKGOID_DB_DRIVER"] = driver
					for k, v := range map[string][]byte{"GINKGOID_MYSQL_DSN_FILE": []byte(dsn), "GINKGOID_MYSQL_TLS_CA_FILE": ca} {
						env[k] = filepath.Join(dir, k)
						if err := os.WriteFile(env[k], v, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				for i, k := range []string{"GINKGOID_MFA_KEY_B64", "GINKGOID_BACKUP_KEY_B64", "GINKGOID_NEXT_MFA_KEY_B64"} {
					env[k] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32))
				}
				if err := runInit(ctx, nil, envLookup(env), io.Discard); err != nil {
					t.Fatal(err)
				}
				return env
			}
			src, dst := mk(), mk()
			var out bytes.Buffer
			call := func(env map[string]string, args ...string) error {
				out.Reset()
				return run(ctx, args, envLookup(env), nil, &out)
			}
			file := filepath.Join(t.TempDir(), "vault")
			if err := call(src, "backup", file); err != nil {
				t.Fatal(err)
			}
			if err := call(src, "backup", file); err == nil {
				t.Fatal("覆盖已有备份")
			}
			if err := call(dst, "recover", "plan", file); err != nil || !strings.Contains(out.String(), "缺失历史") {
				t.Fatal(err)
			}
			plan := strings.Fields(out.String())
			hash := plan[len(plan)-1]
			if err := call(dst, "recover", "apply", file, hash); err != nil {
				t.Fatal(err)
			}
			if err := call(dst, "doctor"); err == nil || !strings.Contains(out.String(), "隔离") {
				t.Fatal("诊断未识别恢复隔离", err)
			}
			if err := call(dst, "recover", "confirm", hash, file+".new"); err == nil {
				t.Fatal("未验证管理员就放行")
			}
			if err := call(dst, "backup", file+".new"); err == nil {
				t.Fatal("隔离库可产生正常备份")
			}
			if err := call(src, "mfa-rotate", "plan"); err != nil {
				t.Fatal(err)
			}
			if err := call(src, "mfa-rotate", "apply"); err != nil {
				t.Fatal(err)
			}
			if err := call(src, "backup", file+".new"); err == nil {
				t.Fatal("退役密钥仍可用于新备份")
			}
			src["GINKGOID_MFA_KEY_B64"] = src["GINKGOID_NEXT_MFA_KEY_B64"]
			if err := call(src, "backup", file+".new"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
