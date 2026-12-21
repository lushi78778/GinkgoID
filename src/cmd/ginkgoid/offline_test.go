package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage/mysqltest"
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
				for i, k := range []string{"GINKGOID_MFA_KEY_B64", "GINKGOID_BACKUP_KEY_B64", "GINKGOID_NEXT_MFA_KEY_B64", "GINKGOID_EMAIL_HMAC_KEY_B64"} {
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
			// 管道断开时，未能输出计划的命令不能继续写入目标。
			if err := runOffline(ctx, []string{"recover", "apply", file, hash}, envLookup(dst), failedPlanWriter{}); err == nil {
				t.Fatal("未处理计划输出失败")
			}
			if err := call(dst, "doctor"); err != nil {
				t.Fatal("输出失败后目标被修改", err)
			}
			if err := call(dst, "recover", "apply", file, hash); err != nil {
				t.Fatal(err)
			}
			if err := call(dst, "doctor"); err == nil || !strings.Contains(out.String(), "隔离") {
				t.Fatal("诊断未识别恢复隔离", err)
			}
			check, cancel := context.WithTimeout(ctx, 3*time.Second)
			serveErr := runCore(check, envLookup(dst))
			cancel()
			if serveErr == nil || !strings.Contains(serveErr.Error(), "恢复库处于隔离状态") {
				t.Fatal("公开服务未被隔离标记阻断", serveErr)
			}
			testReviewProxy(t, dst)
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

// 模拟隔离 HTTPS 反代，将浏览器 Host 原样交给同一个复核处理器。
func testReviewProxy(t *testing.T, env map[string]string) {
	t.Helper()
	env["GINKGOID_CORE_WEB"] = "true"
	defer delete(env, "GINKGOID_CORE_WEB")
	lookup := envLookup(env)
	jobs := coreJobs{enabled: true, send: func(context.Context, mailer.Message) error {
		t.Error("只读复核不应发信")
		return nil
	}}
	if err := validateReviewConfig(lookup, jobs); err != nil {
		t.Fatal(err)
	}
	rt, closeDB, err := openRuntime(t.Context(), lookup, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	app, err := coreHandler(t.Context(), rt, jobs, lookup)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(reviewHandler(app))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer proxy.Close()
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/setup", 200}, {"/login", 200}, {"/terms", 200}, {"/privacy", 200},
		{"/register", 404}, {"/developer", 404}, {"/admin/users", 404}, {"/readyz", 404}, {"/jwks.json", 404},
	} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", proxy.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "id.example.org"
		response, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != tc.code {
			t.Errorf("%s: 得到 %d，预期 %d", tc.path, response.StatusCode, tc.code)
		}
	}
}

type failedPlanWriter struct{}

func (failedPlanWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
