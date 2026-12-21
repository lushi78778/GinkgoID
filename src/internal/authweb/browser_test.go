package authweb

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// TestChromium 使用独立 HTTPS 测试库和进程管道投递模拟验证码，不读取部署配置。
func TestChromium(t *testing.T) {
	runTestChromiumViewport(t, "390")
}
func TestChromiumDesktop(t *testing.T) {
	runTestChromiumViewport(t, "1280")
}
func runTestChromiumViewport(t *testing.T, width string) {
	t.Setenv("GINKGOID_VIEWPORT", width)
	if os.Getenv("GINKGOID_TEST_BROWSER") != "1" {
		t.Skip("需本地 Playwright 和 Chromium")
	}
	storagetest.EachDriver(t, runChromium)
}

// Go 测试从包目录启动，把 Chromium 脚本与发布用的网页资源分开存放。
func chromiumCommand(ctx context.Context, script string, args ...string) *exec.Cmd {
	path := filepath.Join("..", "..", "..", "test", "browser", script)
	return exec.CommandContext(ctx, "node", append([]string{path}, args...)...)
}

func runChromium(t *testing.T, d storage.Driver) {
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	origin := "https://localhost:" + strings.Split(srv.Listener.Addr().String(), ":")[1]
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd := chromiumCommand(ctx, "browser.cjs", origin)
	pipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	srv.Config.Handler = testApp(t, d, origin, func(_ context.Context, msg mailer.Message) error {
		_, err := fmt.Fprintln(pipe, regexp.MustCompile("[0-9]{8}").FindString(msg.Body))
		return err
	})
	a := srv.Config.Handler.(*handler)
	a.cfg.PortalEnabled = true
	// 只替换 DNS 解析器，挑战仍由真实申请流程生成和校验。
	a.lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		if name != "_ginkgoid.demo.example.org." {
			return nil, identity.ErrInvalidInput
		}
		var proof string
		err := a.st.QueryRow(ctx, "SELECT proof FROM portal_apps WHERE domain=? AND stage='dns'", "demo.example.org").Scan(&proof)
		return []string{"ginkgoid=" + proof}, err
	}
	ticket, _, err := identity.BootstrapAdmin(ctx, srv.Config.Handler.(*handler).st, nil, "siteowner", time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	// 历史应用用于验证真实浏览器跨页和检索，不占用普通申请额度。
	for i := range 32 {
		_, err := a.st.Exec(ctx, `INSERT INTO portal_apps(app_id,owner_id,revision,title,domain,privacy_uri,redirect_uri,logout_uri,offline,introspect,stage,proof,deadline,reason)
 SELECT ?,id,1,?,'history.example.org','https://history.example.org/privacy','https://history.example.org/cb','https://history.example.org/logout',0,0,'deleted','',0,'' FROM users WHERE username='siteowner'`, fmt.Sprintf("zz-history-%02d", i), fmt.Sprintf("历史应用 %02d", i))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fmt.Fprintln(pipe, ticket); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	// 自有应用使用本地运维入口准备，浏览器通过测试管道等待准备完成。
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	prepared := false
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		if scanner.Text() != "PREPARE_SITE_APP" {
			t.Log(scanner.Text())
			continue
		}
		if prepared {
			cancel()
			break
		}
		prepared = true
		err = prepareTestSiteApp(ctx, a)
		if err == nil {
			_, err = fmt.Fprintln(pipe, "SITE_APP_READY")
		}
		if err != nil {
			cancel()
			break
		}
	}
	if err != nil || scanner.Err() != nil {
		cancel()
	}
	if waitErr := cmd.Wait(); waitErr != nil || err != nil || scanner.Err() != nil || !prepared {
		t.Fatalf("Chromium 验收失败 %v %v %v %s", waitErr, err, scanner.Err(), diagnostic.String())
	}
}

// 测试用站点自有客户端与普通 RP 同时出现在真实管理页面，用于核对交接权限。
func prepareTestSiteApp(ctx context.Context, a *handler) error {
	draft := identity.Application{
		Title: "站点自有示例", Domain: "site.example.org", Privacy: "https://site.example.org/terms",
		Redirect: "https://site.example.org/callback", Logout: "https://site.example.org/",
	}
	app, err := identity.PrepareSiteApp(ctx, a.st, "siteowner", draft, time.Now().Unix())
	if err != nil {
		return err
	}
	_, err = identity.ActivateSiteApp(ctx, a.st, a.h, "siteowner", app.ID, "site-demo", "public-demo-synthetic", nil)
	return err
}
