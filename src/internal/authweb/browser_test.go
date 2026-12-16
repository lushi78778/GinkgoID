package authweb

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// TestChromium 使用独立 HTTPS 测试库和进程管道投递模拟验证码，不读取部署配置。
func TestChromium(t *testing.T) {
	if os.Getenv("GINKGOID_TEST_BROWSER") != "1" {
		t.Skip("需本地 Playwright 和 Chromium")
	}
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	origin := "https://localhost:" + strings.Split(srv.Listener.Addr().String(), ":")[1]
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "testdata/browser.cjs", origin)
	pipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	srv.Config.Handler = testApp(t, storage.DriverSQLite, origin, func(_ context.Context, msg mailer.Message) error {
		_, err := fmt.Fprintln(pipe, regexp.MustCompile("[0-9]{8}").FindString(msg.Body))
		return err
	})
	ticket, _, err := identity.BootstrapAdmin(ctx, srv.Config.Handler.(*handler).st, nil, "siteowner", time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(pipe, ticket); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Chromium 验收失败 %v %s", err, b)
	} else {
		t.Log(string(b))
	}
}
