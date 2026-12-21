package authweb

import (
	"bytes"
	"context"
	"encoding/base32"
	"fmt"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// TestHistoricalRecoveryBrowser 从隔离历史快照完成真实恢复确认，再使用 Chromium 复核身份及重建密码和动态码。
func TestHistoricalRecoveryBrowser(t *testing.T) {
	if os.Getenv("GINKGOID_TEST_BROWSER") != "1" {
		t.Skip("需本地 Playwright 和 Chromium")
	}
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancel()
		srv := httptest.NewUnstartedServer(nil)
		defer srv.Close()
		origin := "https://localhost:" + strings.Split(srv.Listener.Addr().String(), ":")[1]
		mail := make(chan string, 8)
		a := testApp(t, d, origin, func(_ context.Context, msg mailer.Message) error {
			mail <- regexp.MustCompile("[0-9]{8}").FindString(msg.Body)
			return nil
		}).(*handler)
		src := storagetest.Open(t, d)
		now := time.Now().Unix()
		if err := storage.Init(ctx, src, origin, time.Now()); err != nil {
			t.Fatal(err)
		}
		storagetest.Synthetic(t, src, identity.NewBrowserToken(), identity.NewBrowserToken(), identity.NewBrowserToken())
		if _, err := src.Exec(ctx, "INSERT INTO user_emails(user_id,binding_id,address,address_key,verified_at) VALUES(1,?,'history@example.org','history@example.org',?)", []byte("0123456789abcdef"), now-60); err != nil {
			t.Fatal(err)
		}
		archive, mfaKey := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{1}, 32)
		data, err := storage.Backup(ctx, src, archive, identity.KeyReference(mfaKey))
		if err != nil {
			t.Fatal(err)
		}
		_, plan, err := storage.RecoveryPlan(ctx, a.st, data, archive)
		if err != nil {
			t.Fatal(err)
		}
		if err = storage.ApplyRecovery(ctx, a.st, data, archive, plan); err != nil {
			t.Fatal(err)
		}
		ticket, _, err := identity.BootstrapAdmin(ctx, a.st, nil, "newowner", now-90)
		if err != nil {
			t.Fatal(err)
		}
		key := bytes.Repeat([]byte{2}, 32)
		handle, err := a.send.AdminSetup(ctx, a.st, key, ticket, "owner@example.org", "source", now-90)
		if err != nil {
			t.Fatal(err)
		}
		const pw = "admin-password-123"
		_, err = identity.CompleteAdminSetup(ctx, a.st, a.h, ticket, "owner@example.org", pw, identity.SetupProof{Key: key, Challenge: handle, Code: <-mail}, func() int64 { return now - 90 })
		if err != nil {
			t.Fatal(err)
		}
		b := identity.NewBrowserToken()
		login, err := identity.LoginPassword(ctx, a.st, a.h, "newowner", pw, "source", b, now-60)
		if err != nil {
			t.Fatal(err)
		}
		e, err := a.m.BeginEnrollment(ctx, a.st, login.Token, b, now-60)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(e.Secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.m.ActivateAndRenew(ctx, a.st, login.Token, b, e.Packet, model.TOTPCode(raw, (now-60)/30), e.Codes[0], func() int64 { return now - 60 }); err != nil {
			t.Fatal(err)
		}
		login, err = identity.LoginPassword(ctx, a.st, a.h, "newowner", pw, "source", b, now-30)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = a.m.VerifyTOTP(ctx, a.st, login.Token, b, model.TOTPCode(raw, (now-30)/30), func() int64 { return now - 30 }); err != nil {
			t.Fatal(err)
		}
		if err = identity.ConfirmRecovery(ctx, a.st, mfaKey, plan, func() error { _, err := storage.Backup(ctx, a.st, archive, identity.KeyReference(mfaKey)); return err }); err != nil {
			t.Fatal(err)
		}

		srv.Config.Handler = a
		srv.StartTLS()
		cmd := chromiumCommand(ctx, "historical_recovery.cjs", origin)
		pipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pipe.Close()
		go func() {
			if _, err := fmt.Fprintln(pipe, e.Secret); err != nil {
				return
			}
			select {
			case code := <-mail:
				_, _ = fmt.Fprintln(pipe, code)
			case <-ctx.Done():
			}
			pipe.Close()
		}()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("历史账号浏览器验收失败：%v %s", err, out)
		} else {
			t.Log(string(out))
		}
	})
}
