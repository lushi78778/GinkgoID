package identity

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestExternalSignup(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := context.Background()
		st, h, now := newTestStore(t, d), testHasher(t), fixedNow().Unix()
		e, err := testSite(t, st).NewExternal(h, "github", "client", "secret")
		if err != nil {
			t.Fatal(err)
		}
		e.now = func() int64 { return now }
		e.transport = providerTransport(func(r *http.Request) (*http.Response, error) {
			body := `{"id":88,"login":"dev"}`
			if r.Method == "POST" {
				body = `{"access_token":"temporary"}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})
		failed := errors.New("模拟发信失败")
		slow, release := make(chan struct{}), make(chan struct{})
		codes := map[string]string{}
		digits := regexp.MustCompile("[0-9]{8}")
		send := func(_ context.Context, msg mailer.Message) error {
			switch msg.To {
			case "fail@example.org":
				return failed
			case "slow@example.org":
				close(slow)
				<-release
				return nil
			}
			codes[msg.To] = digits.FindString(msg.Body)
			return nil
		}
		s, err := NewExternalSignup(e, "terms-v1", "privacy-v1", testCodeKey(), send)
		if err != nil {
			t.Fatal(err)
		}
		start := func(browser string) string {
			t.Helper()
			raw, err := s.Begin(ctx, browser, "src")
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			state := u.Query().Get("state")
			if _, err := e.Callback(ctx, ExternalContext{Browser: browser}, state, "code"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatal("注册与登录串用", err)
			}
			handle, err := s.Callback(ctx, browser, state, "code")
			if err != nil {
				t.Fatal(err)
			}
			return handle
		}
		a, b := NewBrowserToken(), NewBrowserToken()
		ha, hb := start(a), start(b)
		if err := s.SendCode(ctx, b, ha, "bad@example.org", "src"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		if err := s.SendCode(ctx, a, ha, "one@example.org", "src"); err != nil {
			t.Fatal(err)
		}
		if err := s.SendCode(ctx, a, ha, "fail@example.org", "src"); !errors.Is(err, failed) {
			t.Fatal(err)
		}
		// 限额耗尽和条款更新都不得改写原流程。
		if err := st.WithTx(ctx, func(tx *storage.Store) error {
			for range 10 {
				if err := reserveBudget(ctx, tx, "email-source", digestKey("source:limited"), 10, 600, now); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var budget *BudgetExceededError
		if err := s.SendCode(ctx, a, ha, "one@example.org", "limited"); !errors.As(err, &budget) {
			t.Fatal(err)
		}
		changed, err := NewExternalSignup(e, "terms-v2", "privacy-v1", testCodeKey(), send)
		if err != nil {
			t.Fatal(err)
		}
		if err := changed.SendCode(ctx, a, ha, "one@example.org", "src"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		// 第一个发送在网络阶段暂停，此时不能持有数据库写锁。
		done := make(chan error, 1)
		go func() { done <- s.SendCode(ctx, b, hb, "slow@example.org", "src") }()
		select {
		case <-slow:
		case err := <-done:
			t.Fatal(err)
		}
		err = s.SendCode(ctx, b, hb, "two@example.org", "src")
		close(release)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal("晚到邮件覆盖新验证码", err)
		}
		in := SignupInput{Email: "one@example.org", Code: codes["one@example.org"], Username: "oneuser", Password: "user-password-123", AcceptedTerms: true}
		if _, err := s.Confirm(ctx, a, ha, in); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(err)
		}
		in.AcceptedPrivacy = true
		wrong := in
		wrong.Code = wrongCode(in.Code)
		if _, err := s.Confirm(ctx, a, ha, wrong); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		wrong = in
		wrong.Email = "two@example.org"
		if _, err := s.Confirm(ctx, a, ha, wrong); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
		next := in
		next.Email = "two@example.org"
		next.Code = codes[next.Email]
		next.Username = "twouser"
		// 同一上游已在两个浏览器完成回调，唯一冲突必须回滚败方的本地账号和协议记录。
		for _, r := range []struct {
			browser, handle string
			input           SignupInput
		}{{a, ha, in}, {b, hb, next}} {
			go func() { _, err := s.Confirm(ctx, r.browser, r.handle, r.input); done <- err }()
		}
		x, y := <-done, <-done
		if x != nil {
			x, y = y, x
		}
		if x != nil || !errors.Is(y, ErrForbidden) {
			t.Fatalf("注册竞争 %v / %v", x, y)
		}
		var n int
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil || n != 1 {
			t.Fatalf("孤立账号 %d %v", n, err)
		}
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM signup_agreements a JOIN external_links l ON a.user_id=l.user_id WHERE l.upstream_id=88 AND a.terms_version='terms-v1' AND a.privacy_version='privacy-v1'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("登记证据 %d %v", n, err)
		}
		if n, err := CleanupExpired(ctx, st, now+599, 1); err != nil || n.Rows != 0 {
			t.Fatal(n, err)
		}
		if n, err := CleanupExpired(ctx, st, now+600, 1); err != nil || n.Rows != 3 {
			t.Fatal(n, err)
		}
		if n, err := CleanupExpired(ctx, st, now+600, 256); err != nil || n.Rows != 4 {
			t.Fatal(n, err)
		}
	})
}

func checkUnlinkNotice(t *testing.T, st *storage.Store, now int64, name string) {
	t.Helper()
	ctx := context.Background()
	attempts := 0
	send := func(_ context.Context, msg mailer.Message) error {
		attempts++
		if msg.To != "visitor@example.org" || !strings.Contains(msg.Body, name) {
			t.Fatal("通知对象或内容不符")
		}
		if attempts == 1 {
			return mailer.ErrBusy
		}
		return nil
	}
	if ok, err := DeliverUnlinkNotice(ctx, st, send, now); !ok || !errors.Is(err, mailer.ErrBusy) {
		t.Fatal(ok, err)
	}
	if ok, err := DeliverUnlinkNotice(ctx, st, send, now+59); ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := DeliverUnlinkNotice(ctx, st, send, now+60); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := DeliverUnlinkNotice(ctx, st, send, now+300); ok || err != nil || attempts != 2 {
		t.Fatal(ok, err)
	}
}
