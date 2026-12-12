package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/mailer"
)

func TestTriggeredMailFallback(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		primaryErr error
		fallback   bool
	}{
		{"主通道成功", nil, false},
		{"主通道连接失败", errors.New("dial failed"), true},
		{"主通道结果未知", mailer.ErrDeliveryUnknown, false},
		{"主通道永久拒绝", mailer.ErrDeliveryRejected, false},
		{"本地并发拥塞", mailer.ErrBusy, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, false, true)
			email := env.svcs.Email
			email.rt.opts.SendMail = func(context.Context, mailer.Message) error { return tc.primaryErr }
			var called bool
			email.rt.opts.SendFallbackMail = func(_ context.Context, msg mailer.Message) error {
				called = true
				if msg.To != "test@example.org" {
					t.Fatalf("兜底改变了收件人: %q", msg.To)
				}
				return nil
			}
			_, err := email.SendRegistrationEmail(ctx, SendEmailInput{
				Email: "test@example.org", RateLimitKey: "127.0.0.1/32", FlowOrFormKey: "form",
			})
			if called != tc.fallback || (err != nil) != (tc.primaryErr != nil && !tc.fallback) {
				t.Fatalf("实际兜底=%v 错误=%v", called, err)
			}
		})
	}
}

func TestTriggeredMailBudget(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, true)
	email := env.svcs.Email
	email.rt.opts.SendMail = func(context.Context, mailer.Message) error { return errors.New("dial failed") }
	email.rt.opts.AliyunMailDailyLimit = 3
	email.rt.opts.AliyunMailTotalLimit = 4
	var sent atomic.Int32
	email.rt.opts.SendFallbackMail = func(context.Context, mailer.Message) error { sent.Add(1); return nil }
	send := func() error { return email.sendTriggeredMail(ctx, mailer.Message{To: "test@example.org"}) }

	var wg sync.WaitGroup
	var unexpected atomic.Int32
	for range 9 {
		wg.Go(func() {
			if err := send(); err != nil && !errors.Is(err, ErrRateLimited) {
				unexpected.Add(1)
			}
		})
	}
	wg.Wait()
	if sent.Load() != 3 || unexpected.Load() != 0 {
		t.Fatalf("并发发信数=%d，意外错误=%d", sent.Load(), unexpected.Load())
	}
	if _, err := env.svcs.Maintenance.ResetRateLimits(ctx); err != nil {
		t.Fatal(err)
	}
	if err := send(); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("清空普通限流后每日预算应保留: %v", err)
	}
	env.clock.Advance(24 * time.Hour)
	if err := send(); err != nil || sent.Load() != 4 {
		t.Fatalf("新一天应支持最后一次兜底: 已发=%d 错误=%v", sent.Load(), err)
	}
	env.clock.Advance(24 * time.Hour)
	if err := send(); !errors.Is(err, ErrMailerUnavailable) || sent.Load() != 4 {
		t.Fatalf("累计限额应跨天保留: 已发=%d 错误=%v", sent.Load(), err)
	}
}

func TestTriggeredMailLimitsShared(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, false, true)
	email := env.svcs.Email
	email.rt.opts.MailDailyLimit = 2
	for i := range 3 {
		_, err := email.SendRegistrationEmail(ctx, SendEmailInput{
			Email: fmt.Sprintf("target%d@example.org", i), RateLimitKey: fmt.Sprintf("source%d", i), FlowOrFormKey: "form",
		})
		if i < 2 && err != nil || i == 2 && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("第 %d 次发信结果错误: %v", i+1, err)
		}
	}
	if len(env.sentMails) != 2 {
		t.Fatalf("跨来源和收件人的实际发送次数：%d", len(env.sentMails))
	}
}
