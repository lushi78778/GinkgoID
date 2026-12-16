package identity

import (
	"context"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/mailer"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"sync/atomic"
	"testing"
)

func checkRecoveryNotice(t *testing.T, st *storage.Store, address string, now int64) {
	t.Helper()
	ctx := t.Context()
	var calls atomic.Int32
	send := func(_ context.Context, m mailer.Message) error {
		if m.To != address {
			t.Error("通知收件人错误")
		}
		if calls.Add(1) == 1 {
			return mailer.ErrBusy
		}
		return nil
	}
	if sent, err := DeliverSecurityNotice(ctx, st, send, now); !sent || !errors.Is(err, mailer.ErrBusy) {
		t.Fatal(sent, err)
	}
	if sent, err := DeliverSecurityNotice(ctx, st, send, now+59); sent || err != nil {
		t.Fatal("提前重试或重复入队", err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { _, err := DeliverSecurityNotice(ctx, st, send, now+60); done <- err }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("并发重复投递")
	}
	if sent, err := DeliverSecurityNotice(ctx, st, send, now+500); sent || err != nil {
		t.Fatal("已发送记录未清除", err)
	}
}
