package service

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// 来源每天更换标识，不复用限流键或存储原始地址。
func (rt *sharedRuntime) loginLabels(in LoginInput) (string, string) {
	method := in.Method
	switch method {
	case "":
		method = "password"
	case "password", "totp", "passkey":
	default:
		method = "unknown"
	}
	if in.RateLimitKey == "" {
		return method, "unknown"
	}
	return method, rt.accountRateKey("login-source:" + strconv.FormatInt(rt.nowUnix()/86400, 10) + ":" + in.RateLimitKey)[:12]
}

var failureSlots = make(chan struct{}, 4)
var droppedFailures atomic.Uint64

// DroppedLoginEvents 返回进程内因写入拥塞或异常丢弃的失败记录数。
func DroppedLoginEvents() uint64 { return droppedFailures.Load() }

// 业务事务退出后才申请写锁。记录失败不能覆盖原认证错误，也不能无限积压请求。
func (rt *sharedRuntime) recordRejectedLogin(ctx context.Context, subject, method, source string, cause error) {
	select {
	case failureSlots <- struct{}{}:
		defer func() { <-failureSlots }()
	default:
		droppedFailures.Add(1)
		return
	}
	reason := "system"
	switch {
	case errors.Is(cause, ErrInvalidCredentials):
		reason = "invalid"
	case errors.Is(cause, ErrRateLimited):
		reason = "limited"
	case errors.Is(cause, ErrInvalidInput), errors.Is(cause, ErrFlowUnavailable), errors.Is(cause, ErrConsentChanged):
		reason = "expired"
	case errors.Is(cause, ErrForbidden), errors.Is(cause, ErrUnauthenticated):
		reason = "denied"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
	defer cancel()
	if err := rt.root.SaveLoginEvent(ctx, subject, method, reason, source, rt.nowUnix()); err != nil {
		droppedFailures.Add(1)
	}
}

// LoginHistory 从已验证会话确定查询主体，多读一条判断是否还有下一页。
func (s *AccountService) LoginHistory(ctx context.Context, session, browser string, before, id int64) ([]model.LoginEvent, error) {
	now := s.rt.nowUnix()
	_, u, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, now, false)
	if err != nil {
		return nil, err
	}
	if u.IsDemo {
		return nil, ErrForbidden
	}
	if before == 0 {
		before = now + 1
		id = 0
	}
	return s.rt.root.LoginEvents(ctx, u.ID, now, before, id, 21)
}
