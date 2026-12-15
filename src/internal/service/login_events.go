package service

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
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
	return method, rt.authSource(in.RateLimitKey)
}

func (rt *sharedRuntime) authSource(key string) string {
	if key == "" {
		return "unknown"
	}
	return rt.accountRateKey("login-source:" + strconv.FormatInt(rt.nowUnix()/86400, 10) + ":" + key)[:12]
}

var failureSlots = make(chan struct{}, 4)
var droppedFailures atomic.Uint64

// DroppedLoginEvents 返回进程内因写入拥塞或异常丢弃的失败记录数。
func DroppedLoginEvents() uint64 { return droppedFailures.Load() }

// 延迟到用例返回后，才可取得已识别的主体与最终错误。
func (rt *sharedRuntime) recordOperationFailure(ctx context.Context, subject *string, method, source string, eventErr *error) {
	if *eventErr != nil {
		rt.recordRejectedLogin(ctx, *subject, model.LoginEvent{Method: method, Source: source}, *eventErr)
	}
}

// 业务事务退出后才申请写锁。记录失败不能覆盖原认证错误，也不能无限积压请求。
func (rt *sharedRuntime) recordRejectedLogin(ctx context.Context, subject string, event model.LoginEvent, cause error) {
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
	case errors.Is(cause, ErrForbidden), errors.Is(cause, ErrUnauthenticated), errors.Is(cause, ErrEmailRequired), errors.Is(cause, ErrEmailNotAllowed), errors.Is(cause, ErrApplicationState):
		reason = "denied"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
	defer cancel()
	if event.Result != "frozen" && event.Result != "denied" {
		event.Result = reason
	}
	if err := rt.root.SaveAuthEvent(ctx, subject, event, rt.nowUnix()); err != nil {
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
	if !u.Policy.Personal() {
		return nil, ErrForbidden
	}
	if before == 0 {
		before = now + 1
		id = 0
	}
	return s.rt.root.LoginEvents(ctx, u.ID, now, before, id, 21)
}

// ReviewAuthEvents 先验证管理员身份，查询后再次复核并提交查阅审计。审计失败不返回数据。
func (s *AccountService) ReviewAuthEvents(ctx context.Context, a AdminActor, password string, f model.AuthFilter) ([]model.AuthReview, error) {
	if len(f.Subject) > 32 || len(f.ClientID) > 128 || len(f.Method) > 32 || len(f.Result) > 32 {
		return nil, ErrInvalidInput
	}
	zone := time.FixedZone("UTC+8", 28800)
	// 查询右端开区间，包含当前秒产生的记录。
	start := s.rt.nowUnix() + 1 - 86400
	if f.Day != "" {
		d, err := time.ParseInLocation(time.DateOnly, f.Day, zone)
		if err != nil {
			return nil, ErrInvalidInput
		}
		start = d.Unix()
	}
	admin, err := s.rt.confirmAdmin(ctx, a, password)
	if err != nil {
		return nil, err
	}
	rows, err := s.rt.root.ReviewAuthEvents(ctx, f, start, s.rt.nowUnix())
	if err != nil {
		return nil, err
	}
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		sess, current, err := s.rt.verifyAdminInTx(ctx, tx, a, now)
		if err != nil {
			return err
		}
		if current.Subject != admin.Subject || password == "" && !recentPasskey(sess, now) {
			return ErrForbidden
		}
		target := ""
		if f.Subject != "" && len(rows) > 0 {
			if _, err := tx.UserBySubject(ctx, f.Subject); err != nil {
				return ErrAccountChanged
			}
			target = f.Subject
		}
		return s.rt.auditManagement(ctx, tx, current.Subject, "review-auth", target, now)
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}
