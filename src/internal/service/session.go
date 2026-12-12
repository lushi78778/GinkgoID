package service

// 管理浏览器标识、登录会话的解析与续期，以及浏览器级退出。
// 浏览器记录带代数，帮助识别退出前签发的旧表单。会话绑定浏览器，退出时在同一事务内推进代数并撤销关联凭据。

import (
	"context"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

// SessionService 管理浏览器关联、会话解析、普通账户滑动续期及浏览器级显式登出，见技术文档 §11。
type SessionService struct {
	rt *sharedRuntime
}

// EnsureBrowser 复用已有有效浏览器关联，或原子创建新的浏览器关联记录并返回一次性 Cookie 明文。
func (s *SessionService) EnsureBrowser(ctx context.Context, existingCredential string) (BrowserResult, error) {
	return s.EnsureBrowserWithRateLimit(ctx, existingCredential, "")
}

// EnsureBrowserWithRateLimit 在新建未登录浏览器关联时按来源限流，并先授予 1 小时初始有效期（登录成功后延长至 120 天）。
func (s *SessionService) EnsureBrowserWithRateLimit(ctx context.Context, existingCredential, rateKey string) (BrowserResult, error) {
	now := s.rt.nowUnix()
	if existingCredential != "" {
		b, err := s.rt.root.BrowserByHash(ctx, model.HashCredential(existingCredential))
		if err == nil && b.ExpiresAt > now {
			return BrowserResult{
				ID:         b.ID,
				Generation: b.Generation,
				ExpiresAt:  b.ExpiresAt,
			}, nil
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return BrowserResult{}, err
		}
	}
	if rateKey != "" {
		if err := s.rt.checkRateLimit(ctx, "browser-init", rateKey, 60, 600); err != nil {
			return BrowserResult{}, err
		}
	}

	cred, err := s.rt.randBase64URL(32)
	if err != nil {
		return BrowserResult{}, err
	}
	expiresAt := now + 3600
	var id int64
	if err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		var err error
		id, err = tx.InsertBrowser(ctx, model.HashCredential(cred), expiresAt)
		return err
	}); err != nil {
		return BrowserResult{}, err
	}
	return BrowserResult{
		ID:            id,
		Generation:    0,
		ExpiresAt:     expiresAt,
		NewCredential: cred,
	}, nil
}

// ResolveBrowser 按浏览器关联 Cookie 读取当前有效浏览器记录与代数，未找到或已过期返回 ErrUnauthenticated。
func (s *SessionService) ResolveBrowser(ctx context.Context, browserCredential string) (BrowserResult, error) {
	if browserCredential == "" {
		return BrowserResult{}, ErrUnauthenticated
	}
	now := s.rt.nowUnix()
	b, err := s.rt.root.BrowserByHash(ctx, model.HashCredential(browserCredential))
	if errors.Is(err, store.ErrNotFound) {
		return BrowserResult{}, ErrUnauthenticated
	}
	if err != nil {
		return BrowserResult{}, err
	}
	if b.ExpiresAt <= now {
		return BrowserResult{}, ErrUnauthenticated
	}
	return BrowserResult{ID: b.ID, Generation: b.Generation, ExpiresAt: b.ExpiresAt}, nil
}

// ResolveSession 按会话与浏览器 Cookie 读取有效会话和现时角色，并按需尝试普通账户滑动续期，见技术文档 §11.1。
func (s *SessionService) ResolveSession(ctx context.Context, credential, browserCredential string, renew bool) (SessionResult, error) {
	now := s.rt.nowUnix()
	sess, user, browser, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, credential, browserCredential, now, true)
	if err != nil {
		return SessionResult{}, err
	}

	res := SessionResult{
		SessionID:         sess.ID,
		UserID:            user.ID,
		Subject:           user.Subject,
		Username:          user.Username,
		IsAdmin:           user.IsAdmin,
		SetupOnly:         sess.SetupOnly,
		AuthTime:          sess.AuthTime,
		ExpiresAt:         sess.ExpiresAt,
		BrowserID:         browser.ID,
		BrowserGeneration: browser.Generation,
		BrowserExpiresAt:  browser.ExpiresAt,
	}

	if _, emailErr := s.rt.root.UserEmailByUserID(ctx, user.ID); emailErr == nil {
		res.HasVerifiedEmail = true
	} else if !errors.Is(emailErr, store.ErrNotFound) {
		return SessionResult{}, emailErr
	}

	// 普通账户正式会话剩余寿命严格小于 29 天时尝试条件续期；管理员和 setup_only 会话永不滑动。
	if renew && !sess.SetupOnly && !user.IsAdmin && sess.ExpiresAt < now+model.NormalSessionRenewThreshold {
		newExp := now + model.NormalSessionTTL
		renewBefore := now + model.NormalSessionRenewThreshold
		var affected int64
		if err := s.rt.root.WithTx(ctx, func(tx *store.Store) error {
			var err error
			affected, err = tx.RenewSession(ctx, sess.ID, now, newExp, renewBefore)
			return err
		}); err != nil {
			return SessionResult{}, err
		}
		if affected == 1 {
			res.ExpiresAt = newExp
			res.Renewed = true
		} else {
			// 条件更新为 0 行时回读最新状态，确保已被并发撤销的会话不被放行。
			latest, err := s.rt.root.SessionByHash(ctx, sess.SessionHash)
			if err != nil || latest.RevokedAt != nil || latest.ExpiresAt <= now {
				return SessionResult{}, ErrUnauthenticated
			}
			res.ExpiresAt = latest.ExpiresAt
		}
	}
	return res, nil
}

// Logout 在单写事务内递增浏览器代数并撤销该浏览器历次会话、未消费码、派生令牌及待办流程，见技术文档 §11.3。
func (s *SessionService) Logout(ctx context.Context, in LogoutInput) error {
	if in.BrowserCredential == "" {
		return ErrUnauthenticated
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		browser, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if errors.Is(err, store.ErrNotFound) || browser.ExpiresAt <= now {
			return ErrUnauthenticated
		}
		if err != nil {
			return err
		}
		// 推进代数使退出前签发的表单失效，随后撤销当前浏览器历次会话。两步一起提交。
		n, err := tx.IncrementBrowserGeneration(ctx, browser.ID, in.ExpectedGen)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrConsentChanged
		}
		if _, err := tx.RevokeBrowserSessions(ctx, browser.ID, now); err != nil {
			return err
		}
		if _, err := tx.InvalidateBrowserCodes(ctx, browser.ID, now); err != nil {
			return err
		}
		if err := tx.RevokeBrowserTokens(ctx, browser.ID, now); err != nil {
			return err
		}
		if _, err := tx.AbortBrowserFlows(ctx, browser.ID, now); err != nil {
			return err
		}
		if err := tx.DeleteBrowserEmailChallenges(ctx, browser.ID); err != nil {
			return err
		}
		for _, fp := range in.UnboundFlows {
			if !model.ValidateBase64URL32(fp.Tx) || !model.ValidateBase64URL32(fp.FlowCookie) {
				continue
			}
			flow, err := tx.FlowByHash(ctx, model.HashCredential(fp.Tx), model.HashCredential(fp.FlowCookie))
			if err == nil && flow.FinishedAt == nil {
				_, _ = tx.FinishFlow(ctx, flow.ID, now)
			}
		}
		return nil
	})
}
