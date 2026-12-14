package service

// 管理浏览器标识、登录会话的解析与续期，以及浏览器级退出。
// 浏览器记录带代数，帮助识别退出前签发的旧表单。会话绑定浏览器，退出时在同一事务内推进代数并撤销关联凭据。

import (
	"context"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// SessionService 管理浏览器关联、会话解析、普通账户滑动续期及浏览器级显式登出。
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
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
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
	if err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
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
	if errors.Is(err, dao.ErrNotFound) {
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

// ResolveSession 按会话与浏览器 Cookie 读取有效会话和现时角色，并按需尝试普通账户滑动续期。
func (s *SessionService) ResolveSession(ctx context.Context, credential, browserCredential string, renew bool) (SessionResult, error) {
	now := s.rt.nowUnix()
	res, err := s.sessionSnapshot(ctx, credential, browserCredential, now)
	if err != nil {
		return SessionResult{}, err
	}
	// 管理员与仅补邮箱的会话不滑动。剩余时间恰好等于阈值时也不续期。
	if !renew || res.SetupOnly || res.IsAdmin || res.ExpiresAt >= now+model.NormalSessionRenewThreshold {
		return res, nil
	}
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		// 等待写锁可能跨过原会话的截止时间。以取得写事务后的时间作为条件更新基准。
		txNow := s.rt.nowUnix()
		newExp := txNow + model.NormalSessionTTL
		n, err := tx.RenewSession(ctx, res.SessionID, txNow, newExp, txNow+model.NormalSessionRenewThreshold)
		if err != nil {
			return err
		}
		if n == 1 {
			res.Renewed = true
			res.ExpiresAt = newExp
		}
		return nil
	})
	if err != nil {
		return SessionResult{}, err
	}
	if !res.Renewed {
		// 可能是其他请求已经续期，也可能已退出或角色变化。重新核验完整状态。
		return s.sessionSnapshot(ctx, credential, browserCredential, s.rt.nowUnix())
	}
	return res, nil
}

func (s *SessionService) sessionSnapshot(ctx context.Context, credential, browserCredential string, now int64) (SessionResult, error) {
	// 浏览器、会话、账户和邮箱共用读快照。先释放读事务，再按条件更新续期。
	var res SessionResult

	err := s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		sess, user, browser, err := s.rt.verifyActiveSessionInTx(ctx, tx, credential, browserCredential, now, true)
		if err != nil {
			return err
		}

		res = SessionResult{
			SessionID: sess.ID,
			UserID:    user.ID,
			Subject:   user.Subject,
			Username:  user.Username,
			IsAdmin:   user.IsAdmin, IsDemo: user.IsDemo, Protected: user.AccountProtected(),
			SetupOnly:         sess.SetupOnly,
			AuthTime:          sess.AuthTime,
			ExpiresAt:         sess.ExpiresAt,
			BrowserID:         browser.ID,
			BrowserGeneration: browser.Generation,
			BrowserExpiresAt:  browser.ExpiresAt,
		}

		if _, emailErr := tx.UserEmailByUserID(ctx, user.ID); emailErr == nil {
			res.HasVerifiedEmail = true
		} else if !errors.Is(emailErr, dao.ErrNotFound) {
			return emailErr
		}

		return nil
	})
	if err != nil {
		return SessionResult{}, err
	}

	return res, nil
}

// Logout 在单写事务内递增浏览器代数并撤销该浏览器历次会话、未消费码、派生令牌及待办流程。
func (s *SessionService) Logout(ctx context.Context, in LogoutInput) error {
	if in.BrowserCredential == "" {
		return ErrUnauthenticated
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		browser, err := tx.BrowserByHash(ctx, model.HashCredential(in.BrowserCredential))
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || browser.ExpiresAt <= now {
			return ErrUnauthenticated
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
			// 重复退出允许旧流程已清理。其他浏览器的绑定流程不属于本次退出。
			if errors.Is(err, dao.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if flow.BrowserID == nil && flow.PendingAt(now) {
				if err := finishPendingFlow(ctx, tx, flow.ID, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
