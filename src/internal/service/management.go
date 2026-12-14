package service

import (
	"context"
	"errors"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"strings"
)

// ErrAccountChanged 要求操作者重新核对目标状态。
var ErrAccountChanged = errors.New("账号状态已变化")

// ManagedAccounts 使用同一读快照检查权限和读取页面数据。
func (s *AccountService) ManagedAccounts(ctx context.Context, a AdminActor, q, state, sub string, page int) (out []model.ManagedAccount, err error) {
	if page < 1 || page > 100000 || len(q) > 320 {
		return nil, ErrInvalidInput
	}
	err = s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		if _, _, e := s.rt.verifyAdminInTx(ctx, tx, a, now); e != nil {
			return e
		}
		var e error
		out, e = tx.ManagedAccounts(ctx, strings.TrimSpace(q), state, sub, (page-1)*20, 21, now)
		return e
	})
	return
}

// AuditLog 只向当前有效管理员提供审计记录。
func (s *AccountService) AuditLog(ctx context.Context, a AdminActor) (out []model.AdminEvent, err error) {
	err = s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		if _, _, e := s.rt.verifyAdminInTx(ctx, tx, a, s.rt.nowUnix()); e != nil {
			return e
		}
		var e error
		out, e = tx.AdminEvents(ctx)
		return e
	})
	return
}

// ManageAccount 对敏感处置逐次验证管理员密码，慢哈希留在写事务之外。
func (s *AccountService) ManageAccount(ctx context.Context, a AdminActor, sub, action, reason, password string, revision int64) error {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 300 || sub == "" {
		return ErrInvalidInput
	}
	rt := s.rt
	_, admin, err := rt.verifyAdminInTx(ctx, rt.root, a, rt.nowUnix())
	if err != nil {
		return err
	}
	if err := rt.checkRateLimit(ctx, "admin-confirm", admin.Subject, 6, 60); err != nil {
		return err
	}
	auth, err := rt.root.UserAuthByID(ctx, admin.ID)
	if err != nil {
		return err
	}
	if err := rt.comparePassword(ctx, auth.PasswordHash, password); err != nil {
		return err
	}
	id, err := rt.randBase64URL(24)
	if err != nil {
		return err
	}
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		_, actor, err := rt.verifyAdminInTx(ctx, tx, a, now)
		if err != nil {
			return err
		}
		if actor.Subject != admin.Subject || actor.Subject == sub {
			return ErrForbidden
		}
		u, err := tx.UserBySubject(ctx, sub)
		if errors.Is(err, dao.ErrNotFound) {
			return ErrAccountChanged
		}
		if err != nil {
			return err
		}
		if u.IsAdmin {
			return ErrForbidden
		}
		if u.PolicyRevision != revision {
			return ErrAccountChanged
		}
		switch action {
		case "protect":
			if u.AccountProtected() {
				return ErrAccountChanged
			}
			if _, err := tx.UserEmailByUserID(ctx, u.ID); err != nil {
				if errors.Is(err, dao.ErrNotFound) {
					return ErrForbidden
				}
				return err
			}
		case "unprotect":
			if u.IsDemo || u.ProtectedAt == nil {
				return ErrForbidden
			}
		case "disable":
			if u.DisabledAt != nil {
				return ErrAccountChanged
			}
		case "enable":
			if u.DisabledAt == nil {
				return ErrAccountChanged
			}
		case "revoke-sessions":
		default:
			return ErrInvalidInput
		}
		if err := tx.UpdateAccountPolicy(ctx, u, action, reason, now); err != nil {
			return err
		}
		// 首期保护变更也撤销会话，确保旧表单即便在解除保护后也无法重放。
		if action != "enable" {
			if err := revokeUserCredentialsInTx(ctx, tx, u.ID, now); err != nil {
				return err
			}
		}
		return tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: actor.Subject, Target: sub, Action: action, Reason: reason, At: now})
	})
}
