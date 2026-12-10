package service

import (
	"context"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

// SetDemoAccount 由本地运维按现有用户名选定账户，类型保存在账户记录中。
func (s *AccountService) SetDemoAccount(ctx context.Context, username string, enabled bool) error {
	name, err := model.NormalizeUsername(username)
	if err != nil {
		return ErrInvalidInput
	}
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		user, err := tx.UserByUsername(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if user.IsAdmin {
			return ErrForbidden
		}
		if user.IsDemo == enabled {
			return nil
		}
		if enabled {
			if err := tx.DeleteLoginRecoveryCodes(ctx, user.ID); err != nil {
				return err
			}
		}
		return tx.SetUserDemo(ctx, user.ID, enabled)
	})
}
