package service

// 处理用户用当前密码确认后修改密码的流程。
// 把耗时的密码计算与写事务安排分开，写入前复核账号状态，改密与撤销旧凭据一起提交。

import (
	"bytes"
	"context"
	"errors"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

// ChangePasswordInput 携带会话凭据、浏览器凭据、限流键和新旧密码。
type ChangePasswordInput struct {
	Session, Browser, Current, New, RateKey string
}

// ChangePassword 校验当前密码，将新密码摘要与账号旧会话、授权凭据的撤销在同一次事务中提交。
func (s *AccountService) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	rt := s.rt
	if err := model.ValidatePassword(in.New); err != nil || in.Current == in.New {
		return ErrInvalidInput
	}
	if err := rt.checkRateLimit(ctx, "password-change", in.RateKey, rt.opts.LoginLimit, rt.opts.LoginWindowSec); err != nil {
		return err
	}
	_, user, _, err := rt.verifyActiveSessionInTx(ctx, rt.root, in.Session, in.Browser, rt.nowUnix(), false)
	if err != nil {
		return err
	}
	if err := rt.checkRateLimit(ctx, "password-change-account", strconv.FormatInt(user.ID, 10), 10, rt.opts.LoginWindowSec); err != nil {
		return err
	}
	auth, err := rt.root.UserAuthByID(ctx, user.ID)
	if err != nil {
		return err
	}
	if err := rt.comparePassword(ctx, auth.PasswordHash, in.Current); err != nil {
		if errors.Is(err, ErrBcryptBusy) {
			return err
		}
		return ErrInvalidCredentials
	}
	hash, err := rt.hashPassword(ctx, in.New, true)
	if err != nil {
		return err
	}

	return rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := rt.nowUnix()
		_, current, _, err := rt.verifyActiveSessionInTx(ctx, tx, in.Session, in.Browser, now, false)
		if err != nil {
			return err
		}
		if current.ID != user.ID {
			return ErrUnauthenticated
		}
		fresh, err := tx.UserAuthByID(ctx, current.ID)
		if err != nil {
			return err
		}
		if !bytes.Equal(fresh.PasswordHash, auth.PasswordHash) {
			return ErrInvalidCredentials
		}
		if _, err := tx.UpdateUserPassword(ctx, fresh.ID, hash); err != nil {
			return err
		}
		return revokeUserCredentialsInTx(ctx, tx, fresh.ID, now)
	})
}
