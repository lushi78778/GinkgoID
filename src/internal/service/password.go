package service

// 处理用户用当前密码确认后修改密码的流程。
// 把耗时的密码计算与写事务安排分开，写入前复核账号状态，改密与撤销旧凭据一起提交。

import (
	"bytes"
	"context"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ChangePasswordInput 携带会话凭据、浏览器凭据、限流键和新旧密码。
type ChangePasswordInput struct {
	Session, Browser, Current, New, RateKey string
}

// ChangePassword 校验当前密码，将新密码摘要与账号旧会话、授权凭据的撤销在同一次事务中提交。
func (s *AccountService) ChangePassword(ctx context.Context, in ChangePasswordInput) (eventErr error) {
	var subject string
	source := s.rt.authSource(in.RateKey)
	defer s.rt.recordOperationFailure(ctx, &subject, "change-password", source, &eventErr)
	rt := s.rt
	if err := model.ValidatePassword(in.New); err != nil || in.Current == in.New {
		return ErrInvalidInput
	}
	if err := rt.checkRateLimit(ctx, "password-change", in.RateKey, rt.opts.LoginLimit, rt.opts.LoginWindowSec); err != nil {
		return err
	}
	_, user, _, err := rt.verifyEditableSession(ctx, rt.root, in.Session, in.Browser, rt.nowUnix(), false)
	if err == nil {
		subject = user.Subject
	}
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
		return err
	}
	hash, err := rt.hashPassword(ctx, in.New, true)
	if err != nil {
		return err
	}

	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		_, current, _, err := rt.verifyEditableSession(ctx, tx, in.Session, in.Browser, now, false)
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
		if err := tx.SaveLoginEvent(ctx, fresh.Subject, "change-password", "ok", source, now); err != nil {
			return err
		}
		return clearRevokedCredentialsInTx(ctx, tx, fresh.ID, now)
	})
}

// 恢复码重置与本地运维重置都清除旧登录方式。主动改密已确认原密码，保留已绑定的登录方式。
func resetPasswordInTx(ctx context.Context, tx *dao.Store, userID int64, hash []byte, now int64) error {
	if _, err := tx.UpdateUserPassword(ctx, userID, hash); err != nil {
		return err
	}
	if err := tx.ClearUserLoginMethods(ctx, userID); err != nil {
		return err
	}
	return clearRevokedCredentialsInTx(ctx, tx, userID, now)
}
