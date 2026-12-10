package service

import (
	"bytes"
	"context"
	"errors"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

// ChangePasswordInput identifies the current session and contains the old and new passwords.
type ChangePasswordInput struct {
	Session, Browser, Current, New, RateKey string
}

// ChangePassword validates the existing password and atomically revokes old sessions and tokens.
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
	if user.IsDemo {
		return ErrDemoCredentialsLocked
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
		if fresh.IsDemo {
			return ErrDemoCredentialsLocked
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
