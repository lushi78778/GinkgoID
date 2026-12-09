package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

func (s *AccountService) allocateSubject(ctx context.Context, tx *store.Store) (string, error) {
	last, err := tx.LastSubjectNumber(ctx)
	if err != nil {
		return "", err
	}
	if last == math.MaxInt64 {
		return "", errors.New("账号标识号段已用尽")
	}
	number := last + 1
	if s.rt.opts.Journal != nil {
		number, err = s.rt.opts.Journal.ReserveSubjectNumber(ctx, last)
		if err != nil {
			return "", err
		}
	}
	if err := tx.SetLastSubjectNumber(ctx, number); err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", number), nil
}

// MigrateTestSubject assigns a numeric subject to a named legacy test account.
func (s *AccountService) MigrateTestSubject(ctx context.Context, rawUsername string) (string, error) {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return "", ErrInvalidInput
	}
	var subject string
	err = s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		user, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if n, err := strconv.ParseInt(user.Subject, 10, 64); err == nil && n >= 66001 && fmt.Sprintf("%06d", n) == user.Subject {
			subject = user.Subject
			return nil
		}
		number, err := s.allocateSubject(ctx, tx)
		if err != nil {
			return err
		}
		if err := tx.ReplaceLegacySubject(ctx, user.ID, user.Subject, number); err != nil {
			return err
		}
		if _, err := tx.ClearUserConsents(ctx, user.ID); err != nil {
			return err
		}
		if err := revokeUserCredentialsInTx(ctx, tx, user.ID, s.rt.nowUnix()); err != nil {
			return err
		}
		subject = number
		return nil
	})
	return subject, err
}

// AccountDetails reads private account information for a live formal session.
func (s *AccountService) AccountDetails(ctx context.Context, session, browser string) (int64, model.LoginActivity, error) {
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false)
	if err != nil {
		return 0, model.LoginActivity{}, err
	}
	activity, err := s.rt.root.LoginActivity(ctx, user.ID)
	return user.CreatedAt, activity, err
}
