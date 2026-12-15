package service

// 负责稳定用户主体的分配、测试账号迁移及账号活动信息读取。
// 用户名供人输入且可改。内部账号标识和 RP 使用的主体有各自的用途。发号结合数据库与独立记录。

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func (s *AccountService) allocateSubject(ctx context.Context, tx *dao.Store) (string, error) {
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

// MigrateTestSubject 为指定的旧测试账号分配数字主体，并撤销依赖旧标识的授权凭据。
func (s *AccountService) MigrateTestSubject(ctx context.Context, rawUsername string) (string, error) {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return "", ErrInvalidInput
	}
	var subject string
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		user, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, dao.ErrNotFound) {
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

// AccountDetails 要求有效的正式会话，再读取账号主体编号及登录活动。
func (s *AccountService) AccountDetails(ctx context.Context, session, browser string) (int64, model.LoginActivity, error) {
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false)
	if err != nil {
		return 0, model.LoginActivity{}, err
	}
	if !user.Policy.Personal() {
		return user.CreatedAt, model.LoginActivity{}, nil
	}
	activity, err := s.rt.root.LoginActivity(ctx, user.ID)
	return user.CreatedAt, activity, err
}
