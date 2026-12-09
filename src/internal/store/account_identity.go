package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func (s *Store) LastSubjectNumber(ctx context.Context) (int64, error) {
	var number int64
	err := s.exec.QueryRowContext(ctx, `SELECT last_issued FROM account_subject_sequence WHERE id = 1`).Scan(&number)
	return number, err
}

func (s *Store) SetLastSubjectNumber(ctx context.Context, number int64) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE account_subject_sequence SET last_issued = ? WHERE id = 1 AND last_issued < ?`, number, number)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}

func (s *Store) ReplaceLegacySubject(ctx context.Context, id int64, oldSubject, newSubject string) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE users SET legacy_subject = subject, subject = ?
		WHERE id = ? AND subject = ? AND legacy_subject IS NULL`, newSubject, id, oldSubject)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}

func (s *Store) RecordLogin(ctx context.Context, userID, at int64, ip string) error {
	const q = `INSERT INTO user_login_activity(user_id, latest_at, latest_ip) VALUES (?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			previous_at = user_login_activity.latest_at, previous_ip = user_login_activity.latest_ip,
			latest_at = excluded.latest_at, latest_ip = excluded.latest_ip`
	if _, err := s.exec.ExecContext(ctx, q, userID, at, ip); err != nil {
		return fmt.Errorf("记录成功登录: %w", err)
	}
	return nil
}

func (s *Store) LoginActivity(ctx context.Context, userID int64) (model.LoginActivity, error) {
	var activity model.LoginActivity
	var previousAt sql.NullInt64
	var previousIP sql.NullString
	err := s.exec.QueryRowContext(ctx, `SELECT latest_at, latest_ip, previous_at, previous_ip
		FROM user_login_activity WHERE user_id = ?`, userID).Scan(
		&activity.Latest.At, &activity.Latest.IP, &previousAt, &previousIP,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.LoginActivity{}, nil
	}
	if err != nil {
		return model.LoginActivity{}, fmt.Errorf("查询登录记录: %w", err)
	}
	if previousAt.Valid {
		activity.Previous = model.LoginRecord{At: previousAt.Int64, IP: previousIP.String}
	}
	return activity, nil
}
