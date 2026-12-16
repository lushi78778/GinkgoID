package dao

// 保存发号序列和账号登录活动，提供旧主体查询与迁移所需的条件更新。
// 调用方可把发号和账号插入放进同一个事务。独立发号记录由上层协调。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// LastSubjectNumber 读取数据库记录的主体编号高水位。
func (s *Store) LastSubjectNumber(ctx context.Context) (int64, error) {
	var number int64
	err := s.read().QueryRowContext(ctx, `SELECT last_issued FROM account_subject_sequence WHERE id = 1`).Scan(&number)
	return number, err
}

// SetLastSubjectNumber 仅允许主体编号高水位向前推进。
func (s *Store) SetLastSubjectNumber(ctx context.Context, number int64) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE account_subject_sequence SET last_issued = ? WHERE id = 1 AND last_issued < ?`, number, number)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}

// ReplaceLegacySubject 在旧主体仍匹配且尚未迁移时替换主体，并保留原值。
func (s *Store) ReplaceLegacySubject(ctx context.Context, id int64, oldSubject, newSubject string) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE users SET legacy_subject = subject, subject = ?
		WHERE id = ? AND subject = ? AND legacy_subject IS NULL`, newSubject, id, oldSubject)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}

// RecordLogin 记录最新成功登录，并将上一条最新记录转为前次记录。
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

// LoginActivity 读取指定账号的最近两次成功登录记录。没有记录时返回空视图。
func (s *Store) LoginActivity(ctx context.Context, userID int64) (model.LoginActivity, error) {
	var activity model.LoginActivity
	var previousAt sql.NullInt64
	var previousIP sql.NullString
	err := s.read().QueryRowContext(ctx, `SELECT latest_at, latest_ip, previous_at, previous_ip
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
