package dao

// 读写开发者认证申请、审核结论及审核信息。
// 写入条件明确哪些账号和状态可以被更新，Service 根据结果决定页面或接口应返回什么。

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const developerProfileSelect = `SELECT d.user_id, u.username, COALESCE(e.address, ''),
	d.kind, d.name, d.contact_name, d.homepage, d.purpose, d.status, d.review_note
	FROM developer_profiles d JOIN users u ON u.id = d.user_id
	LEFT JOIN user_emails e ON e.user_id = d.user_id`

// DeveloperProfile 根据账户查找开发者申请和审核状态。
func (s *Store) DeveloperProfile(ctx context.Context, userID int64) (model.DeveloperProfile, error) {
	profile, err := scanDeveloperProfile(s.read().QueryRowContext(ctx, developerProfileSelect+" WHERE d.user_id = ?", userID))
	if errors.Is(err, sql.ErrNoRows) {
		return model.DeveloperProfile{}, ErrNotFound
	}
	return profile, err
}

// ListDeveloperProfiles 先列出待审核的申请，再列出已处理记录。
func (s *Store) ListDeveloperProfiles(ctx context.Context) ([]model.DeveloperProfile, error) {
	rows, err := s.read().QueryContext(ctx, developerProfileSelect+`
		ORDER BY d.status = 'pending' DESC, d.submitted_at DESC, d.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var profiles []model.DeveloperProfile
	for rows.Next() {
		profile, err := scanDeveloperProfile(rows)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, profile)
	}
	return profiles, rows.Err()
}

func scanDeveloperProfile(row interface{ Scan(...any) error }) (model.DeveloperProfile, error) {
	var p model.DeveloperProfile
	err := row.Scan(&p.UserID, &p.Username, &p.Email, &p.Kind, &p.Name,
		&p.ContactName, &p.Homepage, &p.Purpose, &p.Status, &p.ReviewNote)
	return p, err
}

// SubmitDeveloperProfile 创建申请，或允许未通过的账号用更新后的资料重新申请。
func (s *Store) SubmitDeveloperProfile(ctx context.Context, userID int64, p model.DeveloperProfile, now int64) (int64, error) {
	res, err := s.exec.ExecContext(ctx, `
INSERT INTO developer_profiles (user_id, kind, name, contact_name, homepage, purpose, status, submitted_at)
VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
ON CONFLICT(user_id) DO UPDATE SET kind = excluded.kind, name = excluded.name,
    contact_name = excluded.contact_name, homepage = excluded.homepage, purpose = excluded.purpose,
    status = 'pending', review_note = '', submitted_at = excluded.submitted_at, reviewed_at = NULL, reviewer_id = NULL
WHERE developer_profiles.status = 'rejected'
`, userID, p.Kind, p.Name, p.ContactName, p.Homepage, p.Purpose, now)
	if err != nil {
		return 0, err
	}
	return singleRowConditional(res)
}

// ReviewDeveloperProfile 只处理仍在待审核的开发者申请。
func (s *Store) ReviewDeveloperProfile(ctx context.Context, userID, reviewerID int64, decision, note string, now int64) (int64, error) {
	res, err := s.exec.ExecContext(ctx, `
UPDATE developer_profiles SET status = ?, review_note = ?, reviewed_at = ?, reviewer_id = ?
WHERE user_id = ? AND status = 'pending'
`, decision, note, now, reviewerID, userID)
	if err != nil {
		return 0, err
	}
	return singleRowConditional(res)
}

// RevokeDeveloperProfile 撤销已通过的开发者认证资格并记录原因。
func (s *Store) RevokeDeveloperProfile(ctx context.Context, userID, reviewerID int64, note string, now int64) (int64, error) {
	res, err := s.exec.ExecContext(ctx, `
UPDATE developer_profiles SET status = 'rejected', review_note = ?, reviewed_at = ?, reviewer_id = ?
WHERE user_id = ? AND status = 'approved'
`, note, now, reviewerID, userID)
	if err != nil {
		return 0, err
	}
	return singleRowConditional(res)
}
