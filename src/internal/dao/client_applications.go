package dao

// 持久化开发者提交的 RP 申请及其核验、启用状态。
// SQL 的 WHERE 包含预期归属和状态。调用方用受影响行数判断是否仍可完成状态转换。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const clientApplicationQuery = `SELECT a.id, a.applicant_id, a.domain, a.name, a.responsible_name,
	a.icp_record_number, a.psb_record_number, a.processing_address, COALESCE(c.redirect_uris_json, a.redirect_uris_json),
	a.purpose, a.contact, a.privacy_policy_url, a.separate_handler, a.scope,
	a.status, a.dns_verified_at, a.submitted_at, a.review_note,
	COALESCE(a.client_id, ''), c.disabled_at IS NOT NULL, c.deleted_at IS NOT NULL,
	COALESCE(c.paused_by_admin, 0), a.created_at
	FROM client_applications a LEFT JOIN clients c ON c.id = a.client_id`

// ClientApplicationByID 读取申请内容及已领取客户端的状态。
func (s *Store) ClientApplicationByID(ctx context.Context, id string) (model.ClientApplication, error) {
	app, err := scanClientApplication(s.read().QueryRowContext(ctx, clientApplicationQuery+` WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return model.ClientApplication{}, ErrNotFound
	}
	return app, err
}

// ListClientApplications 显示申请人的全部申请，或向管理员列出已提交的申请。
func (s *Store) ListClientApplications(ctx context.Context, applicantID *int64) ([]model.ClientApplication, error) {
	rows, err := s.read().QueryContext(ctx, clientApplicationQuery+
		` WHERE ((:owner IS NULL AND a.submitted_at IS NOT NULL) OR a.applicant_id = :owner)
		ORDER BY CASE a.status WHEN 'pending' THEN 0 ELSE 1 END, a.created_at DESC, a.id`,
		sql.Named("owner", nullableInt64(applicantID)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ClientApplication
	for rows.Next() {
		app, err := scanClientApplication(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, app)
	}
	return out, rows.Err()
}

func scanClientApplication(row interface{ Scan(...any) error }) (model.ClientApplication, error) {
	var a model.ClientApplication
	var uris string
	var verified, submitted sql.NullInt64
	err := row.Scan(&a.ID, &a.ApplicantID, &a.Domain, &a.Name, &a.ResponsibleName, &a.ICPRecordNumber,
		&a.PSBRecordNumber, &a.ProcessingAddress, &uris, &a.Purpose, &a.Contact,
		&a.PrivacyPolicyURL, &a.SeparateHandler, &a.Scope, &a.Status, &verified, &submitted, &a.ReviewNote,
		&a.ClientID, &a.ClientDisabled, &a.ClientDeleted, &a.ClientAdminPaused, &a.CreatedAt)
	if err != nil {
		return model.ClientApplication{}, err
	}
	if err := json.Unmarshal([]byte(uris), &a.RedirectURIs); err != nil {
		return model.ClientApplication{}, err
	}
	a.DNSVerifiedAt = scanOptionalInt64(verified)
	a.SubmittedAt = scanOptionalInt64(submitted)
	return a, nil
}

// InsertClientApplication 写入一项待审核申请。
func (s *Store) InsertClientApplication(ctx context.Context, a model.ClientApplication) error {
	uris, err := json.Marshal(a.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = s.exec.ExecContext(ctx, `INSERT INTO client_applications(
		id, applicant_id, domain, name, responsible_name, icp_record_number, psb_record_number,
		processing_address, redirect_uris_json, purpose, contact, privacy_policy_url,
		separate_handler, scope, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.ApplicantID, a.Domain, a.Name, a.ResponsibleName, a.ICPRecordNumber,
		a.PSBRecordNumber, a.ProcessingAddress, string(uris), a.Purpose, a.Contact, a.PrivacyPolicyURL,
		boolToInt(a.SeparateHandler), a.Scope, a.CreatedAt)
	return err
}

// ApproveVerifiedApplication 同时记录精确域名核验和自动批准。
func (s *Store) ApproveVerifiedApplication(ctx context.Context, id string, applicantID, now int64) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE client_applications
		SET dns_verified_at = ?, submitted_at = COALESCE(submitted_at, ?), reviewed_at = COALESCE(reviewed_at, ?), status = 'approved'
		WHERE id = ? AND applicant_id = ? AND status IN ('pending', 'approved') AND client_id IS NULL`, now, now, now, id, applicantID)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}

// LinkApplicationClient 在领取凭据的事务里将获批申请绑定到唯一客户端。
func (s *Store) LinkApplicationClient(ctx context.Context, id, clientID string) error {
	res, err := s.exec.ExecContext(ctx, `UPDATE client_applications SET client_id = ?
		WHERE id = ? AND status = 'approved' AND client_id IS NULL`, clientID, id)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}

// ActiveDomainOccupied 检查精确域名下是否已存在未删除（含管理员暂停）的客户端。
func (s *Store) ActiveDomainOccupied(ctx context.Context, domain string) (bool, error) {
	var exists int
	err := s.read().QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM clients WHERE verified_domain = ? AND deleted_at IS NULL)`,
		domain).Scan(&exists)
	return exists == 1, err
}

// CountPendingClientApplications 返回指定申请人当前处于待核验状态的申请数量。
func (s *Store) CountPendingClientApplications(ctx context.Context, applicantID int64) (int, error) {
	var count int
	err := s.read().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM client_applications WHERE applicant_id = ? AND status = 'pending'`,
		applicantID).Scan(&count)
	return count, err
}

// DeleteUnclaimedClientApplication 删除申请人自己尚未绑定客户端的申请。
func (s *Store) DeleteUnclaimedClientApplication(ctx context.Context, id string, applicantID int64) error {
	res, err := s.exec.ExecContext(ctx,
		`DELETE FROM client_applications WHERE id = ? AND applicant_id = ? AND status IN ('pending', 'approved') AND client_id IS NULL`,
		id, applicantID)
	if err != nil {
		return err
	}
	_, err = expectSingleRow(res)
	return err
}
