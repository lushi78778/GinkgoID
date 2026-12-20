package identity

import (
	"context"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// ApproveAdminRecovery 仅供持有独占实例锁的本地运维入口调用。绑定不可变主体和安全版本，
// 补发同时作废尚未完成的批准。签发本身不改变账号的登录能力。
func ApproveAdminRecovery(ctx context.Context, s *storage.Store, subject string, now int64) (string, error) {
	raw, err := DecodeSubject(subject)
	if err != nil {
		return "", err
	}
	permit := NewBrowserToken()
	hash := digestKey(permit)
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		var id, version int64
		if err := tx.QueryRow(ctx, "SELECT id,security_version FROM users WHERE subject=?", raw[:]).Scan(&id, &version); err != nil {
			if storage.IsNoRows(err) {
				return ErrNotFound
			}
			return storage.Classify(err)
		}
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		ok, err := IsUsableAdmin(ctx, tx, id)
		if err != nil {
			return err
		}
		if !ok {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, "UPDATE admin_recoveries SET cancelled_at=? WHERE user_id=? AND cancelled_at IS NULL AND completed_at IS NULL", now, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO admin_recoveries(permit_hash,user_id,security_version,issued_at,expires_at) VALUES(?,?,?,?,?)", hash[:], id, version, now, now+900)
		return err
	})
	if err != nil {
		return "", err
	}
	return permit, nil
}

// BeginAdminRecovery 运维批准、密码首验与旧恢复码缺一不可。批准只绑定一份首验。
// 旧恢复材料在新因素正式激活时整组替换，避免最后一位管理员因中断失去恢复能力。
func (m *MFA) BeginAdminRecovery(ctx context.Context, s *storage.Store, token, browser, permit, code string, clock func() int64) (Enrollment, error) {
	if _, ok := decodeToken32(permit); !ok || len(code) != 26 {
		return Enrollment{}, ErrInvalidCode
	}
	ph, ch := digestKey(permit), digestKey(code)
	matched := false
	err := withProof(ctx, s, token, browser, clock, func(tx *storage.Store, p factorProof, now int64) error {
		if !p.admin || !p.first || p.method != "password" || now-p.issued >= 300 {
			return ErrForbidden
		}
		if err := reserveBudget(ctx, tx, "admin-recovery", p.token, 5, 600, now); err != nil {
			return err
		}
		res, err := tx.Exec(ctx, `UPDATE admin_recoveries SET verified_at=?,proof_hash=?
 WHERE user_id=? AND security_version=? AND permit_hash=? AND issued_at<=? AND expires_at>?
 AND verified_at IS NULL AND cancelled_at IS NULL AND completed_at IS NULL
 AND EXISTS(SELECT 1 FROM login_recovery_codes WHERE user_id=? AND code_hash=?)`, now, p.token[:], p.id, p.version, ph[:], now, now, p.id, ch[:])
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		matched = n == 1
		return err
	})
	if err != nil {
		return Enrollment{}, err
	}
	if !matched {
		return Enrollment{}, ErrInvalidCode
	}
	return m.BeginEnrollment(ctx, s, token, browser, clock())
}

const approvedRecovery = ` WHERE user_id=? AND security_version=? AND proof_hash=? AND expires_at>?
 AND verified_at IS NOT NULL AND cancelled_at IS NULL AND completed_at IS NULL`

func (p factorProof) checkReplacement(ctx context.Context, s *storage.Store, now int64) error {
	if !p.first || p.method != "password" {
		return ErrForbidden
	}
	var approved bool
	err := s.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM admin_recoveries"+approvedRecovery+")", p.id, p.version, p.token[:], now).Scan(&approved)
	if err != nil {
		return storage.Classify(err)
	}
	if !approved {
		return ErrForbidden
	}
	return nil
}

// 初次登记没有旧因素。替换时批准核销、通行密钥撤销和新因素写入必须同成同败。
func (p factorProof) finishReplacement(ctx context.Context, tx *storage.Store, now int64) error {
	var existing bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM login_totp WHERE user_id=?)", p.id).Scan(&existing); err != nil {
		return storage.Classify(err)
	}
	if !existing {
		return nil
	}
	res, err := tx.Exec(ctx, "UPDATE admin_recoveries SET completed_at=?"+approvedRecovery, now, p.id, p.version, p.token[:], now)
	if err != nil {
		return err
	}
	if err := requireOne(res.RowsAffected()); err != nil {
		return err
	}
	if err := queueSecurityNotice(ctx, tx, p.id, "recovery", now); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM login_passkeys WHERE user_id=?", p.id)
	return err
}
