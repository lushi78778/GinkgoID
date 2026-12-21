package identity

import (
	"context"
	"crypto/rand"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// HistoricalReviewTTL 是管理员独立复核后允许重建本地凭据的最长时限。
const HistoricalReviewTTL int64 = 24 * 3600

func historyHigh(ctx context.Context, tx *storage.Store) (int64, error) {
	var high int64
	err := tx.QueryRow(ctx, "SELECT detail FROM offline_guards WHERE purpose='hold'").Scan(&high)
	if storage.IsNoRows(err) {
		return 0, nil
	}
	return high, err
}

// 历史冻结边界由恢复时的最高账号编号确定，只有完整重建凭据的账号才能解除。
func historicalFrozen(ctx context.Context, tx *storage.Store, id int64) (bool, error) {
	high, err := historyHigh(ctx, tx)
	if err != nil || id > high {
		return false, err
	}
	var completed bool
	err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM historical_recoveries WHERE user_id=? AND completed_at IS NOT NULL)", id).Scan(&completed)
	return !completed, err
}

const historicalEligible = `u.status='disabled' AND a.client_mode='all'
 AND NOT EXISTS(SELECT 1 FROM privacy_events v WHERE v.user_id=u.id AND v.kind='historical_closure')
 AND EXISTS(SELECT 1 FROM offline_guards WHERE purpose='confirmed')
 AND NOT EXISTS(SELECT 1 FROM offline_guards WHERE purpose='restore')`

// reviewHistorical 的调用者已持有管理锁、操作者和目标锁，并核对安全版本。
// 审批只授权后续邮件验证，不启用账号。续批和撤销推进版本，失效此前签发的证明。
func reviewHistorical(ctx context.Context, tx *storage.Store, id, reviewer, version, now int64, op string) error {
	held, err := historicalFrozen(ctx, tx, id)
	if err != nil {
		return err
	}
	if !held {
		return ErrForbidden
	}
	var eligible bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users u JOIN account_policies a ON a.user_id=u.id
 JOIN user_emails e ON e.user_id=u.id WHERE u.id=? AND `+historicalEligible+")", id).Scan(&eligible)
	if err != nil {
		return err
	}
	if !eligible {
		return ErrForbidden
	}
	res, err := tx.Exec(ctx, "DELETE FROM historical_recoveries WHERE user_id=? AND completed_at IS NULL", id)
	if err != nil {
		return err
	}
	if op == "historical_cancel" {
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
	}
	if err := bumpSecurityVersion(ctx, tx, id); err != nil {
		return err
	}
	if op == "historical_cancel" {
		return nil
	}
	_, err = tx.Exec(ctx, "INSERT INTO historical_recoveries(user_id,security_version,approved_by,approved_at,expires_at) VALUES(?,?,?,?,?)", id, version+1, reviewer, now, now+HistoricalReviewTTL)
	return err
}

// ResetAgreement 由 HTTP 层提供当前协议版本，仅历史身份重建要求重新确认。
type ResetAgreement struct {
	Terms, Privacy                 string
	AcceptedTerms, AcceptedPrivacy bool
}

func (a ResetAgreement) accepted() bool {
	return a.AcceptedTerms && a.AcceptedPrivacy && a.Terms != "" && a.Privacy != ""
}

// 完成历史身份重建时先核销复核记录，随后在同一事务内写入全新的密码和普通个人策略。
// 历史管理员角色、密码、动态码、通行密钥、授权及应用状态均不从快照恢复。
func completeHistoricalRecovery(ctx context.Context, tx *storage.Store, target resetTarget, encoded string, now int64, agreement ResetAgreement) error {
	held, err := historicalFrozen(ctx, tx, target.id)
	if err != nil {
		return err
	}
	if !held || !agreement.accepted() {
		return ErrInvalidState
	}
	var oldCredentials bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles WHERE user_id=?)
 OR EXISTS(SELECT 1 FROM user_passwords WHERE user_id=?)
 OR EXISTS(SELECT 1 FROM login_totp WHERE user_id=?)
 OR EXISTS(SELECT 1 FROM login_passkeys WHERE user_id=?)
 OR EXISTS(SELECT 1 FROM external_links WHERE user_id=?)
 OR EXISTS(SELECT 1 FROM login_credentials WHERE user_id=?)`, target.id, target.id, target.id, target.id, target.id, target.id).Scan(&oldCredentials)
	if err != nil {
		return err
	}
	if oldCredentials {
		return ErrInvalidState
	}
	res, err := tx.Exec(ctx, "UPDATE historical_recoveries SET completed_at=? WHERE user_id=? AND security_version=? AND completed_at IS NULL AND expires_at>?", now, target.id, target.version, now)
	if err != nil {
		return err
	}
	if err = requireOne(res.RowsAffected()); err != nil {
		return err
	}
	if err = insertPassword(ctx, tx, target.id, encoded, now); err != nil {
		return err
	}
	// 邮箱归属已重新证明，变更绑定标识和验证时间，失效旧绑定相关挑战。
	var binding [16]byte
	if _, err = rand.Read(binding[:]); err != nil {
		return err
	}
	res, err = tx.Exec(ctx, "UPDATE user_emails SET binding_id=?,verified_at=? WHERE user_id=? AND binding_id=?", binding[:], now, target.id, []byte(target.binding))
	if err != nil {
		return err
	}
	if err = requireOne(res.RowsAffected()); err != nil {
		return err
	}
	policy := DefaultPolicy()
	policy.RequireMFA = true
	policy.UpdatedAt = now
	if err = writePolicy(ctx, tx, target.id, policy); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM signup_agreements WHERE user_id=?", target.id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO signup_agreements(user_id,terms_version,privacy_version,accepted_at) VALUES(?,?,?,?)", target.id, agreement.Terms, agreement.Privacy, now); err != nil {
		return err
	}
	if err = setStatus(ctx, tx, target.id, StatusDisabled, StatusActive); err != nil {
		return err
	}
	u, err := UserByID(ctx, tx, target.id)
	if err != nil {
		return err
	}
	if err = auditManagement(ctx, tx, target.id, u.Subject, "historical_complete", "邮箱重新验证并建立新密码", now); err != nil {
		return err
	}
	return queueSecurityNotice(ctx, tx, target.id, "recovery", now)
}
