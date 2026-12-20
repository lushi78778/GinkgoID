package identity

// 管理员资格与会话证明分开判断，避免将持有角色等同于已经完成登录。

import (
	"context"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// RoleAdmin 是管理员角色名。
const RoleAdmin = "admin"

// HasRole 判断账号是否持有指定角色。
func HasRole(ctx context.Context, st *storage.Store, userID int64, role string) (bool, error) {
	var ok bool
	err := st.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles WHERE user_id = ? AND role = ?)`, userID, role).Scan(&ok)
	if err != nil {
		return false, storage.Classify(err)
	}
	return ok, nil
}

// 重新启用只核对账号基础条件，恢复中的管理员仍需登录完成验证器登记。
const adminAccount = ` FROM users u
 JOIN user_emails e ON e.user_id=u.id
 JOIN user_passwords p ON p.user_id=u.id
 JOIN account_policies a ON a.user_id=u.id
 WHERE u.status='active' AND a.can_edit_identity=1 AND a.client_mode='all'`

// 参与交接和管理操作还要满足当前因素策略。
const adminFactors = adminAccount + `
 AND NOT EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id AND t.recovery_hash IS NOT NULL)
 AND (a.require_mfa=0 OR EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id AND t.recovery_hash IS NULL))`
const usableAdmin = adminFactors + ` AND EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin')`

// IsUsableAdmin 只判断账号资格；入口仍须验证当前会话及操作时效。
func IsUsableAdmin(ctx context.Context, st *storage.Store, userID int64) (bool, error) {
	var ok bool
	err := st.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+usableAdmin+" AND u.id=?)", userID).Scan(&ok)
	if err != nil {
		return false, storage.Classify(err)
	}
	return ok, nil
}

// 接任者须在当前安全版本完成本地验证。晋升会换版，晋升前的登录不能用于原管理员注销。
const verifiedAdminSession = ` AND EXISTS(SELECT 1 FROM login_credentials c
 WHERE c.user_id=u.id AND c.security_version=u.security_version AND c.purpose='session'
 AND c.auth_method='verified' AND c.issued_at<=? AND c.expires_at>?)`

// HasAdminSuccessor 供注销页预检和写事务复核使用。接任者的本地验证会话必须仍有效。
func HasAdminSuccessor(ctx context.Context, st *storage.Store, id, now int64) (bool, error) {
	var ready bool
	err := st.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+usableAdmin+verifiedAdminSession+" AND u.id<>?)", now, now, id).Scan(&ready)
	return ready, err
}

// CountUsableAdmins 统计具备管理资格且未处于因素恢复过程的管理员。
func CountUsableAdmins(ctx context.Context, st *storage.Store) (int, error) {
	var n int
	if err := st.QueryRow(ctx, "SELECT COUNT(*)"+usableAdmin).Scan(&n); err != nil {
		return 0, storage.Classify(err)
	}
	return n, nil
}

// requireUsableAdmin 要求操作者当前是可用管理员；未完成设置的管理员只能继续设置，不能执行管理动作。
func requireUsableAdmin(ctx context.Context, st *storage.Store, actorID int64) error {
	if err := st.LockAdministration(ctx); err != nil {
		return err
	}
	ok, err := IsUsableAdmin(ctx, st, actorID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

func ensureUserExists(ctx context.Context, st *storage.Store, userID int64) error {
	var status string
	err := st.QueryRow(ctx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status)
	if storage.IsNoRows(err) {
		return ErrNotFound
	}
	if err != nil {
		return storage.Classify(err)
	}
	return nil
}

// revokeUserGrants 在账号写事务内终止待办、未消费授权码及已签发授权。
func revokeUserGrants(ctx context.Context, st *storage.Store, userID int64) error {
	if _, err := st.Exec(ctx, "DELETE FROM op_consents WHERE user_id=?", userID); err != nil {
		return err
	}
	if _, err := st.Exec(ctx, "UPDATE op_grants SET phase=CASE WHEN phase='pending' THEN 'denied' ELSE 'revoked' END WHERE user_id=? AND phase IN ('pending','code','issued')", userID); err != nil {
		return err
	}
	return nil
}

// bumpSecurityVersion 抬高账号安全版本，使旧会话、授权码与令牌在后续校验中失效。
func bumpSecurityVersion(ctx context.Context, st *storage.Store, userID int64) error {
	if err := revokeUserGrants(ctx, st, userID); err != nil {
		return err
	}
	res, err := st.Exec(ctx, `UPDATE users SET security_version = security_version + 1 WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// GrantAdmin 授予管理员角色。目标必须符合个人账号的管理资格。
// 已持有管理员角色时幂等返回 nil。
func GrantAdmin(ctx context.Context, st *storage.Store, actorID, targetID int64, now int64) error {
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := requireUsableAdmin(ctx, tx, actorID); err != nil {
			return err
		}
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id = ?`, targetID).Scan(&status)
		if storage.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return storage.Classify(err)
		}
		if Status(status) != StatusActive {
			return ErrInvalidState
		}
		if err := tx.LockUser(ctx, targetID); err != nil {
			return err
		}
		var ready bool
		if err := tx.QueryRow(ctx,
			"SELECT EXISTS(SELECT 1"+adminFactors+" AND u.id=?)",
			targetID).Scan(&ready); err != nil {
			return storage.Classify(err)
		}
		if !ready {
			// 恢复中的账号不能作为接任者。
			return ErrInvalidState
		}
		has, err := HasRole(ctx, tx, targetID, RoleAdmin)
		if err != nil {
			return err
		}
		if has {
			return nil
		}
		return grantAdminRole(ctx, tx, actorID, targetID, now)
	})
}

// 调用方持有管理状态锁与目标行锁，并已核对接任资格。
func grantAdminRole(ctx context.Context, tx *storage.Store, actorID, targetID, now int64) error {
	if _, err := tx.Exec(ctx, `INSERT INTO user_roles(user_id, role, granted_at, granted_by) VALUES(?, 'admin', ?, ?)`, targetID, now, actorID); err != nil {
		return err
	}
	return bumpSecurityVersion(ctx, tx, targetID)
}

// RevokeAdmin 撤销管理员角色。不得移除最后一名可用管理员；被撤销者旧凭据随安全版本失效。
func RevokeAdmin(ctx context.Context, st *storage.Store, actorID, targetID int64) error {
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := requireUsableAdmin(ctx, tx, actorID); err != nil {
			return err
		}
		has, err := HasRole(ctx, tx, targetID, RoleAdmin)
		if err != nil {
			return err
		}
		if !has {
			return ErrNotFound
		}
		usable, err := IsUsableAdmin(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if usable {
			count, err := CountUsableAdmins(ctx, tx)
			if err != nil {
				return err
			}
			if count <= 1 {
				return ErrLastAdmin
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE user_id = ? AND role = 'admin'`, targetID); err != nil {
			return err
		}
		return bumpSecurityVersion(ctx, tx, targetID)
	})
}
