package identity

// 管理管理员角色投影与可用管理员判定。
// 管理员是角色，不是独立字段；可用管理员必须处于 active 且具备已验证邮箱与密码，未完成设置的待定管理员不能执行管理操作。

import (
	"context"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// RoleAdmin 是管理员角色名。开发者资格在后续里程碑以资格来源投影，不复用此角色。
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

// IsUsableAdmin 判断账号是否为可用管理员：持有 admin 角色、处于 active、具备已验证邮箱与密码。
// 强认证（MFA）在 alpha.4 接入后加入此判定；未完成设置的待定管理员不满足条件，只能继续设置流程。
func IsUsableAdmin(ctx context.Context, st *storage.Store, userID int64) (bool, error) {
	var ok bool
	err := st.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM users u
		JOIN user_roles r ON r.user_id = u.id AND r.role = 'admin'
		JOIN user_emails e ON e.user_id = u.id
		JOIN user_passwords p ON p.user_id = u.id
		WHERE u.id = ? AND u.status = 'active')`, userID).Scan(&ok)
	if err != nil {
		return false, storage.Classify(err)
	}
	return ok, nil
}

// CountUsableAdmins 返回站点可用管理员数量，用于最后管理员保护。
func CountUsableAdmins(ctx context.Context, st *storage.Store) (int, error) {
	var count int
	err := st.QueryRow(ctx, `SELECT COUNT(*) FROM users u
		JOIN user_roles r ON r.user_id = u.id AND r.role = 'admin'
		JOIN user_emails e ON e.user_id = u.id
		JOIN user_passwords p ON p.user_id = u.id
		WHERE u.status = 'active'`).Scan(&count)
	if err != nil {
		return 0, storage.Classify(err)
	}
	return count, nil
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

// bumpSecurityVersion 抬高账号安全版本，使旧会话、授权码与令牌在后续校验中失效。
func bumpSecurityVersion(ctx context.Context, st *storage.Store, userID int64) error {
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

// GrantAdmin 授予管理员角色。目标必须处于 active 且已设置邮箱与密码，授予后策略要求 MFA。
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
		var ready bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM user_emails e JOIN user_passwords p ON p.user_id = e.user_id WHERE e.user_id = ?)`,
			targetID).Scan(&ready); err != nil {
			return storage.Classify(err)
		}
		if !ready {
			// 提升前检查目标能够满足管理员策略，失败时提示先完成邮箱与密码设置。
			return ErrInvalidState
		}
		has, err := HasRole(ctx, tx, targetID, RoleAdmin)
		if err != nil {
			return err
		}
		if has {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_roles(user_id, role, granted_at, granted_by) VALUES(?, 'admin', ?, ?)`, targetID, now, actorID); err != nil {
			return err
		}
		policy, err := PolicyOf(ctx, tx, targetID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if errors.Is(err, ErrNotFound) {
			policy = DefaultPolicy()
		}
		policy.RequireMFA = true
		policy.UpdatedAt = now
		if err := writePolicy(ctx, tx, targetID, policy); err != nil {
			return err
		}
		return bumpSecurityVersion(ctx, tx, targetID)
	})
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
