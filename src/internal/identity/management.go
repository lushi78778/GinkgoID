package identity

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// ManagedUser 是管理页的账号快照，写请求按主体和安全版本定位目标。
type ManagedUser struct {
	Subject, Name, Email, Status             string
	Version                                  int64
	Admin, Restricted, Shared, Self          bool
	Historical, ReviewEligible, ReviewExists bool
	ReviewExpires                            int64
}

// ManagementEvent 是管理员页面显示的一条已提交操作记录。
type ManagementEvent struct {
	Actor, Target, Operation, Reason string
	HappenedAt                       int64
}

// ManagementEvents 返回最近的操作记录，仅向可用管理员开放。
func (o Operator) ManagementEvents(ctx context.Context, s *storage.Store) ([]ManagementEvent, error) {
	return managementList(ctx, s, o, true, func(tx *storage.Store, _ factorProof) ([]ManagementEvent, error) {
		rows, err := tx.Query(ctx, `SELECT COALESCE(u.username,''),e.target,e.operation,e.reason,e.happened_at
 FROM management_events e LEFT JOIN users u ON u.id=e.actor_id
 ORDER BY e.happened_at DESC,e.event_id DESC LIMIT 50`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var events []ManagementEvent
		for rows.Next() {
			var event ManagementEvent
			if err := rows.Scan(&event.Actor, &event.Target, &event.Operation, &event.Reason, &event.HappenedAt); err != nil {
				return nil, err
			}
			events = append(events, event)
		}
		return events, rows.Err()
	})
}

// ManagedUsersPageSize 同时约束用户查询和下一页偏移，避免页面与查询分别维护批量大小。
const ManagedUsersPageSize = 50

// Users 按稳定主键分页，查询结果仅返回掩码邮箱。多读一条供页面判断是否存在下一页。
func (o Operator) Users(ctx context.Context, s *storage.Store, offset int) ([]ManagedUser, error) {
	return managementList(ctx, s, o, true, func(tx *storage.Store, actor factorProof) ([]ManagedUser, error) {
		if offset < 0 {
			return nil, ErrInvalidInput
		}
		high, err := historyHigh(ctx, tx)
		if err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, `SELECT u.id,u.subject,u.username,COALESCE(e.address,''),u.status,u.security_version,a.can_edit_identity=0,a.client_mode='allowlist',
 EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND role='admin'),
 (u.id<=? AND u.status<>'deleted' AND h.completed_at IS NULL),
 (u.id<=? AND h.completed_at IS NULL AND e.user_id IS NOT NULL AND `+historicalEligible+`),
 (h.user_id IS NOT NULL AND h.completed_at IS NULL),COALESCE(h.expires_at,0)
 FROM users u LEFT JOIN user_emails e ON e.user_id=u.id JOIN account_policies a ON a.user_id=u.id
 LEFT JOIN historical_recoveries h ON h.user_id=u.id ORDER BY u.id LIMIT ? OFFSET ?`, high, high, ManagedUsersPageSize+1, offset)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []ManagedUser
		for rows.Next() {
			var u ManagedUser
			var sub []byte
			var id int64
			if err := rows.Scan(&id, &sub, &u.Name, &u.Email, &u.Status, &u.Version, &u.Restricted, &u.Shared, &u.Admin, &u.Historical, &u.ReviewEligible, &u.ReviewExists, &u.ReviewExpires); err != nil {
				return nil, err
			}
			u.Subject = base64.RawURLEncoding.EncodeToString(sub)
			u.Self = id == actor.id
			if u.Email != "" {
				u.Email = model.MaskEmail(u.Email)
			}
			out = append(out, u)
		}
		return out, rows.Err()
	})
}

// ManageUser 只接受未过期的账号快照。受限账号不可提升，管理端不提供绕过交接的自我降级。
func (o Operator) ManageUser(ctx context.Context, s *storage.Store, subject string, version int64, op, reason, client string) error {
	sub, err := DecodeSubject(subject)
	reason = strings.TrimSpace(reason)
	if err != nil || reason == "" || utf8.RuneCountInString(reason) > 500 || !utf8.ValidString(reason) {
		return FieldError("请核对账号并填写操作原因")
	}
	return o.write(ctx, s, true, true, func(tx *storage.Store, p factorProof, now int64) error {
		var id int64
		if err := tx.QueryRow(ctx, "SELECT id FROM users WHERE subject=?", sub[:]).Scan(&id); err != nil {
			if storage.IsNoRows(err) {
				return ErrNotFound
			}
			return storage.Classify(err)
		}
		if id == p.id {
			return ErrForbidden
		}
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		var status Status
		var rev int64
		var admin bool
		if err := tx.QueryRow(ctx, `SELECT status,security_version,
 EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin')
 FROM users u WHERE u.id=?`, id).Scan(&status, &rev, &admin); err != nil {
			return err
		}
		if rev != version || status != StatusActive && !(status == StatusDisabled && (op == "enable" || op == "historical_approve" || op == "historical_cancel")) {
			return ErrInvalidState
		}
		policy, err := PolicyOf(ctx, tx, id)
		if err != nil {
			return err
		}
		switch op {
		case "historical_approve", "historical_cancel":
			err = reviewHistorical(ctx, tx, id, p.id, rev, now, op)
		case "disable":
			err = setStatus(ctx, tx, id, status, StatusDisabled)
		case "enable":
			if status != StatusDisabled {
				return ErrInvalidState
			}
			if policy.ClientMode == ClientModeAllowlist {
				var hasPassword bool
				if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM user_passwords WHERE user_id=?)", id).Scan(&hasPassword); err != nil {
					return err
				}
				if !hasPassword {
					return FieldError("已退役的共享账号不能启用")
				}
			}
			err = setStatus(ctx, tx, id, status, StatusActive)
			if err == nil && admin {
				var ok bool
				if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+adminAccount+" AND u.id=?)", id).Scan(&ok); e != nil {
					return e
				}
				if !ok {
					return ErrInvalidState
				}
			}
		case "revoke":
			err = bumpSecurityVersion(ctx, tx, id)
		case "restrict", "shared", "standard":
			if admin {
				return ErrForbidden
			}
			err = updateManagedPolicy(ctx, tx, id, policy, op, client, now)
		case "promote", "demote":
			if op == "promote" && (admin || !policy.CanEditIdentity || policy.ClientMode != ClientModeAll) {
				return ErrForbidden
			}
			if op == "demote" && !admin {
				return ErrInvalidState
			}
			err = changeAdminRole(ctx, tx, p.id, id, op == "promote", now)
		default:
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		return auditManagement(ctx, tx, p.id, subject, op, reason, now)
	})
}

// 调用方已按管理锁、操作者、目标账号的顺序持锁，并核对了目标安全版本。
func updateManagedPolicy(ctx context.Context, tx *storage.Store, id int64, policy Policy, op, client string, now int64) error {
	// 共享密码可能已公开。只允许共享账号重选 RP，含邮箱的历史共享账号同样隔离。
	if (op == "shared") != (policy.ClientMode == ClientModeAllowlist) {
		return ErrForbidden
	}
	if op != "shared" {
		var hasEmail bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM user_emails WHERE user_id=?)", id).Scan(&hasEmail); err != nil {
			return err
		}
		if !hasEmail {
			return FieldError("个人账号需要已验证的邮箱")
		}
	} else {
		var blocked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM portal_apps p WHERE p.owner_id=? AND p.stage NOT IN ('rejected','deleted','withdrawn') AND NOT EXISTS(SELECT 1 FROM site_owned_apps a WHERE a.app_id=p.app_id)) OR EXISTS(SELECT 1 FROM external_links WHERE user_id=?) OR EXISTS(SELECT 1 FROM login_passkeys WHERE user_id=?) OR EXISTS(SELECT 1 FROM login_totp WHERE user_id=?)`, id, id, id, id).Scan(&blocked); err != nil {
			return err
		}
		if blocked || policy.RequireMFA {
			return ErrForbidden
		}
		var actual string
		if err := tx.QueryRow(ctx, "SELECT c.client_id FROM clients c JOIN op_clients o ON o.client_id=c.client_id WHERE c.client_id=? AND c.status='active'", client).Scan(&actual); err != nil && !storage.IsNoRows(err) {
			return err
		} else if actual == "" || actual != client {
			return FieldError("请输入活动客户端的完整编号")
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM account_allowed_clients WHERE user_id=?", id); err != nil {
		return err
	}
	policy.CanEditIdentity = op == "standard"
	policy.CanBindExternal = policy.CanEditIdentity
	policy.CanCloseAccount = policy.CanEditIdentity
	policy.CanExportData = policy.CanEditIdentity
	policy.UpdatedAt = now
	if op == "shared" {
		if _, err := tx.Exec(ctx, "INSERT INTO account_allowed_clients(user_id,client_id,created_at) VALUES(?,?,?)", id, client, now); err != nil {
			return err
		}
	}
	if err := writePolicy(ctx, tx, id, policy); err != nil {
		return err
	}
	return bumpSecurityVersion(ctx, tx, id)
}

// 管理员不能操作自身。降级时操作者仍具备管理资格，晋升则额外要求接任者已经登录。
// 角色、安全版本及双方通知与外层管理审计一同提交，旧页面重复提交会被版本检查拒绝。
func changeAdminRole(ctx context.Context, tx *storage.Store, from, to int64, promote bool, now int64) error {
	if promote {
		var ready bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+adminFactors+verifiedAdminSession+" AND u.id=?)", now, now, to).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return FieldError("请接任者先完成身份恢复并登录，保持本地验证会话有效")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_roles(user_id, role, granted_at, granted_by) VALUES(?, 'admin', ?, ?)`, to, now, from); err != nil {
			return err
		}
	} else {
		res, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE user_id=? AND role='admin'", to)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return err
		}
	}
	if err := bumpSecurityVersion(ctx, tx, to); err != nil {
		return err
	}
	for _, id := range []int64{from, to} {
		if err := queueSecurityNotice(ctx, tx, id, "role", now); err != nil {
			return err
		}
	}
	return nil
}
