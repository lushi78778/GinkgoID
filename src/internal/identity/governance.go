package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

const coolingSeconds = 15 * 86400

// privacyEvent 将事实和待投递通知一起提交。只有通知引用收件主体，发送时再读地址。
func privacyEvent(ctx context.Context, tx *storage.Store, id int64, kind string, now int64) error {
	key := digestKey(NewBrowserToken())
	if _, err := tx.Exec(ctx, "INSERT INTO privacy_events VALUES(?,?,?,'committed',?)", key[:], id, kind, now); err != nil {
		return err
	}
	if id == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, "INSERT INTO privacy_outbox VALUES(?,?,?,?,0,?)", key[:], id, kind, now, now+86400)
	return err
}

// RequestClosure 只接受近期强认证。撤销票据由服务端预先生成，数据库只保留摘要。
func (o Operator) RequestClosure(ctx context.Context, s *storage.Store, ticket, rule string) (int64, error) {
	if len(ticket) != 43 || rule == "" || len(rule) > 128 {
		return 0, ErrInvalidInput
	}
	var due int64
	err := o.write(ctx, s, false, true, func(tx *storage.Store, p factorProof, now int64) error {
		policy, err := PolicyOf(ctx, tx, p.id)
		if err != nil {
			return err
		}
		if !policy.CanCloseAccount {
			return ErrForbidden
		}
		if p.admin {
			// 管理锁串行化角色变更与注销，接任者须在晋升后实际登录过。
			ready, err := hasAdminSuccessor(ctx, tx, p.id, now)
			if err != nil {
				return err
			}
			if !ready {
				return ErrLastAdmin
			}
		}
		var owned bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM portal_apps p WHERE p.owner_id=? AND p.stage NOT IN ('deleted','withdrawn','rejected','draft','returned') AND NOT EXISTS(SELECT 1 FROM site_owned_apps a WHERE a.app_id=p.app_id))", p.id).Scan(&owned); err != nil {
			return err
		}
		if owned {
			return FieldError("请先删除已批准的应用并撤回待处理申请")
		}
		due = now + coolingSeconds
		h := digestKey(ticket)
		if _, err := tx.Exec(ctx, "INSERT INTO closures VALUES(?,?,?,?,?)", p.id, h[:], now, due, rule); err != nil {
			return err
		}
		if err := setStatus(ctx, tx, p.id, StatusActive, StatusClosing); err != nil {
			return err
		}
		return privacyEvent(ctx, tx, p.id, "closing", now)
	})
	return due, err
}

// ClosureDeadline 票据仅允许核对期限和撤销，不能换取会话。
func ClosureDeadline(ctx context.Context, s *storage.Store, ticket string) (int64, error) {
	h := digestKey(ticket)
	var due int64
	err := s.QueryRow(ctx, "SELECT due_at FROM closures WHERE ticket=?", h[:]).Scan(&due)
	if storage.IsNoRows(err) {
		return 0, ErrInvalidToken
	}
	return due, err
}
func CancelClosure(ctx context.Context, s *storage.Store, ticket string) error {
	h := digestKey(ticket)
	var id int64
	if err := s.QueryRow(ctx, "SELECT user_id FROM closures WHERE ticket=?", h[:]).Scan(&id); err != nil {
		if storage.IsNoRows(err) {
			return ErrInvalidToken
		}
		return err
	}
	return resolveClosure(ctx, s, id, h[:], time.Now, false)
}

// 截止时间在取得锁后判定。执行任务携带原申请摘要，绝不能误处理撤销后的新申请。
func resolveClosure(ctx context.Context, s *storage.Store, id int64, key []byte, clock func() time.Time, execute bool) error {
	return s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		if err := tx.LockUser(ctx, id); err != nil {
			return err
		}
		now := clock().Unix()
		op := ">"
		if execute {
			op = "<="
		}
		res, err := tx.Exec(ctx, "DELETE FROM closures WHERE user_id=? AND ticket=? AND due_at"+op+"?", id, key, now)
		if err != nil {
			return err
		}
		if err = requireOne(res.RowsAffected()); err != nil {
			return ErrInvalidState
		}
		if !execute {
			if err = setStatus(ctx, tx, id, StatusClosing, StatusActive); err != nil {
				return err
			}
			return privacyEvent(ctx, tx, id, "cancelled", now)
		}
		if err = setStatus(ctx, tx, id, StatusClosing, StatusDeleted); err != nil {
			return err
		}
		// 保留不可登录的随机占位，避免 SQLite 再次分配同一个内部编号。
		u, err := UserByID(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, q := range []string{
			"DELETE FROM security_notices WHERE address IN (SELECT address FROM user_emails WHERE user_id=?)",
			"DELETE FROM email_challenges WHERE address_key IN (SELECT address_key FROM user_emails WHERE user_id=?)",
			"DELETE FROM portal_apps WHERE owner_id=? AND app_id NOT IN (SELECT app_id FROM site_owned_apps)",
			"UPDATE privacy_events SET user_id=0 WHERE user_id=?",
			"UPDATE management_events SET actor_id=0,reason='' WHERE actor_id=?",
			"UPDATE user_roles SET granted_by=NULL WHERE granted_by=?",
		} {
			if _, err := tx.Exec(ctx, q, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE management_events SET target='',reason='' WHERE target=?", u.Subject); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admin_transfers WHERE source_subject=(SELECT subject FROM users WHERE id=?) OR target_subject=(SELECT subject FROM users WHERE id=?)", id, id); err != nil {
			return err
		}
		for _, table := range []string{"privacy_outbox", "admin_recoveries", "external_flows", "external_links", "login_credentials", "login_totp", "login_passkeys", "signup_agreements", "bootstrap_tokens", "authorization_codes", "op_grants", "op_consents", "user_passwords", "account_allowed_clients", "account_policies", "user_roles", "user_emails"} {
			if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE user_id=?", id); err != nil {
				return err
			}
		}
		var sub [16]byte
		if _, err := rand.Read(sub[:]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET username='',username_key=?,subject=?,created_at=0 WHERE id=?", "!"+NewBrowserToken(), sub[:], id); err != nil {
			return err
		}
		return privacyEvent(ctx, tx, 0, "deleted", now)
	})
}

// PrivacyJobs 在单实例的串行后台任务中保存注销扫描位置，零值可用。
type PrivacyJobs struct {
	lastDue, lastID int64
}

// Run 每轮最多处置八个主体。到达队尾后从头复查，持续失败的申请不会占满后续轮次。
// 游标仅在内存中保存，重启从头复查。注销和通知仍以数据库中的记录为准。
func (j *PrivacyJobs) Run(ctx context.Context, s *storage.Store, now int64) error {
	if s.InTx() {
		return ErrInvalidInput
	}
	clock := func() time.Time { return time.Unix(now, 0) }
	var closureErr error
	for range 8 {
		var due, id int64
		var key []byte
		var err error
		if j.lastID == 0 {
			err = s.QueryRow(ctx, "SELECT due_at,user_id,ticket FROM closures WHERE due_at<=? ORDER BY due_at,user_id LIMIT 1", now).Scan(&due, &id, &key)
		} else {
			err = s.QueryRow(ctx, "SELECT due_at,user_id,ticket FROM closures WHERE due_at<=? AND (due_at>? OR (due_at=? AND user_id>?)) ORDER BY due_at,user_id LIMIT 1", now, j.lastDue, j.lastDue, j.lastID).Scan(&due, &id, &key)
		}
		if storage.IsNoRows(err) {
			j.lastDue, j.lastID = 0, 0
			break
		}
		if err != nil {
			closureErr = errors.Join(closureErr, err)
			break
		}
		j.lastDue, j.lastID = due, id
		if err = resolveClosure(ctx, s, id, key, clock, true); err != nil && !errors.Is(err, ErrInvalidState) {
			closureErr = errors.Join(closureErr, err)
		}
	}
	// 导出进程中断后只标记交付结果未知，不能覆盖已经写回的最终结果。
	_, err := updateByKey(ctx, s, "UPDATE privacy_events SET outcome='unknown'", "privacy_events", "event_id", "outcome='generated' AND created_at<?", "created_at", now-120, 128)
	return errors.Join(closureErr, err)
}
