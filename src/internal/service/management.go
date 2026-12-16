package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ErrAccountChanged 要求操作者重新核对目标状态。
var ErrAccountChanged = errors.New("账号状态已变化")

// ManagedAccounts 使用同一读快照检查权限和读取页面数据。
func (s *AccountService) ManagedAccounts(ctx context.Context, a AdminActor, q, state, sub string, page int) (out []model.ManagedAccount, err error) {
	if page < 1 || page > 100000 || len(q) > 320 {
		return nil, ErrInvalidInput
	}
	err = s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		if _, _, e := s.rt.verifyAdminInTx(ctx, tx, a, now); e != nil {
			return e
		}
		var e error
		out, e = tx.ManagedAccounts(ctx, strings.TrimSpace(q), state, sub, (page-1)*20, 21, now)
		if e == nil && sub != "" && len(out) == 1 {
			u, err := tx.UserBySubject(ctx, sub)
			if err != nil {
				return err
			}
			out[0].ClosureDue = u.ClosureDue
			if u.Policy.Shared() {
				out[0].AllowedClients, e = tx.AllowedClients(ctx, u.ID)
				if e != nil {
					return e
				}
			}
			out[0].Owned, out[0].ClientRevision, e = ownedClientSnapshot(ctx, tx, u.ID)
			if e != nil {
				return e
			}
			out[0].Grants, e = tx.ListActiveUserConsents(ctx, u.ID, now)
		}
		return e
	})
	return
}

// AuditLog 只向当前有效管理员提供审计记录。
func (s *AccountService) AuditLog(ctx context.Context, a AdminActor, actor, target, action, start, end string) (out []model.AdminEvent, err error) {
	from, until := int64(0), int64(1<<62)
	zone := time.FixedZone("UTC+8", 28800)
	if start != "" {
		d, e := time.ParseInLocation(time.DateOnly, start, zone)
		if e != nil {
			return nil, ErrInvalidInput
		}
		from = d.Unix()
	}
	if end != "" {
		d, e := time.ParseInLocation(time.DateOnly, end, zone)
		if e != nil {
			return nil, ErrInvalidInput
		}
		until = d.AddDate(0, 0, 1).Unix()
	}
	if from >= until {
		return nil, ErrInvalidInput
	}
	err = s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		if _, _, e := s.rt.verifyAdminInTx(ctx, tx, a, s.rt.nowUnix()); e != nil {
			return e
		}
		var e error
		out, e = tx.AdminEvents(ctx, actor, target, action, from, until)
		return e
	})
	return
}

// ManageAccount 对敏感处置逐次验证管理员密码，慢哈希留在写事务之外。
func (s *AccountService) ManageAccount(ctx context.Context, a AdminActor, sub, action, reason, password string, revision int64) error {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 300 || sub == "" {
		return ErrInvalidInput
	}
	rt := s.rt
	admin, err := rt.confirmAdmin(ctx, a, password)
	if err != nil {
		return err
	}
	// 每个主体修订只允许一次成功处置。编号不含密码、会话或操作原因。
	id := fmt.Sprintf("manage/%s/%s/%d", admin.Subject, sub, revision)
	var checkpoint model.PrivacyJournalEntry
	err = rt.root.WithTxRollback(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		sess, actor, err := rt.verifyAdminInTx(ctx, tx, a, now)
		if err != nil {
			return err
		}
		if password == "" && !recentPasskey(sess, now) {
			return ErrInvalidCredentials
		}
		if actor.Subject != admin.Subject || actor.Subject == sub {
			return ErrForbidden
		}
		u, err := tx.UserBySubject(ctx, sub)
		if errors.Is(err, dao.ErrNotFound) {
			return ErrAccountChanged
		}
		if err != nil {
			return err
		}
		if u.IsAdmin {
			return ErrForbidden
		}
		if u.PolicyRevision != revision {
			same, err := tx.SameAdminRequest(ctx, id, actor.Subject, sub, action, reason)
			if err != nil {
				return err
			}
			if same {
				return nil
			}
			return ErrAccountChanged
		}
		deletionDigest, deleting := strings.CutPrefix(action, "delete/")
		if deleting || action == "close" || action == "cancel-closure" {
			ticket, err := rt.randBase64URL(24)
			if err != nil {
				return err
			}
			if deleting {
				_, current, err := ownedClientSnapshot(ctx, tx, u.ID)
				if err != nil {
					return err
				}
				if current != deletionDigest {
					return ErrAccountChanged
				}
				// 删除会清理两侧可关联审计。仅保留操作人、时间和动作，不保存目标编号和自由文本。
				if err := tx.AppendAdminEvent(ctx, "delete/"+ticket, model.AdminEvent{Actor: actor.Subject, Target: "已删除账号", Action: "delete", At: now}); err != nil {
					return err
				}
				return s.prepareDeletion(ctx, tx, u, "admin-"+ticket, now, &checkpoint)
			} else if action == "close" {
				if u.ClosureDue != 0 {
					return ErrAccountChanged
				}
				if err := checkClosureApps(ctx, tx, u.ID); err != nil {
					return err
				}
			} else if u.ClosureDue <= now {
				return ErrAccountChanged
			}
			if err := tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: actor.Subject, Target: sub, Action: action, Reason: reason, At: now}); err != nil {
				return err
			}
			return rt.applyClosure(ctx, tx, u, "admin-"+ticket, action == "cancel-closure", now, &checkpoint)
		}
		if u.ClosureDue != 0 && action != "enable" && action != "disable" && action != "revoke-sessions" && !strings.HasPrefix(action, "disable-with-apps/") {
			return ErrForbidden
		}
		if digest, linked := strings.CutPrefix(action, "disable-with-apps/"); linked {
			ids, current, err := ownedClientSnapshot(ctx, tx, u.ID)
			if err != nil {
				return err
			}
			if len(ids) == 0 || digest != current || u.DisabledAt != nil {
				return ErrAccountChanged
			}
			if err := rt.pauseOwnedClientsInTx(ctx, tx, u.ID, now); err != nil {
				return err
			}
			for _, clientID := range ids {
				if err := rt.auditManagement(ctx, tx, actor.Subject, "rp-pause", clientID, now); err != nil {
					return err
				}
			}
		} else {
			switch action {
			case "promote":
				if u.AccountProtected() || u.DisabledAt != nil {
					return ErrForbidden
				}
				if err := s.checkPromotion(ctx, tx, u); err != nil {
					return err
				}
			case "protect":
				if u.AccountProtected() {
					return ErrAccountChanged
				}
				if _, err := tx.UserEmailByUserID(ctx, u.ID); err != nil {
					if errors.Is(err, dao.ErrNotFound) {
						return ErrForbidden
					}
					return err
				}
			case "unprotect":
				if u.Policy != model.PolicyProtected {
					return ErrForbidden
				}
			case "disable":
				if u.DisabledAt != nil {
					return ErrAccountChanged
				}
			case "enable":
				if u.DisabledAt == nil {
					return ErrAccountChanged
				}
			case "revoke-sessions":
			default:
				clientID, ok := strings.CutPrefix(action, "revoke-rp/")
				if !ok || clientID == "" {
					return ErrInvalidInput
				}
				grants, err := tx.ListActiveUserConsents(ctx, u.ID, now)
				if err != nil {
					return err
				}
				found := false
				for _, g := range grants {
					if g.ClientID == clientID {
						found = true
						break
					}
				}
				if !found {
					return ErrAccountChanged
				}
				eventID, err := rt.randBytes16()
				if err != nil {
					return err
				}
				authz := AuthorizationService{rt: rt}
				if err := authz.revokePair(ctx, tx, u, clientID, "", eventID, now); err != nil {
					return err
				}
			}
		}
		stateAction := action
		if strings.HasPrefix(action, "disable-with-apps/") {
			stateAction = "disable"
		}
		if err := tx.UpdateAccountPolicy(ctx, u, stateAction, now); err != nil {
			return err
		}
		if action == "promote" {
			if n, err := tx.SetUserAdmin(ctx, u.ID, true); err != nil {
				return err
			} else if n != 1 {
				return ErrAccountChanged
			}
			if _, err := tx.ClearUserConsents(ctx, u.ID); err != nil {
				return err
			}
		}
		// 首期保护变更也撤销会话，确保旧表单即便在解除保护后也无法重放。
		if action != "enable" && !strings.HasPrefix(action, "revoke-rp/") {
			if err := clearRevokedCredentialsInTx(ctx, tx, u.ID, now); err != nil {
				return err
			}
		}
		if err := tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: actor.Subject, Target: sub, Action: action, Reason: reason, At: now}); err != nil {
			return err
		}
		if action == "revoke-sessions" || strings.HasPrefix(action, "revoke-rp/") {
			return nil
		}
		journalID, err := rt.randBase64URL(24)
		if err != nil {
			return err
		}
		checkpoint, err = s.rt.preparePolicyCheckpoint(ctx, u, journalID, now)
		return err
	}, func() error { return rt.abortDeletion(ctx, checkpoint) })
	if err != nil {
		return err
	}
	jctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	s.rt.completePolicyCheckpoint(jctx, checkpoint)
	return nil
}

// SetSharedPolicy 按主体配置专用体验身份并整体替换白名单。禁止将共享身份直接转换回个人账号。
func (s *AccountService) SetSharedPolicy(ctx context.Context, sub string, ids []string) error {
	if sub == "" || len(ids) > 64 {
		return ErrInvalidInput
	}
	event, err := s.rt.randBase64URL(24)
	if err != nil {
		return err
	}
	var checkpoint model.PrivacyJournalEntry
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserBySubject(ctx, sub)
		if err != nil {
			return err
		}
		if u.IsAdmin || u.ClosureDue != 0 {
			return ErrForbidden
		}
		for _, id := range ids {
			c, err := tx.ClientByID(ctx, id)
			if err != nil {
				return err
			}
			if c.DisabledAt != nil {
				return ErrClientDisabled
			}
		}
		if err := tx.SetSharedClients(ctx, u.ID, ids, now); err != nil {
			return err
		}
		if err := clearRevokedCredentialsInTx(ctx, tx, u.ID, now); err != nil {
			return err
		}
		if err := tx.AppendAdminEvent(ctx, event, model.AdminEvent{Actor: "CLI", Target: sub, Action: "set-shared", Reason: "更新共享账号应用白名单", At: now}); err != nil {
			return err
		}
		checkpoint, err = s.rt.preparePolicyCheckpoint(ctx, u, event, now)
		return err
	})
	if err != nil {
		return err
	}
	s.rt.completePolicyCheckpoint(ctx, checkpoint)
	return nil
}

// preparePolicyCheckpoint 只把主体指纹及策略版本写入独立日志，禁止记录原因、邮箱或密码。
func (rt *sharedRuntime) preparePolicyCheckpoint(ctx context.Context, u model.User, id string, now int64) (model.PrivacyJournalEntry, error) {
	if rt.opts.Journal == nil {
		return model.PrivacyJournalEntry{}, nil
	}
	v, mac := rt.journalSubjectMAC(u.PrivacySubject)
	e := model.PrivacyJournalEntry{ActionID: "account_policy:" + id, Action: "account_policy", Status: "pending", KeyVersion: v, SubjectMAC: mac, OccurredAt: now, PolicyRevision: u.PolicyRevision + 1}
	return e, rt.opts.Journal.Append(ctx, e)
}

func (rt *sharedRuntime) completePolicyCheckpoint(ctx context.Context, e model.PrivacyJournalEntry) {
	if e.ActionID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	e.Status = "completed"
	if err := rt.opts.Journal.Append(ctx, e); err != nil {
		rt.opts.Logger.Error("账号策略完成记录待启动核对", "err", err)
	}
}

// auditManagement 不保存客户端密钥、审核备注和请求正文。
func (rt *sharedRuntime) auditManagement(ctx context.Context, tx *dao.Store, actor, action, target string, now int64) error {
	id, err := rt.randBase64URL(24)
	if err != nil {
		return err
	}
	return tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: actor, Target: target, Action: action, At: now})
}

// RevealEmail 先提交审计，再向当前管理员返回完整地址。
func (s *AccountService) RevealEmail(ctx context.Context, a AdminActor, sub, reason, password string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 300 {
		return "", ErrInvalidInput
	}
	rt := s.rt
	admin, err := rt.confirmAdmin(ctx, a, password)
	if err != nil {
		return "", err
	}
	id, err := rt.randBase64URL(24)
	if err != nil {
		return "", err
	}
	var address string
	err = rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		sess, actor, err := rt.verifyAdminInTx(ctx, tx, a, now)
		if err != nil {
			return err
		}
		if password == "" && !recentPasskey(sess, now) {
			return ErrInvalidCredentials
		}
		target, err := tx.UserBySubject(ctx, sub)
		if err != nil {
			return err
		}
		if actor.Subject != admin.Subject || target.IsAdmin {
			return ErrForbidden
		}
		email, err := tx.UserEmailByUserID(ctx, target.ID)
		if err != nil {
			return err
		}
		address = email.Address
		return tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: admin.Subject, Target: sub, Action: "reveal-email", Reason: reason, At: now})
	})
	if err != nil {
		return "", err
	}
	return address, nil
}

func (rt *sharedRuntime) confirmAdmin(ctx context.Context, a AdminActor, password string) (model.User, error) {
	sess, admin, err := rt.verifyAdminInTx(ctx, rt.root, a, rt.nowUnix())
	if err != nil {
		return model.User{}, err
	}
	if err := rt.checkRateLimit(ctx, "admin-confirm", admin.Subject, 6, 60); err != nil {
		return model.User{}, err
	}
	if password == "" && recentPasskey(sess, rt.nowUnix()) {
		return admin, nil
	}
	auth, err := rt.root.UserAuthByID(ctx, admin.ID)
	if err != nil {
		return model.User{}, err
	}
	if err := rt.comparePassword(ctx, auth.PasswordHash, password); err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			rt.auditDenied(ctx, admin.Subject, "admin-confirm")
		}
		return model.User{}, err
	}
	return admin, nil
}

// ownedClientSnapshot 绑定全部未删除应用，包括已由申请人暂停的站点。
func ownedClientSnapshot(ctx context.Context, tx *dao.Store, userID int64) ([]string, string, error) {
	apps, err := tx.ListClientApplications(ctx, &userID)
	if err != nil {
		return nil, "", err
	}
	var ids []string
	for _, app := range apps {
		if app.ClientID != "" && !app.ClientDeleted {
			ids = append(ids, app.ClientID)
		}
	}
	if len(ids) == 0 {
		return nil, "", nil
	}
	return ids, fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(ids, "\x00")))), nil
}

func recentPasskey(sess model.Session, now int64) bool {
	return sess.PasskeyVerifiedAt != nil && *sess.PasskeyVerifiedAt == sess.AuthTime && now >= sess.AuthTime && now-sess.AuthTime < 300
}

// auditDenied 在限流之后记录拒绝结果，不保存密码、检索词或未经验证的目标编号。
func (rt *sharedRuntime) auditDenied(ctx context.Context, actor, action string) {
	id, err := rt.randBase64URL(24)
	if err == nil {
		err = rt.root.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: actor, Action: action, At: rt.nowUnix(), Result: "denied"})
	}
	if err != nil {
		rt.opts.Logger.Error("记录拒绝操作失败", "err", err)
	}
}
