package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// BootstrapAdmin 在首位管理员尚未存在时通过本地 CLI 创建待验证邮箱的管理员账户。
func (s *AccountService) BootstrapAdmin(ctx context.Context, in BootstrapInput) error {
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return ErrInvalidInput
	}
	if err := model.ValidatePassword(in.Password); err != nil {
		return ErrInvalidInput
	}
	pwHash, err := s.rt.hashPassword(ctx, in.Password, false)
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		exists, err := tx.AdminExists(ctx)
		if err != nil {
			return err
		}
		if exists {
			return ErrAdminExists
		}
		reserved, err := s.rt.isUsernameReserved(ctx, tx, username, now)
		if err != nil {
			return err
		}
		if reserved {
			return ErrUsernameUnavailable
		}
		subject, err := s.allocateSubject(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.CreateUser(ctx, model.User{
			Subject:         subject,
			Username:        username,
			PasswordHash:    pwHash,
			IsAdmin:         true,
			TermsVersion:    s.rt.opts.TermsVersion,
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if errors.Is(err, dao.ErrConflict) {
			return ErrUsernameUnavailable
		}
		return err
	})
}

// CreateUser 通过本地 CLI 创建待验证邮箱的普通账户并记录协议接受版本。
func (s *AccountService) CreateUser(ctx context.Context, in CreateUserInput) (string, error) {
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return "", ErrInvalidInput
	}
	if err := model.ValidatePassword(in.Password); err != nil {
		return "", ErrInvalidInput
	}
	pwHash, err := s.rt.hashPassword(ctx, in.Password, false)
	if err != nil {
		return "", err
	}
	var subject string
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		reserved, err := s.rt.isUsernameReserved(ctx, tx, username, now)
		if err != nil {
			return err
		}
		if reserved {
			return ErrUsernameUnavailable
		}
		subject, err = s.allocateSubject(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.CreateUser(ctx, model.User{
			Subject:         subject,
			Username:        username,
			PasswordHash:    pwHash,
			IsAdmin:         false,
			TermsVersion:    s.rt.opts.TermsVersion,
			TermsAcceptedAt: now,
			CreatedAt:       now,
		})
		if errors.Is(err, dao.ErrConflict) {
			return ErrUsernameUnavailable
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return subject, nil
}

// ResetPassword 通过本地 CLI 重置指定用户密码并在同一事务撤销全部会话、未消费码与派生令牌。
func (s *AccountService) ResetPassword(ctx context.Context, rawUsername, newPassword string) error {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return ErrInvalidInput
	}
	if err := model.ValidatePassword(newPassword); err != nil {
		return ErrInvalidInput
	}
	pwHash, err := s.rt.hashPassword(ctx, newPassword, false)
	if err != nil {
		return err
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, dao.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if u.ClosureDue != 0 {
			return ErrForbidden
		}
		return resetPasswordInTx(ctx, tx, u.ID, pwHash, now)
	})
}

// RevokeUserSessions 通过本地 CLI 撤销指定用户的全部会话、未消费码与派生令牌（保留密码）。
func (s *AccountService) RevokeUserSessions(ctx context.Context, rawUsername string) error {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return ErrInvalidInput
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, dao.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		return revokeUserCredentialsInTx(ctx, tx, u.ID, now)
	})
}

// DisableUser 通过本地 CLI 停用账户并撤销其全部凭据，拒绝停用最后一位启用管理员。
func (s *AccountService) DisableUser(ctx context.Context, rawUsername string) error {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return ErrInvalidInput
	}
	var checkpoint model.PrivacyJournalEntry
	err = s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		u, err := tx.UserByUsername(ctx, username)
		if errors.Is(err, dao.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}
		if u.ClosureDue != 0 {
			return ErrForbidden
		}
		if u.IsAdmin && u.DisabledAt == nil {
			cnt, err := tx.ActiveAdminCount(ctx)
			if err != nil {
				return err
			}
			if cnt <= 1 {
				return ErrLastAdmin
			}
		}
		n, err := tx.DisableUser(ctx, u.ID, now)
		if err != nil {
			return err
		}
		if err := s.rt.pauseOwnedClientsInTx(ctx, tx, u.ID, now); err != nil {
			return err
		}
		if err := clearRevokedCredentialsInTx(ctx, tx, u.ID, now); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if err := s.rt.auditManagement(ctx, tx, "CLI", "disable", u.Subject, now); err != nil {
			return err
		}
		id, err := s.rt.randBase64URL(24)
		if err != nil {
			return err
		}
		checkpoint, err = s.rt.preparePolicyCheckpoint(ctx, u, id, now)
		return err
	})
	if err == nil {
		s.rt.completePolicyCheckpoint(ctx, checkpoint)
	}
	return err
}

// TransferAdmin 在单个写事务内将管理员权限从启用管理员交接给已验证邮箱的启用普通账户，并撤销双方旧凭据。
func (s *AccountService) TransferAdmin(ctx context.Context, in TransferAdminInput) error {
	if in.FromSubject == "" || in.ToSubject == "" || in.FromSubject == in.ToSubject || strings.TrimSpace(in.ActionID) == "" || len(in.ActionID) > 128 {
		return ErrInvalidInput
	}
	// 操作号只保存摘要，避免将外部自由文本带入审计与恢复日志。
	hash := sha256.Sum256([]byte(in.ActionID))
	id := "transfer:" + hex.EncodeToString(hash[:])
	var checkpoint model.PrivacyJournalEntry
	err := s.rt.root.WithTxRollback(ctx, func(tx *dao.Store) error {
		same, err := tx.SameAdminRequest(ctx, id, in.FromSubject, in.ToSubject, "transfer-admin", "")
		if err != nil || same {
			return err
		}
		now := s.rt.nowUnix()
		fromUser, err := tx.UserBySubject(ctx, in.FromSubject)
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || !fromUser.IsAdmin || fromUser.ClosureDue != 0 || fromUser.DisabledAt != nil {
			return ErrInvalidInput
		}
		toUser, err := tx.UserBySubject(ctx, in.ToSubject)
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || toUser.AccountProtected() || toUser.IsAdmin || toUser.DisabledAt != nil {
			return ErrInvalidInput
		}
		if err := s.checkPromotion(ctx, tx, toUser); err != nil {
			return err
		}
		// 先授予再撤销，避免任何中间态无管理员。
		if n, err := tx.SetUserAdmin(ctx, toUser.ID, true); err != nil {
			return err
		} else if n != 1 {
			return errors.New("授予新管理员权限失败")
		}
		if n, err := tx.SetUserAdmin(ctx, fromUser.ID, false); err != nil {
			return err
		} else if n != 1 {
			return errors.New("撤销原管理员权限失败")
		}
		for _, u := range []model.User{fromUser, toUser} {
			if err := clearRevokedCredentialsInTx(ctx, tx, u.ID, now); err != nil {
				return err
			}
			if _, err := tx.ClearUserConsents(ctx, u.ID); err != nil {
				return err
			}
			if err := tx.AdvanceAccountRevision(ctx, u); err != nil {
				return err
			}
		}
		if s.rt.opts.Journal != nil {
			// 请求摘要负责业务幂等。每次尝试另取日志编号，防止回滚后的重试继承旧终态。
			attempt, err := s.rt.randBase64URL(24)
			if err != nil {
				return err
			}
			version, source := s.rt.journalSubjectMAC(fromUser.PrivacySubject)
			_, target := s.rt.journalSubjectMAC(toUser.PrivacySubject)
			entry := model.PrivacyJournalEntry{ActionID: "admin_transfer:" + attempt, RequestID: id, Action: "admin_transfer", Status: "pending", KeyVersion: version, SubjectMAC: source, TransferTarget: target, PolicyRevision: fromUser.PolicyRevision + 1, TargetRevision: toUser.PolicyRevision + 1, OccurredAt: now}
			if err := s.rt.opts.Journal.Append(ctx, entry); err != nil {
				return err
			}
			checkpoint = entry
		}
		return tx.AppendAdminEvent(ctx, id, model.AdminEvent{Actor: fromUser.Subject, Target: toUser.Subject, Action: "transfer-admin", At: now})
	}, func() error {
		if checkpoint.ActionID == "" {
			return nil
		}
		logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		checkpoint.Status = "aborted"
		return s.rt.opts.Journal.Append(logCtx, checkpoint)
	})
	if err != nil {
		return err
	}
	s.rt.completePolicyCheckpoint(ctx, checkpoint)
	return nil
}

// DeleteUser 在事务内清理业务数据、保留用户名冷却指纹，提交前写 pending，提交后再写 completed。
func (s *AccountService) DeleteUser(ctx context.Context, in DeleteUserInput) error {
	return s.deleteUser(ctx, in, "")
}

func (s *AccountService) deleteUser(ctx context.Context, in DeleteUserInput, ticket string) error {
	if in.Subject == "" || in.RequestID == "" {
		return ErrInvalidInput
	}
	var entry model.PrivacyJournalEntry
	if err := s.rt.root.WithTxRollback(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		target, err := tx.UserBySubject(ctx, in.Subject)
		if errors.Is(err, dao.ErrNotFound) {
			return ErrInvalidInput
		}
		if err != nil {
			return err
		}

		if target.ClosureID != ticket || ticket != "" && (target.ClosureDue > now || target.IsAdmin || (!target.Policy.CanEditIdentity()) && !strings.HasPrefix(ticket, "admin-")) {
			return ErrForbidden
		}
		if ticket != "" {
			if err := checkClosureApps(ctx, tx, target.ID); err != nil {
				return err
			}
		}
		return s.prepareDeletion(ctx, tx, target, in.RequestID, now, &entry)
	}, func() error { return s.rt.abortDeletion(ctx, entry) }); err != nil {
		return err
	}

	if s.rt.opts.Journal != nil {
		entry.Status = "completed"
		// 删除已提交，完成标记独立于调用方取消信号，并限制最长等待时间。
		jctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.rt.opts.Journal.Append(jctx, entry); err != nil {
			s.rt.opts.Logger.Error("写入注销完成日志失败", "request_id", in.RequestID, "err", err)
		}
	}
	return nil
}

func (rt *sharedRuntime) deleteUserInTx(ctx context.Context, tx *dao.Store, target model.User, now int64, allowLastAdmin bool) error {
	if !allowLastAdmin && target.IsAdmin && target.DisabledAt == nil {
		n, err := tx.ActiveAdminCount(ctx)
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastAdmin
		}
	}
	for ver, key := range rt.opts.PrivacyKeys.Keys {
		mac := model.DerivePrivacyMAC(key, purposeConsentSubject, target.PrivacySubject)
		if _, err := tx.DeleteUserConsentEvents(ctx, ver, mac, now); err != nil {
			return err
		}
	}
	if err := rt.deleteOwnedClientsInTx(ctx, tx, target.ID, now); err != nil {
		return err
	}
	return tx.DeleteUser(ctx, target.ID)
}

func revokeUserCredentialsInTx(ctx context.Context, tx *dao.Store, userID, now int64) error {
	if err := tx.AdvanceSecurityRevision(ctx, userID); err != nil {
		return err
	}
	return clearRevokedCredentialsInTx(ctx, tx, userID, now)
}

// clearRevokedCredentialsInTx 清理旧凭据。改密触发器、角色、保护策略及注销更新已推进安全版本，不能再递增一次。
func clearRevokedCredentialsInTx(ctx context.Context, tx *dao.Store, userID, now int64) error {
	if _, err := tx.RevokeUserSessions(ctx, userID, now); err != nil {
		return err
	}
	if _, err := tx.InvalidateUserCodes(ctx, userID, now); err != nil {
		return err
	}
	sel := model.TokenSelector{UserID: &userID}
	if err := tx.RevokeGrantTokens(ctx, sel, now); err != nil {
		return err
	}
	if _, err := tx.AbortUserFlows(ctx, userID, now); err != nil {
		return err
	}
	if err := tx.DeleteUserEmailChallenges(ctx, userID); err != nil {
		return err
	}
	if err := tx.DeleteLoginChallengesByUserID(ctx, userID); err != nil {
		return err
	}
	return nil
}

// prepareDeletion 在管理审计或到期复核所在的事务中执行删除并写入恢复日志。
func (s *AccountService) prepareDeletion(ctx context.Context, tx *dao.Store, target model.User, requestID string, now int64, entry *model.PrivacyJournalEntry) error {
	unVer, unMAC := s.rt.usernameMACActive(target.Username)
	if err := tx.ReserveUsername(ctx, unVer, unMAC, now+model.UsernameReserveTTL, now); err != nil {
		return err
	}
	if err := s.rt.deleteUserInTx(ctx, tx, target, now, false); err != nil {
		return err
	}
	if s.rt.opts.Journal == nil {
		return nil
	}
	subVer, subMAC := s.rt.journalSubjectMAC(target.PrivacySubject)
	attempt, err := s.rt.randBase64URL(24)
	if err != nil {
		return err
	}
	pending := model.PrivacyJournalEntry{
		ActionID:           "user_delete:" + attempt,
		Action:             "user_delete",
		Status:             "pending",
		KeyVersion:         subVer,
		SubjectMAC:         subMAC,
		UsernameKeyVersion: unVer,
		UsernameMAC:        hex.EncodeToString(unMAC[:]),
		RequestID:          requestID,
		OccurredAt:         now,
	}
	jctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// 提交删除前先持久化准备记录。这样即使进程刚提交数据库就终止，恢复时仍可重放处置。
	if err := s.rt.opts.Journal.Append(jctx, pending); err != nil {
		return err
	}
	*entry = pending
	return tx.RecordDeletion(ctx, pending.ActionID, now)
}

// 管理页提权与本地交接使用一致的凭据要求。
func (s *AccountService) checkPromotion(ctx context.Context, tx *dao.Store, toUser model.User) error {
	if toUser.AccountProtected() || toUser.IsAdmin || toUser.DisabledAt != nil {
		return ErrForbidden
	}
	if err := s.rt.checkUserEmailForClient(ctx, tx, toUser.ID, nil); err != nil {
		return err
	}
	// 交接时不继承普通账号的第三方登录关系，新管理员可在交接后重新绑定。
	links, err := tx.ExternalLinks(ctx, toUser.ID)
	if err != nil {
		return err
	}
	auth, err := tx.UserAuthByID(ctx, toUser.ID)
	if err != nil {
		return err
	}
	if len(links) > 0 || len(auth.PasswordHash) == 0 {
		return ErrInvalidInput
	}
	return nil
}

// 只有确认回滚才作废待办。提交结果未知时由恢复流程核对凭证。
func (rt *sharedRuntime) abortDeletion(ctx context.Context, e model.PrivacyJournalEntry) error {
	if e.Action != "user_delete" {
		return nil
	}
	jctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	e.Status = "aborted"
	return rt.opts.Journal.Append(jctx, e)
}
