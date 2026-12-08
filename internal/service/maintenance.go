package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/lushi78778/GinkgoID/internal/model"
	"github.com/lushi78778/GinkgoID/internal/store"
)

// MaintenanceService 负责启动前状态校正、独立处置日志重放、定时清理及备份恢复凭据失效，见技术文档 §14.3。
type MaintenanceService struct {
	rt *sharedRuntime
}

// RunStartupChecks 在 HTTP 监听前顺序执行待重放处置日志、OP 隐私规则版本升级处置与离线能力关闭校正，见技术文档 §14.3。
func (s *MaintenanceService) RunStartupChecks(ctx context.Context) error {
	if err := s.replayPendingJournal(ctx); err != nil {
		return fmt.Errorf("重放待执行隐私处置日志: %w", err)
	}
	if err := s.reconcilePrivacyPolicyVersion(ctx); err != nil {
		return fmt.Errorf("校正 OP 隐私规则版本: %w", err)
	}
	if !s.rt.opts.EnableOfflineAccess {
		if err := s.revokeOfflineOnDisable(ctx); err != nil {
			return fmt.Errorf("关闭离线授权启动校正: %w", err)
		}
	}
	return nil
}

// RunCleanup 执行周期性过期数据与墓碑清理，见技术文档 §8。
func (s *MaintenanceService) RunCleanup(ctx context.Context) error {
	now := s.rt.nowUnix()
	return s.rt.root.Cleanup(ctx, model.CleanupLimits{
		Now:           now,
		RefreshBefore: now - model.CleanupGraceSeconds,
		CodeBefore:    now - model.CleanupGraceSeconds,
		RateBefore:    now - model.CleanupGraceSeconds,
	})
}

// InvalidateCredentials 执行恢复前全量凭据失效命令（maintenance invalidate-credentials），见技术文档 §14.3。
func (s *MaintenanceService) InvalidateCredentials(ctx context.Context) error {
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		return tx.InvalidateAllCredentials(ctx, s.rt.nowUnix())
	})
}

func (s *MaintenanceService) replayPendingJournal(ctx context.Context) error {
	if s.rt.opts.Journal == nil {
		return nil
	}
	pending, err := s.rt.opts.Journal.Pending(ctx)
	if err != nil {
		return err
	}
	for _, entry := range pending {
		if err := s.replaySingleEntry(ctx, entry); err != nil {
			return err
		}
		done := entry
		done.Status = "completed"
		if err := s.rt.opts.Journal.Append(ctx, done); err != nil {
			return err
		}
	}
	return nil
}

func (s *MaintenanceService) replaySingleEntry(ctx context.Context, entry model.PrivacyJournalEntry) error {
	key, ok := s.rt.opts.PrivacyKeys.Keys[entry.KeyVersion]
	if !ok {
		return fmt.Errorf("处置日志引用了未知隐私密钥版本 %q", entry.KeyVersion)
	}
	wantMAC, err := hex.DecodeString(entry.SubjectMAC)
	if err != nil || len(wantMAC) != 32 {
		return fmt.Errorf("处置日志 subject_mac 非法: action_id=%s", entry.ActionID)
	}

	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		identities, err := tx.ListUserIdentities(ctx)
		if err != nil {
			return err
		}
		var target *model.UserIdentity
		for i := range identities {
			mac := model.DerivePrivacyMAC(key, purposeJournalSubject, identities[i].PrivacySubject)
			if string(mac[:]) == string(wantMAC) {
				target = &identities[i]
				break
			}
		}

		switch entry.Action {
		case "email_rebind":
			if target == nil {
				return nil
			}
			bBytes, err := hex.DecodeString(entry.BindingID)
			if err != nil || len(bBytes) != 16 {
				return fmt.Errorf("处置日志 binding_id 非法: action_id=%s", entry.ActionID)
			}
			var bindingID [16]byte
			copy(bindingID[:], bBytes)
			if err := tx.DeleteUserEmailByBinding(ctx, target.ID, bindingID); err != nil {
				return err
			}
			if _, err := tx.ClearUserConsents(ctx, target.ID); err != nil {
				return err
			}
			return revokeUserCredentialsInTx(ctx, tx, target.ID, now)

		case "user_delete":
			if entry.UsernameKeyVersion != "" && entry.UsernameMAC != "" {
				uBytes, err := hex.DecodeString(entry.UsernameMAC)
				if err == nil && len(uBytes) == 32 {
					var umac [32]byte
					copy(umac[:], uBytes)
					if err := tx.ReserveUsername(ctx, entry.UsernameKeyVersion, umac, entry.OccurredAt+model.UsernameReserveTTL, now); err != nil {
						return err
					}
				}
			}
			if target == nil {
				return nil
			}
			for ver, k := range s.rt.opts.PrivacyKeys.Keys {
				cmac := model.DerivePrivacyMAC(k, purposeConsentSubject, target.PrivacySubject)
				if _, err := tx.DeleteUserConsentEvents(ctx, ver, cmac, now); err != nil {
					return err
				}
			}
			if err := disableOwnedClientsInTx(ctx, tx, target.ID, now); err != nil {
				return err
			}
			return tx.DeleteUser(ctx, target.ID)
		default:
			return fmt.Errorf("未知处置日志动作 %q", entry.Action)
		}
	})
}

func (s *MaintenanceService) reconcilePrivacyPolicyVersion(ctx context.Context) error {
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		prev, err := tx.PolicyVersion(ctx)
		if errors.Is(err, store.ErrNotFound) {
			return tx.SetPolicyVersion(ctx, s.rt.opts.PrivacyPolicyVersion)
		}
		if err != nil {
			return err
		}
		if prev == s.rt.opts.PrivacyPolicyVersion {
			return nil
		}
		// OP 隐私规则版本变化时，清空全部 RP 在线同意、中止待办流程、使未消费码失效并撤销全部令牌，见技术文档 §9.4。
		if _, err := tx.ClearAllConsents(ctx); err != nil {
			return err
		}
		if _, err := tx.AbortAllFlows(ctx, now); err != nil {
			return err
		}
		if _, err := tx.InvalidateAllCodes(ctx, now); err != nil {
			return err
		}
		if err := tx.RevokeAllTokens(ctx, now); err != nil {
			return err
		}
		return tx.SetPolicyVersion(ctx, s.rt.opts.PrivacyPolicyVersion)
	})
}

func (s *MaintenanceService) revokeOfflineOnDisable(ctx context.Context) error {
	return s.rt.root.WithTx(ctx, func(tx *store.Store) error {
		now := s.rt.nowUnix()
		if err := tx.RevokeOfflineGrantTokens(ctx, now); err != nil {
			return err
		}
		if _, err := tx.AbortOfflineFlows(ctx, now); err != nil {
			return err
		}
		if _, err := tx.InvalidateOfflineCodes(ctx, now); err != nil {
			return err
		}
		return nil
	})
}
