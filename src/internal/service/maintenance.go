package service

// 处理启动门槛、清理和备份恢复。
// 启动先核对并重放必要的外部状态。恢复业务快照还要重新应用处置动作、撤销快照中的凭据并登记待复核状态。

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// MaintenanceService 负责启动前状态校正、独立处置日志重放、定时清理及备份恢复凭据失效。
type MaintenanceService struct {
	sweep             sync.Mutex
	afterDue, afterID int64
	rt                *sharedRuntime
}

// Ping 检查底层存储是否可响应只读探活，供 /readyz 健康检查使用。
func (s *MaintenanceService) Ping(ctx context.Context) error {
	return s.rt.root.Ping(ctx)
}

// ResetRateLimits 清空应用中的普通固定窗口计数，保留发信预算。
func (s *MaintenanceService) ResetRateLimits(ctx context.Context) (int64, error) {
	return s.rt.root.ResetRateLimits(ctx)
}

// RunStartupChecks 在 HTTP 监听前顺序执行待重放处置日志、OP 隐私规则版本升级处置与离线能力关闭校正。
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

type cleanupReport struct {
	at     int64
	failed bool
}

// RunCleanup 执行周期性过期数据与墓碑清理。
func (s *MaintenanceService) RunCleanup(ctx context.Context) (err error) {
	defer func() { s.rt.lastCleanup.Store(&cleanupReport{at: s.rt.nowUnix(), failed: err != nil}) }()
	now := s.rt.nowUnix()
	// 两类任务各自有时间预算，注销积压时仍能回收过期数据。
	closeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	failures := s.cleanClosures(closeCtx, now)
	cancel()
	dataCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	return errors.Join(failures, s.rt.root.Cleanup(dataCtx, model.CleanupLimits{
		Now: now, RefreshBefore: now - model.CleanupGraceSeconds, CodeBefore: now - model.CleanupGraceSeconds, RateBefore: now - model.CleanupGraceSeconds,
	}))
}

// 游标只记录已尝试的位置，失败记录留在数据库，下次绕回后重试。
func (s *MaintenanceService) cleanClosures(ctx context.Context, now int64) error {
	s.sweep.Lock()
	defer s.sweep.Unlock()
	due, err := s.rt.root.DueClosures(ctx, now, s.afterDue, s.afterID)
	if err == nil && len(due) == 0 && s.afterDue != 0 {
		s.afterDue, s.afterID = 0, 0
		due, err = s.rt.root.DueClosures(ctx, now, 0, 0)
	}
	if err != nil {
		return err
	}
	account := AccountService{rt: s.rt}
	var failures error
	failed := 0
	for _, u := range due {
		if ctx.Err() != nil {
			return errors.Join(failures, ctx.Err())
		}
		s.afterDue, s.afterID = u.ClosureDue, u.ID
		// 单个申请失败保持封闭，继续处理本批其余账号和过期数据。
		err = account.deleteUser(ctx, DeleteUserInput{Subject: u.Subject, RequestID: "closure-" + u.ClosureID}, u.ClosureID)
		if err != nil {
			failed++
			failures = errors.Join(failures, err)
		}
	}
	if len(due) > 0 {
		s.rt.opts.Logger.Info("到期注销处理", "尝试", len(due), "失败", failed)
	}
	return failures
}

// InvalidateCredentials 执行恢复前全量凭据失效命令（maintenance invalidate-credentials）。
func (s *MaintenanceService) InvalidateCredentials(ctx context.Context) error {
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		return tx.InvalidateAllCredentials(ctx, s.rt.nowUnix())
	})
}

// RestoreBackup 在隔离环境重放独立处置日志并使备份内的凭据失效。
func (s *MaintenanceService) RestoreBackup(ctx context.Context) error {
	if s.rt.opts.Journal == nil {
		return errors.New("恢复需要独立处置日志")
	}
	entries, err := s.rt.opts.Journal.ReadAll(ctx)
	if err != nil {
		return err
	}
	resolved, err := model.JournalActions(entries)
	if err != nil {
		return err
	}
	actions := resolved[:0]
	for _, entry := range resolved {
		if entry.Status != "aborted" {
			actions = append(actions, entry)
		}
	}
	seqNum, seqErr := s.rt.opts.Journal.ReadSubjectNumber(ctx)
	if seqErr != nil && !errors.Is(seqErr, os.ErrNotExist) {
		return seqErr
	}

	if err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		// 恢复时先检查快照结构，再对当前数据库重放独立记录，最后撤销备份里的旧凭据。
		if err := tx.CheckIntegrity(ctx); err != nil {
			return err
		}
		// 同步并校验独立发号记录，避免恢复旧快照后重新签发既有 OIDC subject。
		lastInDB, err := tx.LastSubjectNumber(ctx)
		if err != nil {
			return err
		}
		if errors.Is(seqErr, os.ErrNotExist) {
			if lastInDB > 66000 {
				return errors.New("缺少独立发号记录，请先挂载最新的 .subject-sequence 文件")
			}
		} else {
			if seqNum < lastInDB {
				return errors.New("账号发号记录早于备份数据库，请挂载最新的独立发号记录")
			}
			if seqNum > lastInDB {
				if err := tx.SetLastSubjectNumber(ctx, seqNum); err != nil {
					return err
				}
			}
		}

		now := s.rt.nowUnix()
		idx, err := s.buildSubjectIndex(ctx, tx, actions)
		if err != nil {
			return err
		}
		for _, entry := range actions {
			if err := s.applyJournalEntry(ctx, tx, entry, idx, now, true); err != nil {
				return fmt.Errorf("恢复处置 %s: %w", entry.ActionID, err)
			}
		}
		if err := tx.ClearRestoredLoginMethods(ctx); err != nil {
			return err
		}
		if err := tx.InvalidateAllCredentials(ctx, now); err != nil {
			return err
		}
		return tx.RequireRestoreReview(ctx, now)
	}); err != nil {
		return err
	}

	for _, entry := range actions {
		if entry.Status == "pending" {
			if err := s.completeJournalEntry(ctx, entry); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *MaintenanceService) replayPendingJournal(ctx context.Context) error {
	if s.rt.opts.Journal == nil {
		return nil
	}
	pending, err := s.rt.opts.Journal.Pending(ctx)
	if err != nil {
		return err
	}
	s.rt.startupPending.Store(int64(len(pending)))
	for _, entry := range pending {
		finished := true
		if err := s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
			idx, err := s.buildSubjectIndex(ctx, tx, []model.PrivacyJournalEntry{entry})
			if err != nil {
				return err
			}
			if entry.Action == "closure" {
				uid, _, err := idx.lookup(entry)
				if err != nil || uid == 0 {
					return err
				}
				u, err := tx.UserByID(ctx, uid)
				if err != nil {
					return err
				}
				finished = u.PolicyRevision == entry.PolicyRevision && u.ClosureDue == entry.ClosureDue && (u.ClosureDue == 0 || u.ClosureID == entry.RequestID)
				return nil
			}
			if entry.Action == "email_rebind" {
				// 普通启动只核对换绑是否提交。原绑定仍在时保留待办，供隔离恢复保守处置。
				bindingID, err := journalBindingID(entry)
				if err != nil {
					return err
				}
				userID, _, err := idx.lookup(entry)
				if err != nil {
					return err
				}
				if userID != 0 {
					current, err := tx.UserEmailByUserID(ctx, userID)
					if err != nil && !errors.Is(err, dao.ErrNotFound) {
						return err
					}
					finished = err != nil || bindingID != current.BindingID
				}
				return nil
			}
			return s.applyJournalEntry(ctx, tx, entry, idx, s.rt.nowUnix(), false)
		}); err != nil {
			return err
		}
		if finished {
			if err := s.completeJournalEntry(ctx, entry); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *MaintenanceService) completeJournalEntry(ctx context.Context, entry model.PrivacyJournalEntry) error {
	entry.Status = "completed"
	return s.rt.opts.Journal.Append(ctx, entry)
}

type subjectMACIndex map[string]map[[32]byte]int64

func (idx subjectMACIndex) lookup(entry model.PrivacyJournalEntry) (int64, [32]byte, error) {
	decoded, err := hex.DecodeString(entry.SubjectMAC)
	if err != nil || len(decoded) != 32 {
		return 0, [32]byte{}, fmt.Errorf("处置日志 subject_mac 非法: action_id=%s", entry.ActionID)
	}
	mac := [32]byte(decoded)
	return idx[entry.KeyVersion][mac], mac, nil
}

func journalBindingID(entry model.PrivacyJournalEntry) ([16]byte, error) {
	decoded, err := hex.DecodeString(entry.BindingID)
	if err != nil || len(decoded) != 16 {
		return [16]byte{}, fmt.Errorf("处置日志 binding_id 非法: action_id=%s", entry.ActionID)
	}
	return [16]byte(decoded), nil
}

func (s *MaintenanceService) buildSubjectIndex(ctx context.Context, tx *dao.Store, entries []model.PrivacyJournalEntry) (subjectMACIndex, error) {
	versions := make(map[string][]byte)
	for _, entry := range entries {
		key, ok := s.rt.opts.PrivacyKeys.Keys[entry.KeyVersion]
		if !ok {
			return nil, fmt.Errorf("处置日志引用了未知隐私密钥版本 %q", entry.KeyVersion)
		}
		versions[entry.KeyVersion] = key
	}
	identities, err := tx.ListUserIdentities(ctx)
	if err != nil {
		return nil, err
	}
	idx := make(subjectMACIndex, len(versions))
	for ver, key := range versions {
		m := make(map[[32]byte]int64, len(identities))
		for _, identity := range identities {
			mac := model.DerivePrivacyMAC(key, purposeJournalSubject, identity.PrivacySubject)
			m[mac] = identity.ID
		}
		idx[ver] = m
	}
	return idx, nil
}

func (s *MaintenanceService) applyJournalEntry(ctx context.Context, tx *dao.Store, entry model.PrivacyJournalEntry, idx subjectMACIndex, now int64, restoring bool) error {
	if _, ok := s.rt.opts.PrivacyKeys.Keys[entry.KeyVersion]; !ok {
		return fmt.Errorf("处置日志引用了未知隐私密钥版本 %q", entry.KeyVersion)
	}
	userID, wantMAC, err := idx.lookup(entry)
	if err != nil {
		return err
	}

	switch entry.Action {
	case "closure":
		if !restoring || userID == 0 {
			return nil
		}
		if entry.PolicyRevision < 1 || entry.RequestID == "" || entry.ClosureDue != 0 && entry.ClosureDue <= entry.OccurredAt {
			return errors.New("注销处置日志无效")
		}
		u, err := tx.UserByID(ctx, userID)
		if err != nil {
			return err
		}
		if u.PolicyRevision >= entry.PolicyRevision {
			return nil
		}
		// 未确认的请求不能推断为已同意删除，也不能据此解除冷静期。
		if entry.Status != "completed" || u.IsAdmin || (!u.Policy.CanEditIdentity()) && !strings.HasPrefix(entry.RequestID, "admin-") {
			return errors.New("注销记录与快照冲突，请隔离复核")
		}
		id := entry.RequestID
		if entry.ClosureDue == 0 {
			id = ""
		}
		if _, err := tx.ClearUserConsents(ctx, userID); err != nil {
			return err
		}
		return tx.SetClosure(ctx, u, id, entry.ClosureDue, entry.PolicyRevision)
	case "admin_transfer":
		missing, err := checkTransferRoles(ctx, tx, entry, idx)
		if err != nil || !missing {
			return err
		}
		return s.verifyDeletedParticipants(ctx, entry, idx)
	case "account_policy":
		// 正常启动不将未提交的管理请求当成已生效。隔离恢复不能从旧库推断最新策略，先停用再复核。
		if entry.PolicyRevision < 1 {
			return errors.New("账号策略日志缺少修订号")
		}
		if !restoring || userID == 0 {
			return nil
		}
		u, err := tx.UserByID(ctx, userID)
		if err != nil {
			return err
		}
		if u.PolicyRevision >= entry.PolicyRevision {
			return nil
		}
		if u.IsAdmin {
			return errors.New("恢复账号策略与管理员身份冲突，请先人工核对")
		}
		return tx.QuarantinePolicy(ctx, userID, entry.PolicyRevision, now)

	case "email_rebind":
		bindingID, err := journalBindingID(entry)
		if err != nil {
			return err
		}
		if userID == 0 {
			return nil
		}
		n, err := tx.DeleteUserEmailByBinding(ctx, userID, bindingID)
		if err != nil || n == 0 {
			return err
		}
		if _, err := tx.ClearUserConsents(ctx, userID); err != nil {
			return err
		}
		return revokeUserCredentialsInTx(ctx, tx, userID, now)

	case "user_delete":
		// 待办本身不表示用户同意已提交。旧快照也不能把待办升级为永久删除。
		if entry.Status == "pending" {
			ok, err := tx.DeletionCommitted(ctx, entry.ActionID)
			if err != nil {
				return err
			}
			if !ok || userID != 0 {
				return errors.New("删除待办缺少一致的提交凭证，请隔离复核")
			}
			return nil
		}
		if entry.OccurredAt <= 0 {
			return errors.New("注销动作缺少有效的处置时间")
		}
		decoded, err := hex.DecodeString(entry.UsernameMAC)
		if err != nil || len(decoded) != 32 || entry.UsernameKeyVersion == "" {
			return errors.New("注销动作缺少有效的用户名指纹")
		}
		until := entry.OccurredAt + model.UsernameReserveTTL
		if until > now {
			if _, ok := s.rt.opts.PrivacyKeys.Keys[entry.UsernameKeyVersion]; !ok {
				return fmt.Errorf("缺少注销用户名指纹的密钥 %q", entry.UsernameKeyVersion)
			}
			var mac [32]byte
			copy(mac[:], decoded)
			if err := tx.ReserveUsername(ctx, entry.UsernameKeyVersion, mac, until, now); err != nil {
				return err
			}
		}
		if userID == 0 {
			return nil
		}
		target, err := tx.UserByID(ctx, userID)
		if err != nil {
			return err
		}
		// 若账号在备份后曾改名再注销，同步保留备份库中的旧用户名防止被立即抢注冒充。
		if until > now {
			oldVer, oldMAC := s.rt.usernameMACActive(target.Username)
			if err := tx.ReserveUsername(ctx, oldVer, oldMAC, until, now); err != nil {
				return err
			}
		}
		if err := s.rt.deleteUserInTx(ctx, tx, target, now, restoring); err != nil {
			return err
		}
		delete(idx[entry.KeyVersion], wantMAC)
		return nil

	default:
		return fmt.Errorf("未知处置日志动作 %q", entry.Action)
	}
}

func (s *MaintenanceService) reconcilePrivacyPolicyVersion(ctx context.Context) error {
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		prev, err := tx.PolicyVersion(ctx)
		if errors.Is(err, dao.ErrNotFound) {
			return tx.SetPolicyVersion(ctx, s.rt.opts.PrivacyPolicyVersion)
		}
		if err != nil {
			return err
		}
		if prev == s.rt.opts.PrivacyPolicyVersion {
			return nil
		}
		// OP 隐私规则版本变化时，清空全部 RP 在线同意、中止待办流程、使未消费码失效并撤销全部令牌。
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
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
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

// TransferReport 仅输出交接统计，避免在终端泄露主体、日志指纹或操作号。
type TransferReport struct {
	Pending, Completed, Aborted, Conflicts, Missing int
}

// CheckAdminTransfers 在只读快照中沿用启动时的角色及修订检查，不重放日志或修正账号。
// 历史主体可能已经注销，单列无法比对的记录以便人工复核。
func CheckAdminTransfers(ctx context.Context, st *dao.Store, opts Options) (TransferReport, error) {
	var report TransferReport
	if opts.Journal == nil {
		return report, errors.New("诊断需要独立处置日志")
	}
	entries, err := opts.Journal.ReadAll(ctx)
	if err != nil {
		return report, err
	}
	actions, err := model.JournalActions(entries)
	if err != nil {
		return report, err
	}
	checks := actions[:0]
	for _, entry := range actions {
		if entry.Action != "admin_transfer" {
			continue
		}
		switch entry.Status {
		case "aborted":
			report.Aborted++
			continue
		case "pending":
			report.Pending++
		case "completed":
			report.Completed++
		}
		checks = append(checks, entry)
	}
	s := MaintenanceService{rt: &sharedRuntime{opts: opts}}
	err = st.WithReadTx(ctx, func(tx *dao.Store) error {
		idx, err := s.buildSubjectIndex(ctx, tx, checks)
		if err != nil {
			return err
		}
		for _, entry := range checks {
			missing, err := checkTransferRoles(ctx, tx, entry, idx)
			if errors.Is(err, errTransferConflict) {
				report.Conflicts++
				continue
			}
			if err != nil {
				return err
			}
			if missing && s.verifyDeletedParticipants(ctx, entry, idx) != nil {
				report.Missing++
			}
		}
		if report.Conflicts > 0 {
			return errTransferConflict
		}
		if report.Missing > 0 {
			return errors.New("管理员交接有主体缺失，请核对历史注销记录")
		}
		return nil
	})
	return report, err
}

var errTransferConflict = errors.New("快照与管理员交接不一致，请隔离复核双方角色")

func checkTransferRoles(ctx context.Context, tx *dao.Store, entry model.PrivacyJournalEntry, idx subjectMACIndex) (bool, error) {
	userID, _, err := idx.lookup(entry)
	if err != nil {
		return false, err
	}
	// 不从旧快照自动恢复管理员权限。双方版本未覆盖交接时拒绝开放服务。
	other := entry
	other.SubjectMAC = entry.TransferTarget
	targetID, _, err := idx.lookup(other)
	if err != nil {
		return false, err
	}
	if entry.PolicyRevision < 1 || entry.TargetRevision < 1 || entry.SubjectMAC == entry.TransferTarget {
		return false, errors.New("管理员交接日志无效")
	}
	for _, side := range []struct {
		id, revision int64
		admin        bool
	}{{userID, entry.PolicyRevision, false}, {targetID, entry.TargetRevision, true}} {
		if side.id == 0 {
			continue
		}
		u, err := tx.UserByID(ctx, side.id)
		if err != nil {
			return false, err
		}
		if u.PolicyRevision < side.revision || u.PolicyRevision == side.revision && u.IsAdmin != side.admin {
			return false, errTransferConflict
		}
	}
	return userID == 0 || targetID == 0, nil
}

// 主体已经注销时，只有匹配的后续完成记录才能解释缺失。跨密钥无法对应时保留人工复核。
func (s *MaintenanceService) verifyDeletedParticipants(ctx context.Context, e model.PrivacyJournalEntry, idx subjectMACIndex) error {
	entries, err := s.rt.opts.Journal.ReadAll(ctx)
	if err != nil {
		return err
	}
	actions, err := model.JournalActions(entries)
	if err != nil {
		return err
	}
	for _, mac := range []string{e.SubjectMAC, e.TransferTarget} {
		other := e
		other.SubjectMAC = mac
		id, _, err := idx.lookup(other)
		if err != nil {
			return err
		}
		if id != 0 {
			continue
		}
		found := false
		for _, a := range actions {
			if a.Action == "user_delete" && a.Status == "completed" && a.KeyVersion == e.KeyVersion && a.SubjectMAC == mac && a.OccurredAt >= e.OccurredAt {
				found = true
				break
			}
		}
		if !found {
			return errors.New("管理员交接主体缺失且无注销证明，请隔离复核")
		}
	}
	return nil
}
