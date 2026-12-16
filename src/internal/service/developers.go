package service

// 管理用户提交开发者认证和管理员审核的业务状态。
// 应用申领资格来自经过审核的开发者状态。审核和变更操作在当前事务内核对操作者权限。

import (
	"context"
	"errors"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// ErrDeveloperApprovalRequired 表示普通账号需要先取得开发者认证。
var ErrDeveloperApprovalRequired = errors.New("请先完成开发者认证")

// DeveloperAccess 返回本人申请状态和是否可以管理 RP。
func (s *ApplicationService) DeveloperAccess(ctx context.Context, session, browser string) (model.DeveloperProfile, bool, error) {
	_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, s.rt.root, session, browser, s.rt.nowUnix(), false)
	if err != nil {
		return model.DeveloperProfile{}, false, err
	}
	profile, err := s.rt.root.DeveloperProfile(ctx, user.ID)
	if errors.Is(err, dao.ErrNotFound) {
		email, err := s.rt.root.UserEmailByUserID(ctx, user.ID)
		if err != nil {
			return model.DeveloperProfile{}, false, err
		}
		profile.Username, profile.Email = user.Username, email.Address
	} else if err != nil {
		return model.DeveloperProfile{}, false, err
	}
	profile.Email = model.MaskEmail(profile.Email)
	emailAllowed := s.rt.checkUserEmailForClient(ctx, s.rt.root, user.ID, nil) == nil
	return profile, emailAllowed && (user.IsAdmin || profile.Status == "approved"), nil
}

// SubmitDeveloper 记录本人资料，联系邮箱沿用账户的已验证绑定。
func (s *ApplicationService) SubmitDeveloper(ctx context.Context, session, browser string, p model.DeveloperProfile) error {
	p.Name = strings.TrimSpace(p.Name)
	p.ContactName = strings.TrimSpace(p.ContactName)
	p.Homepage = strings.TrimSpace(p.Homepage)
	p.Purpose = strings.TrimSpace(p.Purpose)
	if (p.Kind != "individual" && p.Kind != "organization") ||
		p.Name == "" || len(p.Name) > 128 || p.ContactName == "" || len(p.ContactName) > 128 ||
		p.Purpose == "" || len(p.Purpose) > 1000 {
		return ErrInvalidInput
	}
	if p.Homepage != "" {
		if err := validateDisplayURL(p.Homepage, true); err != nil {
			return ErrInvalidInput
		}
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, now, false)
		if err != nil {
			return err
		}
		if !user.Policy.Personal() {
			return ErrForbidden
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, user.ID, nil); err != nil {
			return err
		}
		n, err := tx.SubmitDeveloperProfile(ctx, user.ID, p, now)
		if err == nil && n == 0 {
			return ErrApplicationState
		}
		if err == nil {
			s.rt.opts.Logger.Info("审计: 提交开发者认证申请", "user_id", user.ID, "kind", p.Kind)
		}
		return err
	})
}

// ListDevelopers 供管理员读取开发者认证队列。
func (s *ApplicationService) ListDevelopers(ctx context.Context, actor AdminActor) ([]model.DeveloperProfile, error) {
	if _, _, err := s.rt.verifyAdminInTx(ctx, s.rt.root, actor, s.rt.nowUnix()); err != nil {
		return nil, err
	}
	return s.rt.root.ListDeveloperProfiles(ctx)
}

// ReviewDeveloper 由管理员审核待审开发者资料，或撤销已通过的开发者资格并联动暂停其名下 RP。
func (s *ApplicationService) ReviewDeveloper(ctx context.Context, actor AdminActor, userID int64, decision, note string) error {
	note = strings.TrimSpace(note)
	if userID <= 0 || (decision != "approved" && decision != "rejected" && decision != "revoked") ||
		len(note) > 512 || ((decision == "rejected" || decision == "revoked") && note == "") {
		return ErrInvalidInput
	}
	return s.rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := s.rt.nowUnix()
		_, reviewer, err := s.rt.verifyAdminInTx(ctx, tx, actor, now)
		if err != nil {
			return err
		}
		target, err := tx.UserByID(ctx, userID)
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || target.DisabledAt != nil {
			return ErrApplicationNotFound
		}
		if decision == "revoked" {
			n, err := tx.RevokeDeveloperProfile(ctx, userID, reviewer.ID, note, now)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrApplicationState
			}
			if err := s.rt.pauseOwnedClientsInTx(ctx, tx, userID, now); err != nil {
				return err
			}
			s.rt.opts.Logger.Info("审计: 撤销开发者认证资格", "admin_id", reviewer.ID, "user_id", userID)
			return s.rt.auditManagement(ctx, tx, reviewer.Subject, "developer-"+decision, target.Subject, now)
		}
		if err := s.rt.checkUserEmailForClient(ctx, tx, userID, nil); err != nil {
			return err
		}
		if decision == "approved" {
			auth, err := tx.UserAuthByID(ctx, userID)
			if err != nil {
				return err
			}
			if !target.Policy.Personal() || target.ClosureDue != 0 || len(auth.PasswordHash) == 0 {
				return ErrForbidden
			}
		}
		n, err := tx.ReviewDeveloperProfile(ctx, userID, reviewer.ID, decision, note, now)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrApplicationState
		}
		if decision == "approved" {
			// 防止认证前通过单因素动态码建立的会话自动得到应用管理权。
			if err := revokeUserCredentialsInTx(ctx, tx, userID, now); err != nil {
				return err
			}
		}
		s.rt.opts.Logger.Info("审计: 开发者认证审核", "admin_id", reviewer.ID, "user_id", userID, "decision", decision)
		return s.rt.auditManagement(ctx, tx, reviewer.Subject, "developer-"+decision, target.Subject, now)
	})
}

func (s *ApplicationService) requireDeveloper(ctx context.Context, tx *dao.Store, user model.User) error {
	if !user.Policy.Personal() {
		return ErrForbidden
	}

	if err := s.rt.checkUserEmailForClient(ctx, tx, user.ID, nil); err != nil {
		return err
	}
	if user.IsAdmin {
		return nil
	}
	p, err := tx.DeveloperProfile(ctx, user.ID)
	if errors.Is(err, dao.ErrNotFound) || (err == nil && p.Status != "approved") {
		return ErrDeveloperApprovalRequired
	}
	return err
}

// requiresSecondFactor 按实时资格判断，不把开发者写成管理员角色。
func requiresSecondFactor(ctx context.Context, st *dao.Store, u model.User) (bool, error) {
	if u.IsAdmin {
		return true, nil
	}
	p, err := st.DeveloperProfile(ctx, u.ID)
	if errors.Is(err, dao.ErrNotFound) {
		return false, nil
	}
	return p.Status == "approved", err
}
