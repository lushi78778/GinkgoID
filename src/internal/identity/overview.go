package identity

import (
	"context"
	"encoding/base64"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// AccountOverview 只包含账号页需要的展示数据。受限个人账号保留撤回授权入口，
// 共享账号不会读取授权清单；两者均不返回邮箱、主体和登录方式。
type AccountOverview struct {
	Name, Subject, MaskedEmail            string
	CreatedAt                             int64
	Restricted, Admin, CanEnroll, HasTOTP bool
	Passkeys                              []PasskeySummary
	Linked                                map[string]bool
	CanManageAuthorizations               bool
	Applications                          []string
}

// 正式会话、账号策略和本页内容共享一个只读快照。不能用首验凭据读取个人资料。
func (o Operator) withAccountSnapshot(ctx context.Context, st *storage.Store, now int64, read func(*storage.Store, factorProof, Policy) error) error {
	if _, ok := decodeToken32(o.Token); !ok {
		return ErrInvalidCredentials
	}
	if _, ok := decodeToken32(o.Browser); !ok {
		return ErrInvalidCredentials
	}
	return st.WithReadTx(ctx, func(tx *storage.Store) error {
		p, err := proof(ctx, tx, o.Token, o.Browser, now)
		if err != nil {
			return err
		}
		if p.first {
			return ErrInvalidCredentials
		}
		policy, err := PolicyOf(ctx, tx, p.id)
		if err != nil {
			return err
		}
		return read(tx, p, policy)
	})
}

// PrivacyOptions 控制隐私页的导出和注销入口。LastAdmin 表示当前没有可接任的管理员。
type PrivacyOptions struct {
	CanExport, CanClose, LastAdmin bool
}

// Privacy 在展示前判断是否存在合格接任者。提交注销还须在管理锁内重新核对。
func (o Operator) Privacy(ctx context.Context, st *storage.Store, now int64) (PrivacyOptions, error) {
	var out PrivacyOptions
	err := o.withAccountSnapshot(ctx, st, now, func(tx *storage.Store, p factorProof, policy Policy) error {
		if !policy.CanEditIdentity || policy.ClientMode != ClientModeAll {
			return ErrForbidden
		}
		if p.admin {
			ready, err := hasAdminSuccessor(ctx, tx, p.id, now)
			if err != nil {
				return err
			}
			out.LastAdmin = !ready
		}
		out.CanExport = policy.CanExportData
		out.CanClose = policy.CanCloseAccount && !out.LastAdmin
		return nil
	})
	if err != nil {
		return PrivacyOptions{}, err
	}
	return out, nil
}

// Account 在同一只读快照核对本人会话、策略和展示数据。OIDC 关闭时传 nil，
// 开启时由 provider 使用同一事务读取授权，以免同一页混用策略变更前后的结果。
// 页面只展示操作入口，所有写操作仍须重新鉴权。
func (o Operator) Account(ctx context.Context, st *storage.Store, now int64, applications func(context.Context, *storage.Store, int64) ([]string, error)) (AccountOverview, error) {
	var out AccountOverview
	err := o.withAccountSnapshot(ctx, st, now, func(tx *storage.Store, p factorProof, policy Policy) error {
		var err error
		out.Name = p.username
		if applications != nil && policy.CanWithdrawClientConsent() {
			out.Applications, err = applications(ctx, tx, p.id)
			if err != nil {
				return err
			}
			out.CanManageAuthorizations = true
		}
		if !policy.CanEditIdentity || policy.ClientMode != ClientModeAll {
			out.Restricted = true
			return nil
		}
		if err := out.readDetails(ctx, tx, p.id); err != nil {
			return err
		}
		out.CanEnroll, err = p.enrollmentOption(ctx, tx, now)
		if err != nil {
			return err
		}
		if p.admin {
			out.Admin, err = IsUsableAdmin(ctx, tx, p.id)
			if err != nil {
				return err
			}
		}
		out.Passkeys, err = passkeySummaries(ctx, tx, p.id)
		if err != nil {
			return err
		}
		return out.readLinks(ctx, tx, p.id)
	})
	if err != nil {
		return AccountOverview{}, err
	}
	return out, nil
}

func (v *AccountOverview) readDetails(ctx context.Context, tx *storage.Store, id int64) error {
	var email string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT u.subject,COALESCE(e.address,''),u.created_at,
 EXISTS(SELECT 1 FROM login_totp t WHERE t.user_id=u.id AND t.recovery_hash IS NULL)
 FROM users u LEFT JOIN user_emails e ON e.user_id=u.id WHERE u.id=? AND u.status='active'`, id).Scan(&raw, &email, &v.CreatedAt, &v.HasTOTP)
	if storage.IsNoRows(err) {
		return ErrNotFound
	}
	if err != nil {
		return storage.Classify(err)
	}
	if len(raw) != SubjectBytes {
		return ErrInvalidSubject
	}
	v.Subject = base64.RawURLEncoding.EncodeToString(raw)
	if email != "" {
		v.MaskedEmail = model.MaskEmail(email)
	}
	return nil
}

// 只取平台名称，页面与当前启用的平台取交集，不读取上游账号标识。
func (v *AccountOverview) readLinks(ctx context.Context, tx *storage.Store, id int64) error {
	rows, err := tx.Query(ctx, "SELECT provider FROM external_links WHERE user_id=?", id)
	if err != nil {
		return err
	}
	defer rows.Close()
	v.Linked = make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return storage.Classify(err)
		}
		v.Linked[name] = true
	}
	return rows.Err()
}
