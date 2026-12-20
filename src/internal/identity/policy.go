package identity

// 定义 2.0 账号策略：编辑、绑定、注销、导出许可，客户端模式与 MFA 要求。
// 策略是显式数据，未知取值一律拒绝；操作授权与前端展示读取同一决策结果。

import (
	"context"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// ClientMode 表示账号可访问的客户端范围。
type ClientMode string

const (
	// ClientModeAll 表示不额外限制客户端，仍受站点与客户端自身状态约束。
	ClientModeAll ClientMode = "all"
	// ClientModeAllowlist 表示只允许 account_allowed_clients 中的客户端。
	ClientModeAllowlist ClientMode = "allowlist"
)

// Policy 是单个账号的显式策略。默认值允许正常使用全部自助功能。
type Policy struct {
	CanEditIdentity bool
	CanBindExternal bool
	CanCloseAccount bool
	CanExportData   bool
	ClientMode      ClientMode
	RequireMFA      bool
	UpdatedAt       int64
}

// DefaultPolicy 返回普通账号的默认策略。
func DefaultPolicy() Policy {
	return Policy{
		CanEditIdentity: true,
		CanBindExternal: true,
		CanCloseAccount: true,
		CanExportData:   true,
		ClientMode:      ClientModeAll,
	}
}

// Validate 拒绝未知客户端模式。
func (p Policy) Validate() error {
	switch p.ClientMode {
	case ClientModeAll, ClientModeAllowlist:
		return nil
	default:
		return ErrPolicyInvalid
	}
}

// AllowsClient 按客户端模式判断是否允许访问指定客户端。白名单模式下空名单拒绝全部。
func (p Policy) AllowsClient(clientID string, allowlist []string) bool {
	switch p.ClientMode {
	case ClientModeAll:
		return true
	case ClientModeAllowlist:
		for _, id := range allowlist {
			if id == clientID {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// CanWithdrawClientConsent 允许个人账号管理自己的授权。共享账号仅能退出当前浏览器。
func (p Policy) CanWithdrawClientConsent() bool { return p.ClientMode == ClientModeAll }

// Action 表示需要账号策略判定的操作。
type Action string

// 受策略与生命周期约束的操作。
const (
	ActionAuthenticate Action = "authenticate"
	ActionEditIdentity Action = "edit_identity"
	ActionBindExternal Action = "bind_external"
	ActionCloseAccount Action = "close_account"
	ActionExportData   Action = "export_data"
)

// CheckAccountAction 按“生命周期限制优先于账号策略”的顺序判定操作。
// 允许时返回空原因码；策略记录缺失或未知取值按拒绝处理。
func CheckAccountAction(ctx context.Context, st *storage.Store, userID int64, action Action) (bool, DenyReason, error) {
	var status string
	err := st.QueryRow(ctx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status)
	if storage.IsNoRows(err) {
		return false, DenyAccountDisabled, nil
	}
	if err != nil {
		return false, "", storage.Classify(err)
	}
	switch Status(status) {
	case StatusPending:
		return false, DenyAccountPending, nil
	case StatusDisabled:
		return false, DenyAccountDisabled, nil
	case StatusClosing:
		return false, DenyAccountClosing, nil
	case StatusDeleted:
		return false, DenyAccountDeleted, nil
	case StatusActive:
	default:
		return false, DenyAccountDisabled, nil
	}
	policy, err := PolicyOf(ctx, st, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrPolicyInvalid) {
			return false, DenyPolicyRestricted, nil
		}
		return false, "", err
	}
	switch action {
	case ActionAuthenticate:
		return true, "", nil
	case ActionEditIdentity:
		if !policy.CanEditIdentity {
			return false, DenyPolicyRestricted, nil
		}
	case ActionBindExternal:
		if !policy.CanBindExternal {
			return false, DenyPolicyRestricted, nil
		}
	case ActionCloseAccount:
		if !policy.CanCloseAccount {
			return false, DenyPolicyRestricted, nil
		}
	case ActionExportData:
		if !policy.CanExportData {
			return false, DenyPolicyRestricted, nil
		}
	default:
		return false, DenyPolicyRestricted, nil
	}
	return true, "", nil
}

// PolicyOf 读取账号策略。记录缺失返回 ErrNotFound，取值未知返回 ErrPolicyInvalid。
func PolicyOf(ctx context.Context, st *storage.Store, userID int64) (Policy, error) {
	var p Policy
	var mode string
	var edit, bind, closeAccount, export, mfa int
	err := st.QueryRow(ctx,
		`SELECT can_edit_identity, can_bind_external, can_close_account, can_export_data, client_mode, require_mfa, updated_at
		 FROM account_policies WHERE user_id = ?`, userID).Scan(&edit, &bind, &closeAccount, &export, &mode, &mfa, &p.UpdatedAt)
	if storage.IsNoRows(err) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, storage.Classify(err)
	}
	p.CanEditIdentity = edit == 1
	p.CanBindExternal = bind == 1
	p.CanCloseAccount = closeAccount == 1
	p.CanExportData = export == 1
	p.ClientMode = ClientMode(mode)
	p.RequireMFA = mfa == 1
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// SetPolicy 由可用管理员更新目标账号策略。策略变化时抬高目标安全版本，使旧会话与令牌失效。
func SetPolicy(ctx context.Context, st *storage.Store, actorID, targetID int64, policy Policy, now int64) error {
	policy.UpdatedAt = now
	if err := policy.Validate(); err != nil {
		return err
	}
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := requireUsableAdmin(ctx, tx, actorID); err != nil {
			return err
		}
		if err := ensureUserExists(ctx, tx, targetID); err != nil {
			return err
		}
		admin, err := HasRole(ctx, tx, targetID, RoleAdmin)
		if err != nil {
			return err
		}
		if admin && (!policy.CanEditIdentity || policy.ClientMode != ClientModeAll) {
			return ErrPolicyInvalid
		}
		existing, err := PolicyOf(ctx, tx, targetID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if err == nil && (existing.ClientMode != policy.ClientMode || existing.ClientMode == ClientModeAllowlist && (policy.CanEditIdentity || policy.CanBindExternal || policy.CanCloseAccount || policy.CanExportData || policy.RequireMFA)) {
			return ErrForbidden
		}
		if err == nil && policiesEqual(existing, policy) {
			return nil
		}
		if err := writePolicy(ctx, tx, targetID, policy); err != nil {
			return err
		}
		return bumpSecurityVersion(ctx, tx, targetID)
	})
}

func policiesEqual(a, b Policy) bool {
	return a.CanEditIdentity == b.CanEditIdentity &&
		a.CanBindExternal == b.CanBindExternal &&
		a.CanCloseAccount == b.CanCloseAccount &&
		a.CanExportData == b.CanExportData &&
		a.ClientMode == b.ClientMode &&
		a.RequireMFA == b.RequireMFA
}

// writePolicy 写入或替换账号策略。先更新后插入，避免依赖引擎专有 upsert 语法。
func writePolicy(ctx context.Context, tx *storage.Store, userID int64, policy Policy) error {
	args := []any{
		boolInt(policy.CanEditIdentity), boolInt(policy.CanBindExternal),
		boolInt(policy.CanCloseAccount), boolInt(policy.CanExportData),
		string(policy.ClientMode), boolInt(policy.RequireMFA), policy.UpdatedAt, userID,
	}
	res, err := tx.Exec(ctx,
		`UPDATE account_policies SET can_edit_identity = ?, can_bind_external = ?, can_close_account = ?, can_export_data = ?,
		 client_mode = ?, require_mfa = ?, updated_at = ? WHERE user_id = ?`, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	// MySQL 在值完全相同时返回 0 行，这里只在记录确实缺失时插入。
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_policies WHERE user_id = ?)`, userID).Scan(&exists); err != nil {
		return storage.Classify(err)
	}
	if exists {
		return nil
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO account_policies(user_id, can_edit_identity, can_bind_external, can_close_account, can_export_data, client_mode, require_mfa, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, boolInt(policy.CanEditIdentity), boolInt(policy.CanBindExternal),
		boolInt(policy.CanCloseAccount), boolInt(policy.CanExportData),
		string(policy.ClientMode), boolInt(policy.RequireMFA), policy.UpdatedAt)
	return err
}

// AllowedClients 返回账号在 allowlist 模式下允许访问的客户端列表。
func AllowedClients(ctx context.Context, st *storage.Store, userID int64) ([]string, error) {
	rows, err := st.Query(ctx, `SELECT client_id FROM account_allowed_clients WHERE user_id = ? ORDER BY client_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, storage.Classify(err)
		}
		ids = append(ids, id)
	}
	return ids, storage.Classify(rows.Err())
}

// SetAllowedClients 由可用管理员替换账号的客户端白名单。目标客户端必须存在，变化时抬高安全版本。
func SetAllowedClients(ctx context.Context, st *storage.Store, actorID, targetID int64, clientIDs []string, now int64) error {
	seen := make(map[string]struct{}, len(clientIDs))
	clean := make([]string, 0, len(clientIDs))
	for _, id := range clientIDs {
		if id == "" {
			return ErrInvalidInput
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := requireUsableAdmin(ctx, tx, actorID); err != nil {
			return err
		}
		if err := ensureUserExists(ctx, tx, targetID); err != nil {
			return err
		}
		for _, id := range clean {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM clients WHERE client_id = ? AND status <> 'deleted')`, id).Scan(&exists); err != nil {
				return storage.Classify(err)
			}
			if !exists {
				return ErrInvalidInput
			}
		}
		existing, err := AllowedClients(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if sameStringSet(existing, clean) {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM account_allowed_clients WHERE user_id = ?`, targetID); err != nil {
			return err
		}
		for _, id := range clean {
			if _, err := tx.Exec(ctx, `INSERT INTO account_allowed_clients(user_id, client_id, created_at) VALUES(?, ?, ?)`, targetID, id, now); err != nil {
				return err
			}
		}
		return bumpSecurityVersion(ctx, tx, targetID)
	})
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, v := range a {
		set[v] = struct{}{}
	}
	for _, v := range b {
		if _, ok := set[v]; !ok {
			return false
		}
	}
	return true
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
