package identity

// 实现账号生命周期状态机、密码设置与校验、禁用与启用、初始管理员引导与一次性设置完成。
// 生命周期限制优先于策略；任何改变状态或认证材料的操作都抬高安全版本。

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// Status 表示账号生命周期状态。
type Status string

// 账号生命周期状态。pending 只允许完成必要设置；disabled 拒绝认证；closing 仅允许专用恢复操作；deleted 为终态。
const (
	StatusPending  Status = "pending"
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
	StatusClosing  Status = "closing"
	StatusDeleted  Status = "deleted"
)

// allowedTransitions 是状态机允许的迁移。重新启用不恢复旧会话与旧令牌，但允许回到 active。
var allowedTransitions = map[Status]map[Status]bool{
	StatusPending:  {StatusActive: true},
	StatusActive:   {StatusDisabled: true, StatusClosing: true},
	StatusDisabled: {StatusActive: true, StatusClosing: true},
	StatusClosing:  {StatusActive: true, StatusDeleted: true},
	StatusDeleted:  {},
}

// CanTransitionTo 判断状态迁移是否合法。
func (s Status) CanTransitionTo(next Status) bool {
	return allowedTransitions[s][next]
}

// CanAuthenticate 判断该状态是否允许认证进入正式会话。只有 active 允许。
func (s Status) CanAuthenticate() bool {
	return s == StatusActive
}

// UserByID 读取账号的最小身份视图。
func UserByID(ctx context.Context, st *storage.Store, userID int64) (User, error) {
	var u User
	var rawSubject []byte
	var status string
	err := st.QueryRow(ctx, `SELECT id, subject, username, status FROM users WHERE id = ?`, userID).Scan(&u.ID, &rawSubject, &u.Username, &status)
	if storage.IsNoRows(err) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, storage.Classify(err)
	}
	if len(rawSubject) != SubjectBytes {
		return User{}, ErrInvalidSubject
	}
	u.Subject = base64.RawURLEncoding.EncodeToString(rawSubject)
	u.Status = status
	return u, nil
}

// AccountDetails 供本人账号页显示已验证邮箱摘要和注册时间。
func AccountDetails(ctx context.Context, st *storage.Store, userID int64) (maskedEmail string, createdAt int64, err error) {
	var email string
	err = st.QueryRow(ctx, `SELECT COALESCE(e.address,''),u.created_at FROM users u
 LEFT JOIN user_emails e ON e.user_id=u.id WHERE u.id=? AND u.status='active'`, userID).Scan(&email, &createdAt)
	if storage.IsNoRows(err) {
		return "", 0, ErrNotFound
	}
	if err != nil {
		return "", 0, storage.Classify(err)
	}
	if email != "" {
		maskedEmail = model.MaskEmail(email)
	}
	return maskedEmail, createdAt, nil
}

func loadStatus(ctx context.Context, st *storage.Store, userID int64) (Status, error) {
	var status string
	err := st.QueryRow(ctx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status)
	if storage.IsNoRows(err) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", storage.Classify(err)
	}
	return Status(status), nil
}

// setStatus 在事务内按状态机迁移账号状态并抬高安全版本。条件更新失败说明并发状态变化。
func setStatus(ctx context.Context, tx *storage.Store, userID int64, current, next Status) error {
	if current == StatusDisabled && next == StatusActive {
		var high int64
		err := tx.QueryRow(ctx, "SELECT detail FROM offline_guards WHERE purpose='hold'").Scan(&high)
		if err != nil && !storage.IsNoRows(err) {
			return err
		}
		if userID <= high {
			return ErrForbidden
		}
	}
	if !current.CanTransitionTo(next) {
		return ErrInvalidState
	}
	res, err := tx.Exec(ctx, `UPDATE users SET status = ?, security_version = security_version + 1 WHERE id = ? AND status = ?`,
		string(next), userID, string(current))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidState
	}
	// 状态变更已推进安全版本，授权也同步结束，避免重新启用后显示旧同意。
	return revokeUserGrants(ctx, tx, userID)
}

func checkPasswordSettable(ctx context.Context, st *storage.Store, userID int64) error {
	status, err := loadStatus(ctx, st, userID)
	if err != nil {
		return err
	}
	switch status {
	case StatusActive:
		return nil
	default:
		return ErrInvalidState
	}
}

// insertPassword 仅供已核销身份凭证的创建流程调用，永远不覆盖已有密码。
func insertPassword(ctx context.Context, tx *storage.Store, userID int64, encoded string, now int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO user_passwords(user_id,encoded_hash,changed_at) VALUES(?,?,?)`, userID, encoded, now)
	return err
}

// ChangePassword 校验当前密码后替换新密码，并抬高安全版本。并发改密使旧验证失效。
func ChangePassword(ctx context.Context, st *storage.Store, hasher *Hasher, userID int64, current, newPassword string, now int64) error {
	return changePassword(ctx, st, hasher, userID, current, newPassword, now, nil, nil)
}

// ChangeSessionPassword 在执行昂贵的密码校验前按账号扣减预算。锁定用户后再次验证会话，
// 避免校验期间发生的退出、权限变化或首验超时被忽略。
func ChangeSessionPassword(ctx context.Context, st *storage.Store, h *Hasher, token, browser, current, next string) error {
	_, err := changeSessionPassword(ctx, st, h, token, browser, current, next, time.Now, false)
	return err
}

// ChangeSessionPasswordAndRenew 修改密码并使其他设备失效，同时为当前浏览器续签新会话。
func ChangeSessionPasswordAndRenew(ctx context.Context, st *storage.Store, h *Hasher, token, browser, current, next string) (LoginResult, error) {
	return changeSessionPassword(ctx, st, h, token, browser, current, next, time.Now, true)
}

func changeSessionPassword(ctx context.Context, st *storage.Store, h *Hasher, token, browser, current, next string, clock func() time.Time, renew bool) (LoginResult, error) {
	now := clock().Unix()
	validate := func(s *storage.Store) (factorProof, error) {
		at := clock().Unix()
		p, err := proof(ctx, s, token, browser, at)
		if err != nil {
			return factorProof{}, err
		}
		if p.first || p.method == "external" || at-p.issued >= 300 {
			return factorProof{}, ErrForbidden
		}
		return p, nil
	}
	pre, err := validate(st)
	if err != nil {
		return LoginResult{}, err
	}
	if err := st.WithTx(ctx, func(tx *storage.Store) error {
		return reserveBudget(ctx, tx, "change-password", digestKey(strconv.FormatInt(pre.id, 10)), 5, 600, now)
	}); err != nil {
		return LoginResult{}, err
	}
	var out LoginResult
	err = changePassword(ctx, st, h, pre.id, current, next, now, func(tx *storage.Store) error {
		cur, err := validate(tx)
		if err != nil {
			return err
		}
		if cur.id != pre.id {
			return ErrInvalidCredentials
		}
		pre = cur
		return nil
	}, func(tx *storage.Store) error {
		if !renew {
			return nil
		}
		var err error
		pre.version++
		out, err = issueVerifiedSession(ctx, tx, pre, now)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return out, nil
}

func changePassword(ctx context.Context, st *storage.Store, hasher *Hasher, userID int64, current, newPassword string, now int64, guard, afterBump func(*storage.Store) error) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	if current == newPassword {
		return ErrInvalidInput
	}
	if err := checkPasswordSettable(ctx, st, userID); err != nil {
		return err
	}
	var encoded string
	err := st.QueryRow(ctx, `SELECT encoded_hash FROM user_passwords WHERE user_id = ?`, userID).Scan(&encoded)
	if storage.IsNoRows(err) {
		return ErrInvalidCredentials
	}
	if err != nil {
		return storage.Classify(err)
	}
	ok, err := hasher.Verify(ctx, encoded, current)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCredentials
	}
	newEncoded, err := hasher.HashContext(ctx, newPassword)
	if err != nil {
		return err
	}
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := checkPasswordSettable(ctx, tx, userID); err != nil {
			return err
		}
		if err := tx.LockUser(ctx, userID); err != nil {
			return err
		}
		if guard != nil {
			if err := guard(tx); err != nil {
				return err
			}
		}
		allowed, _, err := CheckAccountAction(ctx, tx, userID, ActionEditIdentity)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrForbidden
		}
		changed, err := tx.ReplacePassword(ctx, userID, encoded, newEncoded, now)
		if err != nil {
			return err
		}
		if !changed {
			return ErrInvalidCredentials
		}
		if err := bumpSecurityVersion(ctx, tx, userID); err != nil {
			return err
		}
		if afterBump != nil {
			return afterBump(tx)
		}
		return nil
	})
}

// CheckPassword 校验账号密码。账号不存在或未设密码时对虚拟摘要执行相同成本的计算并返回 false。
func CheckPassword(ctx context.Context, st *storage.Store, hasher *Hasher, userID int64, password string) (bool, error) {
	var encoded string
	err := st.QueryRow(ctx, `SELECT encoded_hash FROM user_passwords WHERE user_id = ?`, userID).Scan(&encoded)
	if storage.IsNoRows(err) {
		encoded = ""
	} else if err != nil {
		return false, storage.Classify(err)
	}
	return hasher.Verify(ctx, encoded, password)
}

// DisableUser 由可用管理员停用账号并抬高安全版本。不得停用最后一名可用管理员；重复停用幂等。
func DisableUser(ctx context.Context, st *storage.Store, actorID, targetID int64) error {
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := requireUsableAdmin(ctx, tx, actorID); err != nil {
			return err
		}
		status, err := loadStatus(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if status == StatusDisabled {
			return nil
		}
		if status == StatusDeleted {
			return ErrInvalidState
		}
		if status == StatusActive {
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
		}
		return setStatus(ctx, tx, targetID, status, StatusDisabled)
	})
}

// EnableUser 重新启用已停用账号。安全版本随状态迁移抬高，旧会话与旧令牌不会恢复。
func EnableUser(ctx context.Context, st *storage.Store, actorID, targetID int64) error {
	return st.WithTx(ctx, func(tx *storage.Store) error {
		if err := requireUsableAdmin(ctx, tx, actorID); err != nil {
			return err
		}
		status, err := loadStatus(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if status != StatusDisabled {
			return ErrInvalidState
		}
		return setStatus(ctx, tx, targetID, status, StatusActive)
	})
}

// BootstrapTokenTTL 是一次性管理员设置令牌的有效期。
const BootstrapTokenTTL int64 = 30 * 60

// BootstrapAdmin 在站点尚无管理员角色时创建待完成设置的账号、管理员角色与一次性设置令牌。
// 返回的明文令牌只展示一次；在完成邮箱与密码设置前，该账号不是可用管理员，不能执行管理动作。
func BootstrapAdmin(ctx context.Context, st *storage.Store, r io.Reader, rawUsername string, now int64) (token string, expiresAt int64, err error) {
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return "", 0, ErrInvalidInput
	}
	if r == nil {
		r = rand.Reader
	}
	var admins int
	if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM user_roles WHERE role = 'admin'`).Scan(&admins); err != nil {
		return "", 0, storage.Classify(err)
	}
	if admins > 0 {
		return "", 0, ErrAdminExists
	}
	rawToken := make([]byte, 32)
	if _, err := io.ReadFull(r, rawToken); err != nil {
		return "", 0, err
	}
	token = base64.RawURLEncoding.EncodeToString(rawToken)
	tokenHash := sha256.Sum256([]byte(token))
	expiresAt = now + BootstrapTokenTTL

	for attempt := 0; attempt < maxSubjectAttempts; attempt++ {
		subject, err := NewSubject(r)
		if err != nil {
			return "", 0, err
		}
		raw, err := DecodeSubject(subject)
		if err != nil {
			return "", 0, err
		}
		err = st.WithTx(ctx, func(tx *storage.Store) error {
			if err := tx.LockAdministration(ctx); err != nil {
				return err
			}
			// 在管理状态行的锁内复核，不能仅依赖普通 COUNT 查询。
			var count int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_roles WHERE role = 'admin'`).Scan(&count); err != nil {
				return storage.Classify(err)
			}
			if count > 0 {
				return ErrAdminExists
			}
			res, err := tx.Exec(ctx, `INSERT INTO users(subject, username, username_key, status, created_at) VALUES(?, ?, ?, 'pending', ?)`,
				raw[:], username, username, now)
			if err != nil {
				return err
			}
			userID, err := res.LastInsertId()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_roles(user_id, role, granted_at, granted_by) VALUES(?, 'admin', ?, NULL)`, userID, now); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO account_policies(user_id, require_mfa, updated_at) VALUES(?, 0, ?)`, userID, now); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO bootstrap_tokens(token_hash, user_id, created_at, expires_at) VALUES(?, ?, ?, ?)`,
				tokenHash[:], userID, now, expiresAt)
			return err
		})
		if err == nil {
			return token, expiresAt, nil
		}
		if !errors.Is(err, storage.ErrConflict) {
			return "", 0, err
		}
		var subjectExists bool
		if qerr := st.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE subject = ?)`, raw[:]).Scan(&subjectExists); qerr != nil {
			return "", 0, storage.Classify(qerr)
		}
		if subjectExists {
			continue
		}
		return "", 0, ErrUsernameTaken
	}
	return "", 0, ErrSubjectCollision
}

func decodeToken32(raw string) ([32]byte, bool) {
	var out [32]byte
	if len(raw) != 43 {
		return out, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return out, false
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return out, false
	}
	copy(out[:], decoded)
	return out, true
}

// CompleteAdminSetup 消费一次性设置令牌，为待定管理员绑定邮箱与密码并激活账号。
// 强认证（MFA）与恢复材料在 alpha.4 接入；本步骤完成后账号才成为可用管理员。
func CompleteAdminSetup(ctx context.Context, st *storage.Store, hasher *Hasher, token, rawEmail, password string, proof SetupProof, clock func() int64) (User, error) {
	if _, ok := decodeToken32(token); !ok {
		return User{}, ErrInvalidToken
	}
	addr, _, err := model.NormalizeEmail(rawEmail)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}
	addressKey := lowerASCII(addr)
	now := clock()
	if err := validateBootstrap(ctx, st, token, now); err != nil {
		return User{}, err
	}
	challengeHash, err := proof.verify(ctx, st, token, addressKey, now)
	if err != nil {
		return User{}, err
	}
	encoded, err := hasher.HashContext(ctx, password)
	if err != nil {
		return User{}, err
	}
	tokenHash := sha256.Sum256([]byte(token))
	var result User
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		now := clock()
		if err := consumeEmailProof(ctx, tx, challengeHash, now); err != nil {
			return err
		}
		var userID, expiresAt int64
		var consumedAt *int64
		err := tx.QueryRow(ctx, `SELECT user_id, expires_at, consumed_at FROM bootstrap_tokens WHERE token_hash = ?`, tokenHash[:]).
			Scan(&userID, &expiresAt, &consumedAt)
		if storage.IsNoRows(err) {
			return ErrInvalidToken
		}
		if err != nil {
			return err
		}
		if consumedAt != nil || expiresAt <= now {
			return ErrInvalidToken
		}
		res, err := tx.Exec(ctx, `UPDATE bootstrap_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`, now, tokenHash[:], now)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrInvalidToken
		}
		status, err := loadStatus(ctx, tx, userID)
		if err != nil {
			return err
		}
		if status != StatusPending {
			return ErrInvalidState
		}
		var occupied bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_emails WHERE address_key = ?)`, addressKey).Scan(&occupied); err != nil {
			return storage.Classify(err)
		}
		if occupied {
			return ErrEmailTaken
		}
		bindingID := make([]byte, 16)
		if _, err := rand.Read(bindingID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_emails(user_id, binding_id, address, address_key, verified_at) VALUES(?, ?, ?, ?, ?)`,
			userID, bindingID, addr, addressKey, now); err != nil {
			return err
		}
		if err := insertPassword(ctx, tx, userID, encoded, now); err != nil {
			return err
		}
		if err := setStatus(ctx, tx, userID, status, StatusActive); err != nil {
			return err
		}
		result, err = UserByID(ctx, tx, userID)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}
