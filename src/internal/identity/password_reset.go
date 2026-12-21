package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// resetTarget 在签发时锁定重置对象。同一地址换绑回原账号时也会有新的 binding_id。
type resetTarget struct {
	id, version int64
	binding     string
	historical  bool
}

func readResetTarget(ctx context.Context, st *storage.Store, addressKey string, now int64) (resetTarget, error) {
	var t resetTarget
	err := st.QueryRow(ctx, `SELECT u.id,u.security_version,e.binding_id
        FROM user_emails e JOIN users u ON u.id=e.user_id
        JOIN account_policies a ON a.user_id=u.id
        WHERE e.address_key=? AND u.status='active' AND a.can_edit_identity=1 AND a.client_mode='all'`, addressKey).Scan(&t.id, &t.version, &t.binding)
	if storage.IsNoRows(err) {
		err = st.QueryRow(ctx, `SELECT u.id,u.security_version,e.binding_id
 FROM user_emails e JOIN users u ON u.id=e.user_id JOIN account_policies a ON a.user_id=u.id
 JOIN historical_recoveries r ON r.user_id=u.id
 WHERE e.address_key=? AND r.completed_at IS NULL AND r.security_version=u.security_version AND r.expires_at>? AND `+historicalEligible, addressKey, now).Scan(&t.id, &t.version, &t.binding)
		if storage.IsNoRows(err) {
			return resetTarget{}, nil
		}
		if err != nil {
			return resetTarget{}, storage.Classify(err)
		}
		held, err := historicalFrozen(ctx, st, t.id)
		if err != nil || !held {
			return resetTarget{}, err
		}
		t.historical = true
	}
	if err != nil {
		return resetTarget{}, storage.Classify(err)
	}
	return t, nil
}

// 复用邮箱挑战表和核销逻辑，以独立用途和签发快照派生验证码密钥，无需向浏览器暴露账号信息。
func (t resetTarget) codeKey(browserKey []byte) []byte {
	m := hmac.New(sha256.New, browserKey)
	writeLenPrefixed(m, "password-reset-v2")
	writeLenPrefixed(m, strconv.FormatInt(t.id, 10))
	writeLenPrefixed(m, strconv.FormatInt(t.version, 10))
	writeLenPrefixed(m, t.binding)
	if t.historical {
		writeLenPrefixed(m, "historical")
	}
	return m.Sum(nil)
}

// requestPasswordReset 为活跃个人账号或经管理员独立复核的冻结历史身份签发验证码。
// 未注册或不可重置地址同样生成占位挑战，防止通过响应或重发行为枚举邮箱。
func requestPasswordReset(ctx context.Context, st *storage.Store, key []byte, limits BudgetLimits, rawAddress, source string, now int64) (emailChallenge, error) {
	if len(key) < 32 {
		return emailChallenge{}, ErrInvalidInput
	}
	c, err := newEmailChallenge(rawAddress, source, now)
	if err != nil {
		return emailChallenge{}, err
	}
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		if err := limits.reserveMail(ctx, tx, "reset", source, c.addressKey, now); err != nil {
			return err
		}
		target, err := readResetTarget(ctx, tx, c.addressKey, now)
		if err != nil {
			return err
		}
		c.Placeholder = target.id == 0
		return c.save(ctx, tx, target.codeKey(key), now)
	})
	if err != nil {
		return emailChallenge{}, err
	}
	return c, nil
}

// ConfirmPasswordReset 核销重置验证码后替换密码并抬高安全版本，使全部旧会话失效。
func ConfirmPasswordReset(ctx context.Context, st *storage.Store, h *Hasher, key []byte, challenge, rawAddress, code, newPassword string, agreement ResetAgreement, clock func() int64) error {
	if len(key) < 32 || h == nil {
		return ErrInvalidInput
	}
	if _, ok := decodeToken32(challenge); !ok {
		return ErrInvalidCode
	}
	addr, _, err := model.NormalizeEmail(rawAddress)
	if err != nil {
		return ErrInvalidInput
	}
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	addrKey := lowerASCII(addr)
	now := clock()
	target, err := readResetTarget(ctx, st, addrKey, now)
	if err != nil {
		return err
	}
	hash, err := verifyAddressCode(ctx, st, target.codeKey(key), challenge, strings.TrimSpace(code), addrKey, now)
	if err != nil {
		return err
	}
	if target.id == 0 {
		return ErrInvalidCode
	}
	if target.historical && !agreement.accepted() {
		return FieldError("恢复历史账号须确认当前账号服务协议及个人信息处理规则")
	}
	// 昂贵的密码计算留在写事务外，排队后再次确认账号、绑定、版本和验证码时效。
	encoded, err := h.HashContext(ctx, newPassword)
	if err != nil {
		return err
	}
	return st.WithTx(ctx, func(tx *storage.Store) error {
		userID := target.id
		if err := tx.LockUser(ctx, userID); err != nil {
			return err
		}
		now := clock()
		current, err := readResetTarget(ctx, tx, addrKey, now)
		if err != nil {
			return err
		}
		if current != target {
			return ErrInvalidCode
		}
		if err := consumeEmailProof(ctx, tx, hash, now); err != nil {
			return err
		}
		if target.historical {
			return completeHistoricalRecovery(ctx, tx, target, encoded, now, agreement)
		}
		res, err := tx.Exec(ctx, `UPDATE user_passwords SET encoded_hash=?,changed_at=? WHERE user_id=?`, encoded, now, userID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO user_passwords(user_id,encoded_hash,changed_at) VALUES(?,?,?)`, userID, encoded, now); err != nil {
				return err
			}
		}
		if err := bumpSecurityVersion(ctx, tx, userID); err != nil {
			return err
		}
		return queueSecurityNotice(ctx, tx, userID, "recovery", now)
	})
}

// NormalizeLoginIdentifier 接受用户名或已验证邮箱，供登录入口统一校验。
func NormalizeLoginIdentifier(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "@") {
		addr, _, err := model.NormalizeEmail(trimmed)
		if err != nil {
			return "", true, errors.New("邮箱格式无效")
		}
		return lowerASCII(addr), true, nil
	}
	name, err := model.NormalizeUsername(trimmed)
	if err != nil {
		return "", false, err
	}
	return name, false, nil
}
