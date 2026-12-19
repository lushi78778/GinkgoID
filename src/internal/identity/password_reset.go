package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"strings"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// RequestPasswordReset 为已验证邮箱的活跃个人账号签发密码重置验证码。
// 未注册或不可重置地址同样生成占位挑战，防止通过响应或重发行为枚举邮箱。
func RequestPasswordReset(ctx context.Context, st *storage.Store, key []byte, limits BudgetLimits, rawAddress, source string, now int64) (RegistrationEmail, error) {
	if len(key) < 32 || strings.TrimSpace(source) == "" {
		return RegistrationEmail{}, ErrInvalidInput
	}
	addr, _, err := model.NormalizeEmail(rawAddress)
	if err != nil {
		return RegistrationEmail{}, ErrInvalidInput
	}
	addrKey := lowerASCII(addr)
	challenge := NewBrowserToken()
	challengeHash := digestKey(challenge)
	code, err := newNumericCode(rand.Reader)
	if err != nil {
		return RegistrationEmail{}, err
	}
	mac := emailCodeMAC(key, challengeHash, "reset", addrKey, code)
	expiresAt := now + EmailChallengeTTL

	var placeholder bool
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		if err := reserveBudget(ctx, tx, "reset-source", digestKey(source), limits.SourceLimit, limits.SourceWindow, now); err != nil {
			return err
		}
		if err := reserveBudget(ctx, tx, "reset-address", digestKey(addrKey), limits.AddressLimit, limits.AddressWindow, now); err != nil {
			return err
		}
		if err := reserveBudget(ctx, tx, "reset-global", digestKey("global"), limits.GlobalLimit, limits.GlobalWindow, now); err != nil {
			return err
		}
		var eligible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM user_emails e
			JOIN users u ON u.id=e.user_id
			JOIN account_policies a ON a.user_id=u.id
			WHERE e.address_key=? AND u.status='active' AND a.can_edit_identity=1
		)`, addrKey).Scan(&eligible); err != nil {
			return storage.Classify(err)
		}
		placeholder = !eligible
		placeholderInt := 0
		if placeholder {
			placeholderInt = 1
		}
		_, err := tx.Exec(ctx, `INSERT INTO email_challenges
			(challenge_hash, purpose, address, address_key, code_mac, placeholder, failed_attempts, issued_at, expires_at)
			VALUES (?, 'register', ?, ?, ?, ?, 0, ?, ?)`,
			challengeHash[:], addr, addrKey, mac[:], placeholderInt, now, expiresAt)
		return err
	})
	if err != nil {
		return RegistrationEmail{}, err
	}
	return RegistrationEmail{Challenge: challenge, Code: code, ExpiresAt: expiresAt, Placeholder: placeholder}, nil
}

// ConfirmPasswordReset 核销重置验证码后替换密码并抬高安全版本，使全部旧会话失效。
func ConfirmPasswordReset(ctx context.Context, st *storage.Store, h *Hasher, key []byte, challenge, rawAddress, code, newPassword string, now int64) error {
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
	challengeHash := digestKey(challenge)

	// 先核对验证码并计入失败次数，在事务外完成 Argon2id 计算。
	var verified bool
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		var storedAddr string
		var storedMAC []byte
		var placeholder, failed int
		var expiresAt int64
		var consumed any
		err := tx.QueryRow(ctx, `SELECT address_key,code_mac,placeholder,failed_attempts,expires_at,consumed_at
			FROM email_challenges WHERE challenge_hash=? AND purpose='register'`, challengeHash[:]).Scan(
			&storedAddr, &storedMAC, &placeholder, &failed, &expiresAt, &consumed)
		if storage.IsNoRows(err) || consumed != nil || expiresAt <= now || failed >= EmailChallengeMaxFailures {
			return ErrInvalidCode
		}
		if err != nil {
			return storage.Classify(err)
		}
		expected := emailCodeMAC(key, challengeHash, "reset", addrKey, strings.TrimSpace(code))
		if placeholder == 0 && storedAddr == addrKey && hmac.Equal(storedMAC, expected[:]) {
			verified = true
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE email_challenges SET failed_attempts=failed_attempts+1 WHERE challenge_hash=? AND failed_attempts<?`, challengeHash[:], EmailChallengeMaxFailures)
		return err
	})
	if err != nil {
		return err
	}
	if !verified {
		return ErrInvalidCode
	}

	encoded, err := h.HashContext(ctx, newPassword)
	if err != nil {
		return err
	}
	return st.WithTx(ctx, func(tx *storage.Store) error {
		var userID int64
		err := tx.QueryRow(ctx, `SELECT u.id FROM user_emails e
			JOIN users u ON u.id=e.user_id
			JOIN account_policies a ON a.user_id=u.id
			WHERE e.address_key=? AND u.status='active' AND a.can_edit_identity=1`, addrKey).Scan(&userID)
		if storage.IsNoRows(err) {
			return ErrInvalidCode
		}
		if err != nil {
			return storage.Classify(err)
		}
		if err := tx.LockUser(ctx, userID); err != nil {
			return err
		}
		var stillEligible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM user_emails e
			JOIN users u ON u.id=e.user_id
			JOIN account_policies a ON a.user_id=u.id
			WHERE u.id=? AND e.address_key=? AND u.status='active' AND a.can_edit_identity=1
		)`, userID, addrKey).Scan(&stillEligible); err != nil {
			return storage.Classify(err)
		}
		if !stillEligible {
			return ErrInvalidCode
		}
		res, err := tx.Exec(ctx, `UPDATE email_challenges SET consumed_at=?
			WHERE challenge_hash=? AND purpose='register' AND placeholder=0 AND address_key=? AND consumed_at IS NULL AND expires_at>? AND failed_attempts<?`,
			now, challengeHash[:], addrKey, now, EmailChallengeMaxFailures)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return ErrInvalidCode
		}
		res, err = tx.Exec(ctx, `UPDATE user_passwords SET encoded_hash=?,changed_at=? WHERE user_id=?`, encoded, now, userID)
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
		return nil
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
