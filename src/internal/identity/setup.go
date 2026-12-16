package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// SetupProof 携带服务端校验密钥与邮件证明，禁止从请求反序列化密钥。
type SetupProof struct {
	Key             []byte `json:"-"`
	Challenge, Code string `json:"-"`
}

func (SetupProof) String() string   { return "<redacted>" }
func (SetupProof) GoString() string { return "<redacted>" }

// 引导邮件沿用注册预算，认证码使用独立派生密钥，不能与注册或另一张引导票据互换。
func setupKey(key []byte, token string) ([]byte, error) {
	if len(key) < 32 {
		return nil, errors.New("引导邮件密钥至少 32 字节")
	}
	m := hmac.New(sha256.New, key)
	writeLenPrefixed(m, "bootstrap-email-v1")
	writeLenPrefixed(m, token)
	return m.Sum(nil), nil
}

func validateBootstrap(ctx context.Context, st *storage.Store, token string, now int64) error {
	if _, ok := decodeToken32(token); !ok {
		return ErrInvalidToken
	}
	digest := sha256.Sum256([]byte(token))
	var valid bool
	err := st.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM bootstrap_tokens b JOIN users u ON u.id=b.user_id JOIN user_roles r ON r.user_id=u.id AND r.role='admin' WHERE b.token_hash=? AND b.consumed_at IS NULL AND b.expires_at>? AND u.status='pending')`, digest[:], now).Scan(&valid)
	if err != nil {
		return storage.Classify(err)
	}
	if !valid {
		return ErrInvalidToken
	}
	return nil
}

// RequestSetupEmail 核对引导上下文后签发邮件证明。返回的验证码仅供投递。
func RequestSetupEmail(ctx context.Context, st *storage.Store, key []byte, token, address, source string, now int64) (RegistrationEmail, error) {
	if err := validateBootstrap(ctx, st, token, now); err != nil {
		return RegistrationEmail{}, err
	}
	k, err := setupKey(key, token)
	if err != nil {
		return RegistrationEmail{}, err
	}
	return RequestRegistrationEmail(ctx, st, nil, k, DefaultBudgetLimits(), address, source, now)
}

func (p SetupProof) verify(ctx context.Context, st *storage.Store, token, addressKey string, now int64) ([32]byte, error) {
	hash := sha256.Sum256([]byte(p.Challenge))
	k, err := setupKey(p.Key, token)
	if err != nil {
		return hash, err
	}
	return verifyAddressCode(ctx, st, k, p.Challenge, p.Code, addressKey, now)
}

func verifyAddressCode(ctx context.Context, st *storage.Store, k []byte, handle, code, addressKey string, now int64) ([32]byte, error) {
	hash := digestKey(handle)
	if !validCodeFormat(code) {
		return hash, ErrInvalidCode
	}
	ch, err := loadRegistrationChallenge(ctx, st, hash)
	if err != nil {
		return hash, err
	}
	if ch.consumedAt != nil || ch.expiresAt <= now || ch.failedAttempts >= EmailChallengeMaxFailures || addressKey != ch.addressKey {
		return hash, ErrInvalidCode
	}
	expected := emailCodeMAC(k, hash, "register", ch.address, code)
	if !hmac.Equal(expected[:], ch.codeMAC[:]) || ch.placeholder {
		if err := recordChallengeFailure(ctx, st, hash, now); err != nil {
			return hash, err
		}
		return hash, ErrInvalidCode
	}
	return hash, nil
}

func consumeEmailProof(ctx context.Context, tx *storage.Store, hash [32]byte, now int64) error {
	res, err := tx.Exec(ctx, `UPDATE email_challenges SET consumed_at=? WHERE challenge_hash=? AND purpose='register' AND consumed_at IS NULL AND expires_at>? AND failed_attempts<? AND placeholder=0`, now, hash[:], now, EmailChallengeMaxFailures)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidCode
	}
	return nil
}

// ReissueBootstrap 仅供本地运维补发待设置管理员票据。禁止替换已激活管理员的身份。
func ReissueBootstrap(ctx context.Context, st *storage.Store, now int64) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	err := st.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockAdministration(ctx); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `SELECT u.id FROM users u JOIN user_roles r ON r.user_id=u.id WHERE r.role='admin' AND u.status='pending' AND (SELECT COUNT(*) FROM user_roles WHERE role='admin')=1`).Scan(&id)
		if storage.IsNoRows(err) {
			return ErrInvalidState
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE bootstrap_tokens SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL", now, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO bootstrap_tokens(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)", hash[:], id, now, now+BootstrapTokenTTL)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}
