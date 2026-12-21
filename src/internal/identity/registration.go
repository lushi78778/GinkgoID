package identity

// 实现注册邮箱验证与持久化安全预算。
// 发信预算按来源、地址与全站分别计数并跨重启保留；占用与未占用地址获得同样形态的挑战与响应，
// 占位挑战不可核销，避免通过重发差异探测邮箱是否已注册。验证码仅用于生成邮件，网页只拿到挑战句柄。

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// 邮箱挑战有效期与最大失败次数。
const (
	EmailChallengeTTL         int64 = 10 * 60
	EmailChallengeMaxFailures       = 5
)

// BudgetLimits 是发信预算的一组阈值，按固定窗口计数。
type BudgetLimits struct {
	SourceLimit   int
	SourceWindow  int64
	AddressLimit  int
	AddressWindow int64
	GlobalLimit   int
	GlobalWindow  int64
}

// DefaultBudgetLimits 返回建议初值：来源 10 次/10 分钟、地址 3 次/小时、全站 500 次/天。
func DefaultBudgetLimits() BudgetLimits {
	return BudgetLimits{
		SourceLimit: 10, SourceWindow: 600,
		AddressLimit: 3, AddressWindow: 3600,
		GlobalLimit: 500, GlobalWindow: 86400,
	}
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c - 'A' + 'a'
		}
	}
	return string(b)
}

func digestKey(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// reserveBudget 原子扣减固定窗口额度。计数到达阈值后不再增长。
// 先更新后插入，遇到并发插入再重试条件更新，两种引擎共用。
func reserveBudget(ctx context.Context, tx *storage.Store, bucket string, key [32]byte, limit int, windowSec, now int64) error {
	if limit <= 0 || windowSec <= 0 {
		return nil
	}
	windowStart := now - now%windowSec
	windowEnd := windowStart + windowSec
	bump := func() (int64, error) {
		res, err := tx.Exec(ctx, `UPDATE security_budgets SET count=count+1
 WHERE bucket=? AND key_digest=? AND window_start=? AND count<?`, bucket, key[:], windowStart, limit)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	if n, err := bump(); err != nil || n == 1 {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO security_budgets(bucket,key_digest,window_start,window_end,count) VALUES(?,?,?,?,1)`,
		bucket, key[:], windowStart, windowEnd)
	if !errors.Is(err, storage.ErrConflict) {
		return err
	}
	if n, err := bump(); err != nil || n == 1 {
		return err
	}
	return &BudgetExceededError{Bucket: bucket, RetryAfter: windowEnd - now}
}

func writeLenPrefixed(w io.Writer, s string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
	_, _ = w.Write(buf[:])
	_, _ = w.Write([]byte(s))
}

func emailCodeMAC(key []byte, challengeHash [32]byte, purpose, address, code string) [32]byte {
	mac := hmac.New(sha256.New, key)
	writeLenPrefixed(mac, "email-code-v1")
	writeLenPrefixed(mac, string(challengeHash[:]))
	writeLenPrefixed(mac, purpose)
	writeLenPrefixed(mac, address)
	writeLenPrefixed(mac, code)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func newNumericCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", fmt.Errorf("生成验证码: %w", err)
	}
	return fmt.Sprintf("%08d", n.Int64()), nil
}

func validCodeFormat(code string) bool {
	if len(code) != 8 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// requestRegistrationEmail 给已占用地址签发不可核销的占位挑战，浏览器拿到相同形态的句柄。
func requestRegistrationEmail(ctx context.Context, st *storage.Store, codeKey []byte, limits BudgetLimits, rawEmail, source string, now int64) (emailChallenge, error) {
	if len(codeKey) < 32 {
		return emailChallenge{}, errors.New("邮箱验证码密钥至少需要 32 字节")
	}
	c, err := newEmailChallenge(rawEmail, source, now)
	if err != nil {
		return emailChallenge{}, err
	}
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		if err := limits.reserveMail(ctx, tx, "email", "source:"+source, "address:"+c.addressKey, now); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_emails WHERE address_key = ?)`, c.addressKey).Scan(&c.Placeholder); err != nil {
			return storage.Classify(err)
		}
		return c.save(ctx, tx, codeKey, now)
	})
	if err != nil {
		return emailChallenge{}, err
	}
	return c, nil
}

type registrationChallenge struct {
	address        string
	addressKey     string
	codeMAC        [32]byte
	placeholder    bool
	failedAttempts int
	expiresAt      int64
	consumedAt     *int64
}

func loadRegistrationChallenge(ctx context.Context, st *storage.Store, challengeHash [32]byte) (registrationChallenge, error) {
	var ch registrationChallenge
	var purpose string
	var codeMAC []byte
	var placeholder, attempts int
	err := st.QueryRow(ctx,
		`SELECT purpose, address, address_key, code_mac, placeholder, failed_attempts, expires_at, consumed_at
		 FROM email_challenges WHERE challenge_hash = ?`, challengeHash[:]).
		Scan(&purpose, &ch.address, &ch.addressKey, &codeMAC, &placeholder, &attempts, &ch.expiresAt, &ch.consumedAt)
	if storage.IsNoRows(err) {
		return registrationChallenge{}, ErrInvalidCode
	}
	if err != nil {
		return registrationChallenge{}, storage.Classify(err)
	}
	if purpose != "register" || len(codeMAC) != 32 {
		return registrationChallenge{}, ErrInvalidCode
	}
	copy(ch.codeMAC[:], codeMAC)
	ch.placeholder = placeholder == 1
	ch.failedAttempts = attempts
	return ch, nil
}

func recordChallengeFailure(ctx context.Context, st *storage.Store, challengeHash [32]byte, now int64) error {
	return st.WithTx(ctx, func(tx *storage.Store) error {
		_, err := tx.Exec(ctx,
			`UPDATE email_challenges SET failed_attempts = failed_attempts + 1
			 WHERE challenge_hash = ? AND consumed_at IS NULL AND failed_attempts < ? AND expires_at > ?`,
			challengeHash[:], EmailChallengeMaxFailures, now)
		return err
	})
}

func verifyAddressCode(ctx context.Context, st *storage.Store, k []byte, handle, code, addressKey string, now int64) ([32]byte, error) {
	hash := digestKey(handle)
	_, err := verifyEmailChallenge(ctx, st, k, hash, code, addressKey, now)
	return hash, err
}

// 多种邮箱证明共用核销规则，各入口在调用前独立派生用途密钥。
func verifyEmailChallenge(ctx context.Context, st *storage.Store, k []byte, hash [32]byte, code, addressKey string, now int64) (registrationChallenge, error) {
	if !validCodeFormat(code) {
		return registrationChallenge{}, ErrInvalidCode
	}
	ch, err := loadRegistrationChallenge(ctx, st, hash)
	if err != nil {
		return registrationChallenge{}, err
	}
	if ch.consumedAt != nil || ch.expiresAt <= now || ch.failedAttempts >= EmailChallengeMaxFailures || addressKey != ch.addressKey {
		return registrationChallenge{}, ErrInvalidCode
	}
	expected := emailCodeMAC(k, hash, "register", ch.address, code)
	if !hmac.Equal(expected[:], ch.codeMAC[:]) || ch.placeholder {
		if err := recordChallengeFailure(ctx, st, hash, now); err != nil {
			return registrationChallenge{}, err
		}
		return registrationChallenge{}, ErrInvalidCode
	}
	return ch, nil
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

// SignupInput 仅接收用户的本地注册信息，平台身份和协议版本从服务端上下文获得。
type SignupInput struct {
	Email, Username                string
	Password, Code                 string `json:"-"`
	AcceptedTerms, AcceptedPrivacy bool
}

func (SignupInput) String() string   { return "<redacted>" }
func (SignupInput) GoString() string { return "<redacted>" }

// ConfirmWebRegistration 接受站点展示的协议版本，注册和同意记录必须一起提交。
func ConfirmWebRegistration(ctx context.Context, st *storage.Store, h *Hasher, key []byte, challenge, terms, privacy string, in SignupInput, clock func() int64) (User, error) {
	if _, ok := decodeToken32(challenge); !ok {
		return User{}, ErrInvalidCode
	}
	return confirmRegistration(ctx, st, h, key, digestKey(challenge), terms, privacy, in, clock, nil)
}

// 本地和第三方注册都要核对申请地址与两份协议，外部身份只在同一事务追加绑定。
func confirmRegistration(ctx context.Context, st *storage.Store, h *Hasher, key []byte, hash [32]byte, terms, privacy string, in SignupInput, clock func() int64, link func(*storage.Store, int64, int64) error) (User, error) {
	if !in.AcceptedTerms || !in.AcceptedPrivacy || terms == "" || privacy == "" || len(key) < 32 {
		return User{}, ErrInvalidInput
	}
	addr, _, err := model.NormalizeEmail(in.Email)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	username, err := model.NormalizeUsername(in.Username)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	if err := ValidatePassword(in.Password); err != nil {
		return User{}, err
	}
	// 验证邮箱后才执行昂贵的密码计算，等待写锁后仍需按当前时间条件核销。
	pre, err := verifyEmailChallenge(ctx, st, key, hash, in.Code, lowerASCII(addr), clock())
	if err != nil {
		return User{}, err
	}
	encoded, err := h.HashContext(ctx, in.Password)
	if err != nil {
		return User{}, err
	}
	var binding [16]byte
	if _, err := rand.Read(binding[:]); err != nil {
		return User{}, err
	}
	var u User
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		now := clock()
		if err := consumeEmailProof(ctx, tx, hash, now); err != nil {
			return err
		}
		var err error
		u, err = insertAccount(ctx, tx, nil, username, StatusActive, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO user_emails(user_id,binding_id,address,address_key,verified_at) VALUES(?,?,?,?,?)`, u.ID, binding[:], pre.address, pre.addressKey, now)
		if errors.Is(err, storage.ErrConflict) {
			return ErrEmailTaken
		}
		if err != nil {
			return err
		}
		if err := insertPassword(ctx, tx, u.ID, encoded, now); err != nil {
			return err
		}
		policy := DefaultPolicy()
		policy.UpdatedAt = now
		if err := writePolicy(ctx, tx, u.ID, policy); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO signup_agreements(user_id,terms_version,privacy_version,accepted_at) VALUES(?,?,?,?)", u.ID, terms, privacy, now); err != nil {
			return err
		}
		if link != nil {
			return link(tx, u.ID, now)
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}
