package identity

// 实现注册邮箱验证与持久化安全预算。
// 发信预算按来源、地址与全站分别计数并跨重启保留；占用与未占用地址获得同样形态的挑战与响应，
// 占位挑战不可核销，避免通过重发差异探测邮箱是否已注册。验证码只返回给调用方发信，不得记录或返回终端用户。

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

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

// RegistrationEmail 是请求注册验证码的结果。Code 只交给邮件发送方，不得返回给终端用户或写入日志。
type RegistrationEmail struct {
	Challenge   string
	Code        string `json:"-"`
	ExpiresAt   int64
	Placeholder bool `json:"-"`
}

// String 防止调试日志泄露邮件验证码或账户占用状态。
func (RegistrationEmail) String() string { return "<redacted>" }

// GoString 同时保护调试格式输出。
func (RegistrationEmail) GoString() string { return "<redacted>" }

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

// reserveBudget 在事务内原子累加固定窗口计数，超过阈值返回 BudgetExceededError。
// 先更新后插入再复查，兼容两种引擎且不依赖专有 upsert 语法。
func reserveBudget(ctx context.Context, tx *storage.Store, bucket string, key [32]byte, limit int, windowSec, now int64) error {
	if limit <= 0 || windowSec <= 0 {
		return nil
	}
	windowStart := now - now%windowSec
	windowEnd := windowStart + windowSec
	res, err := tx.Exec(ctx, `UPDATE security_budgets SET count = count + 1 WHERE bucket = ? AND key_digest = ? AND window_start = ?`, bucket, key[:], windowStart)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO security_budgets(bucket, key_digest, window_start, window_end, count) VALUES(?, ?, ?, ?, 1)`,
			bucket, key[:], windowStart, windowEnd)
		if errors.Is(err, storage.ErrConflict) {
			_, err = tx.Exec(ctx, `UPDATE security_budgets SET count = count + 1 WHERE bucket = ? AND key_digest = ? AND window_start = ?`, bucket, key[:], windowStart)
		}
		if err != nil {
			return err
		}
	}
	var count int64
	if err := tx.QueryRow(ctx, `SELECT count FROM security_budgets WHERE bucket = ? AND key_digest = ? AND window_start = ?`, bucket, key[:], windowStart).Scan(&count); err != nil {
		return storage.Classify(err)
	}
	if count > int64(limit) {
		return &BudgetExceededError{Bucket: bucket, RetryAfter: windowEnd - now}
	}
	return nil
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

func newNumericCode(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	n, err := rand.Int(r, big.NewInt(100_000_000))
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

// RequestRegistrationEmail 在预算内创建注册邮箱挑战并返回发信所需的验证码。
// 地址已被占用时同样创建挑战并返回结果，只是 placeholder=1，调用方应改发安全提醒且该挑战永远不可核销。
// 验证码与挑战记录在同一事务提交；实际发信由调用方在事务外完成。
func RequestRegistrationEmail(ctx context.Context, st *storage.Store, r io.Reader, codeKey []byte, limits BudgetLimits, rawEmail, sourceKey string, now int64) (RegistrationEmail, error) {
	if len(codeKey) < 32 {
		return RegistrationEmail{}, errors.New("邮箱验证码密钥至少需要 32 字节")
	}
	if strings.TrimSpace(sourceKey) == "" {
		return RegistrationEmail{}, ErrInvalidInput
	}
	addr, _, err := model.NormalizeEmail(rawEmail)
	if err != nil {
		return RegistrationEmail{}, ErrInvalidInput
	}
	if r == nil {
		r = rand.Reader
	}
	addressKey := lowerASCII(addr)

	handleBytes := make([]byte, 32)
	if _, err := io.ReadFull(r, handleBytes); err != nil {
		return RegistrationEmail{}, err
	}
	handle := base64.RawURLEncoding.EncodeToString(handleBytes)
	code, err := newNumericCode(r)
	if err != nil {
		return RegistrationEmail{}, err
	}
	challengeHash := sha256.Sum256([]byte(handle))
	codeMAC := emailCodeMAC(codeKey, challengeHash, "register", addr, code)
	expiresAt := now + EmailChallengeTTL

	var placeholder bool
	err = st.WithTx(ctx, func(tx *storage.Store) error {
		if err := reserveBudget(ctx, tx, "email-source", digestKey("source:"+sourceKey), limits.SourceLimit, limits.SourceWindow, now); err != nil {
			return err
		}
		if err := reserveBudget(ctx, tx, "email-address", digestKey("address:"+addressKey), limits.AddressLimit, limits.AddressWindow, now); err != nil {
			return err
		}
		if err := reserveBudget(ctx, tx, "email-global", digestKey("global"), limits.GlobalLimit, limits.GlobalWindow, now); err != nil {
			return err
		}
		var occupied bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_emails WHERE address_key = ?)`, addressKey).Scan(&occupied); err != nil {
			return storage.Classify(err)
		}
		placeholder = occupied
		_, err := tx.Exec(ctx,
			`INSERT INTO email_challenges(challenge_hash, purpose, address, address_key, code_mac, placeholder, failed_attempts, issued_at, expires_at)
			 VALUES(?, 'register', ?, ?, ?, ?, 0, ?, ?)`,
			challengeHash[:], addr, addressKey, codeMAC[:], boolInt(placeholder), now, expiresAt)
		return err
	})
	if err != nil {
		return RegistrationEmail{}, err
	}
	return RegistrationEmail{Challenge: handle, Code: code, ExpiresAt: expiresAt, Placeholder: placeholder}, nil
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

// ConfirmRegistration 校验注册验证码、用户名与密码，在单事务内创建 active 账号、已验证邮箱、密码与默认策略。
// 验证码错误、过期、已使用或占位挑战统一返回 ErrInvalidCode，不泄露邮箱占用状态；用户名冲突返回 ErrUsernameTaken。
func ConfirmRegistration(ctx context.Context, st *storage.Store, hasher *Hasher, codeKey []byte, challenge, code, rawUsername, password string, now int64) (User, error) {
	if len(codeKey) < 32 {
		return User{}, errors.New("邮箱验证码密钥至少需要 32 字节")
	}
	if _, ok := decodeToken32(challenge); !ok {
		return User{}, ErrInvalidCode
	}
	return confirmRegistration(ctx, st, hasher, codeKey, digestKey(challenge), "", code, rawUsername, password, func() int64 { return now }, nil)
}

// 外部注册复用本地邮箱核销及建号事务。外部身份归属冲突必须回滚整笔建号。
func confirmRegistration(ctx context.Context, st *storage.Store, hasher *Hasher, codeKey []byte, challengeHash [32]byte, expectedAddress, code, rawUsername, password string, clock func() int64, link func(*storage.Store, int64, int64) error) (User, error) {
	now := clock()
	if !validCodeFormat(code) {
		return User{}, ErrInvalidCode
	}
	username, err := model.NormalizeUsername(rawUsername)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}

	// 先做廉价预检：不合法、过期、占位或错误验证码都不进入昂贵的密码计算。
	pre, err := loadRegistrationChallenge(ctx, st, challengeHash)
	if err != nil {
		return User{}, err
	}
	if (expectedAddress != "" && pre.addressKey != expectedAddress) || pre.consumedAt != nil || pre.expiresAt <= now || pre.failedAttempts >= EmailChallengeMaxFailures {
		return User{}, ErrInvalidCode
	}
	expected := emailCodeMAC(codeKey, challengeHash, "register", pre.address, code)
	codeMatches := subtle.ConstantTimeCompare(expected[:], pre.codeMAC[:]) == 1
	if !codeMatches || pre.placeholder {
		if err := recordChallengeFailure(ctx, st, challengeHash, now); err != nil {
			return User{}, err
		}
		return User{}, ErrInvalidCode
	}

	encoded, err := hasher.HashContext(ctx, password)
	if err != nil {
		return User{}, err
	}
	for attempt := 0; attempt < maxSubjectAttempts; attempt++ {
		subject, err := NewSubject(rand.Reader)
		if err != nil {
			return User{}, err
		}
		rawSubject, err := DecodeSubject(subject)
		if err != nil {
			return User{}, err
		}
		bindingID := make([]byte, 16)
		if _, err := rand.Read(bindingID); err != nil {
			return User{}, err
		}
		var userID int64
		err = st.WithTx(ctx, func(tx *storage.Store) error {
			now = clock()
			if err := consumeEmailProof(ctx, tx, challengeHash, now); err != nil {
				return err
			}
			ins, err := tx.Exec(ctx, `INSERT INTO users(subject, username, username_key, status, created_at) VALUES(?, ?, ?, 'active', ?)`,
				rawSubject[:], username, username, now)
			if err != nil {
				return err
			}
			userID, err = ins.LastInsertId()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_emails(user_id, binding_id, address, address_key, verified_at) VALUES(?, ?, ?, ?, ?)`,
				userID, bindingID, pre.address, pre.addressKey, now); err != nil {
				if errors.Is(err, storage.ErrConflict) {
					return ErrEmailTaken
				}
				return err
			}
			if err := insertPassword(ctx, tx, userID, encoded, now); err != nil {
				return err
			}
			policy := DefaultPolicy()
			policy.UpdatedAt = now
			if err := writePolicy(ctx, tx, userID, policy); err != nil {
				return err
			}
			if link != nil {
				return link(tx, userID, now)
			}
			return nil
		})
		if err == nil {
			return User{ID: userID, Subject: subject, Username: username, Status: string(StatusActive)}, nil
		}
		if !errors.Is(err, storage.ErrConflict) {
			return User{}, err
		}
		// 唯一冲突：主体冲突重试生成，用户名冲突直接返回。
		var subjectExists bool
		if qerr := st.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE subject = ?)`, rawSubject[:]).Scan(&subjectExists); qerr != nil {
			return User{}, storage.Classify(qerr)
		}
		if subjectExists {
			continue
		}
		return User{}, ErrUsernameTaken
	}
	return User{}, ErrSubjectCollision
}

// ConfirmWebRegistration 只接受页面所展示的服务端协议版本，与建号一起提交接受记录。
func ConfirmWebRegistration(ctx context.Context, st *storage.Store, h *Hasher, key []byte, challenge, terms, privacy string, in SignupInput) (User, error) {
	if !in.AcceptedTerms || !in.AcceptedPrivacy || terms == "" || privacy == "" || len(key) < 32 {
		return User{}, ErrInvalidInput
	}
	if _, ok := decodeToken32(challenge); !ok {
		return User{}, ErrInvalidCode
	}
	addr, _, err := model.NormalizeEmail(in.Email)
	if err != nil {
		return User{}, ErrInvalidInput
	}
	return confirmRegistration(ctx, st, h, key, digestKey(challenge), lowerASCII(addr), in.Code, in.Username, in.Password, func() int64 { return time.Now().Unix() }, func(tx *storage.Store, id, now int64) error {
		_, err := tx.Exec(ctx, "INSERT INTO signup_agreements(user_id,terms_version,privacy_version,accepted_at) VALUES(?,?,?,?)", id, terms, privacy, now)
		return err
	})
}
