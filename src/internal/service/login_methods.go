package service

// 管理动态验证码、通行密钥和恢复码的设置、验证及恢复流程。
// 挑战和恢复码通过条件写入保证一次性。使用恢复码重设密码需要联动清理其余登录方式与旧会话。

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
)

const (
	loginMethodTTL    = 300
	maxPasskeys       = 10
	recoveryCodeCount = 8
	totpHourThreshold = 10
)

// ErrInvalidTOTPCode 表示设置挑战仍有效，但本次验证码未通过。
var ErrInvalidTOTPCode = errors.New("动态验证码无效")

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// LoginMethodSettings 汇总账户页可见的登录方式、通行密钥状态和剩余恢复码数量。
type LoginMethodSettings struct {
	SecondFactorOnly bool
	CanAddPasskey    bool
	TOTP             bool
	Passkeys         []LoginPasskeyView
	RecoveryCount    int
}

// LoginPasskeyView 保留管理页面所需的通行密钥标识、创建时间及冻结状态。
type LoginPasskeyView struct {
	ID        string
	CreatedAt int64
	Frozen    bool
}

// LoginMethodInput 携带账号会话、浏览器和设置动作。需要确认密码的动作使用 Password，分阶段动作还携带挑战或响应。
type LoginMethodInput struct {
	Session, Browser, Password, RateKey      string
	Action, Challenge, Response, Code, KeyID string
}

// LoginMethodResult 携带界面继续操作的材料。通行密钥挑战和选项可序列化为 JSON，密钥和恢复码供 HTML 页面展示。
type LoginMethodResult struct {
	Challenge     string   `json:"challenge,omitempty"`
	PublicOptions any      `json:"options,omitempty"`
	TOTPSecret    string   `json:"-"`
	TOTPAccount   string   `json:"-"`
	RecoveryCodes []string `json:"-"`
	SignedOut     bool     `json:"-"`
}

// LoginMethods 在同一个只读快照中检查会话并读取登录方式设置。
func (s *AccountService) LoginMethods(ctx context.Context, session, browser string) (LoginMethodSettings, error) {
	var view LoginMethodSettings
	err := s.rt.root.WithReadTx(ctx, func(tx *dao.Store) error {
		_, user, _, err := s.rt.verifyActiveSessionInTx(ctx, tx, session, browser, s.rt.nowUnix(), false)
		if err != nil {
			return err
		}
		view.SecondFactorOnly, err = requiresSecondFactor(ctx, tx, user)
		if err != nil {
			return err
		}
		_, err = tx.LoginTOTP(ctx, user.ID)
		view.TOTP = err == nil
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		keys, err := tx.ListManagedPasskeys(ctx, user.ID)
		if err != nil {
			return err
		}
		view.CanAddPasskey = len(keys) < maxPasskeys
		for _, key := range keys {
			view.Passkeys = append(view.Passkeys, LoginPasskeyView{ID: base64.RawURLEncoding.EncodeToString(key.ID), CreatedAt: key.CreatedAt, Frozen: key.ClonedAt != nil})
		}
		view.RecoveryCount, err = tx.LoginRecoveryCount(ctx, user.ID)
		return err
	})
	return view, err
}

// ChangeLoginMethod 根据动作更新登录方式。初始步骤核对当前密码，完成步骤消费之前建立的一次性挑战。
func (s *AccountService) ChangeLoginMethod(ctx context.Context, in LoginMethodInput) (LoginMethodResult, error) {
	var result LoginMethodResult
	rt := s.rt
	if err := rt.checkRateLimit(ctx, "login-settings", in.RateKey, 20, 300); err != nil {
		return result, err
	}
	_, user, _, err := rt.verifyEditableSession(ctx, rt.root, in.Session, in.Browser, rt.nowUnix(), false)
	if err != nil {
		return result, err
	}
	if err := rt.checkRateLimit(ctx, "login-settings-user", strconv.FormatInt(user.ID, 10), 15, 300); err != nil {
		return result, err
	}
	// 完成步骤须消费通过密码确认后创建的一次性挑战。
	// 挑战绑定原来的会话和浏览器，完成步骤无需再次发送密码。
	finish := in.Action == "totp-finish" || in.Action == "passkey-register-finish"
	var passwordHash []byte
	if !finish {
		auth, err := rt.root.UserAuthByID(ctx, user.ID)
		if err != nil {
			return result, err
		}
		if err := rt.comparePassword(ctx, auth.PasswordHash, in.Password); err != nil {
			return result, err
		}
		passwordHash = auth.PasswordHash
	}

	scope := loginChallengeScope(in.Session, in.Browser, strconv.FormatInt(user.ID, 10))
	// 通行密钥注册完成前先独立提交消费一次性 WebAuthn 挑战，防止验签失败回滚导致挑战被重放。
	var passkeySession *webauthn.SessionData
	if in.Action == "passkey-register-finish" {
		var sessData webauthn.SessionData
		if err := rt.consumeLoginChallenge(ctx, scope, "passkey-register", in.Challenge, &sessData); err != nil {
			return LoginMethodResult{}, err
		}
		passkeySession = &sessData
	}

	err = rt.root.WithTx(ctx, func(tx *dao.Store) error {
		now := rt.nowUnix()
		_, current, _, err := rt.verifyEditableSession(ctx, tx, in.Session, in.Browser, now, false)
		if err != nil {
			return err
		}
		fresh, err := tx.UserAuthByID(ctx, current.ID)
		if err != nil {
			return err
		}
		if fresh.ID != user.ID || (!finish && !bytes.Equal(fresh.PasswordHash, passwordHash)) {
			return ErrInvalidCredentials
		}
		if err := rt.checkUserEmailForClient(ctx, tx, fresh.ID, nil); err != nil {
			return err
		}
		switch in.Action {
		case "totp-begin", "totp-finish":
			return rt.changeTOTP(ctx, tx, in, fresh, scope, now, &result)
		case "passkey-register-begin", "passkey-register-finish":
			return rt.registerPasskey(ctx, tx, in, fresh, scope, passkeySession, now, &result)
		case "totp-remove", "passkey-remove", "recovery-remove":
			if err := removeLoginMethod(ctx, tx, in, fresh.ID); err != nil {
				return err
			}
			result.SignedOut = true
			return revokeUserCredentialsInTx(ctx, tx, fresh.ID, now)
		case "recovery-generate":
			if err := tx.DeleteLoginRecoveryCodes(ctx, fresh.ID); err != nil {
				return err
			}
			for range recoveryCodeCount {
				code, err := rt.randBase64URL(16)
				if err != nil {
					return err
				}
				if err := tx.InsertLoginRecoveryCode(ctx, fresh.ID, model.HashCredential(code)); err != nil {
					return err
				}
				result.RecoveryCodes = append(result.RecoveryCodes, code)
			}
			return nil
		default:
			return ErrInvalidInput
		}
	})
	if err != nil && !errors.Is(err, ErrInvalidTOTPCode) {
		return LoginMethodResult{}, err
	}
	return result, err
}

func removeLoginMethod(ctx context.Context, tx *dao.Store, in LoginMethodInput, userID int64) error {
	switch in.Action {
	case "totp-remove":
		return tx.DeleteLoginTOTP(ctx, userID)
	case "passkey-remove":
		id, err := base64.RawURLEncoding.DecodeString(in.KeyID)
		if err != nil || len(id) == 0 || len(id) > 1023 {
			return ErrInvalidInput
		}
		return tx.DeleteLoginPasskey(ctx, userID, id)
	default:
		return tx.DeleteLoginRecoveryCodes(ctx, userID)
	}
}

// RecoverPassword 消费一枚恢复码后重设密码，并撤销旧会话及派生凭据，同时清除旧登录方式。
func (s *AccountService) RecoverPassword(ctx context.Context, username, code, newPassword, rateKey string) (eventErr error) {
	var subject string
	source := s.rt.authSource(rateKey)
	defer s.rt.recordOperationFailure(ctx, &subject, "recovery", source, &eventErr)
	rt := s.rt
	if err := rt.checkRateLimit(ctx, "recovery", rateKey, 10, 900); err != nil {
		return err
	}
	userName, err := model.NormalizeUsername(username)
	decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(code)
	if err != nil || decodeErr != nil || len(decoded) != 16 ||
		base64.RawURLEncoding.EncodeToString(decoded) != code || model.ValidatePassword(newPassword) != nil {
		return ErrInvalidInput
	}
	if err := rt.checkRateLimit(ctx, "recovery-account", rt.accountRateKey(userName), 10, 900); err != nil {
		return err
	}
	// 先只读预检用户状态与恢复码摘要，避免伪造请求无谓占用全局 bcrypt 并发信号量。
	codeHash := model.HashCredential(code)
	preUser, err := rt.root.UserByUsername(ctx, userName)
	if err == nil {
		subject = preUser.Subject
	}
	if errors.Is(err, dao.ErrNotFound) || (err == nil && (preUser.DisabledAt != nil || preUser.AccountProtected())) {
		return ErrInvalidCredentials
	}
	if err != nil {
		return err
	}
	if err := rt.checkUserEmailForClient(ctx, rt.root, preUser.ID, nil); err != nil {
		return err
	}
	hasCode, err := rt.root.HasLoginRecoveryCode(ctx, preUser.ID, codeHash)
	if err != nil {
		return err
	}
	if !hasCode {
		return ErrInvalidCredentials
	}
	hash, err := rt.hashPassword(ctx, newPassword, true)
	if err != nil {
		return err
	}
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		u, err := tx.UserByUsername(ctx, userName)
		if err != nil && !errors.Is(err, dao.ErrNotFound) {
			return err
		}
		if err != nil || u.ID != preUser.ID || u.DisabledAt != nil || u.AccountProtected() || u.PolicyRevision != preUser.PolicyRevision {
			return ErrInvalidCredentials
		}
		if err := rt.checkUserEmailForClient(ctx, tx, u.ID, nil); err != nil {
			return err
		}
		if err := tx.UseLoginRecoveryCode(ctx, u.ID, codeHash); errors.Is(err, dao.ErrNotFound) {
			return ErrInvalidCredentials
		} else if err != nil {
			return err
		}
		if err := tx.SaveLoginEvent(ctx, u.Subject, "recovery", "ok", source, rt.nowUnix()); err != nil {
			return err
		}
		return resetPasswordInTx(ctx, tx, u.ID, hash, rt.nowUnix())
	})
}

func loginChallengeScope(parts ...string) [32]byte {
	h := sha256.New()
	for _, part := range parts {
		writeLP(h, part)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func (rt *sharedRuntime) saveLoginChallenge(ctx context.Context, tx *dao.Store, scope [32]byte, purpose string, value any, now int64, userID *int64) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	handle, err := rt.randBase64URL(32)
	if err != nil {
		return "", err
	}
	return handle, tx.InsertLoginChallenge(ctx, model.HashCredential(handle), scope, purpose, payload, now+loginMethodTTL, userID)
}

func takeLoginChallenge(ctx context.Context, tx *dao.Store, scope [32]byte, purpose, handle string, now int64, into any) error {
	if !model.ValidateBase64URL32(handle) {
		return ErrInvalidCredentials
	}
	payload, err := tx.TakeLoginChallenge(ctx, model.HashCredential(handle), scope, purpose, now)
	if errors.Is(err, dao.ErrNotFound) {
		return ErrInvalidCredentials
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, into)
}

// 等待写锁后再检查有效期。消费独立提交，后续验签失败也不能复用挑战。
func (rt *sharedRuntime) consumeLoginChallenge(ctx context.Context, scope [32]byte, purpose, handle string, into any) error {
	return rt.root.WithTx(ctx, func(tx *dao.Store) error {
		return takeLoginChallenge(ctx, tx, scope, purpose, handle, rt.nowUnix(), into)
	})
}

func (rt *sharedRuntime) checkAlternativeLogin(ctx context.Context, tx *dao.Store, user model.User, in LoginInput, passkeySession *webauthn.SessionData, now int64, externalVerified bool) (bool, error) {
	if in.Method == "totp" {
		// 事务内复核最新资格。特权账号的动态码只可用于平台身份确认。
		elevated, err := requiresSecondFactor(ctx, tx, user)
		if err != nil {
			return false, err
		}
		if elevated && !externalVerified {
			return false, ErrInvalidCredentials
		}
		row, err := tx.LoginTOTP(ctx, user.ID)
		if errors.Is(err, dao.ErrNotFound) {
			return false, ErrInvalidCredentials
		}
		if err != nil {
			return false, err
		}
		if row.CooldownUntil > now {
			return false, ErrInvalidCredentials
		}
		secret, err := rt.openTOTP(user.PrivacySubject, row)
		if err != nil {
			return false, err
		}
		step, ok := matchingTOTPStep(secret, in.Code, now, row.LastStep)
		if !ok {
			if incErr := tx.IncrementLoginTOTPFailure(ctx, user.ID, now, totpCooldown(now, row.FailedAttempts+1)); incErr != nil {
				return false, incErr
			}
			return true, ErrInvalidCredentials
		}
		if err := tx.UseLoginTOTPStep(ctx, user.ID, step, now); errors.Is(err, dao.ErrNotFound) {
			return false, ErrInvalidCredentials
		} else if err != nil {
			return false, err
		}
		return false, nil
	}
	return rt.verifyPasskeyLogin(ctx, tx, user, in, passkeySession, now)
}

func (rt *sharedRuntime) changeTOTP(ctx context.Context, tx *dao.Store, in LoginMethodInput, user model.User, scope [32]byte, now int64, result *LoginMethodResult) error {
	if _, err := tx.LoginTOTP(ctx, user.ID); err == nil {
		return ErrInvalidInput
	} else if !errors.Is(err, dao.ErrNotFound) {
		return err
	}
	if in.Action == "totp-begin" {
		secret, err := rt.randBytes(20)
		if err != nil {
			return err
		}
		row, err := rt.sealTOTP(user.PrivacySubject, secret)
		if err != nil {
			return err
		}
		uid := user.ID
		result.Challenge, err = rt.saveLoginChallenge(ctx, tx, scope, "totp-enroll", row, now, &uid)
		if err != nil {
			return err
		}
		result.TOTPSecret = totpEncoding.EncodeToString(secret)
		result.TOTPAccount = user.Username
		return nil
	}

	var row model.LoginTOTP
	if err := takeLoginChallenge(ctx, tx, scope, "totp-enroll", in.Challenge, now, &row); err != nil {
		return err
	}
	secret, err := rt.openTOTP(user.PrivacySubject, row)
	if err != nil {
		return err
	}
	step, ok := matchingTOTPStep(secret, in.Code, now, -1)
	if !ok {
		// 返回错误会回滚对挑战的删除，用户可以用当前挑战重试。
		result.Challenge = in.Challenge
		result.TOTPSecret = totpEncoding.EncodeToString(secret)
		result.TOTPAccount = user.Username
		return ErrInvalidTOTPCode
	}
	row.LastStep = step
	return tx.InsertLoginTOTP(ctx, user.ID, row)
}

func (rt *sharedRuntime) totpCipher(version string) (cipher.AEAD, error) {
	key := rt.opts.PrivacyKeys.Keys[version]
	if len(key) < 32 {
		return nil, errors.New("动态验证码加密密钥不可用")
	}
	mac := hmac.New(sha256.New, key)
	writeLP(mac, "ginkgoid-login-totp-v1")
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (rt *sharedRuntime) sealTOTP(subject string, secret []byte) (model.LoginTOTP, error) {
	version, _ := rt.activePrivacyKey()
	aead, err := rt.totpCipher(version)
	if err != nil {
		return model.LoginTOTP{}, err
	}
	return model.LoginTOTP{KeyVersion: version, Secret: aead.Seal(nil, nil, secret, []byte(subject))}, nil
}

func (rt *sharedRuntime) openTOTP(subject string, row model.LoginTOTP) ([]byte, error) {
	aead, err := rt.totpCipher(row.KeyVersion)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, row.Secret, []byte(subject))
}

func matchingTOTPStep(secret []byte, code string, now, lastStep int64) (int64, bool) {
	if len(code) != 6 || strings.IndexFunc(code, func(r rune) bool { return r < '0' || r > '9' }) != -1 {
		return 0, false
	}
	var match int64 = -1
	for _, delta := range []int64{-1, 0} {
		step := now/30 + delta
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, step)), []byte(code)) == 1 && step > lastStep && step >= 0 {
			match = step
		}
	}
	return match, match >= 0
}

func totpCode(secret []byte, step int64) string {
	counter := binary.BigEndian.AppendUint64(nil, uint64(step))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", value)
}

// 冷却期间拒绝尝试且不延长截止时间。其他登录方式仍然可用。
func totpCooldown(now int64, failures int) int64 {
	switch {
	case failures >= 15:
		return now + 6*3600
	case failures >= totpHourThreshold:
		return now + 3600
	case failures >= 5:
		return now + 900
	default:
		return 0
	}
}
