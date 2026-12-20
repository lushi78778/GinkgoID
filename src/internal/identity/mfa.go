package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strconv"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// MFA 使用站点独立的 32 字节密钥，登记包与正式因素通过附加数据隔离。
type MFA struct{ box cipher.AEAD }

// NewMFA 初始化登记和验证共用的密封器，调用方负责提供独立、持久的站点密钥。
func NewMFA(key []byte) (*MFA, error) {
	if len(key) != 32 {
		return nil, ErrInvalidInput
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &MFA{box}, nil
}

// Enrollment 仅在登记时展示一次。确认页只需回传密封包和用户输入的两种码。
type Enrollment struct {
	Account string    `json:"-"`
	Secret  string    `json:"-"`
	Codes   [8]string `json:"-"`
	Packet  string    `json:"-"`
}

func (Enrollment) String() string   { return "<redacted>" }
func (Enrollment) GoString() string { return "<redacted>" }

type factorProof struct {
	method, username    string
	id, version, issued int64
	token, browser      [32]byte
	admin, first        bool
}

func proof(ctx context.Context, s *storage.Store, token, browser string, now int64) (factorProof, error) {
	p := factorProof{token: digestKey(token), browser: digestKey(browser)}
	if len(token) != 43 || len(browser) != 43 {
		return p, ErrInvalidCredentials
	}
	err := s.QueryRow(ctx, `SELECT c.user_id,c.security_version,c.issued_at,c.auth_method,c.purpose='first',u.username,
 EXISTS(SELECT 1 FROM user_roles r WHERE r.user_id=u.id AND r.role='admin')
 FROM login_credentials c JOIN users u ON u.id=c.user_id
 WHERE c.token_hash=? AND c.browser_hash=? AND c.issued_at<=? AND c.expires_at>?
 AND u.status='active' AND c.security_version=u.security_version`, p.token[:], p.browser[:], now, now).Scan(&p.id, &p.version, &p.issued, &p.method, &p.first, &p.username, &p.admin)
	if storage.IsNoRows(err) {
		return p, ErrInvalidCredentials
	}
	if err != nil {
		return p, storage.Classify(err)
	}
	return p, nil
}

// 先在读池过滤无效凭据，锁定用户后重新取时，避免排队延长首验或近期认证窗口。
// 回调统一使用锁后的时间核验动态码、计入失败预算和签发会话。
func withProof(ctx context.Context, s *storage.Store, token, browser string, clock func() int64, fn func(*storage.Store, factorProof, int64) error) error {
	pre, err := proof(ctx, s, token, browser, clock())
	if err != nil {
		return err
	}
	return s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, pre.id); err != nil {
			return err
		}
		now := clock()
		p, err := proof(ctx, tx, token, browser, now)
		if err != nil {
			return err
		}
		if p.id != pre.id {
			return ErrInvalidCredentials
		}
		return fn(tx, p, now)
	})
}

func (p factorProof) canEnroll(ctx context.Context, s *storage.Store, now int64) error {
	if err := editable(ctx, s, p.id); err != nil {
		return err
	}
	if p.method == "external" || now-p.issued >= 300 {
		return ErrInvalidCredentials
	}
	var recovery []byte
	err := s.QueryRow(ctx, "SELECT recovery_hash FROM login_totp WHERE user_id=?", p.id).Scan(&recovery)
	if storage.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return storage.Classify(err)
	}
	if !p.first || !hmac.Equal(recovery, p.token[:]) {
		return ErrForbidden
	}
	return nil
}

var factorEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func (p factorProof) setupAAD() []byte { return append([]byte("setup:"), p.token[:]...) }
func (p factorProof) secretAAD() []byte {
	return binary.BigEndian.AppendUint64([]byte("totp:"), uint64(p.id))
}

// BeginEnrollment 不改变已有登录状态。密封包只能由当前浏览器的同一份近期凭据确认。
func (m *MFA) BeginEnrollment(ctx context.Context, s *storage.Store, token, browser string, now int64) (Enrollment, error) {
	p, err := proof(ctx, s, token, browser, now)
	if err != nil {
		return Enrollment{}, err
	}
	if err := p.canEnroll(ctx, s, now); err != nil {
		return Enrollment{}, err
	}
	out := Enrollment{Account: p.username}
	raw := make([]byte, 20+16*len(out.Codes))
	rand.Read(raw)
	out.Secret = factorEncoding.EncodeToString(raw[:20])
	for i := range out.Codes {
		out.Codes[i] = factorEncoding.EncodeToString(raw[20+i*16 : 36+i*16])
	}
	out.Packet = base64.RawURLEncoding.EncodeToString(m.box.Seal(nil, nil, raw, p.setupAAD()))
	return out, nil
}

func matchStep(secret []byte, code string, now, last int64) int64 {
	if len(code) != 6 {
		return -1
	}
	for _, delta := range []int64{0, -1, 1} {
		step := now/30 + delta
		if step > last && subtle.ConstantTimeCompare([]byte(model.TOTPCode(secret, step)), []byte(code)) == 1 {
			return step
		}
	}
	return -1
}

// Activate 同时确认动态码和一枚已保存的恢复码。确认用恢复码不计入可用库存。
func (m *MFA) Activate(ctx context.Context, s *storage.Store, token, browser, packet, code, saved string, clock func() int64) error {
	_, err := m.activate(ctx, s, token, browser, packet, code, saved, clock, false)
	return err
}

// ActivateAndRenew 启用动态码并撤销启用前的其他设备会话与旧授权，若为正式会话则同步续签当前浏览器会话。
func (m *MFA) ActivateAndRenew(ctx context.Context, s *storage.Store, token, browser, packet, code, saved string, clock func() int64) (LoginResult, error) {
	return m.activate(ctx, s, token, browser, packet, code, saved, clock, true)
}

func (m *MFA) activate(ctx context.Context, s *storage.Store, token, browser, packet, code, saved string, clock func() int64, renew bool) (LoginResult, error) {
	if len(packet) > 256 || len(saved) != 26 {
		return LoginResult{}, ErrInvalidCode
	}
	data, err := base64.RawURLEncoding.DecodeString(packet)
	if err != nil {
		return LoginResult{}, ErrInvalidCode
	}
	var rejected bool
	var out LoginResult
	err = withProof(ctx, s, token, browser, clock, func(tx *storage.Store, p factorProof, now int64) error {
		if err := p.canEnroll(ctx, tx, now); err != nil {
			return err
		}
		raw, err := m.box.Open(nil, nil, data, p.setupAAD())
		if err != nil || len(raw) != 148 {
			return ErrInvalidCode
		}
		if err := reserveBudget(ctx, tx, "mfa-setup", p.token, 5, 300, now); err != nil {
			return err
		}
		step := matchStep(raw[:20], code, now, -1)
		var hashes [8][32]byte
		confirmed := -1
		for i := range hashes {
			text := factorEncoding.EncodeToString(raw[20+i*16 : 36+i*16])
			hashes[i] = digestKey(text)
			if hmac.Equal([]byte(text), []byte(saved)) {
				confirmed = i
			}
		}
		if step < 0 || confirmed < 0 {
			rejected = true
			return nil
		}
		if p.first {
			if err := consumeProof(ctx, tx, p); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_totp WHERE user_id=?", p.id); err != nil {
			return err
		}
		sealed := m.box.Seal(nil, nil, raw[:20], p.secretAAD())
		if _, err := tx.Exec(ctx, "INSERT INTO login_totp(user_id,sealed_secret,last_step,failures,retry_at) VALUES(?,?,?,0,0)", p.id, sealed, step); err != nil {
			return err
		}
		for i, h := range hashes {
			if i == confirmed {
				continue
			}
			if _, err := tx.Exec(ctx, "INSERT INTO login_recovery_codes(user_id,code_hash) VALUES(?,?)", p.id, h[:]); err != nil {
				return err
			}
		}
		if !p.first {
			if renew {
				var err error
				out, err = bumpAndReissue(ctx, tx, p, now)
				return err
			}
			_, err := tx.Exec(ctx, "UPDATE login_credentials SET auth_method='verified',issued_at=? WHERE token_hash=? AND user_id=?", now, p.token[:], p.id)
			return err
		}
		return bumpSecurityVersion(ctx, tx, p.id)
	})
	if err == nil && rejected {
		return LoginResult{}, ErrInvalidCode
	}
	return out, err
}
func consumeProof(ctx context.Context, tx *storage.Store, p factorProof) error {
	res, err := tx.Exec(ctx, "DELETE FROM login_credentials WHERE token_hash=? AND user_id=?", p.token[:], p.id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

// VerifyTOTP 只升级未消费的首验凭据。水位、首验核销和正式会话签发同事务提交。
func (m *MFA) VerifyTOTP(ctx context.Context, s *storage.Store, token, browser, code string, clock func() int64) (LoginResult, error) {
	var out LoginResult
	err := withProof(ctx, s, token, browser, clock, func(tx *storage.Store, p factorProof, now int64) error {
		if !p.first {
			return ErrInvalidCredentials
		}
		var sealed []byte
		var last, retry int64
		var failures int
		err := tx.QueryRow(ctx, "SELECT sealed_secret,last_step,failures,retry_at FROM login_totp WHERE user_id=? AND recovery_hash IS NULL", p.id).Scan(&sealed, &last, &failures, &retry)
		if storage.IsNoRows(err) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return storage.Classify(err)
		}
		if now < retry {
			return &BudgetExceededError{Bucket: "totp", RetryAfter: retry - now}
		}
		secret, err := m.box.Open(nil, nil, sealed, p.secretAAD())
		if err != nil {
			return err
		}
		step := matchStep(secret, code, now, last)
		if step < 0 {
			failures++
			var wait int64
			switch {
			case failures >= 15:
				wait = 21600
			case failures >= 10:
				wait = 3600
			case failures >= 5:
				wait = 900
			}
			_, err := tx.Exec(ctx, "UPDATE login_totp SET failures=?,retry_at=? WHERE user_id=?", failures, now+wait, p.id)
			return err
		}
		if err := consumeProof(ctx, tx, p); err != nil {
			return err
		}
		res, err := tx.Exec(ctx, "UPDATE login_totp SET last_step=?,failures=0,retry_at=0 WHERE user_id=? AND last_step<? AND recovery_hash IS NULL", step, p.id, step)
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
		out, err = issueVerifiedSession(ctx, tx, p, now)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	if out.Token == "" {
		return LoginResult{}, ErrInvalidCode
	}
	return out, nil
}

// Recover 签发受限的重新登记凭据，管理员与普通账号走同一套恢复流程。
func (m *MFA) Recover(ctx context.Context, s *storage.Store, token, browser, code string, clock func() int64) (LoginResult, error) {
	if len(code) != 26 {
		return LoginResult{}, ErrInvalidCode
	}
	var out LoginResult
	err := withProof(ctx, s, token, browser, clock, func(tx *storage.Store, p factorProof, now int64) error {
		if !p.first || p.method == "external" {
			return ErrForbidden
		}
		if err := editable(ctx, tx, p.id); err != nil {
			return err
		}
		// 恢复凭据只能用于重新登记，不能再核销其他恢复码来延长有效期。
		var recovering bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM login_totp WHERE user_id=? AND recovery_hash=?)", p.id, p.token[:]).Scan(&recovering); err != nil {
			return storage.Classify(err)
		}
		if recovering {
			return ErrForbidden
		}
		if err := reserveBudget(ctx, tx, "mfa-recovery", p.token, 5, 600, now); err != nil {
			return err
		}
		hash := digestKey(code)
		res, err := tx.Exec(ctx, "DELETE FROM login_recovery_codes WHERE user_id=? AND code_hash=?", p.id, hash[:])
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		if err := consumeProof(ctx, tx, p); err != nil {
			return err
		}
		if err := bumpSecurityVersion(ctx, tx, p.id); err != nil {
			return err
		}
		if err := queueSecurityNotice(ctx, tx, p.id, "recovery", now); err != nil {
			return err
		}
		out = LoginResult{Token: NewBrowserToken(), FirstOnly: true, ExpiresAt: now + 300}
		th := digestKey(out.Token)
		// 丢失的设备可能同时持有通行密钥；恢复后必须重新登记。
		if _, err := tx.Exec(ctx, "DELETE FROM login_passkeys WHERE user_id=?", p.id); err != nil {
			return err
		}
		// 保留因素记录阻止密码降级；旧设备密钥立即清除。中断后可以用另一枚恢复码重试。
		if _, err := tx.Exec(ctx, "UPDATE login_totp SET recovery_hash=?,sealed_secret=? WHERE user_id=?", th[:], []byte{}, p.id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO login_credentials(token_hash,browser_hash,user_id,security_version,purpose,issued_at,expires_at) VALUES(?,?,?,?,'first',?,?)`, th[:], p.browser[:], p.id, p.version+1, now, out.ExpiresAt)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	if out.Token == "" {
		return LoginResult{}, ErrInvalidCode
	}
	return out, nil
}

// HasActiveTOTP 报告账号当前是否已启用动态验证码，供账户页展示关闭入口。
func HasActiveTOTP(ctx context.Context, s *storage.Store, userID int64) (bool, error) {
	var ok bool
	if err := s.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM login_totp WHERE user_id=? AND recovery_hash IS NULL)", userID).Scan(&ok); err != nil {
		return false, storage.Classify(err)
	}
	return ok, nil
}

// DisableTOTPAndRenew 在 5 分钟本地强认证与当前密码复核后关闭动态验证码并清除恢复码，
// 同时解除 require_mfa 策略、抬高安全版本撤销其他设备会话，并为当前浏览器无缝续签新会话。
func DisableTOTPAndRenew(ctx context.Context, s *storage.Store, h *Hasher, token, browser, password string, clock func() int64) (LoginResult, error) {
	if h == nil {
		return LoginResult{}, ErrInvalidInput
	}
	now := clock()
	pre, err := proof(ctx, s, token, browser, now)
	if err != nil {
		return LoginResult{}, err
	}
	if pre.first || pre.method != "verified" || now-pre.issued >= 300 {
		return LoginResult{}, ErrForbidden
	}
	if err := editable(ctx, s, pre.id); err != nil {
		return LoginResult{}, err
	}
	if err := s.WithTx(ctx, func(tx *storage.Store) error {
		return reserveBudget(ctx, tx, "mfa-disable", digestKey(strconv.FormatInt(pre.id, 10)), 5, 600, now)
	}); err != nil {
		return LoginResult{}, err
	}
	ok, err := CheckPassword(ctx, s, h, pre.id, password)
	if err != nil {
		return LoginResult{}, err
	}
	if !ok {
		return LoginResult{}, ErrInvalidCredentials
	}
	var out LoginResult
	err = s.WithTx(ctx, func(tx *storage.Store) error {
		if err := tx.LockUser(ctx, pre.id); err != nil {
			return err
		}
		now := clock()
		p, err := proof(ctx, tx, token, browser, now)
		if err != nil {
			return err
		}
		if p.id != pre.id || p.first || p.method != "verified" || now-p.issued >= 300 {
			return ErrForbidden
		}
		if err := editable(ctx, tx, p.id); err != nil {
			return err
		}
		var hasPassword bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM user_passwords WHERE user_id=?)", p.id).Scan(&hasPassword); err != nil {
			return storage.Classify(err)
		}
		if !hasPassword {
			return ErrForbidden
		}
		res, err := tx.Exec(ctx, "DELETE FROM login_totp WHERE user_id=? AND recovery_hash IS NULL", p.id)
		if err != nil {
			return err
		}
		if err := requireOne(res.RowsAffected()); err != nil {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_recovery_codes WHERE user_id=?", p.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE account_policies SET require_mfa=0, updated_at=? WHERE user_id=?", now, p.id); err != nil {
			return err
		}
		out, err = bumpAndReissue(ctx, tx, p, now)
		return err
	})
	if err != nil {
		return LoginResult{}, err
	}
	return out, nil
}

// EnrollmentState 供页面选择设置或验证入口。提交时仍由具体操作在事务内复核。
func EnrollmentState(ctx context.Context, s *storage.Store, token, browser string, now int64) (first, canEnroll bool, err error) {
	p, err := proof(ctx, s, token, browser, now)
	if err != nil {
		return false, false, err
	}
	err = p.canEnroll(ctx, s, now)
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidCredentials) {
		return p.first, false, nil
	}
	return p.first, err == nil, err
}

// RecoveryRole 仅在本地密码首验通过后允许展示恢复入口。票据和恢复码仍由各自流程核验。
func RecoveryRole(ctx context.Context, s *storage.Store, token, browser string, now int64) (bool, error) {
	p, err := proof(ctx, s, token, browser, now)
	if err != nil {
		return false, err
	}
	if !p.first || p.method != "password" || p.admin && now-p.issued >= 300 {
		return false, ErrForbidden
	}
	var eligible bool
	err = s.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM login_totp WHERE user_id=? AND (recovery_hash IS NULL OR recovery_hash<>?))`, p.id, p.token[:]).Scan(&eligible)
	if err != nil {
		return false, storage.Classify(err)
	}
	if !eligible {
		return false, ErrForbidden
	}
	return p.admin, nil
}
