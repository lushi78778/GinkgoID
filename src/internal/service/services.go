package service

// 装配各领域服务共用的时钟、随机数、Store 和其他依赖。
// 这里还集中放置会话复核、邮箱准入和密码计算并发控制。注入时钟和随机源让测试可控制条件。

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/dao"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"golang.org/x/crypto/bcrypt"
)

const (
	purposeUsernameReserve = "username-reserve"
	purposeConsentSubject  = "consent-subject"
	purposeJournalSubject  = "journal-subject"
	purposeEmailRateLimit  = "email-rate-limit"
	purposeEmailCode       = "email-code"
)

type sharedRuntime struct {
	lastCleanup          atomic.Pointer[cleanupReport]
	mailSent, mailFailed atomic.Uint64
	startupPending       atomic.Int64
	emailResending       sync.Map // 每个邮箱挑战只允许一个在途重发。
	closureSending       sync.Map // 同一主体只允许一次在途注销发信。
	opts                 Options
	root                 *dao.Store
	bcryptSem            chan struct{}
	dummyHash            []byte
}

// NewServices 校验装配选项，并从根 Store 绑定各用例的查询和事务依赖。
func NewServices(ctx context.Context, st *dao.Store, opts Options) (*Services, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if st == nil {
		return nil, errors.New("Store 不能为空")
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.Rand == nil {
		opts.Rand = rand.Reader
	}
	if opts.LookupTXT == nil {
		opts.LookupTXT = net.DefaultResolver.LookupTXT
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.BcryptCost == 0 {
		opts.BcryptCost = 12
	}
	if opts.BcryptMaxConcurrency <= 0 {
		opts.BcryptMaxConcurrency = 2
	}
	if opts.RegisterLimit <= 0 {
		opts.RegisterLimit = 5
	}
	if opts.RegisterWindowSec <= 0 {
		opts.RegisterWindowSec = 3600
	}
	if opts.LoginLimit <= 0 {
		opts.LoginLimit = 20
	}
	if opts.LoginWindowSec <= 0 {
		opts.LoginWindowSec = 900
	}
	if opts.TermsVersion == "" {
		opts.TermsVersion = "local-draft"
	}
	if opts.PrivacyPolicyVersion == "" {
		opts.PrivacyPolicyVersion = "local-draft"
	}
	if opts.EmailMode == "" {
		opts.EmailMode = config.EmailModeVerified
	}
	if len(opts.EmailHMACKey) < 32 {
		return nil, errors.New("邮件验证码密钥至少需要 32 字节")
	}
	if opts.PrivacyKeys.Active == "" || len(opts.PrivacyKeys.Keys[opts.PrivacyKeys.Active]) < 32 {
		return nil, errors.New("隐私密钥环缺少有效活动密钥")
	}

	// 预生成同 cost 虚拟 bcrypt 摘要，使未知用户登录耗时与真实用户一致。
	dummy, err := bcrypt.GenerateFromPassword([]byte("ginkgoid-dummy-password-for-timing"), opts.BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("生成虚拟密码摘要: %w", err)
	}

	rt := &sharedRuntime{
		opts:      opts,
		root:      st,
		bcryptSem: make(chan struct{}, opts.BcryptMaxConcurrency),
		dummyHash: dummy,
	}

	svcs := &Services{
		Account:       &AccountService{rt: rt},
		Session:       &SessionService{rt: rt},
		Email:         &EmailVerificationService{rt: rt},
		Client:        &ClientService{rt: rt},
		Application:   &ApplicationService{rt: rt},
		Authorization: &AuthorizationService{rt: rt},
		Token:         &TokenService{rt: rt},
		Maintenance:   &MaintenanceService{rt: rt},
	}
	return svcs, nil
}

func (rt *sharedRuntime) nowUnix() int64 {
	return rt.opts.Clock().UTC().Unix()
}

func (rt *sharedRuntime) randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rt.opts.Rand, b); err != nil {
		return nil, fmt.Errorf("读取随机字节失败: %w", err)
	}
	return b, nil
}

func (rt *sharedRuntime) randBase64URL(n int) (string, error) {
	b, err := rt.randBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (rt *sharedRuntime) randBytes16() ([16]byte, error) {
	var out [16]byte
	if _, err := io.ReadFull(rt.opts.Rand, out[:]); err != nil {
		return out, fmt.Errorf("读取 16 字节随机标识失败: %w", err)
	}
	return out, nil
}

func (rt *sharedRuntime) randEightDigits() (string, error) {
	n, err := rand.Int(rt.opts.Rand, big.NewInt(100_000_000))
	if err != nil {
		return "", fmt.Errorf("生成 8 位随机验证码失败: %w", err)
	}
	return fmt.Sprintf("%08d", n.Int64()), nil
}

// withBcryptPermit 使用进程级并发信号量限制 HTTP bcrypt 运算，短时排队超时后返回 ErrBcryptBusy。
func (rt *sharedRuntime) withBcryptPermit(ctx context.Context, fn func() error) error {
	select {
	case rt.bcryptSem <- struct{}{}:
		defer func() { <-rt.bcryptSem }()
	default:
		timer := time.NewTimer(1 * time.Second)
		defer timer.Stop()
		select {
		case rt.bcryptSem <- struct{}{}:
			defer func() { <-rt.bcryptSem }()
		case <-timer.C:
			return ErrBcryptBusy
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	err := fn()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}

func (rt *sharedRuntime) hashPassword(ctx context.Context, password string, usePermit bool) ([]byte, error) {
	var hash []byte
	run := func() error {
		var err error
		hash, err = bcrypt.GenerateFromPassword([]byte(password), rt.opts.BcryptCost)
		return err
	}
	if usePermit {
		if err := rt.withBcryptPermit(ctx, run); err != nil {
			return nil, err
		}
		return hash, nil
	}
	if err := run(); err != nil {
		return nil, err
	}
	return hash, nil
}

func (rt *sharedRuntime) comparePassword(ctx context.Context, hash []byte, password string) error {
	// 登录和所有二次密码确认都执行相同的编码与长度检查，避免超长输入进入比较。
	if model.ValidatePasswordEncoding(password) != nil {
		return ErrInvalidCredentials
	}
	missing := string(hash) == noPassword
	if missing {
		hash = rt.dummyHash
	}
	return rt.withBcryptPermit(ctx, func() error {
		err := bcrypt.CompareHashAndPassword(hash, []byte(password))
		if missing || errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return errors.New("账户密码摘要无法校验")
		}
		return nil
	})
}

// checkRateLimit 在独立事务中原子递增固定窗口限流计数，超限时返回 RateLimitError。
func (rt *sharedRuntime) checkRateLimit(ctx context.Context, bucket, key string, limit int, windowSec int64) error {
	if key == "" || windowSec <= 0 || limit <= 0 {
		return ErrInvalidInput
	}
	var now, winEnd int64
	fullKey := bucket + ":" + key
	var count int64
	err := rt.root.WithTx(ctx, func(tx *dao.Store) error {
		// 等待写锁期间可能跨窗口，计数与 Retry-After 使用同一事务时刻。
		now = rt.nowUnix()
		winStart := now - now%windowSec
		winEnd = winStart + windowSec
		var err error
		count, err = tx.IncrementRateLimit(ctx, fullKey, winStart, winEnd)
		return err
	})
	if err != nil {
		return err
	}
	if count > int64(limit) {
		retry := winEnd - now
		if retry < 1 {
			retry = 1
		}
		return &RateLimitError{Bucket: bucket, RetryAfterSeconds: retry}
	}
	return nil
}

func (rt *sharedRuntime) activePrivacyKey() (string, []byte) {
	ver := rt.opts.PrivacyKeys.Active
	return ver, rt.opts.PrivacyKeys.Keys[ver]
}

func (rt *sharedRuntime) subjectMACActive(subject string) (string, [32]byte) {
	ver, key := rt.activePrivacyKey()
	return ver, model.DerivePrivacyMAC(key, purposeConsentSubject, subject)
}

func (rt *sharedRuntime) journalSubjectMAC(subject string) (string, string) {
	ver, key := rt.activePrivacyKey()
	mac := model.DerivePrivacyMAC(key, purposeJournalSubject, subject)
	return ver, hex.EncodeToString(mac[:])
}

func (rt *sharedRuntime) usernameMACActive(username string) (string, [32]byte) {
	ver, key := rt.activePrivacyKey()
	return ver, model.DerivePrivacyMAC(key, purposeUsernameReserve, username)
}

func (rt *sharedRuntime) isUsernameReserved(ctx context.Context, tx *dao.Store, username string, now int64) (bool, error) {
	for ver, key := range rt.opts.PrivacyKeys.Keys {
		mac := model.DerivePrivacyMAC(key, purposeUsernameReserve, username)
		reserved, err := tx.UsernameReserved(ctx, ver, mac, now)
		if err != nil {
			return false, err
		}
		if reserved {
			return true, nil
		}
	}
	return false, nil
}

func (rt *sharedRuntime) computeEmailCodeMAC(challengeHash [32]byte, purpose, address, code string) [32]byte {
	mac := hmac.New(sha256.New, rt.opts.EmailHMACKey)
	writeLP(mac, purposeEmailCode)
	writeLP(mac, string(challengeHash[:]))
	writeLP(mac, purpose)
	writeLP(mac, address)
	writeLP(mac, code)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (rt *sharedRuntime) emailRateLimitKey(address string) string {
	key := rt.opts.EmailHMACKey
	if len(key) == 0 {
		_, key = rt.activePrivacyKey()
	}
	mac := model.DerivePrivacyMAC(key, purposeEmailRateLimit, strings.ToLower(address))
	return hex.EncodeToString(mac[:])
}

func writeLP(w io.Writer, s string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
	_, _ = w.Write(buf[:])
	_, _ = w.Write([]byte(s))
}

// isDomainAllowedGlobal 检查邮箱域是否符合全局准入模式。
func (rt *sharedRuntime) isDomainAllowedGlobal(domain string) bool {
	if rt.opts.EmailMode != config.EmailModeAllowedDomains {
		return true
	}
	return slices.Contains(rt.opts.AllowedEmailDomains, domain)
}

// isDomainAllowedForClient 检查邮箱域是否同时满足全局策略与目标 RP 的附加策略。
func (rt *sharedRuntime) isDomainAllowedForClient(domain string, clientDomains []string) bool {
	if !rt.isDomainAllowedGlobal(domain) {
		return false
	}
	if len(clientDomains) == 0 {
		return true
	}
	return slices.Contains(clientDomains, domain)
}

// checkUserEmailForClient 核查账户是否具备已验证邮箱且符合全局与目标 RP 域名策略。
func (rt *sharedRuntime) checkUserEmailForClient(ctx context.Context, st *dao.Store, userID int64, clientDomains []string) error {
	email, err := st.UserEmailByUserID(ctx, userID)
	if errors.Is(err, dao.ErrNotFound) {
		return ErrEmailRequired
	}
	if err != nil {
		return err
	}
	if !rt.isDomainAllowedForClient(email.Domain, clientDomains) {
		return ErrEmailNotAllowed
	}
	return nil
}

// verifyActiveSessionInTx 在当前事务中核验会话与浏览器关联 Cookie 的一致性与有效性。
func (rt *sharedRuntime) verifyActiveSessionInTx(ctx context.Context, tx *dao.Store, sessCred, browserCred string, now int64, allowSetup bool) (model.Session, model.User, model.Browser, error) {
	return rt.sessionState(ctx, tx, sessCred, browserCred, now, allowSetup, false)
}

// 注销专用会话复用受限标记，只有注销与个人下载可显式接受。
func (rt *sharedRuntime) sessionState(ctx context.Context, tx *dao.Store, sessCred, browserCred string, now int64, allowSetup, allowClosure bool) (model.Session, model.User, model.Browser, error) {
	if sessCred == "" || browserCred == "" {
		return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
	}
	browser, err := tx.BrowserByHash(ctx, model.HashCredential(browserCred))
	if errors.Is(err, dao.ErrNotFound) {
		return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
	}
	if err != nil {
		return model.Session{}, model.User{}, model.Browser{}, err
	}
	if browser.ExpiresAt <= now {
		return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
	}
	sess, err := tx.SessionByHash(ctx, model.HashCredential(sessCred))
	if errors.Is(err, dao.ErrNotFound) {
		return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
	}
	if err != nil {
		return model.Session{}, model.User{}, model.Browser{}, err
	}
	if sess.BrowserID != browser.ID || sess.RevokedAt != nil || sess.ExpiresAt <= now {
		return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
	}
	// 已认证但尚未验证邮箱的用户可以进入补邮箱流程，正式业务仍要求邮箱通过。
	if sess.SetupOnly && !allowSetup && !allowClosure {
		return model.Session{}, model.User{}, model.Browser{}, ErrEmailRequired
	}
	user, err := tx.UserByID(ctx, sess.UserID)
	if err != nil && !errors.Is(err, dao.ErrNotFound) {
		return model.Session{}, model.User{}, model.Browser{}, err
	}
	if err != nil || user.DisabledAt != nil {
		return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
	}
	if user.ClosureDue != 0 {
		if !allowClosure || !sess.SetupOnly || user.ClosureDue <= now {
			return model.Session{}, model.User{}, model.Browser{}, ErrUnauthenticated
		}
	} else if sess.SetupOnly && !allowSetup {
		return model.Session{}, model.User{}, model.Browser{}, ErrEmailRequired
	}
	return sess, user, browser, nil
}

// verifyAdminInTx 在写事务中复核正式会话、管理员角色与全局邮箱策略。
func (rt *sharedRuntime) verifyAdminInTx(ctx context.Context, tx *dao.Store, actor AdminActor, now int64) (model.Session, model.User, error) {
	sess, user, _, err := rt.verifyActiveSessionInTx(ctx, tx, actor.SessionCredential, actor.BrowserCredential, now, false)
	if err != nil {
		return model.Session{}, model.User{}, err
	}
	if !user.IsAdmin {
		return model.Session{}, model.User{}, ErrForbidden
	}
	if err := rt.checkUserEmailForClient(ctx, tx, user.ID, nil); err != nil {
		return model.Session{}, model.User{}, emailPolicyError(err, ErrForbidden)
	}
	return sess, user, nil
}

func matchClientSecret(digest [32]byte, rawSecret string) bool {
	if rawSecret == "" {
		return false
	}
	h := model.HashCredential(rawSecret)
	return subtle.ConstantTimeCompare(h[:], digest[:]) == 1
}

func buildConsentSnapshotJSON(fields map[string]any) string {
	b, err := json.Marshal(fields)
	if err != nil {
		return `{}`
	}
	return string(b)
}

func clientToView(c model.Client) ClientView {
	uris := append([]string(nil), c.RedirectURIs...)
	domains := append([]string(nil), c.AllowedEmailDomains...)
	if domains == nil {
		domains = []string{}
	}
	return ClientView{
		ClientID:            c.ID,
		Name:                c.Name,
		RedirectURIs:        uris,
		Purpose:             c.Purpose,
		Contact:             c.Contact,
		PrivacyPolicyURL:    c.PrivacyPolicyURL,
		SeparateHandler:     c.SeparateHandler,
		NoticeVersion:       c.NoticeVersion,
		AllowedEmailDomains: domains,
		VerifiedDomain:      c.VerifiedDomain,
		AuthorizedScope:     c.AuthorizedScope,
		CreatedAt:           c.CreatedAt,
		UpdatedAt:           c.UpdatedAt,
		DisabledAt:          c.DisabledAt,
		PausedByAdmin:       c.PausedByAdmin,
	}
}

func hasRedirectURI(uris []string, target string) bool {
	for _, u := range uris {
		if u == target {
			return true
		}
	}
	return false
}

func parsePromptTokens(raw string) (map[string]bool, error) {
	out := make(map[string]bool)
	if raw == "" {
		return out, nil
	}
	parts := strings.Split(raw, " ")
	for _, p := range parts {
		if p == "" {
			return nil, ErrInvalidInput
		}
		switch p {
		case "none", "login", "consent":
			if out[p] {
				return nil, ErrInvalidInput
			}
			out[p] = true
		default:
			return nil, ErrInvalidInput
		}
	}
	if out["none"] && len(out) > 1 {
		return nil, ErrInvalidInput
	}
	return out, nil
}

// emailPolicyError 仅将业务准入拒绝映射为当前用例的拒绝结果，保留数据库故障与请求取消原因。
func emailPolicyError(err, denied error) error {
	if errors.Is(err, ErrEmailRequired) || errors.Is(err, ErrEmailNotAllowed) {
		return denied
	}
	return err
}

// 使用规范化用户名的带密钥摘要，已注册与未注册名称都限流，避免把用户名写入计数表。
func (rt *sharedRuntime) accountRateKey(username string) string {
	_, key := rt.activePrivacyKey()
	mac := model.DerivePrivacyMAC(key, "account-rate-limit", username)
	return hex.EncodeToString(mac[:])
}

// verifyEditableSession 在发起和写入时均从当前数据库快照判断，不能依赖页面按钮状态。
func (rt *sharedRuntime) verifyEditableSession(ctx context.Context, tx *dao.Store, sessCred, browserCred string, now int64, allowSetup bool) (model.Session, model.User, model.Browser, error) {
	sess, u, b, err := rt.verifyActiveSessionInTx(ctx, tx, sessCred, browserCred, now, allowSetup)
	if err == nil && u.AccountProtected() {
		return model.Session{}, model.User{}, model.Browser{}, ErrForbidden
	}
	return sess, u, b, err
}
