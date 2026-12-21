package identity

// 实现 2.0 的密码摘要：Argon2id PHC 编码、参数上限校验、并发许可与虚拟摘要。
// 验证外来摘要前先校验参数范围，拒绝异常参数造成不受控内存分配；密码不截断、不隐式改写。

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// PasswordParams 是 Argon2id 的工作参数。Memory 以 KiB 计。
type PasswordParams struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	SaltLen uint32
	KeyLen  uint32
}

// DefaultPasswordParams 是方案 6.3 的起始参数：64 MiB、3 次迭代、单线程、16 字节盐、32 字节摘要。
// 发行前须在目标容器上测量延迟与内存峰值后再冻结。
var DefaultPasswordParams = PasswordParams{Memory: 64 * 1024, Time: 3, Threads: 1, SaltLen: 16, KeyLen: 32}

// 参数与密码长度边界。上限用于验证外来摘要，防止恶意参数触发不受控分配。
const (
	minPasswordMemoryKiB = 8
	maxPasswordMemoryKiB = 256 * 1024
	maxPasswordTime      = 10
	maxPasswordThreads   = 8
	minPasswordSaltLen   = 16
	maxPasswordSaltLen   = 64
	minPasswordKeyLen    = 32
	maxPasswordKeyLen    = 64
	minPasswordRunes     = 12
	maxPasswordBytes     = 1024
)

// Validate 检查参数是否在允许范围内。
func (p PasswordParams) Validate() error {
	switch {
	case p.Memory < minPasswordMemoryKiB || p.Memory > maxPasswordMemoryKiB:
		return errors.New("Argon2id 内存参数越界")
	case p.Time < 1 || p.Time > maxPasswordTime:
		return errors.New("Argon2id 迭代参数越界")
	case p.Threads < 1 || p.Threads > maxPasswordThreads:
		return errors.New("Argon2id 并行度参数越界")
	case p.SaltLen < minPasswordSaltLen || p.SaltLen > maxPasswordSaltLen:
		return errors.New("Argon2id 盐长度越界")
	case p.KeyLen < minPasswordKeyLen || p.KeyLen > maxPasswordKeyLen:
		return errors.New("Argon2id 摘要长度越界")
	}
	return nil
}

// ValidatePassword 校验新密码：合法 UTF-8、无 NUL、至少 12 个 Unicode 码点、不超过 1024 字节。
func ValidatePassword(raw string) error {
	if err := validatePasswordEncoding(raw); err != nil {
		return err
	}
	if utf8.RuneCountInString(raw) < minPasswordRunes {
		return ErrInvalidInput
	}
	return nil
}

func validatePasswordEncoding(raw string) error {
	if !utf8.ValidString(raw) || strings.IndexByte(raw, 0) >= 0 || len(raw) > maxPasswordBytes {
		return ErrInvalidInput
	}
	return nil
}

// Hasher 绑定密码参数、并发许可与随机源。Hash/Verify 通过同一信号量限制同时进行的 Argon2id 计算。
type Hasher struct {
	params                                  PasswordParams
	sem                                     chan struct{}
	queue                                   chan struct{}
	waits, waitNS, full, timedOut, canceled atomic.Int64
	rand                                    io.Reader
	dummy                                   string
}

// NewHasher 校验参数并预生成同成本虚拟摘要，使未知账号或未设密码时的校验耗时与真实账号一致。
func NewHasher(params PasswordParams, maxConcurrency int, r io.Reader) (*Hasher, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if maxConcurrency <= 0 {
		maxConcurrency = 2
	}
	if r == nil {
		r = rand.Reader
	}
	h := &Hasher{params: params, sem: make(chan struct{}, maxConcurrency), queue: make(chan struct{}, 10*maxConcurrency), rand: r}
	dummy, err := h.HashContext(context.Background(), "ginkgoid-dummy-password-for-timing")
	if err != nil {
		return nil, err
	}
	h.dummy = dummy
	return h, nil
}

// HashContext 计算 PHC 格式的 Argon2id 摘要。并发许可已满时最多等待 1 秒，超时返回 ErrHasherBusy。
func (h *Hasher) HashContext(ctx context.Context, password string) (string, error) {
	if err := validatePasswordEncoding(password); err != nil {
		return "", err
	}
	salt := make([]byte, h.params.SaltLen)
	if _, err := io.ReadFull(h.rand, salt); err != nil {
		return "", fmt.Errorf("生成密码盐: %w", err)
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	key := argon2.IDKey([]byte(password), salt, h.params.Time, h.params.Memory, h.params.Threads, h.params.KeyLen)
	return encodePasswordHash(h.params, salt, key), nil
}

// Verify 校验明文与 PHC 摘要是否匹配。encoded 为空时对虚拟摘要执行相同成本的计算并返回 false。
func (h *Hasher) Verify(ctx context.Context, encoded, password string) (bool, error) {
	missing := encoded == ""
	if missing {
		encoded = h.dummy
	}
	params, salt, key, err := parsePasswordHash(encoded)
	if err != nil {
		return false, err
	}
	if validatePasswordEncoding(password) != nil {
		// 超长或非法编码的输入不进入 Argon2id，按凭据无效处理。
		return false, nil
	}
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()
	computed := argon2.IDKey([]byte(password), salt, params.Time, params.Memory, params.Threads, uint32(len(key)))
	return subtle.ConstantTimeCompare(computed, key) == 1 && !missing, nil
}

// HashStats 只记录调度结果，启动时生成的虚拟摘要不产生等待样本。
type HashStats struct {
	Active, Waiting                 int
	Waits, Full, TimedOut, Canceled int64
	WaitTime                        time.Duration
}

// Stats 无需暂停散列任务，各计数独立采样。
func (h *Hasher) Stats() HashStats {
	return HashStats{Active: len(h.sem), Waiting: len(h.queue), Waits: h.waits.Load(), Full: h.full.Load(), TimedOut: h.timedOut.Load(), Canceled: h.canceled.Load(), WaitTime: time.Duration(h.waitNS.Load())}
}

// 每个计算槽最多允许十个候选排队，避免慢请求占满全站 HTTP 并发。
// 已经进入 Argon2id 的计算不能被取消，必须持有许可直至计算结束。
func (h *Hasher) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		h.canceled.Add(1)
		return err
	}
	select {
	case h.sem <- struct{}{}:
	default:
		select {
		case h.queue <- struct{}{}:
		default:
			h.full.Add(1)
			return ErrHasherBusy
		}
		start := time.Now()
		h.waits.Add(1)
		defer func() { <-h.queue; h.waitNS.Add(time.Since(start).Nanoseconds()) }()
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case h.sem <- struct{}{}:
		case <-timer.C:
			h.timedOut.Add(1)
			return ErrHasherBusy
		case <-ctx.Done():
			h.canceled.Add(1)
			return ctx.Err()
		}
	}
	// 取消与许可可能同时就绪，开始分配内存前再检查一次。
	if err := ctx.Err(); err != nil {
		h.release()
		h.canceled.Add(1)
		return err
	}
	return nil
}

func (h *Hasher) release() { <-h.sem }

func encodePasswordHash(p PasswordParams, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// parsePasswordHash 解析 PHC 字符串并校验算法、版本与参数上限。
func parsePasswordHash(encoded string) (PasswordParams, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return PasswordParams{}, nil, nil, errors.New("密码摘要格式无效")
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return PasswordParams{}, nil, nil, errors.New("不支持的 Argon2id 版本")
	}
	paramFields := strings.Split(parts[3], ",")
	if len(paramFields) != 3 {
		return PasswordParams{}, nil, nil, errors.New("密码摘要参数格式无效")
	}
	var memory, iterations, threads uint64
	expected := []struct {
		prefix string
		dst    *uint64
		bits   int
	}{{"m=", &memory, 32}, {"t=", &iterations, 32}, {"p=", &threads, 8}}
	for i, field := range expected {
		if !strings.HasPrefix(paramFields[i], field.prefix) {
			return PasswordParams{}, nil, nil, errors.New("密码摘要参数顺序或名称无效")
		}
		raw := strings.TrimPrefix(paramFields[i], field.prefix)
		if raw == "" || strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-") {
			return PasswordParams{}, nil, nil, errors.New("密码摘要参数值无效")
		}
		value, err := strconv.ParseUint(raw, 10, field.bits)
		if err != nil {
			return PasswordParams{}, nil, nil, errors.New("密码摘要参数值无效")
		}
		*field.dst = value
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return PasswordParams{}, nil, nil, errors.New("密码摘要盐编码无效")
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		return PasswordParams{}, nil, nil, errors.New("密码摘要编码无效")
	}
	params := PasswordParams{
		Memory:  uint32(memory),
		Time:    uint32(iterations),
		Threads: uint8(threads),
		SaltLen: uint32(len(salt)),
		KeyLen:  uint32(len(key)),
	}
	if err := params.Validate(); err != nil {
		return PasswordParams{}, nil, nil, err
	}
	return params, salt, key, nil
}
