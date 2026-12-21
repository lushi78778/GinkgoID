package identity

// 验证 Argon2id PHC 编码、参数上限校验、密码长度边界与并发许可。

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func testHasher(t *testing.T) *Hasher {
	t.Helper()
	// 测试使用低成本参数保持用例快速；参数边界与默认值另行验证。
	params := PasswordParams{Memory: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	h, err := NewHasher(params, 2, nil)
	if err != nil {
		t.Fatalf("创建 Hasher 失败: %v", err)
	}
	return h
}

func TestPasswordHashAndVerify(t *testing.T) {
	ctx := context.Background()
	h := testHasher(t)
	password := "correct horse battery staple"
	encoded, err := h.HashContext(ctx, password)
	if err != nil {
		t.Fatalf("计算摘要失败: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("PHC 编码前缀不符: %s", encoded)
	}
	params, salt, key, err := parsePasswordHash(encoded)
	if err != nil {
		t.Fatalf("解析自身摘要失败: %v", err)
	}
	if params.Memory != 1024 || params.Time != 1 || params.Threads != 1 || len(salt) != 16 || len(key) != 32 {
		t.Fatalf("摘要参数不符: %+v salt=%d key=%d", params, len(salt), len(key))
	}
	// 同一密码两次摘要因盐不同而不同。
	second, err := h.HashContext(ctx, password)
	if err != nil || second == encoded {
		t.Fatalf("两次摘要应因随机盐不同: %v", err)
	}
	if ok, err := h.Verify(ctx, encoded, password); err != nil || !ok {
		t.Fatalf("正确密码应校验通过: ok=%v err=%v", ok, err)
	}
	if ok, err := h.Verify(ctx, encoded, password+"!"); err != nil || ok {
		t.Fatalf("错误密码应校验失败: ok=%v err=%v", ok, err)
	}
	// 空摘要走虚拟摘要路径，必须返回 false 而非错误。
	if ok, err := h.Verify(ctx, "", password); err != nil || ok {
		t.Fatalf("空摘要应返回 false: ok=%v err=%v", ok, err)
	}
	// 超长密码不进入 Argon2id，按凭据无效处理。
	if ok, err := h.Verify(ctx, encoded, strings.Repeat("a", maxPasswordBytes+1)); err != nil || ok {
		t.Fatalf("超长密码应直接失败: ok=%v err=%v", ok, err)
	}
}

func TestParsePasswordHashRejectsUnsafeParameters(t *testing.T) {
	valid := encodePasswordHash(PasswordParams{Memory: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 32))
	bad := []struct {
		name string
		enc  string
	}{
		{"算法不符", strings.Replace(valid, "$argon2id$", "$argon2i$", 1)},
		{"版本不符", strings.Replace(valid, "$v=19$", "$v=18$", 1)},
		{"内存超上限", strings.Replace(valid, "m=1024", "m=999999999", 1)},
		{"内存为0", strings.Replace(valid, "m=1024", "m=0", 1)},
		{"迭代为0", strings.Replace(valid, "t=1", "t=0", 1)},
		{"迭代超上限", strings.Replace(valid, "t=1", "t=99", 1)},
		{"并行度超上限", strings.Replace(valid, "p=1", "p=99", 1)},
		{"参数顺序错误", strings.Replace(valid, "m=1024,t=1,p=1", "t=1,m=1024,p=1", 1)},
		{"参数带正号", strings.Replace(valid, "m=1024", "m=+1024", 1)},
		{"缺少字段", "$argon2id$v=19$m=1024,t=1,p=1$c2FsdA"},
		{"盐过短", encodePasswordHash(PasswordParams{Memory: 1024, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}, bytes.Repeat([]byte{1}, 8), bytes.Repeat([]byte{2}, 32))},
		{"摘要过短", encodePasswordHash(PasswordParams{Memory: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 16}, bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16))},
		{"填充编码", strings.TrimSuffix(valid, valid[len(valid)-1:]) + "="},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := parsePasswordHash(tc.enc); err == nil {
				t.Fatalf("应拒绝摘要 %q", tc.enc)
			}
		})
	}
	// 默认参数编码可被解析并满足上限。
	defaultEncoded := encodePasswordHash(DefaultPasswordParams, bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 32))
	if params, _, _, err := parsePasswordHash(defaultEncoded); err != nil || params.Memory != 64*1024 || params.Time != 3 {
		t.Fatalf("默认参数应被接受: %+v err=%v", params, err)
	}
}

func TestValidatePassword(t *testing.T) {
	okCases := []string{
		"abcdefghijkl",              // 12 ASCII
		"密码密码密码密码密码密码",              // 12 个 Unicode 码点
		strings.Repeat("a", 1024),   // 上限
		"pass phrase with spaces  ", // 不隐式裁剪
	}
	for _, pw := range okCases {
		if err := ValidatePassword(pw); err != nil {
			t.Errorf("合法密码 %q 被拒绝: %v", pw, err)
		}
	}
	badCases := []string{
		"short",
		"abcdefghijk", // 11 个码点
		strings.Repeat("a", 1025),
		"abcdefghijkl\x00",
		"\xff\xfeabcdefghijkl",
	}
	for _, pw := range badCases {
		if err := ValidatePassword(pw); err == nil {
			t.Errorf("非法密码 %q 应被拒绝", pw)
		}
	}
	// 不截断：前 12 个字符相同、第 13 个不同视为不同密码。
	h := testHasher(t)
	enc, err := h.HashContext(context.Background(), "abcdefghijklX")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.Verify(context.Background(), enc, "abcdefghijklY"); ok {
		t.Fatal("密码不得被截断为前 12 位比较")
	}
}

func TestHasherConcurrencyPermit(t *testing.T) {
	params := PasswordParams{Memory: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	h, err := NewHasher(params, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 占满唯一的并发许可，带短期限的调用应返回上下文错误而不是无限等待。
	h.sem <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.HashContext(ctx, "another long password"); !errors.Is(err, context.Canceled) {
		t.Fatalf("等待许可时应服从上下文取消，实际 %v", err)
	}
	<-h.sem
	if _, err := h.HashContext(context.Background(), "another long password"); err != nil {
		t.Fatalf("释放许可后应可计算: %v", err)
	}
}

func TestDummyNeverAuthenticates(t *testing.T) {
	h := testHasher(t)
	if ok, err := h.Verify(context.Background(), "", "ginkgoid-dummy-password-for-timing"); err != nil || ok {
		t.Fatal("虚拟摘要不能通过身份验证", err)
	}
}

func TestHasherQueue(t *testing.T) {
	h := testHasher(t)
	for range cap(h.sem) {
		h.sem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, cap(h.queue))
	for range cap(h.queue) {
		go func() { _, err := h.Verify(ctx, "", "dummy"); done <- err }()
	}
	deadline := time.Now().Add(800 * time.Millisecond)
	for h.Stats().Waiting != cap(h.queue) {
		if time.Now().After(deadline) {
			t.Fatal(h.Stats())
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := h.HashContext(t.Context(), "queue saturated"); !errors.Is(err, ErrHasherBusy) {
		t.Fatal(err)
	}
	cancel()
	for range cap(h.queue) {
		if !errors.Is(<-done, context.Canceled) {
			t.Fatal("等待未取消")
		}
	}
	if _, err := h.Verify(t.Context(), "", "dummy"); !errors.Is(err, ErrHasherBusy) {
		t.Fatal(err)
	}
	for range cap(h.sem) {
		h.release()
	}
	if _, err := h.HashContext(ctx, "already canceled"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if s := h.Stats(); s.Waiting != 0 || s.Active != 0 || s.Full != 1 || s.TimedOut != 1 || s.Canceled != 21 || s.Waits != 21 || s.WaitTime < time.Second {
		t.Fatal(s)
	}
}
