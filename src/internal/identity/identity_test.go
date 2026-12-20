package identity

// 验证主体标识格式与用户创建时的唯一冲突重试语义（SQLite 与真实 MySQL）。

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func fixedNow() time.Time { return time.Unix(1_800_000_000, 0).UTC() }

func TestNewSubjectAndValidation(t *testing.T) {
	generated, err := newSubject(rand.Reader)
	subject := base64.RawURLEncoding.EncodeToString(generated[:])
	if err != nil {
		t.Fatalf("生成主体失败: %v", err)
	}
	if len(subject) != 22 || !ValidateSubject(subject) {
		t.Fatalf("主体格式不符: %q len=%d", subject, len(subject))
	}
	raw, err := DecodeSubject(subject)
	if err != nil || len(raw) != SubjectBytes {
		t.Fatalf("解码主体失败: %v len=%d", err, len(raw))
	}
	for _, bad := range []string{"", "short", subject + "=", subject + "A", "0000000000000000000000", "AAAAAAAAAAAAAAAAAAAAA!"} {
		if ValidateSubject(bad) {
			t.Errorf("非法主体 %q 应被拒绝", bad)
		}
		if _, err := DecodeSubject(bad); !errors.Is(err, ErrInvalidSubject) {
			t.Errorf("DecodeSubject(%q) 应返回 ErrInvalidSubject，实际 %v", bad, err)
		}
	}
	// 同一随机源必须产生不同主体，排除确定性编码。
	second, err := newSubject(rand.Reader)
	if err != nil || second == generated {
		t.Fatalf("连续生成主体不应相同: %q %q %v", subject, second, err)
	}
}

// subjectReader 按顺序提供引导票据和预置主体，用于构造确定性的冲突场景。
func subjectReader(blocks ...[]byte) io.Reader {
	var buf bytes.Buffer
	for _, b := range blocks {
		buf.Write(b)
	}
	return &buf
}

// 通过真实引导入口验证重试边界，失败时不能留下角色、账号或票据。
func TestBootstrapSubjectCollisionRetries(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		ctx, st, now := t.Context(), newTestStore(t, driver), fixedNow().Unix()
		occupied := registerUser(t, st, testHasher(t), "alice", "alice@example.org", "src", now)
		raw, err := DecodeSubject(occupied.Subject)
		if err != nil {
			t.Fatal(err)
		}
		a, b := raw[:], bytes.Repeat([]byte{0x22}, SubjectBytes)
		ticket := bytes.Repeat([]byte{0x33}, 32)
		if _, _, err := BootstrapAdmin(ctx, st, subjectReader(ticket, a, a, a), "bob", now); !errors.Is(err, ErrSubjectCollision) {
			t.Fatal("冲突重试耗尽", err)
		}
		if _, _, err := BootstrapAdmin(ctx, st, subjectReader(ticket, b), "ALICE", now); !errors.Is(err, ErrUsernameTaken) {
			t.Fatal("用户名冲突不应消耗重试", err)
		}
		if _, _, err := BootstrapAdmin(ctx, st, subjectReader(ticket, b), "x", now); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(err)
		}
		if _, _, err := BootstrapAdmin(ctx, st, subjectReader(ticket, a, a, b), "Bob", now); err != nil {
			t.Fatal(err)
		}
		if got := mustSubject(t, st, "bob"); got != base64.RawURLEncoding.EncodeToString(b) {
			t.Fatal("没有使用第三次生成的主体")
		}
		var users, roles, tickets int
		if err := st.QueryRow(ctx, `SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM user_roles),(SELECT COUNT(*) FROM bootstrap_tokens)`).Scan(&users, &roles, &tickets); err != nil || users != 2 || roles != 1 || tickets != 1 {
			t.Fatal(users, roles, tickets, err)
		}
	})
}

func testSite(t *testing.T, st *storage.Store) Site {
	t.Helper()
	site, err := LoadSite(t.Context(), st)
	if err != nil {
		t.Fatal(err)
	}
	return site
}

// 非默认端口属于浏览器来源和回调地址，但不能进入 WebAuthn 的 RP ID。
func TestAuthenticationSite(t *testing.T) {
	const origin = "https://id.example.org:8443"
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		st := storagetest.Open(t, d)
		if err := storage.Init(t.Context(), st, origin, fixedNow()); err != nil {
			t.Fatal(err)
		}
		site := testSite(t, st)
		keys, err := site.NewPasskeys()
		if err != nil {
			t.Fatal(err)
		}
		cfg := keys.rp.Config
		if site.Host() != "id.example.org:8443" || site.Origin() != origin || cfg.RPID != "id.example.org" || len(cfg.RPOrigins) != 1 || cfg.RPOrigins[0] != origin {
			t.Fatal("通行密钥与实例来源不一致")
		}
		h := testHasher(t)
		for _, name := range []string{"github", "gitee"} {
			e, err := site.NewExternal(h, name, "client", "secret")
			if err != nil || e.callback != origin+"/auth/"+name+"/callback" {
				t.Errorf("%s 回调与实例来源不一致", name)
			}
		}
		// 模拟站点元数据损坏。重新装配必须失败，不能改用传入请求的 Host。
		if _, err := st.Exec(t.Context(), "UPDATE instance_meta SET issuer=? WHERE id=1", origin+"/path"); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSite(t.Context(), st); err == nil {
			t.Fatal("接受了包含路径的站点地址")
		}
	})
}
