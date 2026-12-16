package identity

// 验证主体标识格式与用户创建时的唯一冲突重试语义（SQLite 与真实 MySQL）。

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func fixedNow() time.Time { return time.Unix(1_800_000_000, 0).UTC() }

func TestNewSubjectAndValidation(t *testing.T) {
	subject, err := NewSubject(rand.Reader)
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
	second, err := NewSubject(rand.Reader)
	if err != nil || second == subject {
		t.Fatalf("连续生成主体不应相同: %q %q %v", subject, second, err)
	}
}

// subjectReader 依次返回预置的 16 字节块，用于构造确定性的主体冲突场景。
func subjectReader(blocks ...[]byte) io.Reader {
	var buf bytes.Buffer
	for _, b := range blocks {
		buf.Write(b)
	}
	return &buf
}

func TestCreateUser_SubjectCollisionRetries(t *testing.T) {
	ctx := context.Background()
	storagetest.EachDriver(t, func(t *testing.T, driver storage.Driver) {
		st := storagetest.Open(t, driver)
		if err := storage.Init(ctx, st, "https://id.example.org", fixedNow()); err != nil {
			t.Fatalf("初始化失败: %v", err)
		}

		// 先占用一个已知主体 A。
		a := bytes.Repeat([]byte{0x11}, SubjectBytes)
		b := bytes.Repeat([]byte{0x22}, SubjectBytes)
		first, err := CreateUser(ctx, st, subjectReader(a), "alice", fixedNow().Unix())
		if err != nil {
			t.Fatalf("首次创建失败: %v", err)
		}
		if !ValidateSubject(first.Subject) || first.Username != "alice" || first.Status != "pending" || first.ID <= 0 {
			t.Fatalf("创建结果不符: %+v", first)
		}

		// 连续两次生成 A 均冲突，第三次生成 B 成功。
		second, err := CreateUser(ctx, st, subjectReader(a, a, b), "Bob", fixedNow().Unix())
		if err != nil {
			t.Fatalf("主体冲突后重试应成功: %v", err)
		}
		if second.Subject == first.Subject || second.Username != "bob" {
			t.Fatalf("重试结果不符: %+v", second)
		}

		// 连续三次都冲突：返回重试耗尽，且不留下半条记录。
		if _, err := CreateUser(ctx, st, subjectReader(a, a, a), "carol", fixedNow().Unix()); !errors.Is(err, ErrSubjectCollision) {
			t.Fatalf("重试耗尽应返回 ErrSubjectCollision，实际 %v", err)
		}

		// 用户名冲突不是主体冲突，不应消耗重试。
		c := bytes.Repeat([]byte{0x33}, SubjectBytes)
		if _, err := CreateUser(ctx, st, subjectReader(c), "ALICE", fixedNow().Unix()); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("重复用户名应返回 storage.ErrConflict，实际 %v", err)
		}

		var count int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil || count != 2 {
			t.Fatalf("最终应只有两个账号: count=%d err=%v", count, err)
		}
		// 非法用户名在进入事务前拒绝。
		if _, err := CreateUser(ctx, st, subjectReader(b), "x", fixedNow().Unix()); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("非法用户名应返回 ErrInvalidInput，实际 %v", err)
		}
	})
}
