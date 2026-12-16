package journal

// 在临时目录验证独立处置日志与发号状态的持久化。
// 模拟重开和异常文件尾部，观察持久化输入能否按预期恢复。

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

func TestJournalLockHonorsContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.log")
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	entry := model.PrivacyJournalEntry{ActionID: "action", Action: "user_delete", Status: "pending"}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- j.Append(ctx, entry) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("锁等待应按上下文超时: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待日志锁时没有响应上下文超时")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	if rows, err := j.ReadAll(context.Background()); err != nil || len(rows) != 1 || rows[0] != entry {
		t.Fatalf("超时后的重试应只写入一条记录: %v, %v", rows, err)
	}
}

// TestJournal_AppendAndPending 验证处置日志追加、fsync 与待重放过滤逻辑。
func TestJournal_AppendAndPending(t *testing.T) {
	ctx := context.Background()
	logPath := filepath.Join(t.TempDir(), "actions.log")
	j, err := Open(logPath)
	if err != nil {
		t.Fatalf("打开日志失败: %v", err)
	}
	pending, err := j.Pending(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("空日志应无待重放项: pending=%v err=%v", pending, err)
	}

	e1 := model.PrivacyJournalEntry{
		ActionID:   "act-1",
		Action:     "email_rebind",
		Status:     "pending",
		KeyVersion: "v1",
		SubjectMAC: "abcd",
		BindingID:  "0011",
		OccurredAt: 1700000000,
	}
	e2 := model.PrivacyJournalEntry{
		ActionID:   "act-2",
		Action:     "user_delete",
		Status:     "pending",
		KeyVersion: "v1",
		SubjectMAC: "ef01",
		OccurredAt: 1700000010,
	}
	if err := j.Append(ctx, e1); err != nil {
		t.Fatalf("追加 e1 失败: %v", err)
	}
	if err := j.Append(ctx, e2); err != nil {
		t.Fatalf("追加 e2 失败: %v", err)
	}
	e1Done := e1
	e1Done.Status = "completed"
	if err := j.Append(ctx, e1Done); err != nil {
		t.Fatalf("追加 e1 completed 失败: %v", err)
	}

	pending, err = j.Pending(ctx)
	if err != nil {
		t.Fatalf("读取 pending 失败: %v", err)
	}
	if len(pending) != 1 || pending[0].ActionID != "act-2" {
		t.Fatalf("期望仅 act-2 待重放，实际=%+v", pending)
	}

	// 模拟掉电导致的末尾半行残片（无换行符）：应被安全忽略，不阻断启动。
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"action_id":"` + strings.Repeat("x", 3*4096)); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if entries, err := j.ReadAll(ctx); err != nil || len(entries) != 3 {
		t.Fatalf("末尾不完整残片不应阻断 ReadAll: len=%d err=%v", len(entries), err)
	}
}

// TestJournal_AppendTruncatesIncompleteTail 验证 Append 在追加前会截断末尾崩溃残片，避免损坏 JSONL。
func TestJournal_AppendTruncatesIncompleteTail(t *testing.T) {
	ctx := context.Background()
	logPath := filepath.Join(t.TempDir(), "actions.log")
	j, err := Open(logPath)
	if err != nil {
		t.Fatalf("打开日志失败: %v", err)
	}
	first := model.PrivacyJournalEntry{
		ActionID: "act-1", Action: "delete_user", Status: "completed", OccurredAt: 100,
	}
	if err := j.Append(ctx, first); err != nil {
		t.Fatalf("写入首条记录失败: %v", err)
	}
	// 模拟崩溃写入的不完整半行残片（无末尾换行符）。
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"action_id":"truncated`); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	second := model.PrivacyJournalEntry{
		ActionID: "act-2", Action: "email_rebind", Status: "completed", OccurredAt: 200,
	}
	if err := j.Append(ctx, second); err != nil {
		t.Fatalf("存在尾部残片时追加记录失败: %v", err)
	}
	entries, err := j.ReadAll(ctx)
	if err != nil {
		t.Fatalf("截断修复后读取日志应成功: %v", err)
	}
	if len(entries) != 2 || entries[0].ActionID != "act-1" || entries[1].ActionID != "act-2" {
		t.Fatalf("读取结果不符合预期: %+v", entries)
	}
}

func TestJournalCommitBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.log")
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"action_id":"partial","status":"pending"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if rows, err := j.ReadAll(ctx); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	if err := j.Append(ctx, model.PrivacyJournalEntry{ActionID: "new", Action: "account_policy", Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	if rows, err := j.ReadAll(ctx); err != nil || len(rows) != 1 || rows[0].ActionID != "new" {
		t.Fatal(rows, err)
	}
}

func TestTransferTerminalStates(t *testing.T) {
	ctx := context.Background()
	j, err := Open(filepath.Join(t.TempDir(), "actions.log"))
	if err != nil {
		t.Fatal(err)
	}
	e := model.PrivacyJournalEntry{ActionID: "transfer-1", Action: "admin_transfer", Status: "pending"}
	for _, status := range []string{"pending", "aborted", "completed"} {
		e.Status = status
		if err := j.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
		rows, err := j.Pending(ctx)
		switch status {
		case "pending":
			if err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
		case "aborted":
			if err != nil || len(rows) != 0 {
				t.Fatal(rows, err)
			}
		case "completed":
			if err == nil {
				t.Fatal("冲突终态必须中止重放")
			}
		}
	}
	e.Status = "aborted"
	if _, err := model.JournalActions([]model.PrivacyJournalEntry{e}); err == nil {
		t.Fatal("不接受孤立回滚记录")
	}
}
