package journal

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// TestJournal_AppendAndPending 验证处置日志追加、fsync 与待重放过滤逻辑，见技术文档 §14.3。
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
}
